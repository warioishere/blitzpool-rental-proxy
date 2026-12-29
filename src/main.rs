// SPDX-License-Identifier: AGPL-3.0-or-later

//! stratum-rental-proxy — entry point.
//!
//! Binds the downstream Stratum server (SV1 and SV2 on one port),
//! accepts seller miners, and drives each through its protocol relay to its
//! pool: idle → the rig's default pool, rented → the buyer's pool.
//! Persistent rig/order state lives in SQLite; the HTTP control API steers
//! rentals and the expiry task auto-reverts finished ones.

mod api;
mod chain;
mod control;
mod db;
mod failback;
mod hashrate;
mod orders;
mod probe;
mod proto;
mod registry;
mod session;
mod share_gate;
mod store;
mod underpaid;

use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use tokio::net::TcpListener;
use tokio::signal::unix::{signal, SignalKind};
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

use proto::ProxyContext;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let listen = std::env::var("RENTAL_PROXY_LISTEN").unwrap_or_else(|_| "0.0.0.0:3333".into());
    let keys = proto::sv2::keys::NoiseKeys::from_env_or_generate()?;
    match raise_file_limit() {
        Ok(limit) => info!(limit, "open files"),
        Err(e) => warn!(error = %e, "raising the limit of open files failed"),
    }
    info!(%listen, "stratum-rental-proxy starting");

    // The Bitcoin tip the pool probe checks a buyer pool's first job against.
    let chain = chain::Electrum::from_env()
        .context("RENTAL_PROXY_ELECTRUM")?
        .map(Arc::new);
    match &chain {
        Some(e) => {
            info!(electrum = %e.describe(), "pool probe checks jobs against the Bitcoin tip")
        }
        None => warn!("RENTAL_PROXY_ELECTRUM unset — the pool probe does not check the chain"),
    }

    // Both ports before the database: with one of them taken another proxy is
    // running, and two must not end the same rentals.
    let listener = TcpListener::bind(&listen)
        .await
        .with_context(|| format!("bind {listen}"))?;
    let api_addr = std::env::var("RENTAL_PROXY_API").unwrap_or_else(|_| "127.0.0.1:8080".into());
    let api_listener = TcpListener::bind(&api_addr)
        .await
        .with_context(|| format!("bind HTTP API {api_addr}"))?;
    info!(addr = %api_addr, "HTTP API listening");

    let registry = registry::Registry::new();

    // Persistent state (rigs + orders) in one embedded SQLite file.
    let db_url =
        std::env::var("RENTAL_PROXY_DB").unwrap_or_else(|_| "sqlite://rental-proxy.db".into());
    // SQLite would take it for a database that is gone with the process.
    anyhow::ensure!(!db_url.trim().is_empty(), "RENTAL_PROXY_DB is empty");
    let pool = db::connect(&db_url)
        .await
        .with_context(|| format!("open state DB {db_url}"))?;
    info!(db = %db_url, "state database ready");

    let sellers = store::SellerStore::new(pool.clone());
    let orders = orders::OrderStore::new(pool.clone());
    let hashrate = hashrate::HashrateStore::new(pool.clone());

    // Auto-revert expired rentals.
    let expiry = orders::spawn_expiry(orders.clone(), registry.clone());

    // Sample each rig's delivered hashrate into 10-min slots (marketplace chart).
    let sampler = hashrate::spawn_sampler(registry.clone(), sellers.clone(), hashrate.clone());

    // HTTP control API — the proxy is fully steerable here; the web UI calls it.
    // Every endpoint except /api/health requires this bearer token; unset means
    // the API fails closed (rejects all) so it is never exposed unauthenticated.
    let api_token: Arc<str> = std::env::var("RENTAL_PROXY_API_TOKEN")
        .unwrap_or_default()
        .into();
    if api_token.is_empty() {
        warn!(
            "RENTAL_PROXY_API_TOKEN not set — control API will reject every request \
             until a token is configured"
        );
    }
    let sv2_rigs: Arc<proto::sv2::relay::Sv2RigRegistry> = Default::default();
    // Move rentals on their fallback pool back once their primary works again.
    let failback = failback::spawn_failback(
        orders.clone(),
        registry.clone(),
        sv2_rigs.clone(),
        chain.clone(),
    );
    let api = tokio::spawn(api::serve(
        api_listener,
        api::AppState {
            registry: registry.clone(),
            sellers: sellers.clone(),
            orders: orders.clone(),
            hashrate: hashrate.clone(),
            api_token: api_token.clone(),
            chain,
            sv2_rigs: sv2_rigs.clone(),
        },
    ));

    let booked = orders.clone();
    let sessions = registry.clone();
    let ctx = ProxyContext {
        registry,
        sellers,
        orders,
        sv2_rigs,
    };

    let mut terminate = signal(SignalKind::terminate())?;
    // None of the tasks ends by itself. Without one of them rentals would go on
    // unbilled, unending or out of reach, so the process stops and is restarted.
    let stopped = tokio::select! {
        () = accept_loop(listener, ctx, keys) => "the accept loop",
        res = api => {
            warn!(?res, "HTTP API stopped");
            "the HTTP API"
        }
        _ = expiry => "the expiry task",
        _ = sampler => "the hashrate sampler",
        _ = failback => "the failback task",
        _ = terminate.recv() => "",
        res = tokio::signal::ctrl_c() => {
            res?;
            ""
        }
    };
    // Accepted work is written every few seconds; a restart must not cost the
    // sellers what came in since, however slow the database is just then.
    sessions.disconnect_all().await;
    let give_up = tokio::time::Instant::now() + SHUTDOWN_BOOKING;
    tokio::time::sleep(Duration::from_millis(200)).await;
    while !booked.flush().await {
        anyhow::ensure!(
            tokio::time::Instant::now() < give_up,
            "stopped with accepted work that could not be booked"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    anyhow::ensure!(stopped.is_empty(), "{stopped} ended");
    info!("stopped; accepted work is booked");
    Ok(())
}

/// How long to keep trying to book the last work on the way out. Below the 90 s
/// that systemd gives a service by default.
const SHUTDOWN_BOOKING: Duration = Duration::from_secs(60);

/// Raise the limit of open files to the most the system lets this process have,
/// and return it. A miner takes two, and the usual default is 1024.
fn raise_file_limit() -> std::io::Result<u64> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: both calls only read or write `limit`, which outlives them.
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        limit.rlim_cur = limit.rlim_max;
        if libc::setrlimit(libc::RLIMIT_NOFILE, &limit) != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(limit.rlim_cur)
}

/// Accept seller miners on the one port and tell SV1 from SV2 per connection.
/// The first byte is peeked (not consumed) and routed to the matching relay,
/// which then reads the full stream from the start.
async fn accept_loop(listener: TcpListener, ctx: ProxyContext, keys: proto::sv2::keys::NoiseKeys) {
    info!("listening for seller miners (SV1 and SV2 on one port)");
    loop {
        let (sock, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                // Out of file descriptors, most likely: that takes a moment.
                warn!(error = %e, "accept failed");
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
        };
        let keys = keys.clone();
        let ctx = ctx.clone();
        tokio::spawn(async move {
            let peer = peer.to_string();
            if let Err(e) = proto::prepare(&sock) {
                warn!(%peer, error = %e, "setting up the connection failed");
                return;
            }
            // Peek one byte to classify; if the peer never sends, drop quietly.
            let mut first = [0u8; 1];
            let peek = tokio::time::timeout(proto::MINER_LOGIN_TIMEOUT, sock.peek(&mut first));
            match peek.await {
                Ok(Ok(1..)) => {}
                Ok(Ok(0)) | Err(_) => return,
                Ok(Err(e)) => {
                    warn!(%peer, error = %e, "protocol peek failed");
                    return;
                }
            }
            let result = if proto::detect::is_sv1(first[0]) {
                proto::relay::handle_seller_miner(sock, peer.clone(), ctx).await
            } else {
                proto::sv2::relay::handle_seller_miner_sv2(sock, peer.clone(), ctx, keys).await
            };
            if let Err(e) = result {
                warn!(%peer, error = %format_args!("{e:#}"), "session ended with error");
            }
        });
    }
}
