// SPDX-License-Identifier: AGPL-3.0-or-later

//! Stratum protocol handling. The proxy core (session, routing, control,
//! accounting) is protocol-agnostic; each relay drives one downstream miner
//! connection and its upstream client.
//!
//! - [`sv1`] codec + [`relay`]: Stratum V1 miners.
//! - [`sv2`]: Stratum V2 miners (Noise transport, channel relay).
//! - [`translate`]: SV1<->SV2 job/share translation, used when the miner and
//!   its current pool speak different protocols.
//! - [`lines`]: bounded line reader for the SV1 side.
//! - [`detect`]: first-byte SV1/SV2 classification of the shared listen port.

use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use tokio::net::TcpStream;

use crate::orders::{now_ms, OrderStore};
use crate::registry::Registry;
use crate::session::{Routing, UpstreamTarget};
use crate::store::SellerStore;

pub mod detect;
pub mod lines;
pub mod relay;
pub mod sv1;
pub mod sv2;
pub mod translate;

/// A pool refused the proxy's login: an SV1 `mining.authorize` not answered
/// `true`, or an SV2 `OpenMiningChannel` answered with an error (SV2 carries
/// the user identity in the channel open). Holds the pool's reason; callers
/// that must tell a refusal from a broken connection downcast to it.
#[derive(Debug, thiserror::Error)]
#[error("pool refused the login: {0}")]
pub struct LoginRefused(pub String);

/// How long a pool that speaks the protocol may take to answer one login step
/// (SV1 subscribe or authorize, SV2 channel open). Longer than
/// [`translate::UPSTREAM_PROBE_TIMEOUT`], which only asks for a sign of the
/// protocol.
pub(crate) const LOGIN_TIMEOUT: Duration = Duration::from_secs(if cfg!(test) { 2 } else { 10 });

/// How long a miner may take to name its worker. The port is open to anyone, and
/// every connection holds a file descriptor and, on SV1, one at the pool.
pub(crate) const MINER_LOGIN_TIMEOUT: Duration =
    Duration::from_secs(if cfg!(test) { 3 } else { 60 });

/// How long the network path to a peer may be dead before the connection is
/// given up. Without it a path that drops packets in silence ends no read: the
/// miners behind a pool keep hashing a stale job, and a miner that is gone
/// still counts as connected.
const DEAD_PATH_TIMEOUT: Duration = Duration::from_secs(60);

/// Open the TCP connection to a pool. Every pool connection starts here; an
/// error means the pool is not reachable and says nothing about its protocol.
pub(crate) async fn connect_tcp(url: &str) -> anyhow::Result<TcpStream> {
    let tcp = tokio::time::timeout(translate::UPSTREAM_PROBE_TIMEOUT, TcpStream::connect(url))
        .await
        .map_err(|_| anyhow::anyhow!("connect upstream {url} timed out"))?
        .with_context(|| format!("connect upstream {url}"))?;
    prepare(&tcp)?;
    Ok(tcp)
}

/// Set a connection up to send at once and to notice a dead path.
pub(crate) fn prepare(tcp: &TcpStream) -> std::io::Result<()> {
    let _ = tcp.set_nodelay(true);
    let socket = socket2::SockRef::from(tcp);
    // Keepalive covers an idle connection, the user timeout one with
    // unacknowledged shares on it.
    socket.set_tcp_keepalive(
        &socket2::TcpKeepalive::new()
            .with_time(DEAD_PATH_TIMEOUT / 2)
            .with_interval(DEAD_PATH_TIMEOUT / 6)
            .with_retries(3),
    )?;
    socket.set_tcp_user_timeout(Some(DEAD_PATH_TIMEOUT))
}

/// Shared, protocol-independent state handed to every connection handler. The
/// proxy is **register-only**: only workers with a registered rig or an active
/// rental are served.
#[derive(Clone)]
pub struct ProxyContext {
    /// Live sessions, keyed by worker name (for the control API + rentals).
    pub registry: Arc<Registry>,
    /// Per-worker default pools configured by sellers.
    pub sellers: Arc<SellerStore>,
    /// Rental orders (a buyer renting a worker until a deadline).
    pub orders: Arc<OrderStore>,
    /// Bundle-target SV2 rig per worker, so several same-rig SV2 miners share one
    /// upstream (one group of N channels) instead of one upstream each.
    pub sv2_rigs: Arc<sv2::relay::Sv2RigRegistry>,
}

/// Where a worker is to mine.
#[derive(Debug, Clone, PartialEq)]
pub enum Place {
    /// On the pools of its active rental.
    Rental {
        order_id: String,
        target: UpstreamTarget,
        fallback: Option<UpstreamTarget>,
    },
    /// On its rig's own pool.
    Idle(UpstreamTarget),
}

impl Place {
    pub fn routing(&self) -> Routing {
        match self {
            Place::Rental { order_id, .. } => Routing::Rented {
                order_id: order_id.clone(),
            },
            Place::Idle(_) => Routing::Idle,
        }
    }
}

impl ProxyContext {
    /// Where `worker` mines now, `None` when it is not registered. A rented rig
    /// is served while the buyer's order runs, whether or not its row is there.
    pub async fn place(&self, worker: &str) -> sqlx::Result<Option<Place>> {
        let order = self.orders.active_for_worker(worker, now_ms()).await?;
        if let Some(order) = order {
            return Ok(Some(Place::Rental {
                order_id: order.id,
                target: order.target,
                fallback: order.fallback,
            }));
        }
        Ok(self.sellers.default_pool(worker).await?.map(Place::Idle))
    }

    /// Run `connect` against the pools of `place` until one takes the
    /// connection. Returns that pool and what `connect` returned for it.
    pub async fn connect<F, Fut, T>(
        &self,
        place: &Place,
        mut connect: F,
    ) -> anyhow::Result<(UpstreamTarget, T)>
    where
        F: FnMut(UpstreamTarget) -> Fut,
        Fut: std::future::Future<Output = anyhow::Result<T>>,
    {
        match place {
            Place::Rental {
                order_id,
                target,
                fallback,
            } => {
                let pools = (target, fallback.as_ref());
                self.orders.connect(order_id, pools, connect).await
            }
            Place::Idle(pool) => Ok((pool.clone(), connect(pool.clone()).await?)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_pool_connection_gives_up_a_dead_path() {
        let pool = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = pool.local_addr().unwrap().to_string();
        let tcp = connect_tcp(&url).await.unwrap();
        let socket = socket2::SockRef::from(&tcp);
        assert!(socket.keepalive().unwrap());
        assert_eq!(socket.tcp_user_timeout().unwrap(), Some(DEAD_PATH_TIMEOUT));
    }
}
