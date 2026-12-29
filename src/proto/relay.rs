// SPDX-License-Identifier: AGPL-3.0-or-later

//! Per-connection SV1 relay with a swappable upstream.
//!
//! Full-proxy model: the proxy drives the upstream handshake itself
//! (`configure`→`subscribe`→`authorize`; no `authorize` on the bootstrap pool)
//! and synthesizes the miner-facing
//! handshake (`mining.configure` reply + `mining.subscribe` reply carrying the
//! upstream's extranonce).
//!
//! SV1 only learns the worker at `mining.authorize`, after `mining.subscribe`
//! has been answered, so the handshake runs against a bootstrap pool (or the
//! pool a reconnect hint names). Once the worker is known the session moves to
//! the worker's pool: live with `mining.set_extranonce` for an
//! extranonce-capable miner, otherwise by `client.reconnect` straight onto it.
//! Every later pool change the miner did not start (rent start or end,
//! idle-pool edit, recovery after a dropped upstream) drops the connection so
//! the miner re-handshakes.
//!
//! Submits are rewritten to the active upstream's account; accepted submits
//! feed the per-miner hashrate window. A generation counter tags each upstream
//! so a stale reader (post-swap) is ignored.

use std::collections::HashMap;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use anyhow::Context;
use serde_json::{json, Value};
use tokio::io::AsyncWriteExt;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, Mutex};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use super::lines::{Lines, MINER_LINE};
use super::sv1::{self, PoolConn, RpcMessage};
use super::{ProxyContext, MINER_LOGIN_TIMEOUT};
use crate::control::{AnySession, Protocol, SessionStatus};
use crate::session::{
    await_answer, must_leave, take_acked, take_one, Acked, Delivery, Routing, Unanswered,
    UpstreamTarget, Worth, FIRST_REQUEST_ID, HANGS_UP, SHORT_LIVED,
};
use crate::share_gate::{Sv1Gate, Verdict};

// Translation path (combo 3: SV1 miner ↔ SV2 buyer pool).
use crate::proto::sv2::wire;
use crate::proto::translate;
use std::collections::VecDeque;
use stratum_core::bitcoin::hashes::hex::{DisplayHex, FromHex};
use stratum_core::mining_sv2 as mining;
use stratum_core::parsers_sv2::{AnyMessageOwned, MiningOwned};
use stratum_core::sv1_api::{json_rpc as sv1_json, methods::client_to_server, utils::HexU32Be};

type Tx = mpsc::UnboundedSender<String>;

/// How long a closing miner connection gets to write its last lines.
const MINER_DRAIN: Duration = Duration::from_secs(1);

/// How long a reconnect-hint stays valid (the miner should reconnect at once).
const RECONNECT_HINT_TTL: Duration = Duration::from_secs(120);

/// After authorize, how long to wait for the miner's `mining.extranonce.subscribe`
/// before deciding live-switch vs reconnect. Miners (e.g. BitAxe) send it only
/// after they receive the authorize result, so the proxy must give it a moment.
/// The wait ends as soon as the subscribe arrives — this is only the ceiling for
/// miners that never send it (they then take the reconnect path). The miner can
/// only send it after the authorize result has made the round trip, so this must
/// exceed the link RTT: ~48ms was observed over a WAN link, so 250ms gives
/// ample margin (50ms is enough only for LAN-local miners).
const EXTRANONCE_GRACE: Duration = Duration::from_millis(250);

/// Where a reconnecting miner's handshake runs, and as which worker.
#[derive(Debug, Clone)]
enum ReconnectHint {
    /// The seller's idle pool, for `worker`.
    Pool {
        pool: UpstreamTarget,
        worker: String,
    },
    /// A rental: the order's primary, or its fallback when the primary is
    /// of no use, for the order's worker.
    Order(String),
}

/// Per-source-IP reconnect hints, oldest first. When a miner that can't take a
/// live extranonce change authorizes on a connection it cannot stay on, we
/// remember its pool here, send `client.reconnect`, and on the reconnect run
/// the handshake directly against it — so the miner gets the right extranonce
/// from its first job and no mid-session switch is needed.
///
/// The source IP is all that is known of a miner at its handshake, so of
/// several miners behind one IP each takes the oldest hint. One that took
/// another's is found out when it names its worker, and reconnects again.
type ReconnectHints = HashMap<String, VecDeque<(ReconnectHint, Instant)>>;

fn reconnect_hints() -> &'static Mutex<ReconnectHints> {
    static HINTS: OnceLock<Mutex<ReconnectHints>> = OnceLock::new();
    HINTS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Source IP (no port) of a `host:port` peer string — the reconnect-hint key.
fn peer_ip(peer: &str) -> String {
    peer.rsplit_once(':')
        .map(|(ip, _)| ip.to_string())
        .unwrap_or_else(|| peer.to_string())
}

/// Worker name to send upstream: the upstream account (pool user / buyer) plus
/// the miner's own worker name, tagged `-bp-proxy` so the pool clearly shows the
/// hashrate is coming through the rental proxy. The account part (before the
/// first `.`) stays a valid payout address; the tag rides on the worker suffix.
pub(crate) fn upstream_worker(account: &str, miner_label: &str) -> String {
    match miner_label
        .split_once('.')
        .map(|(_, s)| s)
        .filter(|s| !s.is_empty())
    {
        Some(suffix) => format!("{account}.{suffix}-bp-proxy"),
        None => format!("{account}.bp-proxy"),
    }
}

/// The live upstream for a session (replaced wholesale on a switch).
struct ActiveUpstream {
    generation: u64,
    target: UpstreamTarget,
    to_up: Tx,
    reader: JoinHandle<()>,
    writer: JoinHandle<()>,
}

/// A request of the miner's on its way to the pool.
struct Request {
    /// The id the miner gave it, for the answer.
    id: Option<Value>,
    /// For a share, what it is worth.
    share: Option<Worth>,
}

struct Inner {
    active: ActiveUpstream,
    generation_counter: u64,
    /// The miner's requests the active upstream has not answered, under the id
    /// each was sent with.
    pending: Unanswered<Request>,
    /// The id for the miner's next request to an upstream.
    next_request_id: u32,
    delivery: Delivery,
    routing: Routing,
    default_target: UpstreamTarget,
    /// The version bits the active upstream lets the miner roll, and those the
    /// miner was last told; `None` when it never sent a `mining.configure`.
    version_mask: u32,
    version_told: Option<u32>,
    extranonce_capable: bool,
    label: String,
    /// Upstream handshake notifications (set_difficulty/notify) captured before
    /// the miner subscribed; flushed to the miner right after the subscribe reply.
    pending_prelude: Vec<String>,
    /// Extranonce the active upstream gave us, surfaced to the miner in the
    /// `mining.subscribe` reply and re-pushed via `set_extranonce` on a switch.
    extranonce1: String,
    extranonce2_size: u32,
    /// Set once the miner has sent `mining.subscribe` — until then, translated
    /// jobs are stashed as prelude so a job never precedes the subscribe reply.
    subscribed: bool,
    /// True from an upstream's install until its reader ends; see
    /// [`crate::session::live_rental`].
    upstream_alive: bool,
    /// The rental the handshake picked the first upstream for.
    handshake_order: Option<String>,
    /// When the active upstream was installed.
    installed: Instant,
    /// The worker the active upstream is logged in as. `None` on the bootstrap
    /// handshake's connection, which carries no worker's login (see
    /// [`UpstreamLogin::Bootstrap`]); a session never returns to it.
    logged_in_as: Option<String>,
    /// The miner's share gate (its own difficulty, the shares it judges). Set
    /// by the first upstream install; every line to the miner and every submit
    /// from it passes through it.
    gate: Option<Sv1Gate>,
}

impl Inner {
    /// The rental the upstream was chosen for. The handshake knows it before the
    /// miner's authorize routes the session.
    fn rental(&self) -> Option<&str> {
        self.routing.order_id().or(self.handshake_order.as_deref())
    }

    /// Answer the miner's `mining.configure` with what the active upstream lets
    /// it roll.
    fn answer_configure(&mut self, msg: &RpcMessage, to_miner: &Tx) {
        let reply = RpcMessage::configured(msg.id.clone(), self.version_mask);
        let _ = to_miner.send(reply.to_line());
        self.version_told = Some(self.version_mask);
    }

    /// The upstream lets the miner roll the bits of `mask` from here on. Returns
    /// the line that tells the miner, when it was told otherwise before.
    fn set_version_mask(&mut self, mask: u32) -> Option<String> {
        self.version_mask = mask;
        if let Some(gate) = &mut self.gate {
            gate.set_version_mask(mask);
        }
        if self.version_told? == mask {
            return None;
        }
        self.version_told = Some(mask);
        Some(RpcMessage::set_version_mask(mask).to_line())
    }

    /// Number the miner's request `msg` for the upstream, and wait for its
    /// answer.
    fn send_request(&mut self, msg: &mut RpcMessage, share: Option<Worth>) {
        let id = self.next_request_id;
        self.next_request_id = id.wrapping_add(1).max(FIRST_REQUEST_ID);
        let request = Request {
            id: msg.id.replace(json!(id)),
            share,
        };
        await_answer(&mut self.pending, id, request);
    }

    /// Book what the pool acknowledged.
    fn book(&mut self, acked: Acked, orders: &crate::orders::OrderStore) {
        self.delivery
            .book(acked, &self.routing, &self.label, orders);
    }

    /// Pass a line bound for the miner through the gate: jobs are tracked, the
    /// pool's difficulty becomes the miner's. `None` drops the line (a
    /// difficulty the miner already has).
    fn line_to_miner(&mut self, line: String) -> Option<String> {
        match self.gate.as_mut() {
            Some(g) => g.line_to_miner(line),
            None => Some(line),
        }
    }

    /// Deliver a line to the miner, or stash it as prelude until the miner has
    /// subscribed (a job or difficulty must not precede the subscribe reply).
    /// Every path that writes to the miner after the handshake goes through
    /// here with the session lock held, so the miner sees lines in the order
    /// the gate produced them.
    fn emit(&mut self, to_miner: &Tx, line: String) {
        if self.subscribed {
            let _ = to_miner.send(line);
        } else {
            self.pending_prelude.push(line);
        }
    }

    /// Mark the miner subscribed and deliver what was stashed for it.
    fn flush_prelude(&mut self, to_miner: &Tx) {
        self.subscribed = true;
        for line in std::mem::take(&mut self.pending_prelude) {
            let _ = to_miner.send(line);
        }
    }
}

/// The typed `mining.submit` inside a miner message, if it is one.
fn parse_submit(msg: &RpcMessage) -> Option<client_to_server::Submit> {
    let req = sv1_json::StandardRequest {
        id: msg.id.as_ref().and_then(|v| v.as_u64()).unwrap_or(0),
        method: "mining.submit".to_string(),
        params: msg.params.clone().unwrap_or(Value::Null),
    };
    client_to_server::Submit::try_from(req).ok()
}

/// A live seller-miner session. Held by the relay tasks and the registry.
pub struct Session {
    to_miner: Tx,
    inner: Mutex<Inner>,
    /// Serializes upstream swaps so two concurrent switches (e.g. an API rent and
    /// the expiry revert) can't interleave their connect/install and leave
    /// `active` pointing at one upstream while `routing` describes another. Always
    /// taken before `inner`, never the reverse, so it can't deadlock.
    switch: Mutex<()>,
    /// An upstream reader sends its generation here when its read loop ends on a
    /// dropped pool; the supervisor task reconnects / fails over to the fallback.
    died_tx: mpsc::UnboundedSender<u64>,
    /// For crediting measured delivered work to the active rental order.
    orders: Arc<crate::orders::OrderStore>,
    /// Fired by [`Session::force_reconnect`] to drop the miner connection so it
    /// reconnects and re-resolves its upstream from current state. Used for
    /// every pool change the miner did not start: operator changes (idle-pool
    /// edit, rent start, rent end/cancel) and recovery after a dropped upstream
    /// ([`crate::control::supervise_upstream`]).
    reconnect: tokio::sync::Notify,
}

impl Session {
    /// Switch this session's hashrate to `target` (a rental starts).
    pub async fn switch_to(
        self: &Arc<Self>,
        order_id: String,
        target: UpstreamTarget,
    ) -> anyhow::Result<()> {
        self.swap_upstream(target, Routing::Rented { order_id })
            .await
    }

    /// Switch onto a rental order's pool: its primary target, then its fallback
    /// if the primary fails or just did. Errors only if both fail.
    pub async fn switch_to_order(self: &Arc<Self>, order_id: String) -> anyhow::Result<()> {
        let order = self
            .orders
            .get(&order_id)
            .await?
            .ok_or_else(|| anyhow::anyhow!("order {order_id} not found"))?;
        self.orders
            .connect(&order, |target| self.switch_to(order_id.clone(), target))
            .await
            .map(drop)
    }

    /// The session's routing, if `generation` is still its active upstream.
    pub async fn routing_if_active(&self, generation: u64) -> Option<Routing> {
        let i = self.inner.lock().await;
        (i.active.generation == generation).then(|| i.routing.clone())
    }

    /// Switch back to the seller's default upstream (a rental ends).
    ///
    /// A session still on its bootstrap handshake has no default upstream yet
    /// and nothing to restore: the caller reconnects the miner, and the fresh
    /// handshake fetches a new extranonce.
    pub async fn revert(self: &Arc<Self>) -> anyhow::Result<()> {
        let default = {
            let i = self.inner.lock().await;
            if i.logged_in_as.is_none() {
                return Ok(());
            }
            i.default_target.clone()
        };
        self.swap_upstream(default, Routing::Idle).await
    }

    /// Drop the miner connection so it reconnects and re-resolves its upstream
    /// from current state. The caller must persist the new state (store/order)
    /// BEFORE calling this. Preferred over a live swap for operator-initiated
    /// changes — a fresh handshake hands the miner the new pool's
    /// extranonce/difficulty cleanly instead of relying on a live re-point.
    pub fn force_reconnect(&self) {
        self.reconnect.notify_one();
    }

    /// Set the seller's configured default upstream and use it now (the miner
    /// is idle). Applied when an extranonce-capable miner authorizes on a
    /// connection that is not already its rig's idle pool logged in as it.
    pub async fn set_default(self: &Arc<Self>, target: UpstreamTarget) -> anyhow::Result<()> {
        {
            self.inner.lock().await.default_target = target.clone();
        }
        self.swap_upstream(target, Routing::Idle).await
    }

    /// Current upstream this session relays to (idle pool or rented target).
    pub async fn active_target(&self) -> UpstreamTarget {
        self.inner.lock().await.active.target.clone()
    }

    /// The session's routing and the pool it relays to, read together.
    pub async fn upstream(&self) -> (Routing, UpstreamTarget) {
        let i = self.inner.lock().await;
        (i.routing.clone(), i.active.target.clone())
    }

    /// Mark this session as serving `order` WITHOUT reconnecting the upstream —
    /// used when the handshake already connected the rental's target (a resolved
    /// reconnect), so the miner keeps the extranonce it was given.
    pub async fn attach_order(&self, order_id: String) {
        self.inner.lock().await.routing = Routing::Rented { order_id };
    }

    async fn swap_upstream(
        self: &Arc<Self>,
        target: UpstreamTarget,
        routing: Routing,
    ) -> anyhow::Result<()> {
        // Hold the switch lock for the whole swap so concurrent switches run
        // strictly one after another (the last to acquire wins). Released on return.
        let _switch = self.switch.lock().await;
        // Snapshot what the handshake needs without holding the lock across IO.
        let (capable, generation, label) = {
            let mut i = self.inner.lock().await;
            i.generation_counter += 1;
            (i.extranonce_capable, i.generation_counter, i.label.clone())
        };
        let user_identity = upstream_worker(&target.user, &label);

        // Connect + handshake the new upstream BEFORE tearing down the old, so a
        // failed switch leaves the miner mining on the current upstream. Detection
        // picks passthrough (SV1) vs translation (SV2 buyer pool) automatically.
        let raw = connect_raw(&target, UpstreamLogin::Worker(&user_identity))
            .await
            .with_context(|| format!("switch: connect {}", target.url))?;

        // Swap atomically (the reader is spawned inside the lock so the new
        // generation is visible before it can forward — no first-job drop),
        // and re-point the miner in the same hold of the lock.
        self.install_raw(raw, generation, target.clone(), routing, capable)
            .await;
        self.inner.lock().await.logged_in_as = Some(user_identity);
        if !capable {
            // Left connected, this miner would keep building on an extranonce1
            // the new upstream does not know, and the pool would reject every
            // share. It cannot be told mid-session, so drop it and let it come
            // back.
            warn!(upstream = %target.url, "miner not extranonce-capable; reconnecting it onto the new upstream");
            self.force_reconnect();
        }
        info!(upstream = %target.url, generation, capable, "upstream switched");
        Ok(())
    }

    /// Process a line from the upstream tagged `generation` and pass it on to
    /// the miner (a stale-upstream line is dropped). Returns `false` when the
    /// line ends the upstream ([`RpcMessage::ends_upstream`]).
    async fn on_upstream_msg(&self, generation: u64, mut msg: RpcMessage) -> bool {
        let mut guard = self.inner.lock().await;
        let i = &mut *guard;
        if generation != i.active.generation {
            return true; // stale upstream (already swapped away)
        }
        if let Some(reason) = msg.ends_upstream() {
            warn!(worker = %i.label, upstream = %i.active.target.url, reason, "dropping the upstream");
            i.upstream_alive = false;
            if let Some(order_id) = i.rental() {
                self.orders.leave_pool(order_id, &i.active.target, reason);
            }
            return false;
        }
        if let Some(mask) = msg.version_mask() {
            if let Some(line) = i.set_version_mask(mask) {
                i.emit(&self.to_miner, line);
            }
            return true;
        }
        // A miner that did not ask for extranonce changes ignores one, and every
        // share it finds from then on is rejected.
        if msg.method.as_deref() == Some("mining.set_extranonce") && !i.extranonce_capable {
            warn!(worker = %i.label, "the pool changes the extranonce; reconnecting the miner");
            return false;
        }
        // An answer goes back under the miner's own id. A share's is billed when
        // accepted, else its reason is kept for the rental's pool health.
        if msg.method.is_none() {
            if let Some(id) = msg.id.as_ref().and_then(Value::as_u64) {
                let id = u32::try_from(id).ok();
                let Some(request) = id.and_then(|id| take_one(&mut i.pending, id)) else {
                    // Nothing waits for it, and the miner would take the number
                    // for one of its own.
                    return true;
                };
                msg.id = request.id;
                match request.share {
                    Some(share) if matches!(&msg.result, Some(Value::Bool(true))) => {
                        i.book(Acked::new(vec![share], 1), &self.orders)
                    }
                    Some(share) => {
                        if let Some(order_id) = i.routing.order_id() {
                            self.orders
                                .note_rejected(order_id, msg.reject_reason(), share.proven);
                        }
                    }
                    None => {}
                }
            }
        }
        if let Some(line) = i.line_to_miner(msg.to_line()) {
            i.emit(&self.to_miner, line);
        }
        true
    }

    /// Answer a line of the miner's handshake, which concerns the proxy alone.
    /// Returns whether `msg` was one.
    async fn answer_handshake(&self, msg: &RpcMessage) -> bool {
        let mut i = self.inner.lock().await;
        match msg.method.as_deref() {
            Some("mining.configure") => i.answer_configure(msg, &self.to_miner),
            Some("mining.subscribe") => {
                // The active upstream's extranonce: an SV1 pool's, or an SV2
                // channel's prefix.
                let reply = RpcMessage::response(
                    msg.id.clone(),
                    json!([
                        [["mining.set_difficulty", "1"], ["mining.notify", "1"]],
                        i.extranonce1,
                        i.extranonce2_size
                    ]),
                );
                let _ = self.to_miner.send(reply.to_line());
                // In the same hold of the lock, so neither a job precedes the
                // reply nor a live line overtakes the stashed ones.
                i.flush_prelude(&self.to_miner);
            }
            Some("mining.extranonce.subscribe") => {
                i.extranonce_capable = true;
                let reply = RpcMessage::response(msg.id.clone(), json!(true));
                let _ = self.to_miner.send(reply.to_line());
            }
            _ => return false,
        }
        true
    }

    /// Process a line from the miner; sends the (possibly rewritten) line to the
    /// active upstream. Authorize is owned by the main handshake loop (which
    /// registers the session and answers it locally) and is never handled here.
    async fn on_miner_msg(self: &Arc<Self>, mut msg: RpcMessage) {
        let mut submit_order: Option<(String, bool)> = None;
        {
            let mut guard = self.inner.lock().await;
            let i = &mut *guard;
            // What the share is billed at if the pool accepts it. Without a job
            // of its own to go by, that is the current difficulty.
            let mut billed = 1.0;
            let mut proven = true;
            // No gate yet means no pool yet.
            let mut followed = true;
            if msg.method.as_deref() == Some("mining.submit") {
                let submit = parse_submit(&msg);
                if let Some(g) = &i.gate {
                    let job_id = submit.as_ref().map_or("", |s| s.job_id.as_str());
                    billed = g.billed(job_id);
                    followed = g.follows(job_id);
                }
                let verdict = match (i.gate.as_mut(), submit) {
                    (Some(g), Some(submit)) => g.check(&submit),
                    (Some(g), None) => g.unplaced(),
                    (None, _) => Verdict::Forward { measured: None },
                };
                proven = i.gate.is_none() || verdict.measured().is_some();
                if let Some(d) = verdict.measured() {
                    let rental = crate::session::live_rental(&i.routing, i.upstream_alive);
                    i.delivery.measured(d, rental, &self.orders);
                    if let Some(order_id) = rental {
                        self.orders.note_proven(order_id, d, billed);
                    }
                }
                if let Verdict::Withhold { .. } = verdict {
                    // Met the miner's target, not the pool's: the pool would
                    // reject it, so the proxy answers it.
                    let _ = self
                        .to_miner
                        .send(RpcMessage::response(msg.id.clone(), json!(true)).to_line());
                    return;
                }
            }
            let leave = must_leave(&i.routing, billed, followed);
            match msg.method.as_deref() {
                Some("mining.authorize") => {
                    // The proxy authorizes upstream itself (with the pool/buyer
                    // account) during the handshake/switch, and the main loop owns
                    // registration — the miner's authorize is never forwarded. Drop
                    // a stray one (e.g. a retransmit during the extranonce grace).
                    return;
                }
                // Without the pool the share goes nowhere, and must not count
                // as one the pool left unanswered.
                Some("mining.submit") if !i.upstream_alive => return,
                Some("mining.submit") if leave.is_some() => {
                    let why = leave.unwrap_or_default();
                    warn!(worker = %i.label, upstream = %i.active.target.url, billed, why, "leaving the rental pool");
                    i.upstream_alive = false;
                    i.active.reader.abort();
                    if let Some(order_id) = i.routing.order_id() {
                        self.orders.leave_pool(order_id, &i.active.target, why);
                    }
                    let _ = self.died_tx.send(i.active.generation);
                    return;
                }
                Some("mining.submit") => {
                    i.send_request(&mut msg, Some(Worth { billed, proven }));
                    i.delivery.submitted(&i.label);
                    submit_order = i.routing.order_id().map(|o| (o.to_string(), proven));
                    let up_worker = upstream_worker(&i.active.target.user, &i.label);
                    if let Some(arr) = msg.params.as_mut().and_then(|p| p.as_array_mut()) {
                        if let Some(first) = arr.first_mut() {
                            *first = json!(up_worker);
                        }
                    }
                }
                Some("mining.suggest_difficulty") => {
                    // The miner names the difficulty it wants: it sizes the
                    // miner target until vardiff knows better. The pool still
                    // receives it below.
                    let suggested = msg
                        .params
                        .as_ref()
                        .and_then(|p| p.as_array())
                        .and_then(|a| a.first())
                        .and_then(|v| v.as_f64());
                    let line = match (suggested, i.gate.as_mut()) {
                        (Some(d), Some(g)) => g.suggest_difficulty(d),
                        _ => None,
                    };
                    if let Some(line) = line {
                        i.emit(&self.to_miner, line);
                    }
                }
                _ => {}
            }
            let is_share = msg.method.as_deref() == Some("mining.submit");
            if msg.method.is_some() && msg.id.is_some() && !is_share {
                i.send_request(&mut msg, None);
            }
            let _ = i.active.to_up.send(msg.to_line());
        }
        if let Some((order_id, proven)) = submit_order {
            self.orders.add_submitted(&order_id, 1, proven);
        }
    }

    pub async fn worker_label(&self) -> String {
        self.inner.lock().await.label.clone()
    }

    pub(crate) fn orders(&self) -> &crate::orders::OrderStore {
        &self.orders
    }

    /// Snapshot for the control API.
    pub async fn status(&self) -> SessionStatus {
        let i = self.inner.lock().await;
        i.delivery
            .status(&i.label, &i.routing, &i.active.target.url, Protocol::Sv1)
    }
}

// ── upstream establishment (passthrough SV1 or translated SV2) ───────

/// Default nominal hashrate (H/s) advertised when opening an Extended channel on
/// an SV2 buyer pool behind an SV1 miner; the pool's vardiff adjusts from here.
const SV2_UP_NOMINAL_HASHRATE: f32 = 1.0e12;
/// Extranonce-2 size requested from the SV2 pool — also the SV1 `extranonce2_size`.
const SV2_UP_MIN_EXTRANONCE: u16 = 4;

/// The Extended channel the proxy opens on an SV2 pool for an SV1 miner. The
/// pre-rental pool probe opens the same one.
pub(crate) fn translate_open_spec() -> crate::proto::sv2::relay::OpenSpec {
    crate::proto::sv2::relay::OpenSpec::Extended {
        request_id: 1,
        nominal_hash_rate: SV2_UP_NOMINAL_HASHRATE,
        // Most permissive max_target — let the pool's vardiff pick the working one.
        max_target: vec![0xff; 32],
        min_extranonce_size: SV2_UP_MIN_EXTRANONCE,
    }
}

/// A freshly connected upstream, not yet spawned into reader/writer tasks. The
/// caller installs it under the session lock so the new generation is visible
/// before the reader runs (so the first job is never dropped as stale).
enum RawUpstream {
    /// Same protocol as the miner: SV1 lines are forwarded, requests under
    /// an id of the proxy's.
    Sv1(PoolConn),
    /// An SV2 buyer pool behind an SV1 miner: an open Extended channel whose jobs
    /// and shares are translated (see [`crate::proto::translate`]). Boxed — the
    /// Noise halves are far larger than the SV1 variant.
    Sv2(Box<Sv2RawUpstream>),
}

/// An opened SV2 Extended channel ready to translate for an SV1 miner.
struct Sv2RawUpstream {
    read: crate::proto::sv2::relay::Read,
    write: crate::proto::sv2::relay::Write,
    channel_id: u32,
    extranonce1: String,
    extranonce2_size: u32,
    initial_diff: f64,
}

/// Who a handshake logs in to the upstream as.
#[derive(Clone, Copy)]
enum UpstreamLogin<'a> {
    /// The worker the miner's shares are submitted under.
    Worker(&'a str),
    /// The handshake that answers `mining.subscribe` before the miner has named
    /// its worker. All it is for is the extranonce, so an SV1 pool is not logged
    /// in to at all: a placeholder login is one a pool may refuse and hang up
    /// on. An SV2 pool hands out no extranonce without a channel, so there the
    /// channel opens under the target's bare account.
    Bootstrap,
}

/// Connect to `target`, auto-detecting SV1 (passthrough) vs SV2 (translate).
/// A [`UpstreamLogin::Worker`] is the name the upstream is authorized +
/// submitted under (SV1 authorize, or the SV2 Extended channel's account) —
/// they must match so strict pools (e.g. ckpool) don't reject submits as
/// "Worker mismatch".
async fn connect_raw(
    target: &UpstreamTarget,
    login: UpstreamLogin<'_>,
) -> anyhow::Result<RawUpstream> {
    let (sv1_authorize_as, sv2_identity) = match login {
        UpstreamLogin::Worker(worker) => (Some(worker), worker),
        UpstreamLogin::Bootstrap => (None, target.user.as_str()),
    };
    // An unreachable pool speaks neither protocol: fail, so the caller's
    // fallback gets its turn.
    let tcp = crate::proto::connect_tcp(&target.url).await?;
    // Native first: try SV1 (reusing its socket on success); if the pool doesn't
    // answer as SV1, it's an SV2 buyer pool → open an Extended channel + translate.
    match sv1::handshake_over(tcp, target, sv1_authorize_as).await {
        Ok(conn) => Ok(RawUpstream::Sv1(conn)),
        Err(e) if e.is::<sv1::NotSv1>() => {
            debug!(url = %target.url, error = %format_args!("{e:#}"), "upstream not SV1; trying SV2 translation");
            connect_sv2_translate(target, sv2_identity).await
        }
        Err(e) => Err(e),
    }
}

/// Open an Extended channel on an SV2 pool to serve an SV1 miner through it.
async fn connect_sv2_translate(
    target: &UpstreamTarget,
    user_identity: &str,
) -> anyhow::Result<RawUpstream> {
    use crate::proto::sv2::relay::{open_on, probe_sv2, ProbeFailure};
    let (mut read, mut write) = probe_sv2(target).await.map_err(ProbeFailure::into_error)?;
    let spec = translate_open_spec();
    // This is the ONLY channel on a freshly-connected upstream, so no earlier
    // channel exists whose job/prev-hash could arrive before this success —
    // anything buffered here really is unexpected, unlike in the multi-channel
    // re-open loop. Say so instead of dropping it in silence.
    let mut unexpected = Vec::new();
    let info = open_on(
        &mut read,
        &mut write,
        &spec,
        spec.request_id(),
        user_identity,
        &mut unexpected,
    )
    .await?;
    if !unexpected.is_empty() {
        warn!(
            frames = unexpected.len(),
            upstream = %target.url,
            "sv2 translate open: unexpected frames before OpenSuccess; dropped"
        );
    }
    let extranonce1 = info.extranonce_prefix.to_lower_hex_string();
    let initial_diff = translate::difficulty_from_target(&info.target);
    Ok(RawUpstream::Sv2(Box::new(Sv2RawUpstream {
        read,
        write,
        channel_id: info.up_channel_id,
        extranonce1,
        extranonce2_size: info.extranonce_size as u32,
        initial_diff,
    })))
}

impl Session {
    /// Install `raw` as the active upstream under the session lock, aborting the
    /// previous one. The reader/writer are spawned here (inside the lock) so the
    /// new generation is in place before the reader can forward — no first-job
    /// drop.
    async fn install_raw(
        self: &Arc<Self>,
        raw: RawUpstream,
        generation: u64,
        target: UpstreamTarget,
        routing: Routing,
        extranonce_capable: bool,
    ) {
        let mut i = self.inner.lock().await;
        i.active.reader.abort();
        i.active.writer.abort();
        let (to_up, reader, writer, en1, en2, prelude, version_mask) = match raw {
            RawUpstream::Sv1(conn) => {
                let (to_up, rx) = mpsc::unbounded_channel::<String>();
                let writer = spawn_writer(conn.write, rx);
                let reader = spawn_upstream_reader(self.clone(), generation, conn.read);
                (
                    to_up,
                    reader,
                    writer,
                    conn.extranonce1,
                    conn.extranonce2_size,
                    conn.prelude,
                    conn.version_rolling.mask(),
                )
            }
            RawUpstream::Sv2(b) => {
                let Sv2RawUpstream {
                    read,
                    write,
                    channel_id,
                    extranonce1,
                    extranonce2_size,
                    initial_diff,
                } = *b;
                let state = Arc::new(Mutex::new(Sv2UpState {
                    channel_id,
                    ..Default::default()
                }));
                let (to_up, rx) = mpsc::unbounded_channel::<String>();
                let writer =
                    spawn_sv2_translate_writer(self.clone(), generation, write, state.clone(), rx);
                let reader = spawn_sv2_translate_reader(self.clone(), generation, read, state);
                (
                    to_up,
                    reader,
                    writer,
                    extranonce1,
                    extranonce2_size,
                    vec![translate::set_difficulty_to_line(initial_diff)],
                    // Until a job says otherwise.
                    translate::VERSION_ROLLING_MASK,
                )
            }
        };
        // The miner's gate for this upstream, starting from the pool's
        // difficulty: the last one in its handshake prelude (a translated SV2
        // pool's is synthesized there too), or none yet when the pool sets it
        // after the handshake. A renewed gate
        // keeps the device's vardiff estimate across the switch. The prelude
        // then passes through it like every later line, so the miner's first
        // set_difficulty already carries the miner difficulty.
        let start_difficulty = prelude
            .iter()
            .rev()
            .find_map(|l| translate::set_difficulty_from_line(l));
        let en1_bytes = Vec::<u8>::from_hex(&en1).unwrap_or_default();
        let fresh = Sv1Gate::new(
            &en1_bytes,
            en2 as u16,
            start_difficulty.map(translate::target_from_difficulty),
        );
        let mut gate = match i.gate.take() {
            Some(old) => old.renewed(fresh),
            None => fresh,
        };
        let named = |l: &String| RpcMessage::parse(l).ok().and_then(|m| m.version_mask());
        let version_mask = prelude.iter().rev().find_map(named).unwrap_or(version_mask);
        gate.set_version_mask(version_mask);
        let prelude = prelude.into_iter().filter(|l| named(l).is_none());
        let prelude: Vec<String> = prelude.filter_map(|l| gate.line_to_miner(l)).collect();
        i.gate = Some(gate);
        i.upstream_alive = true;
        i.installed = Instant::now();
        if i.active.generation > 0 {
            i.handshake_order = None;
        }
        i.active = ActiveUpstream {
            generation,
            target,
            to_up,
            reader,
            writer,
        };
        i.routing = routing;
        i.extranonce1 = en1;
        i.extranonce2_size = en2;
        // In-flight submits were sent to the old upstream; their responses won't
        // arrive with the new generation, so drop the orphaned credit entries.
        i.pending.clear();
        // The mask goes before the jobs it is for.
        i.pending_prelude = i.set_version_mask(version_mask).into_iter().collect();
        i.pending_prelude.extend(prelude);
        // A miner already past its subscribe is re-pointed here, in the same
        // hold of the lock that installed the reader: the new extranonce, then
        // the new upstream's initial set_difficulty/notify (else it keeps the
        // old target and every share is rejected as "Difficulty too low").
        // The reader waits on this lock, so none of its lines can overtake
        // them. Modern ASICs honor set_extranonce live; a miner that can't is
        // reconnected by the caller.
        if i.subscribed {
            if extranonce_capable {
                let _ = self
                    .to_miner
                    .send(RpcMessage::set_extranonce(&i.extranonce1, en2).to_line());
            }
            i.flush_prelude(&self.to_miner);
        }
    }
}

// ── SV2 upstream translator (combo 3): SV1 miner ↔ SV2 buyer pool ────

/// How many of an SV2 pool's jobs are remembered.
const SV2_JOBS: usize = 64;

/// Shared state between the two translate driver tasks: job versions (to rebuild
/// the SV2 submit version) and the channel. A share's `sequence_number` is the
/// request id the session gave it.
#[derive(Default)]
struct Sv2UpState {
    channel_id: u32,
    latest_version: (u32, u32),
    /// The block version of each of the last jobs and the bits of it the miner
    /// may roll, oldest first.
    job_versions: VecDeque<(u32, (u32, u32))>,
}

/// Translate the miner's SV1 `mining.submit` lines into `SubmitSharesExtended`
/// frames for the SV2 pool.
fn spawn_sv2_translate_writer(
    session: Arc<Session>,
    generation: u64,
    mut write: crate::proto::sv2::relay::Write,
    state: Arc<Mutex<Sv2UpState>>,
    mut rx: mpsc::UnboundedReceiver<String>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        while let Some(line) = rx.recv().await {
            let Ok(msg) = RpcMessage::parse(&line) else {
                continue;
            };
            if msg.method.as_deref() != Some("mining.submit") {
                continue; // only shares cross to the SV2 pool
            }
            let Some(seq) = msg.id.as_ref().and_then(Value::as_u64) else {
                continue; // the session numbers every share
            };
            let seq = seq as u32;
            let Some(submit) = parse_submit(&msg) else {
                session.translate_rejected(generation, seq, None).await;
                continue;
            };
            let (channel_id, (job_version, mask)) = {
                let s = state.lock().await;
                let job_version = submit
                    .job_id
                    .parse::<u32>()
                    .ok()
                    .and_then(|j| s.job_versions.iter().rev().find(|(id, _)| *id == j))
                    .map_or(s.latest_version, |(_, version)| *version);
                (s.channel_id, job_version)
            };
            let mask = submit.version_bits.as_ref().map(|_| HexU32Be(mask));
            let sv2_submit = match stratum_core::stratum_translation::sv1_to_sv2::build_sv2_submit_shares_extended_from_sv1_submit(
                &submit, channel_id, seq, job_version, mask,
            ) {
                Ok(s) => s,
                Err(e) => {
                    warn!(error = ?e, "sv1→sv2 submit translation failed");
                    session.translate_rejected(generation, seq, None).await;
                    continue;
                }
            };
            let frame = wire::frame_from(AnyMessageOwned::Mining(
                MiningOwned::SubmitSharesExtended(sv2_submit),
            ));
            if write.write_frame(frame).await.is_err() {
                break;
            }
        }
    })
}

/// Translate the SV2 pool's jobs / target / share results back into SV1 lines for
/// the miner, and credit accepted shares. Future jobs are buffered until their
/// `SetNewPrevHash` arrives (per SV2 §7), then emitted as a `mining.notify`.
fn spawn_sv2_translate_reader(
    session: Arc<Session>,
    generation: u64,
    mut read: crate::proto::sv2::relay::Read,
    state: Arc<Mutex<Sv2UpState>>,
) -> JoinHandle<()> {
    use crate::proto::sv2::relay::codec::{
        parse_new_extended_job, parse_set_new_prev_hash, parse_set_target, parse_submit_error,
        parse_submit_success,
    };
    tokio::spawn(async move {
        let mut prev: Option<mining::SetNewPrevHashOwned> = None;
        // The jobs since the last prev-hash and the one it activated, oldest
        // first. The next one names the job it activates.
        let mut jobs: VecDeque<mining::NewExtendedMiningJobOwned> = VecDeque::new();
        while let Ok(mut f) = read.read_frame().await {
            let mt = wire::msg_type(&f);
            if mt == mining::MESSAGE_TYPE_NEW_EXTENDED_MINING_JOB {
                if let Some(j) = parse_new_extended_job(&mut f) {
                    {
                        let mut s = state.lock().await;
                        if s.job_versions.len() >= SV2_JOBS {
                            s.job_versions.pop_front();
                        }
                        s.latest_version = (j.version, rollable(&j));
                        let version = s.latest_version;
                        s.job_versions.push_back((j.job_id, version));
                    }
                    let future = j.ntime_start.clone().into_inner().is_none();
                    if let (false, Some(p)) = (future, prev.clone()) {
                        emit_translate_notify(&session, generation, p, j.clone(), false).await;
                    }
                    if jobs.len() >= SV2_JOBS {
                        jobs.pop_front();
                    }
                    jobs.push_back(j);
                }
            } else if mt == mining::MESSAGE_TYPE_MINING_SET_NEW_PREV_HASH {
                if let Some(p) = parse_set_new_prev_hash(&mut f) {
                    prev = Some(p.clone());
                    // The one it names stays: it may be named again.
                    jobs.retain(|j| j.job_id == p.job_id);
                    match jobs.back().cloned() {
                        Some(j) => emit_translate_notify(&session, generation, p, j, true).await,
                        None => warn!(job_id = p.job_id, "sv2 pool activates a job it never sent"),
                    }
                }
            } else if matches!(
                mt,
                mining::MESSAGE_TYPE_SET_EXTRANONCE_PREFIX | mining::MESSAGE_TYPE_CLOSE_CHANNEL
            ) {
                // The channel is no longer the one the miner's subscribe was
                // answered with: it needs a new handshake.
                warn!(mt, "sv2 pool ends the channel of an sv1 miner");
                break;
            } else if mt == mining::MESSAGE_TYPE_SET_TARGET {
                if let Some(t) = parse_set_target(&mut f) {
                    let diff = translate::difficulty_from_target(&t);
                    session
                        .send_or_stash(generation, translate::set_difficulty_to_line(diff))
                        .await;
                }
            } else if mt == mining::MESSAGE_TYPE_SUBMIT_SHARES_SUCCESS {
                if let Some((last_seq, count)) = parse_submit_success(&mut f) {
                    session
                        .translate_accepted(generation, last_seq, count)
                        .await;
                }
            } else if mt == mining::MESSAGE_TYPE_SUBMIT_SHARES_ERROR {
                if let Some((seq, code)) = parse_submit_error(&mut f) {
                    session
                        .translate_rejected(generation, seq, Some(code))
                        .await;
                }
            }
        }
        // Pool closed/errored (an intentional swap aborts this task first).
        session.mark_upstream_dead(generation).await;
        let _ = session.died_tx.send(generation);
    })
}

/// The version bits an SV1 miner may roll in `job`.
fn rollable(job: &mining::NewExtendedMiningJobOwned) -> u32 {
    match job.version_rolling_allowed {
        true => translate::VERSION_ROLLING_MASK,
        false => 0,
    }
}

/// Build + emit a `mining.notify` for the miner from an SV2 job + prev-hash.
async fn emit_translate_notify(
    session: &Arc<Session>,
    generation: u64,
    prev: mining::SetNewPrevHashOwned,
    job: mining::NewExtendedMiningJobOwned,
    clean: bool,
) {
    session.set_version_mask(generation, rollable(&job)).await;
    match translate::sv2_job_to_sv1_notify(prev, job, clean) {
        Ok(notify) => {
            session
                .send_or_stash(generation, translate::notify_to_line(notify))
                .await
        }
        Err(e) => warn!(error = %format_args!("{e:#}"), "sv2→sv1 notify translation failed"),
    }
}

impl Session {
    /// See [`Inner::set_version_mask`]. Generation-guarded.
    async fn set_version_mask(&self, generation: u64, mask: u32) {
        let mut i = self.inner.lock().await;
        if generation != i.active.generation {
            return;
        }
        if let Some(line) = i.set_version_mask(mask) {
            i.emit(&self.to_miner, line);
        }
    }

    /// Send a line to the miner, or stash it as prelude if the miner hasn't
    /// subscribed yet (so a job never precedes the subscribe reply). No-op if the
    /// generation is stale (a swap happened).
    async fn send_or_stash(&self, generation: u64, line: String) {
        let mut i = self.inner.lock().await;
        if generation != i.active.generation {
            return;
        }
        if let Some(line) = i.line_to_miner(line) {
            i.emit(&self.to_miner, line);
        }
    }

    /// An SV2 pool acknowledged the shares up to `last_seq`, `count` of them as
    /// accepted: bill them and tell the miner.
    async fn translate_accepted(&self, generation: u64, last_seq: u32, count: u32) {
        let mut i = self.inner.lock().await;
        if generation != i.active.generation {
            return;
        }
        let acked = take_acked(&mut i.pending, last_seq, count);
        let sent = acked.iter().filter_map(|request| request.share).collect();
        i.book(Acked::new(sent, count), &self.orders);
        for share in acked.into_iter().filter(|r| r.share.is_some()) {
            self.send_submit_result(share.id, true);
        }
    }

    /// The share `seq` was not accepted: by the SV2 pool, with its `reason`, or
    /// without one because it could not be translated and reached no pool.
    async fn translate_rejected(&self, generation: u64, seq: u32, reason: Option<String>) {
        let mut i = self.inner.lock().await;
        if generation != i.active.generation {
            return;
        }
        let Some(share) = take_one(&mut i.pending, seq) else {
            return;
        };
        if let (Some(reason), Some(order_id)) = (reason, i.routing.order_id()) {
            let proven = share.share.is_some_and(|share| share.proven);
            self.orders.note_rejected(order_id, reason, proven);
        }
        self.send_submit_result(share.id, false);
    }

    /// The upstream of `generation` ended; if it is still the active one, its
    /// shares stop counting as a rental's sign of life until the next install.
    async fn mark_upstream_dead(&self, generation: u64) {
        let mut i = self.inner.lock().await;
        if i.active.generation == generation {
            // Not alive: left already, and counted.
            let was_alive = std::mem::replace(&mut i.upstream_alive, false);
            if was_alive && i.installed.elapsed() < SHORT_LIVED {
                if let Some(order_id) = i.rental() {
                    self.orders.leave_pool(order_id, &i.active.target, HANGS_UP);
                }
            }
        }
    }

    /// Answer a miner `mining.submit` with `result: true/false`.
    fn send_submit_result(&self, id: Option<Value>, ok: bool) {
        let reply = if ok {
            RpcMessage::response(id, json!(true))
        } else {
            RpcMessage::refusal(id, 20, "rejected")
        };
        let _ = self.to_miner.send(reply.to_line());
    }
}

/// Retarget the miner when its gate's vardiff says so. Runs for the life of
/// the miner connection; a retarget waits for the subscribe reply, before
/// which the miner takes no difficulty.
async fn run_vardiff(session: Arc<Session>) {
    let mut every = tokio::time::interval(crate::share_gate::VARDIFF_TICK);
    every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        every.tick().await;
        let mut i = session.inner.lock().await;
        if !i.subscribed {
            continue;
        }
        if let Some(line) = i.gate.as_mut().and_then(Sv1Gate::tick) {
            i.emit(&session.to_miner, line);
        }
    }
}

fn spawn_writer(half: OwnedWriteHalf, rx: mpsc::UnboundedReceiver<String>) -> JoinHandle<()> {
    spawn_draining_writer(half, rx, std::future::pending())
}

/// Write each line from `rx` to `half`. Once `drain` completes the queue
/// closes: the lines already in it are written, then the task ends.
fn spawn_draining_writer(
    mut half: OwnedWriteHalf,
    mut rx: mpsc::UnboundedReceiver<String>,
    drain: impl std::future::Future<Output = ()> + Send + 'static,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        tokio::pin!(drain);
        let mut draining = false;
        loop {
            let line = tokio::select! {
                line = rx.recv() => line,
                () = &mut drain, if !draining => {
                    draining = true;
                    rx.close();
                    continue;
                }
            };
            let Some(line) = line else { break };
            if half.write_all(line.as_bytes()).await.is_err() {
                break;
            }
        }
    })
}

fn spawn_upstream_reader(
    session: Arc<Session>,
    generation: u64,
    mut lines: Lines<OwnedReadHalf>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        while let Ok(Some(line)) = lines.next_line().await {
            if line.trim().is_empty() {
                continue;
            }
            let Ok(msg) = RpcMessage::parse(&line) else {
                continue;
            };
            if !session.on_upstream_msg(generation, msg).await {
                break;
            }
        }
        // The loop ended = the pool closed/errored (an intentional swap aborts
        // this task first). Tell the supervisor so it can reconnect / fail over.
        session.mark_upstream_dead(generation).await;
        let _ = session.died_tx.send(generation);
    })
}

/// Drive one seller miner end to end. Connects the default upstream, answers
/// the miner handshake (synthesizing configure + subscribe), registers the
/// session under the miner's worker, then relays until either side closes.
pub async fn handle_seller_miner(
    miner: TcpStream,
    peer: String,
    ctx: ProxyContext,
) -> anyhow::Result<()> {
    let ProxyContext {
        default_target,
        registry,
        sellers,
        orders,
        // SV2 rig bundling registry; not used by the SV1 relay.
        ..
    } = ctx;
    let ip = peer_ip(&peer);
    // A fresh reconnect-hint (the miner returning onto its own pool) wins over
    // the bootstrap pool: we run the handshake straight against the right pool,
    // so the miner gets the correct extranonce from its first job and needs no
    // mid-session switch (unless the hint was another miner's behind the same
    // IP, see `ReconnectHints`). Otherwise SV1 must answer mining.subscribe
    // (extranonce) before the worker is known at mining.authorize, so it falls
    // back to the bootstrap pool. Register-only: unregistered workers are rejected at
    // authorize (below); the bootstrap never serves them.
    let hint = {
        let mut hints = reconnect_hints().lock().await;
        let hint = hints.get_mut(&ip).and_then(|queue| {
            queue.retain(|(_, at)| at.elapsed() < RECONNECT_HINT_TTL);
            queue.pop_front()
        });
        if hints.get(&ip).is_some_and(VecDeque::is_empty) {
            hints.remove(&ip);
        }
        hint.map(|(hint, _)| hint)
    };
    // A rental's hint names the order, so its pools are read now: an order
    // that ended since leaves the handshake on the bootstrap pool, and the
    // authorize below moves the miner from there.
    let hinted_order = match &hint {
        Some(ReconnectHint::Order(id)) => orders
            .get(id)
            .await?
            .filter(|o| o.is_live(crate::orders::now_ms())),
        _ => None,
    };
    let (miner_r, miner_w) = miner.into_split();

    // Connect + handshake the upstream (protocol auto-detected). A hint names
    // the worker to log in as; whether it is this miner's shows at its
    // authorize. The bootstrap handshake runs before the worker is known and logs
    // in as nobody (see `UpstreamLogin::Bootstrap`); the authorize below moves
    // the miner onto a connection that carries its worker.
    let connect = |target: UpstreamTarget, identity: Option<String>| async move {
        let login = match &identity {
            Some(worker) => UpstreamLogin::Worker(worker),
            None => UpstreamLogin::Bootstrap,
        };
        connect_raw(&target, login)
            .await
            .with_context(|| format!("connect upstream {}", target.url))
    };
    let (handshake_target, raw, logged_in_as) = match (hint, &hinted_order) {
        (_, Some(order)) => {
            let (target, raw) = orders
                .connect(order, |target| {
                    let identity = upstream_worker(&target.user, &order.worker);
                    connect(target, Some(identity))
                })
                .await?;
            let identity = upstream_worker(&target.user, &order.worker);
            (target, raw, Some(identity))
        }
        (Some(ReconnectHint::Pool { pool, worker }), _) => {
            let identity = upstream_worker(&pool.user, &worker);
            let raw = connect(pool.clone(), Some(identity.clone())).await?;
            (pool, raw, Some(identity))
        }
        _ => {
            let Some(target) = default_target else {
                anyhow::bail!(
                    "SV1 needs a handshake bootstrap pool (RENTAL_PROXY_POOL_URL); \
                     register-only SV1 is unavailable without one — use SV2"
                );
            };
            (target.clone(), connect(target, None).await?, None)
        }
    };
    // The order this handshake chose a pool of, with the primary it had then.
    let handshake_choice = hinted_order.map(|o| (o.id, o.target));

    let (to_miner, to_miner_rx) = mpsc::unbounded_channel::<String>();
    let (drain_miner, drain_rx) = tokio::sync::oneshot::channel::<()>();
    let mut miner_writer = spawn_draining_writer(miner_w, to_miner_rx, async {
        let _ = drain_rx.await;
    });

    let (died_tx, died_rx) = mpsc::unbounded_channel::<u64>();
    let (placeholder_to_up, _placeholder_rx) = mpsc::unbounded_channel::<String>();
    let session = Arc::new(Session {
        to_miner: to_miner.clone(),
        switch: Mutex::new(()),
        died_tx,
        orders: orders.clone(),
        reconnect: tokio::sync::Notify::new(),
        inner: Mutex::new(Inner {
            active: ActiveUpstream {
                generation: 0,
                target: handshake_target.clone(),
                to_up: placeholder_to_up,
                reader: tokio::spawn(async {}), // placeholders, installed below
                writer: tokio::spawn(async {}),
            },
            generation_counter: 0,
            pending: Unanswered::new(),
            next_request_id: FIRST_REQUEST_ID,
            delivery: Delivery::new(),
            routing: Routing::Idle,
            default_target: handshake_target.clone(),
            version_mask: translate::VERSION_ROLLING_MASK,
            version_told: None,
            extranonce_capable: false,
            label: peer.clone(),
            pending_prelude: Vec::new(),
            extranonce1: String::new(),
            extranonce2_size: 0,
            subscribed: false,
            upstream_alive: false,
            handshake_order: handshake_choice.as_ref().map(|(id, _)| id.clone()),
            installed: Instant::now(),
            logged_in_as,
            gate: None,
        }),
    });

    // Install the bootstrap upstream as `active` (spawns its reader/writer inside
    // the session lock so the generation is visible first; sets extranonce1/2 for
    // the subscribe reply and stashes whatever set_difficulty/notify prelude the
    // handshake brought).
    let generation = {
        let mut i = session.inner.lock().await;
        i.generation_counter += 1;
        i.generation_counter
    };
    session
        .install_raw(
            raw,
            generation,
            handshake_target.clone(),
            Routing::Idle,
            false,
        )
        .await;
    // Supervisor: reconnect / fail over to the fallback if the upstream drops.
    let supervisor = tokio::spawn(crate::control::supervise_upstream(
        AnySession::Sv1(session.clone()),
        died_rx,
    ));
    let vardiff = tokio::spawn(run_vardiff(session.clone()));

    info!(%peer, upstream = %handshake_target.url, "relay established (idle)");

    // Miner reader loop (runs on this task): answer handshake locally, relay
    // the rest to the active upstream.
    let mut lines = Lines::new(miner_r, MINER_LINE);
    // The worker this connection mines as, from its first authorize.
    let mut authorized: Option<String> = None;
    let login_by = tokio::time::Instant::now() + MINER_LOGIN_TIMEOUT;
    let result: anyhow::Result<()> = async {
        loop {
            let line = tokio::select! {
                biased;
                // Operator-initiated pool change: close the connection so the
                // miner reconnects and re-handshakes against the updated upstream
                // (correct extranonce from job 1). A bare close reliably triggers
                // a reconnect to the same proxy.
                _ = session.reconnect.notified() => {
                    info!(%peer, "forcing miner reconnect for pool change");
                    break;
                }
                _ = tokio::time::sleep_until(login_by), if authorized.is_none() => {
                    anyhow::bail!("no login in time");
                }
                line = lines.next_line() => match line? {
                    Some(l) => l,
                    None => break,
                },
            };
            if line.trim().is_empty() {
                continue;
            }
            let Ok(msg) = RpcMessage::parse(&line) else {
                debug!(line, "unparseable from miner");
                continue;
            };
            if session.answer_handshake(&msg).await {
                continue;
            }
                    // authorize / submit / suggest_difficulty / etc.
                    let auth_worker = if msg.method.as_deref() == Some("mining.authorize") {
                        msg.params
                            .as_ref()
                            .and_then(|p| p.as_array())
                            .and_then(|a| a.first())
                            .and_then(|v| v.as_str())
                            .map(str::to_string)
                    } else {
                        None
                    };
                    // On authorize: register-only. Resume an active rental, else
                    // apply the seller's configured default pool. A worker with
                    // neither is unregistered → reject and close.
                    if let Some(w) = auth_worker {
                        // One worker per connection: its shares all go out under
                        // one login, so a second worker would only pull the
                        // connection from login to login.
                        if authorized.as_ref().is_some_and(|first| *first != w) {
                            let reply = RpcMessage::refusal(
                                msg.id.clone(),
                                24,
                                "this connection already mines as another worker",
                            );
                            let _ = to_miner.send(reply.to_line());
                            warn!(%peer, worker = %w, "refused a second worker on one connection");
                            continue;
                        }
                        if authorized.is_some() {
                            let reply = RpcMessage::response(msg.id.clone(), json!(true));
                            let _ = to_miner.send(reply.to_line());
                            continue;
                        }
                        let order = orders.active_for_worker(&w, crate::orders::now_ms()).await?;
                        let rig = sellers.default_pool(&w).await?;
                        if order.is_none() && rig.is_none() {
                            let reply = RpcMessage::refusal(
                                msg.id.clone(),
                                24,
                                "unregistered worker — register the rig first",
                            );
                            let _ = to_miner.send(reply.to_line());
                            warn!(worker = %w, "rejected unregistered worker (register-only)");
                            break;
                        }
                        // Register the worker and answer the authorize OURSELVES.
                        // The upstream is authorized by the proxy (with the
                        // pool/buyer account, in a hinted handshake or the switch
                        // below), so the miner's authorize is not forwarded.
                        // Answering it now is also what makes
                        // the miner proceed to send suggest_difficulty +
                        // mining.extranonce.subscribe (it waits for the authorize
                        // result first). Without this the grace window below never
                        // sees the subscribe and we always fall back to reconnect.
                        authorized = Some(w.clone());
                        session.inner.lock().await.label = w.clone();
                        registry
                            .insert(w.clone(), AnySession::Sv1(session.clone()))
                            .await;
                        let auth_reply = RpcMessage::response(msg.id.clone(), json!(true));
                        let _ = to_miner.send(auth_reply.to_line());
                        // Resolved again now that the session is registered. A
                        // rent, cancel, change of an order's pools or idle-pool
                        // edit stored since the admission check above signalled
                        // the sessions registered then, not this one; one stored
                        // from here on reaches it through its reconnect signal.
                        let order = orders.active_for_worker(&w, crate::orders::now_ms()).await?;
                        let rig = sellers.default_pool(&w).await?;
                        // Where this worker should mine: its active rental's
                        // pools, else its seller default pool.
                        let want = match (&order, &rig) {
                            (Some(o), _) => Some(ReconnectHint::Order(o.id.clone())),
                            (None, Some(rig)) => Some(ReconnectHint::Pool {
                                pool: rig.clone(),
                                worker: w.clone(),
                            }),
                            (None, None) => None,
                        };
                        if let Some(want) = want {
                            let active = session.active_target().await;
                            // A rental is in place on its primary, and on its
                            // fallback only when this handshake just chose it over
                            // the order's current primary: a handshake pool that
                            // merely equals the fallback gets the primary tried
                            // first.
                            //
                            // Never on a connection logged in as anyone but this
                            // worker: the bootstrap handshake's, or one made for
                            // another miner behind the same IP. The pool would
                            // book this worker's shares under that login, or
                            // refuse them.
                            let login = upstream_worker(&active.user, &w);
                            let in_place = session.inner.lock().await.logged_in_as.as_ref()
                                == Some(&login)
                                && match &order {
                                    Some(o) => {
                                        active == o.target
                                            || (handshake_choice.as_ref().is_some_and(
                                                |(id, primary)| {
                                                    *id == o.id && *primary == o.target
                                                },
                                            ) && o.uses_pool(&active))
                                    }
                                    None => rig.as_ref() == Some(&active),
                                };
                            if in_place {
                                // Already on the right pool (a resolved reconnect).
                                // No switch → the miner keeps the correct extranonce.
                                if let Some(o) = &order {
                                    session.attach_order(o.id.clone()).await;
                                    info!(worker = %w, order = %o.id, upstream = %active.url, "resumed active rental (no switch)");
                                } else {
                                    info!(worker = %w, upstream = %active.url, "on seller default pool");
                                }
                            } else {
                                // A switch is needed. The miner sends
                                // mining.extranonce.subscribe only AFTER it receives
                                // the authorize result (which the upstream is
                                // delivering now), so wait briefly for it before
                                // choosing a live switch vs a reconnect.
                                if !session.inner.lock().await.extranonce_capable {
                                    let deadline = Instant::now() + EXTRANONCE_GRACE;
                                    loop {
                                        if session.inner.lock().await.extranonce_capable {
                                            break;
                                        }
                                        let remaining =
                                            deadline.saturating_duration_since(Instant::now());
                                        if remaining.is_zero() {
                                            break;
                                        }
                                        match tokio::time::timeout(remaining, lines.next_line()).await
                                        {
                                            Ok(Ok(Some(l))) => {
                                                let t = l.trim();
                                                if t.is_empty() {
                                                    continue;
                                                }
                                                let Ok(gm) = RpcMessage::parse(t) else {
                                                    continue;
                                                };
                                                if !session.answer_handshake(&gm).await {
                                                    session.on_miner_msg(gm).await;
                                                }
                                            }
                                            _ => break, // timeout, EOF, or read error
                                        }
                                    }
                                }
                                if session.inner.lock().await.extranonce_capable {
                                    // Live switch: the miner takes a set_extranonce.
                                    let res = match &want {
                                        ReconnectHint::Order(id) => session.switch_to_order(id.clone()).await,
                                        ReconnectHint::Pool { pool, .. } => session.set_default(pool.clone()).await,
                                    };
                                    match res {
                                        Ok(()) => {
                                            let upstream = session.active_target().await.url;
                                            info!(worker = %w, %upstream, "switched upstream (extranonce-capable)")
                                        }
                                        Err(e) => {
                                            // Its pool cannot be reached and the
                                            // connection it is on may carry no
                                            // login: drop it, so it comes back and
                                            // tries again instead of idling.
                                            warn!(worker = %w, error = %format_args!("{e:#}"), "upstream switch failed; dropping the miner");
                                            break;
                                        }
                                    }
                                } else {
                                    // Can't take a live extranonce change → reconnect the
                                    // miner straight onto its pool (correct extranonce from
                                    // the first job, no mid-session switch).
                                    reconnect_hints()
                                        .lock()
                                        .await
                                        .entry(ip.clone())
                                        .or_default()
                                        .push_back((want, Instant::now()));
                                    let _ = to_miner.send(RpcMessage::client_reconnect("", 0, 1).to_line());
                                    info!(worker = %w, "non-extranonce miner → client.reconnect onto its pool");
                                    break;
                                }
                            }
                        } else {
                            // The order or rig that admitted it is gone since.
                            warn!(worker = %w, "nowhere to mine any more; dropping the miner");
                            break;
                        }
                    } else if authorized.is_none() && msg.method.as_deref() == Some("mining.submit") {
                        // The pool would book it under nobody's name.
                        let reply = RpcMessage::refusal(msg.id.clone(), 24, "unauthorized worker");
                        let _ = to_miner.send(reply.to_line());
                    } else {
                        session.on_miner_msg(msg).await;
                    }
        }
        Ok(())
    }
    .await;

    if let Err(e) = result {
        debug!(%peer, error = %format_args!("{e:#}"), "miner read ended");
    }

    // Teardown: deregister + abort upstream + writer.
    let worker = session.worker_label().await;
    registry
        .remove_if(&worker, &AnySession::Sv1(session.clone()))
        .await;
    supervisor.abort();
    vardiff.abort();
    {
        let i = session.inner.lock().await;
        i.active.reader.abort();
        i.active.writer.abort();
    }
    // The last lines to the miner (a `client.reconnect`) still go out, unless
    // the miner stops reading.
    let _ = drain_miner.send(());
    if tokio::time::timeout(MINER_DRAIN, &mut miner_writer)
        .await
        .is_err()
    {
        miner_writer.abort();
    }
    info!(%peer, "relay closed");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::probe::tests::{mock_sv1_pool, Sv1Pool};
    use tokio::net::TcpListener;

    #[test]
    fn upstream_worker_keeps_rig_and_tags_proxy() {
        // Account stays a valid payout address; rig name kept + tagged.
        assert_eq!(
            upstream_worker("bc1qSELLER", "bc1qSELLER.bitaxe"),
            "bc1qSELLER.bitaxe-bp-proxy"
        );
        // Rental: buyer account, seller's rig name, still tagged → reaches the buyer.
        assert_eq!(
            upstream_worker("bc1qBUYER", "bc1qSELLER.bitaxe"),
            "bc1qBUYER.bitaxe-bp-proxy"
        );
        // No worker suffix → tag becomes the worker name (account stays valid).
        assert_eq!(upstream_worker("bc1qADDR", "bc1qADDR"), "bc1qADDR.bp-proxy");
    }

    #[test]
    fn peer_ip_strips_port() {
        assert_eq!(peer_ip("192.168.5.20:64178"), "192.168.5.20");
        assert_eq!(peer_ip("10.0.0.1:3333"), "10.0.0.1");
        // No port → returned as-is (defensive).
        assert_eq!(peer_ip("nohost"), "nohost");
    }

    /// An idle, extranonce-capable session connected to `target` (its idle
    /// pool) as generation 0, reporting dropped upstreams on `died_tx`.
    async fn idle_session_on(
        target: &UpstreamTarget,
        died_tx: mpsc::UnboundedSender<u64>,
    ) -> Arc<Session> {
        let conn = sv1::connect_pool(target, Some(&target.user)).await.unwrap();
        let (to_miner, _to_miner_rx) = mpsc::unbounded_channel::<String>();
        let (to_up, up_rx) = mpsc::unbounded_channel::<String>();
        let session = Arc::new(Session {
            to_miner,
            switch: Mutex::new(()),
            died_tx,
            orders: crate::orders::OrderStore::new(crate::db::test_pool().await),
            reconnect: tokio::sync::Notify::new(),
            inner: Mutex::new(Inner {
                active: ActiveUpstream {
                    generation: 0,
                    target: target.clone(),
                    to_up,
                    reader: tokio::spawn(async {}),
                    writer: spawn_writer(conn.write, up_rx),
                },
                generation_counter: 0,
                pending: Unanswered::new(),
                next_request_id: FIRST_REQUEST_ID,
                delivery: Delivery::new(),
                routing: Routing::Idle,
                default_target: target.clone(),
                version_mask: translate::VERSION_ROLLING_MASK,
                version_told: None,
                extranonce_capable: true,
                label: "bc1qSELLER.rig1".into(),
                pending_prelude: Vec::new(),
                extranonce1: String::new(),
                extranonce2_size: 0,
                subscribed: false,
                upstream_alive: true,
                handshake_order: None,
                installed: Instant::now(),
                logged_in_as: Some(target.user.clone()),
                gate: None,
            }),
        });
        let reader = spawn_upstream_reader(session.clone(), 0, conn.read);
        std::mem::replace(&mut session.inner.lock().await.active.reader, reader).abort();
        session
    }

    #[tokio::test]
    async fn switch_clears_orphaned_pending_submits() {
        // A switch must drop submit-credit entries left in flight on the old
        // upstream (their responses never arrive with the new generation), else
        // `pending` grows unbounded across switches.
        let pool_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a_addr = pool_a.local_addr().unwrap();
        let pool_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let b_addr = pool_b.local_addr().unwrap();
        tokio::spawn(mock_sv1_pool(
            pool_a,
            Sv1Pool::Idle {
                extranonce1: "aaaa",
            },
        ));
        tokio::spawn(mock_sv1_pool(
            pool_b,
            Sv1Pool::Idle {
                extranonce1: "bbbb",
            },
        ));

        let target_a = UpstreamTarget {
            url: a_addr.to_string(),
            user: "acctA".into(),
            password: "x".into(),
            authority_pubkey: None,
        };
        let session = idle_session_on(&target_a, mpsc::unbounded_channel().0).await;
        {
            let mut i = session.inner.lock().await;
            // Two submits awaiting upstream responses.
            await_answer(
                &mut i.pending,
                1,
                Request {
                    id: None,
                    share: None,
                },
            );
            await_answer(
                &mut i.pending,
                2,
                Request {
                    id: None,
                    share: None,
                },
            );
        }

        let target_b = UpstreamTarget {
            url: b_addr.to_string(),
            user: "acctB".into(),
            password: "x".into(),
            authority_pubkey: None,
        };
        session.switch_to("o1".to_string(), target_b).await.unwrap();

        assert!(
            session.inner.lock().await.pending.is_empty(),
            "switch cleared the orphaned pending submits"
        );
    }

    #[tokio::test]
    async fn a_share_the_rental_pool_rejects_leaves_its_reason_on_the_order() {
        let pool = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = pool.local_addr().unwrap();
        tokio::spawn(mock_sv1_pool(
            pool,
            Sv1Pool::Idle {
                extranonce1: "aaaa",
            },
        ));
        let target = UpstreamTarget {
            url: addr.to_string(),
            user: "acctA".into(),
            password: "x".into(),
            authority_pubkey: None,
        };
        let (died_tx, _died_rx) = mpsc::unbounded_channel();
        let session = idle_session_on(&target, died_tx).await;
        let order = session
            .orders
            .create("acctA.rig".into(), target.clone(), None, 0, 0.0, 0.0)
            .await
            .unwrap();
        session.attach_order(order.id.clone()).await;

        let submit = RpcMessage::request(
            json!(7),
            "mining.submit",
            json!(["acctA.rig", "1", "00000000", "65000000", "00000000"]),
        );
        // Enough rejects for the rule to end the rental; its detail carries the
        // pool's words.
        for _ in 0..crate::orders::FIRST_ANSWERS {
            session.on_miner_msg(submit.clone()).await;
            let sent_as = session.inner.lock().await.pending.back().unwrap().0;
            let refusal = RpcMessage::refusal(Some(json!(sent_as)), 23, "Low difficulty share");
            session.on_upstream_msg(0, refusal).await;
        }
        session.orders.flush().await;
        let ended = session.orders.take_finished(crate::orders::now_ms()).await;
        assert_eq!(ended.len(), 1);
        let detail = ended[0].end_detail.as_deref().unwrap();
        assert!(detail.contains("Low difficulty share (23)"), "{detail}");
    }

    #[tokio::test]
    async fn an_upstream_that_comes_back_reconnects_an_extranonce_capable_miner() {
        // After its pool connection drops, the supervisor re-establishes the
        // upstream and then drops the miner, even one that would accept a live
        // `mining.set_extranonce`: recovery gives every miner a fresh handshake.
        let pool = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = pool.local_addr().unwrap();
        tokio::spawn(mock_sv1_pool(
            pool,
            Sv1Pool::Idle {
                extranonce1: "aaaa",
            },
        ));
        let target = UpstreamTarget {
            url: addr.to_string(),
            user: "acctA".into(),
            password: "x".into(),
            authority_pubkey: None,
        };
        let (died_tx, died_rx) = mpsc::unbounded_channel();
        let session = idle_session_on(&target, died_tx.clone()).await;
        tokio::spawn(crate::control::supervise_upstream(
            AnySession::Sv1(session.clone()),
            died_rx,
        ));

        // The generation-0 reader reports its pool connection gone.
        died_tx.send(0).unwrap();

        tokio::time::timeout(Duration::from_secs(5), session.reconnect.notified())
            .await
            .expect("miner reconnected after the upstream came back");
        assert!(
            session.inner.lock().await.active.generation > 0,
            "the upstream was re-established before the reconnect"
        );
    }
}

/// Combo 3: an SV1 miner rented onto an SV2 buyer pool. The proxy opens an
/// Extended channel on the SV2 pool and translates jobs/shares both ways.
#[cfg(test)]
pub(crate) mod sv2_translate_tests {
    use super::*;
    use crate::probe::tests::{mock_sv1_pool, Rolling, Sv1Pool};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader as TokioBufReader};
    use tokio::net::{TcpListener, TcpStream};

    use crate::proto::sv2::keys::NoiseKeys;
    use crate::proto::sv2::relay::{Read as PoolRead, Write as PoolWrite};
    use stratum_apps::network_helpers::accept_noise_connection;
    use stratum_core::binary_sv2::{
        B032Owned, B064KOwned, Seq0255Owned, Sv2OptionOwned, U256Owned,
    };
    use stratum_core::common_messages_sv2 as common;
    use stratum_core::common_messages_sv2::SetupConnectionSuccess;
    use stratum_core::mining_sv2::{
        NewExtendedMiningJobOwned, OpenExtendedMiningChannelSuccessOwned, SetNewPrevHashOwned,
        SubmitSharesSuccess,
    };
    use stratum_core::parsers_sv2::{CommonMessagesOwned, Mining};

    fn diff1_target() -> Vec<u8> {
        // The difficulty-1 target in the current (bdiff) convention.
        crate::proto::translate::target_from_difficulty(1.0).to_vec()
    }

    /// A minimal legacy (non-witness) coinbase split into prefix/suffix — enough
    /// for the notify builder's BIP141 check (which reads prefix bytes 4–5) to
    /// see "no segwit marker" and pass it through unchanged.
    fn legacy_cb() -> (Vec<u8>, Vec<u8>) {
        let mut prefix = Vec::new();
        prefix.extend_from_slice(&1u32.to_le_bytes()); // version
        prefix.push(0x01); // input count (byte 4 ≠ 0 ⇒ not a segwit marker)
        prefix.extend_from_slice(&[0u8; 32]); // prevout hash
        prefix.extend_from_slice(&0xffff_ffffu32.to_le_bytes()); // prevout index
        prefix.push(0x07); // scriptSig length (3 prefix + 4 extranonce)
        prefix.extend_from_slice(&[0x03, 0x33, 0x33, 0x33]); // scriptSig up to extranonce
        let mut suffix = Vec::new();
        suffix.extend_from_slice(&0xffff_ffffu32.to_le_bytes()); // sequence
        suffix.push(0x00); // output count
        suffix.extend_from_slice(&0u32.to_le_bytes()); // locktime
        (prefix, suffix)
    }

    async fn pool_read_one(read: &mut PoolRead) -> anyhow::Result<wire::Sv2Frame> {
        read.read_frame()
            .await
            .map_err(|e| anyhow::anyhow!("{e:?}"))
    }

    /// A mock SV2 pool: loop-accepts (so detection probes + the real connect are
    /// served), opens the Extended channel, sends a future job + prev-hash, and
    /// accepts shares. Reports each share's `(channel_id, sequence_number)`.
    pub(crate) async fn mock_sv2_pool(
        listener: TcpListener,
        keys: NoiseKeys,
        prefix: Vec<u8>,
        cid: u32,
        submits: mpsc::UnboundedSender<(u32, u32)>,
    ) {
        loop {
            let Ok((sock, _)) = listener.accept().await else {
                return;
            };
            let _ = sock.set_nodelay(true);
            let keys = keys.clone();
            let prefix = prefix.clone();
            let submits = submits.clone();
            tokio::spawn(async move {
                let Ok(stream) =
                    accept_noise_connection(sock, keys.public(), keys.secret(), 3600).await
                else {
                    return; // detection probe / plaintext → handshake fails
                };
                let (mut read, mut write) = stream.into_split();
                let _ = serve_sv2(&mut read, &mut write, prefix, cid, submits).await;
            });
        }
    }

    async fn serve_sv2(
        read: &mut PoolRead,
        write: &mut PoolWrite,
        prefix: Vec<u8>,
        cid: u32,
        submits: mpsc::UnboundedSender<(u32, u32)>,
    ) -> anyhow::Result<()> {
        // Wait for SetupConnection, then acknowledge.
        loop {
            let f = pool_read_one(read).await?;
            if wire::msg_type(&f) == common::MESSAGE_TYPE_SETUP_CONNECTION {
                break;
            }
        }
        let ack = AnyMessageOwned::Common(CommonMessagesOwned::SetupConnectionSuccess(
            SetupConnectionSuccess {
                used_version: 2,
                flags: 0,
            },
        ));
        write
            .write_frame(wire::frame_from(ack))
            .await
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;

        while let Ok(mut f) = pool_read_one(read).await {
            let mt = wire::msg_type(&f);
            if mt == mining::MESSAGE_TYPE_OPEN_EXTENDED_MINING_CHANNEL {
                let payload = f.payload();
                let request_id = match Mining::try_from((mt, payload)) {
                    Ok(Mining::OpenExtendedMiningChannel(m)) => m.request_id,
                    _ => continue,
                };
                let success = OpenExtendedMiningChannelSuccessOwned {
                    request_id,
                    channel_id: cid,
                    target: U256Owned::try_from(diff1_target()).unwrap(),
                    extranonce_size: 4,
                    extranonce_prefix: B032Owned::try_from(prefix.clone()).unwrap(),
                    group_channel_id: 0,
                };
                write
                    .write_frame(wire::frame_from(AnyMessageOwned::Mining(
                        MiningOwned::OpenExtendedMiningChannelSuccess(success),
                    )))
                    .await
                    .map_err(|e| anyhow::anyhow!("{e:?}"))?;
                // Future job, then its activating prev-hash (SV2 §7 ordering).
                let (cb_prefix, cb_suffix) = legacy_cb();
                let job = NewExtendedMiningJobOwned {
                    channel_id: cid,
                    job_id: 1,
                    ntime_start: Sv2OptionOwned::new(None),
                    version: 0x2000_0000,
                    version_rolling_allowed: true,
                    merkle_path: Seq0255Owned::new(Vec::new()).unwrap(),
                    coinbase_tx_prefix: B064KOwned::try_from(cb_prefix).unwrap(),
                    coinbase_tx_suffix: B064KOwned::try_from(cb_suffix).unwrap(),
                };
                write
                    .write_frame(wire::frame_from(AnyMessageOwned::Mining(
                        MiningOwned::NewExtendedMiningJob(job),
                    )))
                    .await
                    .map_err(|e| anyhow::anyhow!("{e:?}"))?;
                let prev = SetNewPrevHashOwned {
                    channel_id: cid,
                    job_id: 1,
                    prev_hash: U256Owned::from([0x11u8; 32]),
                    ntime_start: 0x6500_0000,
                    nbits: 0x1707_2cf6,
                };
                write
                    .write_frame(wire::frame_from(AnyMessageOwned::Mining(
                        MiningOwned::SetNewPrevHash(prev),
                    )))
                    .await
                    .map_err(|e| anyhow::anyhow!("{e:?}"))?;
            } else if mt == mining::MESSAGE_TYPE_SUBMIT_SHARES_EXTENDED {
                let payload = f.payload();
                if let Ok(Mining::SubmitSharesExtended(m)) = Mining::try_from((mt, payload)) {
                    let _ = submits.send((m.channel_id, m.sequence_number));
                    let ok = SubmitSharesSuccess {
                        channel_id: m.channel_id,
                        last_sequence_number: m.sequence_number,
                        new_submits_accepted_count: 1,
                        new_shares_sum: 1,
                    };
                    write
                        .write_frame(wire::frame_from(AnyMessageOwned::Mining(
                            MiningOwned::SubmitSharesSuccess(ok),
                        )))
                        .await
                        .map_err(|e| anyhow::anyhow!("{e:?}"))?;
                }
            }
        }
        Ok(())
    }

    /// A line-based SV1 miner driver.
    struct MockSv1Miner {
        lines: tokio::io::Lines<TokioBufReader<tokio::net::tcp::OwnedReadHalf>>,
        write: tokio::net::tcp::OwnedWriteHalf,
    }

    impl MockSv1Miner {
        async fn connect(addr: std::net::SocketAddr) -> Self {
            Self::from_stream(TcpStream::connect(addr).await.unwrap())
        }
        /// Connect from the loopback address `from` (any `127.x.y.z`).
        async fn connect_from(addr: std::net::SocketAddr, from: std::net::IpAddr) -> Self {
            let socket = tokio::net::TcpSocket::new_v4().unwrap();
            socket.bind(std::net::SocketAddr::new(from, 0)).unwrap();
            Self::from_stream(socket.connect(addr).await.unwrap())
        }
        fn from_stream(tcp: TcpStream) -> Self {
            let _ = tcp.set_nodelay(true);
            let (r, w) = tcp.into_split();
            Self {
                lines: TokioBufReader::new(r).lines(),
                write: w,
            }
        }
        async fn send(&mut self, line: &str) {
            self.write.write_all(line.as_bytes()).await.unwrap();
            self.write.write_all(b"\n").await.unwrap();
        }
        /// Read until a request/notification with `method`; return its params.
        async fn read_method(&mut self, method: &str) -> Value {
            loop {
                let line = self
                    .lines
                    .next_line()
                    .await
                    .unwrap()
                    .expect("miner stream open");
                if line.trim().is_empty() {
                    continue;
                }
                let msg = RpcMessage::parse(&line).unwrap();
                if msg.method.as_deref() == Some(method) {
                    return msg.params.unwrap_or(Value::Null);
                }
            }
        }
        /// Read until a response with `id`; return its `result`.
        async fn read_response(&mut self, id: i64) -> Value {
            loop {
                let line = self
                    .lines
                    .next_line()
                    .await
                    .unwrap()
                    .expect("miner stream open");
                if line.trim().is_empty() {
                    continue;
                }
                let msg = RpcMessage::parse(&line).unwrap();
                if msg.method.is_none() && msg.id == Some(json!(id)) {
                    return msg.result.unwrap_or(Value::Null);
                }
            }
        }
    }

    /// A proxy context whose SV1 handshake runs against `bootstrap`, plus the
    /// control API over the same state.
    async fn sv1_proxy_state(bootstrap: &UpstreamTarget) -> (ProxyContext, axum::Router) {
        let db = crate::db::test_pool().await;
        let ctx = ProxyContext {
            default_target: Some(bootstrap.clone()),
            registry: crate::registry::Registry::new(),
            sv2_rigs: Default::default(),
            sellers: crate::store::SellerStore::new(db.clone()),
            orders: crate::orders::OrderStore::new(db.clone()),
        };
        let app = crate::api::router(crate::api::AppState {
            registry: ctx.registry.clone(),
            sellers: ctx.sellers.clone(),
            orders: ctx.orders.clone(),
            hashrate: crate::hashrate::HashrateStore::new(db),
            api_token: "t".into(),
            chain: None,
            sv2_rigs: ctx.sv2_rigs.clone(),
        });
        (ctx, app)
    }

    /// Serve SV1 miners on a local port with `ctx`; returns the port's address.
    async fn spawn_sv1_proxy(ctx: ProxyContext) -> std::net::SocketAddr {
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (sock, peer) = proxy.accept().await.unwrap();
                let ctx = ctx.clone();
                tokio::spawn(async move {
                    let _ = handle_seller_miner(sock, peer.to_string(), ctx).await;
                });
            }
        });
        proxy_addr
    }

    /// Log a miner in as `worker`. An extranonce-capable miner is then moved
    /// within the connection onto the pool it should mine on, any other one
    /// is sent `client.reconnect`.
    async fn login_sv1(miner: &mut MockSv1Miner, worker: &str, extranonce: bool) {
        miner
            .send(r#"{"id":2,"method":"mining.subscribe","params":["miner/1"]}"#)
            .await;
        let _ = miner.read_response(2).await;
        if extranonce {
            miner
                .send(r#"{"id":3,"method":"mining.extranonce.subscribe","params":[]}"#)
                .await;
            let _ = miner.read_response(3).await;
        }
        miner
            .send(
                &json!({"id": 4, "method": "mining.authorize", "params": [worker, "x"]})
                    .to_string(),
            )
            .await;
        assert_eq!(miner.read_response(4).await, json!(true));
    }

    /// Wait until `worker` mines its rental on `url`.
    async fn await_rented_on(
        registry: &crate::registry::Registry,
        worker: &str,
        url: &str,
    ) -> crate::control::SessionStatus {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(st) = registry.aggregated_status(worker).await {
                    if st.upstream_url == url && st.routing == "rented" {
                        return st;
                    }
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{worker} should mine its rental on {url} within 5s"))
    }

    /// Wait until the proxy closes `miner`'s connection.
    async fn await_sv1_closed(miner: &mut MockSv1Miner) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while let Ok(Some(_)) = miner.lines.next_line().await {}
        })
        .await
        .expect("the proxy should close the miner connection within 5s");
    }

    /// A pool that is down: every connection to it is closed at once.
    async fn down_pool() -> UpstreamTarget {
        use crate::probe::tests::{sv1_pool, switchable};
        switchable(&sv1_pool(Sv1Pool::Refuse).await).await.0
    }

    /// Log `worker` in through a proxy whose handshake pool is `bootstrap` and
    /// whose rig mines on `rig_pool`, and wait for the rig pool's first job.
    /// The pool behind both sends work only to a login as the rig's upstream
    /// worker, so the job proves which login the miner ended up on.
    async fn first_job_through_bootstrap(bootstrap_user: &str) {
        use crate::probe::tests::sv1_pool;
        let worker = "bc1qSELLER.rig1";
        let pool = sv1_pool(Sv1Pool::JobFor {
            worker: upstream_worker("bc1qSELLER", worker),
            height: 2,
            prev: [0; 32],
        })
        .await;
        let bootstrap = UpstreamTarget {
            user: bootstrap_user.into(),
            ..pool.clone()
        };
        let rig_pool = UpstreamTarget {
            user: "bc1qSELLER".into(),
            ..pool
        };
        let (ctx, _) = sv1_proxy_state(&bootstrap).await;
        ctx.sellers
            .set(
                worker.into(),
                crate::store::Rig {
                    default_pool: rig_pool,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let proxy_addr = spawn_sv1_proxy(ctx).await;

        let mut miner = MockSv1Miner::connect(proxy_addr).await;
        login_sv1(&mut miner, worker, true).await;
        tokio::time::timeout(Duration::from_secs(5), miner.read_method("mining.notify"))
            .await
            .expect("the miner should get its rig pool's job within 5s");
    }

    /// The handshake pool refuses the account the proxy is configured with for
    /// it. The handshake needs the pool's extranonce only, so the miner still
    /// gets to name its worker and is moved onto its rig's pool.
    #[tokio::test]
    async fn an_sv1_miner_logs_in_through_a_bootstrap_pool_that_refuses_the_bootstrap_account() {
        first_job_through_bootstrap("rental-proxy-bootstrap").await;
    }

    /// The rig's pool cannot be reached when the miner authorizes. The
    /// handshake connection carries no login to fall back on, so the miner is
    /// dropped and retries by reconnecting.
    #[tokio::test]
    async fn an_sv1_miner_whose_rig_pool_is_down_is_dropped_rather_than_left_on_the_bootstrap() {
        use crate::probe::tests::sv1_pool;
        let worker = "bc1qSELLER.rig1";
        let bootstrap = sv1_pool(Sv1Pool::Silent).await;
        let (ctx, _) = sv1_proxy_state(&bootstrap).await;
        ctx.sellers
            .set(
                worker.into(),
                crate::store::Rig {
                    default_pool: down_pool().await,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let proxy_addr = spawn_sv1_proxy(ctx).await;

        let mut miner = MockSv1Miner::connect(proxy_addr).await;
        login_sv1(&mut miner, worker, true).await;
        await_sv1_closed(&mut miner).await;
    }

    /// The rig's pool is the handshake pool, account included. The handshake
    /// connection is not logged in, so the miner is moved onto a connection
    /// that is, rather than left where it is.
    #[tokio::test]
    async fn an_sv1_miner_whose_rig_pool_is_the_bootstrap_pool_is_logged_in_as_its_worker() {
        first_job_through_bootstrap("bc1qSELLER").await;
    }

    /// Log a miner in on a rental whose pool sends `line`, and return every
    /// line the miner gets until the proxy drops it.
    async fn lines_until_dropped(line: &'static str) -> Vec<String> {
        use crate::probe::tests::sv1_pool;
        let worker = "bc1qSELLER.rig1";
        let (ctx, _) = sv1_proxy_state(&sv1_pool(Sv1Pool::Silent).await).await;
        let primary = sv1_pool(Sv1Pool::Says(line)).await;
        ctx.orders
            .create(worker.into(), primary, None, 0, 1.0, 0.0)
            .await
            .unwrap();
        let proxy_addr = spawn_sv1_proxy(ctx).await;
        let mut miner = MockSv1Miner::connect(proxy_addr).await;
        login_sv1(&mut miner, worker, true).await;
        let mut got = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), async {
            while let Ok(Some(l)) = miner.lines.next_line().await {
                got.push(l);
            }
        })
        .await
        .expect("the proxy should drop the pool and reconnect the miner");
        got
    }

    /// The primary takes every login and then ends the connection. Trying it
    /// first again each time would never get the rental to its fallback.
    #[tokio::test]
    async fn a_primary_that_ends_every_connection_leaves_the_rental_to_its_fallback() {
        use crate::probe::tests::sv1_pool;
        let worker = "bc1qSELLER.rig1";
        let (ctx, _) = sv1_proxy_state(&sv1_pool(Sv1Pool::Silent).await).await;
        let primary = sv1_pool(Sv1Pool::Says(
            r#"{"id":null,"method":"client.reconnect","params":[]}"#,
        ))
        .await;
        let fallback = sv1_pool(Sv1Pool::Silent).await;
        ctx.orders
            .create(worker.into(), primary, Some(fallback.clone()), 0, 1.0, 0.0)
            .await
            .unwrap();
        let registry = ctx.registry.clone();
        let proxy_addr = spawn_sv1_proxy(ctx).await;
        // An address of its own: a hint left by another test's miner would
        // send this one's handshake elsewhere.
        let from = "127.0.0.50".parse().unwrap();
        let mut miner = MockSv1Miner::connect_from(proxy_addr, from).await;
        login_sv1(&mut miner, worker, true).await;
        await_sv1_closed(&mut miner).await;
        let mut miner = MockSv1Miner::connect_from(proxy_addr, from).await;
        login_sv1(&mut miner, worker, true).await;
        await_rented_on(&registry, worker, &fallback.url).await;
    }

    /// The same for a miner without extranonce support, which meets the primary
    /// in its handshake, and for a primary that hangs up without a word.
    #[tokio::test]
    async fn a_primary_that_hangs_up_after_the_login_leaves_the_rental_to_its_fallback() {
        use crate::probe::tests::sv1_pool;
        let worker = "bc1qSELLER.rig1";
        let (ctx, _) = sv1_proxy_state(&sv1_pool(Sv1Pool::Silent).await).await;
        let primary = sv1_pool(Sv1Pool::HangsUp).await;
        let fallback = sv1_pool(Sv1Pool::Silent).await;
        ctx.orders
            .create(worker.into(), primary, Some(fallback.clone()), 0, 1.0, 0.0)
            .await
            .unwrap();
        let registry = ctx.registry.clone();
        let proxy_addr = spawn_sv1_proxy(ctx).await;
        // An address of its own, for the reconnect hints.
        let from = "127.0.0.51".parse().unwrap();
        for _ in 0..6 {
            let mut miner = MockSv1Miner::connect_from(proxy_addr, from).await;
            miner
                .send(r#"{"id":2,"method":"mining.subscribe","params":["miner/1"]}"#)
                .await;
            // Slower than the primary, as a miner a network away is.
            tokio::time::sleep(Duration::from_millis(200)).await;
            let login = json!({"id": 4, "method": "mining.authorize", "params": [worker, "x"]});
            let _ = miner.write.write_all(format!("{login}\n").as_bytes()).await;
            for _ in 0..10 {
                tokio::time::sleep(Duration::from_millis(50)).await;
                if let Some(st) = registry.aggregated_status(worker).await {
                    if st.upstream_url == fallback.url && st.routing == "rented" {
                        return;
                    }
                }
            }
        }
        panic!("the miner never reached the fallback");
    }

    #[tokio::test]
    async fn a_pools_client_reconnect_ends_the_upstream_and_never_reaches_the_miner() {
        let got = lines_until_dropped(
            r#"{"id":null,"method":"client.reconnect","params":["elsewhere.example",3333,0]}"#,
        )
        .await;
        assert!(!got.iter().any(|l| l.contains("elsewhere")), "{got:?}");
    }

    const TINY: &str = r#"{"id":null,"method":"mining.set_difficulty","params":[0.000001]}"#;

    /// Mine one share on a pool that sets a tiny difficulty after the login;
    /// whether the proxy then drops the miner to leave that pool.
    async fn dropped_on_a_tiny_difficulty(rented: bool) -> bool {
        dropped_with_a_share(Sv1Pool::Says(TINY), rented).await
    }

    /// Mine one share on `pool`; whether the proxy then drops the miner.
    async fn dropped_with_a_share(pool: Sv1Pool, rented: bool) -> bool {
        use crate::probe::tests::sv1_pool;
        let worker = "bc1qSELLER.rig1";
        let (ctx, _) = sv1_proxy_state(&sv1_pool(Sv1Pool::Silent).await).await;
        let pool = sv1_pool(pool).await;
        if rented {
            let order = ctx.orders.create(worker.into(), pool, None, 0, 1.0, 0.0);
            order.await.unwrap();
        } else {
            let rig = crate::store::Rig {
                default_pool: pool,
                ..Default::default()
            };
            ctx.sellers.set(worker.into(), rig).await.unwrap();
        }
        let proxy_addr = spawn_sv1_proxy(ctx).await;
        let mut miner = MockSv1Miner::connect_from(
            proxy_addr,
            // An address of its own, for the reconnect hints.
            "127.0.0.52".parse().unwrap(),
        )
        .await;
        login_sv1(&mut miner, worker, true).await;
        tokio::time::sleep(Duration::from_millis(600)).await;
        let params = json!([worker, "1", "00000000", "65000000", "00000000"]);
        let submit = json!({"id": 10, "method": "mining.submit", "params": params});
        miner.send(&submit.to_string()).await;
        tokio::time::timeout(Duration::from_secs(2), async {
            while let Ok(Some(_)) = miner.lines.next_line().await {}
        })
        .await
        .is_ok()
    }

    #[tokio::test]
    async fn a_rental_leaves_a_pool_whose_difficulty_pays_nothing() {
        assert!(dropped_on_a_tiny_difficulty(true).await);
    }

    #[tokio::test]
    async fn a_rental_leaves_a_pool_whose_work_cannot_be_followed() {
        let extranonce1 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        for rented in [true, false] {
            let pool = Sv1Pool::Idle { extranonce1 };
            assert_eq!(dropped_with_a_share(pool, rented).await, rented);
        }
    }

    #[tokio::test]
    async fn a_seller_may_mine_at_any_difficulty() {
        assert!(!dropped_on_a_tiny_difficulty(false).await);
    }

    #[tokio::test]
    async fn a_pool_setting_difficulty_zero_is_dropped() {
        lines_until_dropped(r#"{"id":null,"method":"mining.set_difficulty","params":[0]}"#).await;
    }

    #[tokio::test]
    async fn a_pool_that_answers_in_sv1_and_refuses_is_not_tried_in_sv2() {
        for reply in [
            json!({"id": 2, "result": null, "error": [20, "banned", null]}),
            json!({"id": 2, "result": [[], "deadbeef", 4], "error": null}),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let target = UpstreamTarget {
                url: listener.local_addr().unwrap().to_string(),
                ..Default::default()
            };
            let connects = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let count = connects.clone();
            // Answers the subscribe and hangs up.
            tokio::spawn(async move {
                while let Ok((mut sock, _)) = listener.accept().await {
                    count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let mut buf = [0u8; 512];
                    let _ = tokio::io::AsyncReadExt::read(&mut sock, &mut buf).await;
                    let _ = sock.write_all(format!("{reply}\n").as_bytes()).await;
                }
            });
            let res = connect_raw(&target, UpstreamLogin::Worker("w")).await;
            assert!(res.is_err());
            assert_eq!(connects.load(std::sync::atomic::Ordering::SeqCst), 1);
        }
    }

    /// Shares found on the job a pool sent at difficulty 1000, submitted after
    /// it went to 4000 under `ids`, two of them in flight at a time: what the
    /// order is billed.
    async fn billed_on_a_raising_pool(ids: [i64; 2]) -> (u64, f64) {
        let share = |id: i64| {
            let params = json!(["bc1qSELLER.rig1", "1", "00000000", "65000000", "00000000"]);
            json!({"id": id, "method": "mining.submit", "params": params})
        };
        billed_for(ids.map(share)).await
    }

    /// What an order on a [`Sv1Pool::Raises`] is billed for the miner's
    /// `requests`. Each must be answered under the id the miner gave it.
    async fn billed_for(requests: [Value; 2]) -> (u64, f64) {
        use crate::probe::tests::sv1_pool;
        let worker = "bc1qSELLER.rig1";
        let (ctx, _) = sv1_proxy_state(&sv1_pool(Sv1Pool::Silent).await).await;
        let orders = ctx.orders.clone();
        let pool = sv1_pool(Sv1Pool::Raises).await;
        let order = orders
            .create(worker.into(), pool, None, 0, 1.0, 0.0)
            .await
            .unwrap();
        let proxy_addr = spawn_sv1_proxy(ctx).await;
        let mut miner = MockSv1Miner::connect(proxy_addr).await;
        login_sv1(&mut miner, worker, true).await;
        miner.read_method("mining.notify").await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        for request in &requests {
            miner.send(&request.to_string()).await;
        }
        for request in &requests {
            miner.read_response(request["id"].as_i64().unwrap()).await;
        }
        orders.flush().await;
        let o = orders.get(&order.id).await.unwrap().unwrap();
        (o.accepted_shares, o.delivered_work.round())
    }

    #[tokio::test]
    async fn an_sv1_share_is_billed_at_its_jobs_difficulty() {
        assert_eq!(billed_on_a_raising_pool([10, 11]).await, (2, 2000.0));
    }

    /// Pools that read a job id as a number take it in other spellings too.
    #[tokio::test]
    async fn a_misspelled_job_id_does_not_raise_the_bill() {
        let share = |id: i64, job: Value, extra: &[Value]| {
            let mut params = vec![json!("bc1qSELLER.rig1"), job];
            params.extend(["00000000", "65000000", "00000000"].map(Value::from));
            params.extend_from_slice(extra);
            json!({"id": id, "method": "mining.submit", "params": params})
        };
        let surplus = [json!("1fffe000"), json!("surplus")];
        let requests = [share(4, json!("01"), &[]), share(5, json!("1"), &surplus)];
        assert_eq!(billed_for(requests).await, (2, 2000.0));
    }

    #[tokio::test]
    async fn another_requests_answer_does_not_bill_a_share_with_its_id() {
        let params = json!(["bc1qSELLER.rig1", "1", "00000000", "65000000", "deadbeef"]);
        let bad_share = json!({"id": 5, "method": "mining.submit", "params": params});
        let suggest = json!({"id": 5, "method": "mining.suggest_difficulty", "params": [9000]});
        assert_eq!(billed_for([suggest, bad_share]).await, (0, 0.0));
    }

    #[tokio::test]
    async fn sv1_shares_under_one_request_id_are_each_billed() {
        assert_eq!(billed_on_a_raising_pool([4, 4]).await, (2, 2000.0));
    }

    #[tokio::test]
    async fn deleting_a_rig_drops_its_miners() {
        use crate::probe::tests::sv1_pool;
        use tower::ServiceExt;
        let worker = "bc1qSELLER.rig1";
        let pool = sv1_pool(Sv1Pool::Silent).await;
        let (ctx, app) = sv1_proxy_state(&pool).await;
        let rig = crate::store::Rig {
            default_pool: pool,
            ..Default::default()
        };
        ctx.sellers.set(worker.into(), rig).await.unwrap();
        let proxy_addr = spawn_sv1_proxy(ctx).await;
        let mut miner = MockSv1Miner::connect(proxy_addr).await;
        login_sv1(&mut miner, worker, true).await;
        let req = axum::http::Request::delete(format!("/api/sellers/{worker}"))
            .header("authorization", "Bearer t")
            .body(axum::body::Body::empty())
            .unwrap();
        assert!(app.oneshot(req).await.unwrap().status().is_success());
        await_sv1_closed(&mut miner).await;
    }

    #[tokio::test]
    async fn a_share_before_the_login_is_refused_and_reaches_no_pool() {
        let (ctx, _) = sv1_proxy_state(&crate::probe::tests::sv1_pool(Sv1Pool::Raises).await).await;
        let proxy_addr = spawn_sv1_proxy(ctx).await;
        let mut miner = MockSv1Miner::connect(proxy_addr).await;
        miner
            .send(r#"{"id":2,"method":"mining.subscribe","params":["miner/1"]}"#)
            .await;
        let _ = miner.read_response(2).await;
        miner
            .send(r#"{"id":5,"method":"mining.submit","params":["w","1","00000000","65000000","00000000"]}"#)
            .await;
        let read = async {
            loop {
                let line = miner.lines.next_line().await.unwrap().unwrap();
                let v: Value = serde_json::from_str(&line).unwrap();
                if v["id"] == json!(5) {
                    return v;
                }
            }
        };
        let answer = tokio::time::timeout(Duration::from_secs(3), read).await;
        assert_eq!(answer.expect("no answer")["error"][0], json!(24));
    }

    #[tokio::test]
    async fn a_connection_that_names_no_worker_is_closed() {
        let pool = crate::probe::tests::sv1_pool(Sv1Pool::Silent).await;
        let (ctx, _) = sv1_proxy_state(&pool).await;
        let proxy_addr = spawn_sv1_proxy(ctx).await;
        let mut miner = MockSv1Miner::connect(proxy_addr).await;
        miner
            .send(r#"{"id":2,"method":"mining.subscribe","params":["miner/1"]}"#)
            .await;
        let _ = miner.read_response(2).await;
        let early = tokio::time::timeout(MINER_LOGIN_TIMEOUT / 2, miner.lines.next_line()).await;
        assert!(early.is_err(), "it still has time");
        await_sv1_closed(&mut miner).await;
    }

    /// The version bits a miner is told to roll: in the answer to its
    /// `mining.configure`, and after it moved from the handshake pool, which
    /// grants all of them, to `pool`.
    async fn version_masks_told(pool: Sv1Pool) -> (String, Option<String>) {
        use crate::probe::tests::sv1_pool;
        let worker = "bc1qSELLER.rig1";
        let (ctx, _) = sv1_proxy_state(&sv1_pool(Sv1Pool::Silent).await).await;
        let rig = crate::store::Rig {
            default_pool: sv1_pool(pool).await,
            ..Default::default()
        };
        ctx.sellers.set(worker.into(), rig).await.unwrap();
        let proxy_addr = spawn_sv1_proxy(ctx).await;
        // An address of its own, for the reconnect hints.
        let from = "127.0.0.53".parse().unwrap();
        let mut miner = MockSv1Miner::connect_from(proxy_addr, from).await;
        miner
            .send(r#"{"id":1,"method":"mining.configure","params":[["version-rolling"],{"version-rolling.mask":"1fffe000"}]}"#)
            .await;
        let first = miner.read_response(1).await["version-rolling.mask"].clone();
        login_sv1(&mut miner, worker, true).await;
        miner.read_method("mining.set_extranonce").await;
        let moved = miner.read_method("mining.set_version_mask");
        let moved = tokio::time::timeout(Duration::from_secs(1), moved).await;
        let text = |v: &Value| v.as_str().unwrap().to_string();
        (text(&first), moved.ok().map(|mask| text(&mask[0])))
    }

    #[tokio::test]
    async fn a_miner_rolls_the_version_bits_its_pool_grants() {
        let all = "1fffe000".to_string();
        for (rolling, moved) in [
            (Rolling::Grants("1fffe000"), None),
            (Rolling::Grants("00c00000"), Some("00c00000")),
            (Rolling::Refuses, Some("00000000")),
            // A pool that ignores the question is no reason to stop a miner
            // that would have rolled them there without the proxy.
            (Rolling::Ignores, None),
        ] {
            let told = version_masks_told(Sv1Pool::Rolls(rolling)).await;
            assert_eq!(told, (all.clone(), moved.map(String::from)), "{rolling:?}");
        }
    }

    #[tokio::test]
    async fn a_miner_that_cannot_change_its_extranonce_is_reconnected() {
        use crate::probe::tests::sv1_pool;
        let line = r#"{"id":null,"method":"mining.set_extranonce","params":["cafebabe",4]}"#;
        let (ctx, _) = sv1_proxy_state(&sv1_pool(Sv1Pool::Says(line)).await).await;
        let worker = "bc1qSELLER.rig1";
        let rig = crate::store::Rig {
            default_pool: ctx.default_target.clone().unwrap(),
            ..Default::default()
        };
        ctx.sellers.set(worker.into(), rig).await.unwrap();
        let proxy_addr = spawn_sv1_proxy(ctx).await;
        // An address of its own, for the reconnect hints.
        for (from, capable) in [("127.0.0.55", false), ("127.0.0.56", true)] {
            let from = from.parse().unwrap();
            let mut miner = MockSv1Miner::connect_from(proxy_addr, from).await;
            login_sv1(&mut miner, worker, capable).await;
            if capable {
                // Told the one it gets on the rig's pool first.
                for extranonce in ["deadbeef", "cafebabe"] {
                    let told = miner.read_method("mining.set_extranonce");
                    let told = tokio::time::timeout(Duration::from_secs(5), told).await;
                    assert_eq!(told.expect("not told")[0], json!(extranonce));
                }
            } else {
                await_sv1_closed(&mut miner).await;
            }
        }
    }

    #[tokio::test]
    async fn a_pool_can_change_the_version_bits_later() {
        // Bits the proxy never lets a miner roll are left out, and a mask the
        // miner has already is not repeated.
        for (line, moved) in [
            (
                r#"{"id":null,"method":"mining.set_version_mask","params":["00c00000"]}"#,
                Some("00c00000"),
            ),
            (
                r#"{"id":null,"method":"mining.set_version_mask","params":["ffffffff"]}"#,
                None,
            ),
        ] {
            let (_, told) = version_masks_told(Sv1Pool::Says(line)).await;
            assert_eq!(told.as_deref(), moved, "{line}");
        }
    }

    #[tokio::test]
    async fn a_repeated_authorize_registers_the_session_once() {
        use crate::probe::tests::sv1_pool;
        let worker = "bc1qSELLER.rig1";
        let pool = sv1_pool(Sv1Pool::Silent).await;
        let (ctx, _) = sv1_proxy_state(&pool).await;
        let rig = crate::store::Rig {
            default_pool: pool,
            ..Default::default()
        };
        ctx.sellers.set(worker.into(), rig).await.unwrap();
        let registry = ctx.registry.clone();
        let proxy_addr = spawn_sv1_proxy(ctx).await;
        let mut miner = MockSv1Miner::connect(proxy_addr).await;
        login_sv1(&mut miner, worker, true).await;
        let again = json!({"id": 9, "method": "mining.authorize", "params": [worker, "x"]});
        miner.send(&again.to_string()).await;
        assert_eq!(miner.read_response(9).await, json!(true));
        assert_eq!(registry.get_all(worker).await.len(), 1);
    }

    #[tokio::test]
    async fn sv1_shares_sent_while_the_pool_is_gone_are_not_counted_as_submitted() {
        use crate::probe::tests::sv1_pool;
        let worker = "bc1qSELLER.rig1";
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let primary = UpstreamTarget {
            url: listener.local_addr().unwrap().to_string(),
            user: "b".into(),
            ..Default::default()
        };
        // Takes one login, then is gone for good.
        tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let (r, mut w) = sock.into_split();
            let mut lines = TokioBufReader::new(r).lines();
            for _ in 0..3 {
                let line = lines.next_line().await.unwrap().unwrap();
                let msg = RpcMessage::parse(&line).unwrap();
                let result = match msg.method.as_deref() {
                    Some("mining.subscribe") => json!([[], "deadbeef", 4]),
                    _ => json!(true),
                };
                let id = msg.id;
                let reply = RpcMessage::response(id, result).to_line();
                w.write_all(reply.as_bytes()).await.unwrap();
            }
            drop(listener);
        });
        let (ctx, _) = sv1_proxy_state(&sv1_pool(Sv1Pool::Silent).await).await;
        let orders = ctx.orders.clone();
        let order = orders
            .create(worker.into(), primary.clone(), None, 0, 1.0, 0.0)
            .await
            .unwrap();
        let registry = ctx.registry.clone();
        let proxy_addr = spawn_sv1_proxy(ctx).await;
        let mut miner = MockSv1Miner::connect(proxy_addr).await;
        login_sv1(&mut miner, worker, true).await;
        await_rented_on(&registry, worker, &primary.url).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        for id in 10..15 {
            let params = json!([worker, "1", "00000000", "65000000", "00000000"]);
            let submit = json!({"id": id, "method": "mining.submit", "params": params});
            miner.send(&submit.to_string()).await;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        orders.flush().await;
        let stored = orders.get(&order.id).await.unwrap().unwrap();
        assert_eq!(stored.submitted_shares, 0);
    }

    #[tokio::test]
    async fn an_sv1_miner_mines_a_rental_on_its_fallback_while_the_primary_is_down() {
        use crate::probe::tests::sv1_pool;
        let job = Sv1Pool::Job {
            height: 2,
            prev: [0; 32],
        };
        let bootstrap = sv1_pool(job.clone()).await;
        let fallback = sv1_pool(job).await;
        let (ctx, _) = sv1_proxy_state(&bootstrap).await;
        let worker = "bc1qSELLER.rig1";
        ctx.orders
            .create(
                worker.into(),
                down_pool().await,
                Some(fallback.clone()),
                0,
                1.0,
                0.0,
            )
            .await
            .unwrap();
        let registry = ctx.registry.clone();
        let proxy_addr = spawn_sv1_proxy(ctx).await;

        let mut miner = MockSv1Miner::connect(proxy_addr).await;
        login_sv1(&mut miner, worker, true).await;
        await_rented_on(&registry, worker, &fallback.url).await;
    }

    #[tokio::test]
    async fn an_sv1_miner_handshaking_on_its_rentals_fallback_still_gets_the_primary() {
        use crate::probe::tests::sv1_pool;
        let job = Sv1Pool::Job {
            height: 2,
            prev: [0; 32],
        };
        let primary = sv1_pool(job.clone()).await;
        let fallback = sv1_pool(job).await;
        // The bootstrap pool is the rental's fallback.
        let (ctx, _) = sv1_proxy_state(&fallback).await;
        let worker = "bc1qSELLER.rig4";
        ctx.orders
            .create(worker.into(), primary.clone(), Some(fallback), 0, 1.0, 0.0)
            .await
            .unwrap();
        let registry = ctx.registry.clone();
        let proxy_addr = spawn_sv1_proxy(ctx).await;

        let mut miner = MockSv1Miner::connect(proxy_addr).await;
        login_sv1(&mut miner, worker, true).await;
        await_rented_on(&registry, worker, &primary.url).await;
    }

    #[tokio::test]
    async fn an_sv1_miner_without_extranonce_support_reconnects_onto_the_fallback() {
        use crate::probe::tests::sv1_pool;
        let job = Sv1Pool::Job {
            height: 2,
            prev: [0; 32],
        };
        let bootstrap = sv1_pool(job.clone()).await;
        let fallback = sv1_pool(job).await;
        let (ctx, _) = sv1_proxy_state(&bootstrap).await;
        let worker = "bc1qSELLER.rig2";
        ctx.orders
            .create(
                worker.into(),
                down_pool().await,
                Some(fallback.clone()),
                0,
                1.0,
                0.0,
            )
            .await
            .unwrap();
        let registry = ctx.registry.clone();
        let proxy_addr = spawn_sv1_proxy(ctx).await;

        // Reconnect hints are kept per source IP; an address of its own keeps
        // other tests' miners from taking this one's hint.
        let from = "127.0.0.42".parse().unwrap();
        let mut first = MockSv1Miner::connect_from(proxy_addr, from).await;
        login_sv1(&mut first, worker, false).await;
        first.read_method("client.reconnect").await;
        await_sv1_closed(&mut first).await;

        let mut second = MockSv1Miner::connect_from(proxy_addr, from).await;
        login_sv1(&mut second, worker, false).await;
        await_rented_on(&registry, worker, &fallback.url).await;
    }

    #[tokio::test]
    async fn a_reconnected_sv1_miner_logs_in_to_its_rentals_pool_as_its_rig() {
        // A strict pool takes the login only as the worker the submits carry.
        use crate::probe::tests::sv1_pool;
        let job = Sv1Pool::Job {
            height: 2,
            prev: [0; 32],
        };
        let bootstrap = sv1_pool(job).await;
        let primary = sv1_pool(Sv1Pool::JobFor {
            worker: "bc1qBUYER.rig5-bp-proxy".into(),
            height: 2,
            prev: [0; 32],
        })
        .await;
        let (ctx, _) = sv1_proxy_state(&bootstrap).await;
        let worker = "bc1qSELLER.rig5";
        ctx.orders
            .create(worker.into(), primary.clone(), None, 0, 1.0, 0.0)
            .await
            .unwrap();
        let registry = ctx.registry.clone();
        let proxy_addr = spawn_sv1_proxy(ctx).await;

        let from = "127.0.0.43".parse().unwrap();
        let mut first = MockSv1Miner::connect_from(proxy_addr, from).await;
        login_sv1(&mut first, worker, false).await;
        await_sv1_closed(&mut first).await;
        let mut second = MockSv1Miner::connect_from(proxy_addr, from).await;
        login_sv1(&mut second, worker, false).await;
        await_rented_on(&registry, worker, &primary.url).await;
    }

    #[tokio::test]
    async fn a_share_is_credited_at_the_difficulty_the_pool_set_during_and_after_the_handshake() {
        let pool = crate::probe::tests::sv1_pool(Sv1Pool::Retargets).await;
        let (ctx, _) = sv1_proxy_state(&pool).await;
        let worker = "bc1qSELLER.rig6";
        let order = ctx
            .orders
            .create(worker.into(), pool.clone(), None, 0, 1.0, 0.0)
            .await
            .unwrap();
        let (registry, orders) = (ctx.registry.clone(), ctx.orders.clone());
        let proxy = spawn_sv1_proxy(ctx).await;
        let from = "127.0.0.49".parse().unwrap();
        login_sv1_until_reconnect(MockSv1Miner::connect_from(proxy, from).await, worker).await;
        let mut miner = MockSv1Miner::connect_from(proxy, from).await;
        login_sv1(&mut miner, worker, false).await;
        await_rented_on(&registry, worker, &pool.url).await;

        for id in [9, 10] {
            miner
                .send(
                    &json!({"id": id, "method": "mining.submit",
                        "params": [worker, "1", "00000000", "65000000", "00000000"]})
                    .to_string(),
                )
                .await;
            assert_eq!(miner.read_response(id).await, json!(true));
            // The lowered difficulty reaches the miner after the proxy took it.
            tokio::time::timeout(
                Duration::from_millis(500),
                miner.read_method("mining.set_difficulty"),
            )
            .await
            .ok();
        }
        orders.flush().await;
        let order = orders.get(&order.id).await.unwrap().unwrap();
        assert_eq!(order.accepted_shares, 2);
        assert_eq!(order.delivered_work, 5000.0 + 512.0);
    }

    /// Rigs `workers` registered on `pool`, behind a proxy that bootstraps on
    /// a pool of its own.
    async fn sv1_proxy_with_rigs(workers: &[&str], pool: &UpstreamTarget) -> std::net::SocketAddr {
        use crate::probe::tests::sv1_pool;
        let (ctx, _) = sv1_proxy_state(&sv1_pool(Sv1Pool::Silent).await).await;
        for worker in workers {
            ctx.sellers
                .set(
                    worker.to_string(),
                    crate::store::Rig {
                        default_pool: pool.clone(),
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
        }
        spawn_sv1_proxy(ctx).await
    }

    /// Log a miner without extranonce support in as `worker` and wait until it
    /// is told to reconnect.
    async fn login_sv1_until_reconnect(mut miner: MockSv1Miner, worker: &str) {
        login_sv1(&mut miner, worker, false).await;
        tokio::time::timeout(
            Duration::from_secs(5),
            miner.read_method("client.reconnect"),
        )
        .await
        .unwrap_or_else(|_| panic!("{worker} should be told to reconnect within 5s"));
        await_sv1_closed(&mut miner).await;
    }

    #[tokio::test]
    async fn an_sv1_rig_keeps_its_login_when_another_behind_its_ip_reconnects_too() {
        use crate::probe::tests::sv1_pool;
        let (a, b) = ("bc1qSELLER.rigA", "bc1qSELLER.rigB");
        // Takes a login as rig A only, so A's job proves A's login.
        let pool = sv1_pool(Sv1Pool::JobFor {
            worker: upstream_worker("bc1qBUYER", a),
            height: 2,
            prev: [0; 32],
        })
        .await;
        let proxy = sv1_proxy_with_rigs(&[a, b], &pool).await;
        let from = "127.0.0.47".parse().unwrap();
        // Both are past their handshake before either names its worker.
        let mut miners = Vec::new();
        for _ in 0..2 {
            let mut miner = MockSv1Miner::connect_from(proxy, from).await;
            miner
                .send(r#"{"id":1,"method":"mining.subscribe","params":["miner/1"]}"#)
                .await;
            let _ = miner.read_response(1).await;
            miners.push(miner);
        }
        for (miner, worker) in miners.into_iter().zip([a, b]) {
            login_sv1_until_reconnect(miner, worker).await;
        }

        // The handshake is logged in from the hint, so the job comes before the
        // miner names its worker.
        let mut miner = MockSv1Miner::connect_from(proxy, from).await;
        miner
            .send(r#"{"id":2,"method":"mining.subscribe","params":["miner/1"]}"#)
            .await;
        tokio::time::timeout(Duration::from_secs(5), miner.read_method("mining.notify"))
            .await
            .expect("rig A should get its pool's job within 5s");
    }

    #[tokio::test]
    async fn an_sv1_rig_on_another_rigs_login_is_reconnected_onto_its_own() {
        use crate::probe::tests::sv1_pool;
        let (a, b) = ("bc1qSELLER.rigA", "bc1qSELLER.rigB");
        let pool = sv1_pool(Sv1Pool::Job {
            height: 2,
            prev: [0; 32],
        })
        .await;
        let proxy = sv1_proxy_with_rigs(&[a, b], &pool).await;
        let from = "127.0.0.48".parse().unwrap();
        login_sv1_until_reconnect(MockSv1Miner::connect_from(proxy, from).await, a).await;
        // B connects before A is back: the handshake is logged in as A.
        login_sv1_until_reconnect(MockSv1Miner::connect_from(proxy, from).await, b).await;

        // Now on its own login, B stays connected, also when the connection
        // names a second worker.
        let mut miner = MockSv1Miner::connect_from(proxy, from).await;
        login_sv1(&mut miner, b, false).await;
        miner
            .send(&json!({"id": 5, "method": "mining.authorize", "params": [a, "x"]}).to_string())
            .await;
        assert_ne!(miner.read_response(5).await, json!(true));
        tokio::time::timeout(
            Duration::from_secs(1),
            miner.read_method("client.reconnect"),
        )
        .await
        .expect_err("rig B should stay on its own login");
    }

    #[tokio::test]
    async fn a_rental_on_its_fallback_moves_back_once_its_primary_passes_the_probe_in_a_row() {
        use crate::failback::Round;
        use crate::probe::tests::{sv1_pool, switchable};
        use std::sync::atomic::Ordering;
        let job = Sv1Pool::Job {
            height: 2,
            prev: [0; 32],
        };
        // The primary comes and goes on its address.
        let (primary, primary_up) = switchable(&sv1_pool(job.clone()).await).await;
        let bootstrap = sv1_pool(job.clone()).await;
        let fallback = sv1_pool(job.clone()).await;
        let (ctx, _) = sv1_proxy_state(&bootstrap).await;
        let worker = "bc1qSELLER.rig3";
        let order = ctx
            .orders
            .create(
                worker.into(),
                primary.clone(),
                Some(fallback.clone()),
                0,
                1.0,
                0.0,
            )
            .await
            .unwrap();
        let (registry, orders, sv2_rigs) = (
            ctx.registry.clone(),
            ctx.orders.clone(),
            ctx.sv2_rigs.clone(),
        );
        let proxy_addr = spawn_sv1_proxy(ctx).await;

        let mut m1 = MockSv1Miner::connect_from(proxy_addr, "127.0.0.45".parse().unwrap()).await;
        login_sv1(&mut m1, worker, true).await;
        await_rented_on(&registry, worker, &fallback.url).await;

        let mut failback = crate::failback::Failback::default();
        macro_rules! round {
            () => {
                failback.round(&orders, &registry, &sv2_rigs, None).await
            };
        }
        let probed = Round {
            probed: vec![order.id.clone()],
            moved: vec![],
        };
        assert_eq!(round!(), probed, "the primary is still down");
        primary_up.store(true, Ordering::SeqCst);
        assert_eq!(round!(), probed, "one pass");
        assert_eq!(round!(), probed, "two passes");
        primary_up.store(false, Ordering::SeqCst);
        assert_eq!(round!(), probed, "a failed probe starts the count again");
        primary_up.store(true, Ordering::SeqCst);
        assert_eq!(round!(), probed, "one pass");
        assert_eq!(round!(), probed, "two passes");
        let moved = Round {
            probed: vec![order.id.clone()],
            moved: vec![order.id.clone()],
        };
        assert_eq!(round!(), moved, "three passes in a row");

        await_sv1_closed(&mut m1).await;
        let mut m2 = MockSv1Miner::connect_from(proxy_addr, "127.0.0.45".parse().unwrap()).await;
        login_sv1(&mut m2, worker, true).await;
        await_rented_on(&registry, worker, &primary.url).await;
        assert_eq!(
            round!(),
            Round::default(),
            "a rental on its primary is not probed"
        );
    }

    #[tokio::test]
    async fn replacing_a_running_orders_pools_over_the_api_moves_its_sv1_miner() {
        use crate::probe::tests::sv1_pool;
        use tower::ServiceExt;
        let job = Sv1Pool::Job {
            height: 2,
            prev: [0; 32],
        };
        let pool_a = sv1_pool(job.clone()).await;
        let pool_b = sv1_pool(job).await;

        // The handshake runs against pool A, the order's first pool.
        let (ctx, app) = sv1_proxy_state(&pool_a).await;
        let registry = ctx.registry.clone();
        let worker = "bc1qSELLER.rig1";
        let order = ctx
            .orders
            .create(worker.into(), pool_a.clone(), None, 0, 1.0, 0.0)
            .await
            .unwrap();
        let proxy_addr = spawn_sv1_proxy(ctx).await;

        let mut m1 = MockSv1Miner::connect_from(proxy_addr, "127.0.0.46".parse().unwrap()).await;
        login_sv1(&mut m1, worker, true).await;
        await_rented_on(&registry, worker, &pool_a.url).await;

        let resp = app
            .oneshot(
                axum::http::Request::put(format!("/api/orders/{}/pools", order.id))
                    .header("content-type", "application/json")
                    .header("authorization", "Bearer t")
                    .body(axum::body::Body::from(
                        json!({"url": pool_b.url, "user": pool_b.user, "pass": pool_b.password})
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);
        let body = http_body_util::BodyExt::collect(resp.into_body())
            .await
            .unwrap()
            .to_bytes();
        let v: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["reconnected"], 1);

        await_sv1_closed(&mut m1).await;

        let mut m2 = MockSv1Miner::connect_from(proxy_addr, "127.0.0.46".parse().unwrap()).await;
        login_sv1(&mut m2, worker, true).await;
        let st = await_rented_on(&registry, worker, &pool_b.url).await;
        assert_eq!(st.order_id.as_deref(), Some(order.id.as_str()));
    }

    #[tokio::test]
    async fn force_reconnect_directs_sv1_miner_to_reconnect() {
        // An operator pool change calls force_reconnect on a connected SV1 miner;
        // the proxy must close the connection so the miner re-handshakes against
        // the new upstream rather than relying on a live re-point it may not honor.
        let boot = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let boot_addr = boot.local_addr().unwrap();
        tokio::spawn(mock_sv1_pool(
            boot,
            Sv1Pool::Idle {
                extranonce1: "deadbeef",
            },
        ));

        let registry = crate::registry::Registry::new();
        let db = crate::db::test_pool().await;
        let orders = crate::orders::OrderStore::new(db.clone());
        let boot_target = UpstreamTarget {
            url: boot_addr.to_string(),
            user: "acctBoot".into(),
            password: "x".into(),
            authority_pubkey: None,
        };
        let ctx = ProxyContext {
            default_target: Some(boot_target.clone()),
            registry: registry.clone(),
            sv2_rigs: Default::default(),
            sellers: crate::store::SellerStore::new(db.clone()),
            orders: orders.clone(),
        };
        ctx.sellers
            .set(
                "bc1qSELLER.rig1".into(),
                crate::store::Rig {
                    default_pool: boot_target.clone(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();

        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy.local_addr().unwrap();
        tokio::spawn(async move {
            let (sock, peer) = proxy.accept().await.unwrap();
            let _ = handle_seller_miner(sock, peer.to_string(), ctx).await;
        });

        let mut miner = MockSv1Miner::connect(proxy_addr).await;
        miner
            .send(r#"{"id":1,"method":"mining.configure","params":[["version-rolling"],{"version-rolling.mask":"1fffe000"}]}"#)
            .await;
        let _ = miner.read_response(1).await;
        miner
            .send(r#"{"id":2,"method":"mining.subscribe","params":["miner/1"]}"#)
            .await;
        let _ = miner.read_response(2).await;
        miner
            .send(r#"{"id":4,"method":"mining.authorize","params":["bc1qSELLER.rig1","x"]}"#)
            .await;
        assert_eq!(
            miner.read_response(4).await,
            json!(true),
            "authorize accepted"
        );

        // Grab the live session and force a reconnect.
        let sess = loop {
            if let Some(s) = registry.get_all("bc1qSELLER.rig1").await.into_iter().next() {
                break s;
            }
            tokio::task::yield_now().await;
        };
        sess.force_reconnect();

        // Drain the miner's stream: the proxy must close the connection
        // (Ok(None) = EOF, or a read error).
        let closed = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                match miner.lines.next_line().await {
                    Ok(Some(_)) => continue, // drain any queued lines
                    _ => return true,        // EOF or error → connection closed
                }
            }
        })
        .await
        .expect("force_reconnect should close the SV1 miner connection within 5s");
        assert!(closed);

        // The session deregisters after teardown.
        let gone = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if registry.get_all("bc1qSELLER.rig1").await.is_empty() {
                    return true;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("session should deregister after a forced reconnect");
        assert!(gone);
    }

    #[tokio::test]
    async fn sv1_miner_rented_onto_sv2_pool_translates_end_to_end() {
        // SV1 bootstrap pool (also the rig's idle pool) for the handshake.
        let boot = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let boot_addr = boot.local_addr().unwrap();
        tokio::spawn(mock_sv1_pool(
            boot,
            Sv1Pool::Idle {
                extranonce1: "deadbeef",
            },
        ));

        // SV2 buyer pool (the rental target) — channel id 50, prefix 0xCC..
        let sv2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sv2_addr = sv2.local_addr().unwrap();
        let (sub_tx, mut sub_rx) = mpsc::unbounded_channel::<(u32, u32)>();
        tokio::spawn(mock_sv2_pool(
            sv2,
            NoiseKeys::generate(),
            vec![0xCC; 4],
            50,
            sub_tx,
        ));

        let registry = crate::registry::Registry::new();
        let db = crate::db::test_pool().await;
        let orders = crate::orders::OrderStore::new(db.clone());
        let boot_target = UpstreamTarget {
            url: boot_addr.to_string(),
            user: "acctBoot".into(),
            password: "x".into(),
            authority_pubkey: None,
        };
        let ctx = ProxyContext {
            default_target: Some(boot_target.clone()),
            registry: registry.clone(),
            sv2_rigs: Default::default(),
            sellers: crate::store::SellerStore::new(db.clone()),
            orders: orders.clone(),
        };
        // Rig idle = the bootstrap pool: the authorize moves the miner onto a
        // connection to it that is logged in as the worker. The rental then
        // switches to the SV2 buyer pool (the combo-3 path).
        ctx.sellers
            .set(
                "bc1qSELLER.rig1".into(),
                crate::store::Rig {
                    default_pool: boot_target.clone(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();

        // Run the SV1 relay for one miner connection.
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy.local_addr().unwrap();
        tokio::spawn(async move {
            let (sock, peer) = proxy.accept().await.unwrap();
            let _ = handle_seller_miner(sock, peer.to_string(), ctx).await;
        });

        // SV1 miner handshake: configure, subscribe, extranonce.subscribe, authorize.
        let mut miner = MockSv1Miner::connect(proxy_addr).await;
        miner
            .send(r#"{"id":1,"method":"mining.configure","params":[["version-rolling"],{"version-rolling.mask":"1fffe000"}]}"#)
            .await;
        let _ = miner.read_response(1).await;
        miner
            .send(r#"{"id":2,"method":"mining.subscribe","params":["miner/1"]}"#)
            .await;
        let _ = miner.read_response(2).await;
        miner
            .send(r#"{"id":3,"method":"mining.extranonce.subscribe","params":[]}"#)
            .await;
        let _ = miner.read_response(3).await;
        miner
            .send(r#"{"id":4,"method":"mining.authorize","params":["bc1qSELLER.rig1","x"]}"#)
            .await;
        assert_eq!(
            miner.read_response(4).await,
            json!(true),
            "authorize accepted"
        );
        // The move onto the idle pool is done once its extranonce arrives; a
        // rental switched in before that would be overtaken by it.
        let idle_en = tokio::time::timeout(
            Duration::from_secs(5),
            miner.read_method("mining.set_extranonce"),
        )
        .await
        .expect("miner gets set_extranonce for its idle pool");
        assert_eq!(idle_en.as_array().unwrap()[0], json!("deadbeef"));

        // Rent: switch the session onto the SV2 buyer pool (translation).
        let sess = loop {
            if let Some(s) = registry.get_all("bc1qSELLER.rig1").await.into_iter().next() {
                break s;
            }
            tokio::task::yield_now().await;
        };
        let sv2_target = UpstreamTarget {
            url: sv2_addr.to_string(),
            user: "acctBuyer".into(),
            password: String::new(),
            authority_pubkey: None,
        };
        let order = orders
            .create(
                "bc1qSELLER.rig1".into(),
                sv2_target.clone(),
                None,
                0,
                0.0,
                0.0,
            )
            .await
            .unwrap();
        sess.switch_to(order.id.clone(), sv2_target).await.unwrap();

        // The miner is re-pointed: new extranonce (the SV2 channel prefix) + a
        // translated job built from the SV2 future job + prev-hash.
        let set_en = tokio::time::timeout(
            Duration::from_secs(5),
            miner.read_method("mining.set_extranonce"),
        )
        .await
        .expect("miner gets set_extranonce after the rental switch");
        let en1 = set_en.as_array().unwrap()[0].as_str().unwrap().to_string();
        assert_eq!(
            en1, "cccccccc",
            "miner extranonce1 = the SV2 channel prefix"
        );

        let notify =
            tokio::time::timeout(Duration::from_secs(5), miner.read_method("mining.notify"))
                .await
                .expect("miner receives a translated mining.notify");
        let job_id = notify.as_array().unwrap()[0].as_str().unwrap().to_string();

        // Submit a share: the proxy translates it to SubmitSharesExtended.
        miner
            .send(&format!(
                r#"{{"id":5,"method":"mining.submit","params":["bc1qSELLER.rig1","{job_id}","00000000","65000000","00000000","00000000"]}}"#
            ))
            .await;

        // The SV2 pool received the translated share on its channel id.
        let (ch, _seq) = tokio::time::timeout(Duration::from_secs(5), sub_rx.recv())
            .await
            .expect("share reached the SV2 pool")
            .unwrap();
        assert_eq!(ch, 50, "share submitted on the SV2 channel id");

        // The pool's accept is translated back to an SV1 result:true.
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(5), miner.read_response(5))
                .await
                .expect("miner gets the share result"),
            json!(true),
            "translated share accepted end to end"
        );

        // Accounting credited the rental (diff-weighted delivered work).
        let st = sess.status().await;
        assert_eq!(st.routing, "rented");
        assert!(st.accepted_shares >= 1, "accepted share counted");
        assert!(st.delivered_work > 0.0, "delivered work credited");
    }
}
