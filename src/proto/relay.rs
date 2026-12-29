// SPDX-License-Identifier: AGPL-3.0-or-later

//! Per-connection SV1 relay.
//!
//! An SV1 miner wants its extranonce (`mining.subscribe`) before it names its
//! worker (`mining.authorize`), and only the worker tells which pool it goes to.
//! So the proxy answers the subscribe itself, with an extranonce of its own, and
//! connects to the worker's pool once it knows the worker. The pool's extranonce
//! reaches the miner as part of each job's coinbase, see
//! [`crate::share_gate::Sv1Gate`].
//!
//! A session keeps one upstream for its whole life: every pool change drops the
//! connection, and the miner logs in again. Submits are rewritten to the
//! upstream's account; accepted submits feed the per-miner hashrate window.

use std::sync::Arc;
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
use super::sv1::{self, RpcMessage};
use super::{ProxyContext, MINER_LOGIN_TIMEOUT};
use crate::control::{AnySession, Protocol, SessionStatus};
use crate::session::{
    await_answer, onward, take_acked, take_one, Acked, Delivery, Onward, Routing, Unanswered,
    UpstreamTarget, FIRST_REQUEST_ID, HANGS_UP, SHORT_LIVED,
};
use crate::share_gate::{
    Sv1Gate, Verdict, MINER_EXTRANONCE1, MINER_EXTRANONCE2_SIZE, POOL_EXTRANONCE2_MIN,
};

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

/// A session's upstream.
struct ActiveUpstream {
    target: UpstreamTarget,
    to_up: Tx,
    reader: JoinHandle<()>,
    writer: JoinHandle<()>,
}

impl ActiveUpstream {
    /// Close the connection to the pool.
    fn hang_up(&self) {
        self.reader.abort();
        self.writer.abort();
    }
}

/// A request of the miner's on its way to the pool.
struct Request {
    /// The id the miner gave it, for the answer.
    id: Option<Value>,
    /// For a share, what it is billed at when accepted.
    share: Option<f64>,
}

/// What the miner was told in answer to its handshake.
#[derive(Default)]
struct Told {
    /// It has its extranonce: until then, jobs are held back so that none
    /// precedes the subscribe reply.
    subscribed: bool,
    /// The version bits it may roll; `None` when it never sent a
    /// `mining.configure`.
    version_mask: Option<u32>,
}

impl Told {
    /// The answer to a line of the miner's handshake, which concerns the proxy
    /// alone, or `None` when `msg` is not one.
    fn answer(&mut self, msg: &RpcMessage, version_mask: u32) -> Option<RpcMessage> {
        let id = msg.id.clone();
        Some(match msg.method.as_deref()? {
            "mining.configure" => {
                self.version_mask = Some(version_mask);
                RpcMessage::configured(id, version_mask)
            }
            "mining.subscribe" => {
                self.subscribed = true;
                let subscriptions = [["mining.set_difficulty", "1"], ["mining.notify", "1"]];
                let extranonce1 = MINER_EXTRANONCE1.to_lower_hex_string();
                RpcMessage::response(
                    id,
                    json!([subscriptions, extranonce1, MINER_EXTRANONCE2_SIZE]),
                )
            }
            // It never changes; the miner is welcome to ask.
            "mining.extranonce.subscribe" => RpcMessage::response(id, json!(true)),
            _ => return None,
        })
    }
}

struct Inner {
    active: ActiveUpstream,
    /// The miner's requests the active upstream has not answered, under the id
    /// each was sent with.
    pending: Unanswered<Request>,
    /// The id for the miner's next request to an upstream.
    next_request_id: u32,
    delivery: Delivery,
    routing: Routing,
    /// The version bits the upstream lets the miner roll.
    version_mask: u32,
    told: Told,
    label: String,
    /// What the pool sent before the miner subscribed; flushed to the miner right
    /// after the subscribe reply.
    pending_prelude: Vec<String>,
    /// True from an upstream's install until its reader ends; see
    /// [`crate::session::live_rental`].
    upstream_alive: bool,
    /// When the active upstream was installed.
    installed: Instant,
    /// The miner's share gate (its own difficulty, the shares it judges, its
    /// extranonce): every line to the miner and every submit from it passes
    /// through it.
    gate: Sv1Gate,
}

impl Inner {
    /// The pool moved the connection to another extranonce. The miner keeps its
    /// own. Returns whether the pool leaves it enough.
    fn set_extranonce(&mut self, extranonce1: &str, extranonce2_size: u32) -> bool {
        let size = u16::try_from(extranonce2_size).unwrap_or(u16::MAX);
        let taken = Vec::<u8>::from_hex(extranonce1)
            .is_ok_and(|extranonce1| self.gate.set_extranonce(&extranonce1, size));
        if !taken {
            warn!(worker = %self.label, extranonce1, extranonce2_size, "unusable extranonce from the pool");
        }
        taken
    }

    /// The upstream lets the miner roll the bits of `mask` from here on. Returns
    /// the line that tells the miner, when it was told otherwise before.
    fn set_version_mask(&mut self, mask: u32) -> Option<String> {
        self.version_mask = mask;
        self.gate.set_version_mask(mask);
        if self.told.version_mask? == mask {
            return None;
        }
        self.told.version_mask = Some(mask);
        Some(RpcMessage::set_version_mask(mask).to_line())
    }

    /// Number the miner's request `msg` for the upstream, and wait for its
    /// answer.
    fn send_request(&mut self, msg: &mut RpcMessage, share: Option<f64>) {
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

    /// Deliver a line to the miner, or stash it as prelude until the miner has
    /// subscribed (a job or difficulty must not precede the subscribe reply).
    /// Every path that writes to the miner after the handshake goes through
    /// here with the session lock held, so the miner sees lines in the order
    /// the gate produced them.
    fn emit(&mut self, to_miner: &Tx, line: String) {
        if self.told.subscribed {
            let _ = to_miner.send(line);
        } else {
            self.pending_prelude.push(line);
        }
    }

    /// Deliver what was held back until the miner subscribed.
    fn flush_prelude(&mut self, to_miner: &Tx) {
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
        // The five standard params and the version bits; anything a miner appends
        // is not the share.
        params: match msg.params.clone() {
            Some(Value::Array(mut params)) => {
                params.truncate(6);
                Value::Array(params)
            }
            params => params.unwrap_or(Value::Null),
        },
    };
    client_to_server::Submit::try_from(req).ok()
}

/// A live seller-miner session. Held by the relay tasks and the registry.
pub struct Session {
    to_miner: Tx,
    inner: Mutex<Inner>,
    /// Tells the supervisor that the pool is gone.
    died_tx: mpsc::UnboundedSender<()>,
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
    /// Drop the miner connection so it reconnects and re-resolves its upstream
    /// from current state. The caller must persist the new state (store/order)
    /// BEFORE calling this. A fresh handshake hands the miner the new pool's
    /// extranonce and difficulty cleanly.
    pub fn force_reconnect(&self) {
        self.reconnect.notify_one();
    }

    /// The session's routing and the pool it relays to, read together.
    pub async fn upstream(&self) -> (Routing, UpstreamTarget) {
        let i = self.inner.lock().await;
        (i.routing.clone(), i.active.target.clone())
    }

    /// Process a line from the upstream and pass it on to the miner. Returns
    /// `false` when the line ends the upstream ([`RpcMessage::ends_upstream`]).
    async fn on_upstream_msg(&self, mut msg: RpcMessage) -> bool {
        let mut guard = self.inner.lock().await;
        let i = &mut *guard;
        if let Some(reason) = msg.ends_upstream() {
            warn!(worker = %i.label, upstream = %i.active.target.url, reason, "dropping the upstream");
            i.upstream_alive = false;
            if let Some(order_id) = i.routing.order_id() {
                self.orders.leave_pool(order_id, &i.active.target, reason);
            }
            return false;
        }
        if let Some(mask) = msg.version_mask() {
            let mask = mask & translate::VERSION_ROLLING_MASK;
            if let Some(line) = i.set_version_mask(mask) {
                i.emit(&self.to_miner, line);
            }
            return true;
        }
        if let Some((extranonce1, extranonce2_size)) = msg.extranonce() {
            return i.set_extranonce(&extranonce1, extranonce2_size);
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
                    Some(_) => {
                        if let Some(order_id) = i.routing.order_id() {
                            self.orders.note_rejected(order_id, msg.reject_reason());
                        }
                    }
                    None => {}
                }
            }
        }
        if let Some(line) = i.gate.line_to_miner(msg.to_line()) {
            i.emit(&self.to_miner, line);
        }
        true
    }

    /// Answer a line of the miner's handshake. Returns whether `msg` was one.
    async fn answer_handshake(&self, msg: &RpcMessage) -> bool {
        let mut guard = self.inner.lock().await;
        let i = &mut *guard;
        let Some(reply) = i.told.answer(msg, i.version_mask) else {
            return false;
        };
        let _ = self.to_miner.send(reply.to_line());
        if i.told.subscribed {
            // In the same hold of the lock, so neither a job precedes the reply
            // nor a live line overtakes the held ones.
            i.flush_prelude(&self.to_miner);
        }
        true
    }

    /// Process a line from the miner; sends the (possibly rewritten) line to the
    /// upstream. The miner's handshake and authorize concern the proxy alone and
    /// never get here.
    async fn on_miner_msg(self: &Arc<Self>, mut msg: RpcMessage) {
        let mut submit_order: Option<String> = None;
        {
            let mut guard = self.inner.lock().await;
            let i = &mut *guard;
            // What the share is billed at if the pool accepts it. Without a job
            // of its own to go by, that is the current difficulty.
            let mut billed = 1.0;
            let mut proven = true;
            let mut followed = true;
            if msg.method.as_deref() == Some("mining.submit") {
                let submit = parse_submit(&msg);
                let job_id = submit.as_ref().map_or("", |s| s.job_id.as_str());
                billed = i.gate.billed(job_id);
                followed = i.gate.follows(job_id);
                let verdict = match submit {
                    Some(submit) => i.gate.check(&submit),
                    None => i.gate.unplaced(),
                };
                proven = verdict.proven();
                if let Some(d) = verdict.measured() {
                    let rental = crate::session::live_rental(&i.routing, i.upstream_alive);
                    i.delivery.measured(d, rental, &self.orders);
                    if let Some(order_id) = rental {
                        let found = i.gate.found();
                        self.orders.note_proven(order_id, d, found, billed);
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
            let onward = onward(&i.routing, billed, followed, proven);
            match msg.method.as_deref() {
                // Without the pool the share goes nowhere, and must not count
                // as one the pool left unanswered.
                Some("mining.submit") if !i.upstream_alive => return,
                Some("mining.submit") if onward == Onward::Refuse => {
                    if let Some(order_id) = i.routing.order_id() {
                        self.orders.note_refused(order_id);
                    }
                    let reply = RpcMessage::refusal(msg.id, 21, "stale or invalid share");
                    let _ = self.to_miner.send(reply.to_line());
                    return;
                }
                Some("mining.submit") => {
                    if let Onward::Leave(why) = onward {
                        warn!(worker = %i.label, upstream = %i.active.target.url, billed, why, "leaving the rental pool");
                        i.upstream_alive = false;
                        i.active.hang_up();
                        if let Some(order_id) = i.routing.order_id() {
                            self.orders.leave_pool(order_id, &i.active.target, why);
                        }
                        let _ = self.died_tx.send(());
                        return;
                    }
                    i.send_request(&mut msg, Some(billed));
                    i.delivery.submitted(&i.label);
                    submit_order = i.routing.order_id().map(str::to_string);
                    let up_worker = upstream_worker(&i.active.target.user, &i.label);
                    if let Some(arr) = msg.params.as_mut().and_then(|p| p.as_array_mut()) {
                        if let Some(first) = arr.first_mut() {
                            *first = json!(up_worker);
                        }
                        if let Some(Value::String(job_id)) = arr.get_mut(1) {
                            if let Some(pools) = i.gate.job_id_for_pool(job_id) {
                                *job_id = pools.to_string();
                            }
                        }
                        if let Some(Value::String(extranonce2)) = arr.get_mut(2) {
                            *extranonce2 = i.gate.extranonce2_for_pool(extranonce2);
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
                    let line = suggested.and_then(|d| i.gate.suggest_difficulty(d));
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
        if let Some(order_id) = submit_order {
            self.orders.add_submitted(&order_id, 1);
        }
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

/// The Extended channel the proxy opens on an SV2 pool for an SV1 miner. The
/// pre-rental pool probe opens the same one.
pub(crate) fn translate_open_spec() -> crate::proto::sv2::relay::OpenSpec {
    crate::proto::sv2::relay::OpenSpec::Extended {
        request_id: 1,
        nominal_hash_rate: SV2_UP_NOMINAL_HASHRATE,
        // Most permissive max_target — let the pool's vardiff pick the working one.
        max_target: vec![0xff; 32],
        min_extranonce_size: POOL_EXTRANONCE2_MIN,
        version_bits: 0,
    }
}

/// A freshly connected upstream, not yet spawned into reader/writer tasks.
struct RawUpstream {
    conn: RawConn,
    /// The miner's gate for it.
    gate: Sv1Gate,
    /// What the pool sent during the handshake, in order.
    prelude: Vec<String>,
    /// The version bits it lets its miners roll.
    version_mask: u32,
}

enum RawConn {
    /// Same protocol as the miner: SV1 lines are forwarded, requests under
    /// an id of the proxy's.
    Sv1(Lines<OwnedReadHalf>, OwnedWriteHalf),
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
    extranonce2_size: u16,
}

/// Connect to `target` and log in as `account`, auto-detecting SV1 (passthrough)
/// vs SV2 (translate). Shares are submitted under the same name, so strict pools
/// (e.g. ckpool) don't reject them as "Worker mismatch".
async fn connect_raw(target: &UpstreamTarget, account: &str) -> anyhow::Result<RawUpstream> {
    // An unreachable pool speaks neither protocol: fail, so the caller's
    // fallback gets its turn.
    let tcp = crate::proto::connect_tcp(&target.url).await?;
    // Native first: try SV1 (reusing its socket on success); if the pool doesn't
    // answer as SV1, it's an SV2 buyer pool → open an Extended channel + translate.
    match sv1::handshake_over(tcp, target, account).await {
        Ok(conn) => {
            let extranonce1 = Vec::<u8>::from_hex(&conn.extranonce1).context("bad extranonce1")?;
            let size = u16::try_from(conn.extranonce2_size).context("bad extranonce2 size")?;
            // The last difficulty the pool set so far, or none yet when it sets
            // it after the handshake.
            let mut lines = conn.prelude.iter().rev();
            let difficulty = lines.find_map(|l| translate::set_difficulty_from_line(l));
            Ok(RawUpstream {
                gate: gate_for(&extranonce1, size, difficulty)?,
                conn: RawConn::Sv1(conn.read, conn.write),
                prelude: conn.prelude,
                // More than that no SV1 miner expects.
                version_mask: conn.version_rolling.mask() & translate::VERSION_ROLLING_MASK,
            })
        }
        Err(e) if e.is::<sv1::NotSv1>() => {
            debug!(url = %target.url, error = %format_args!("{e:#}"), "upstream not SV1; trying SV2 translation");
            connect_sv2_translate(target, account).await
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
    let info = open_on(
        &mut read,
        &mut write,
        &spec,
        spec.request_id(),
        user_identity,
    )
    .await?;
    let difficulty = translate::difficulty_from_target(&info.target);
    Ok(RawUpstream {
        gate: gate_for(
            &info.extranonce_prefix,
            info.extranonce_size,
            Some(difficulty),
        )?,
        conn: RawConn::Sv2(Box::new(Sv2RawUpstream {
            read,
            write,
            channel_id: info.up_channel_id,
            extranonce2_size: info.extranonce_size,
        })),
        prelude: vec![translate::set_difficulty_to_line(difficulty)],
        // Until a job says otherwise.
        version_mask: translate::VERSION_ROLLING_MASK,
    })
}

/// The gate of a miner on a pool that gave the connection `extranonce1` and
/// `extranonce2_size` bytes to roll.
fn gate_for(
    extranonce1: &[u8],
    extranonce2_size: u16,
    difficulty: Option<f64>,
) -> anyhow::Result<Sv1Gate> {
    let target = difficulty.map(translate::target_from_difficulty);
    Sv1Gate::new(extranonce1, extranonce2_size, target).with_context(|| {
        format!("the pool leaves {extranonce2_size} bytes of extranonce2, a miner needs {POOL_EXTRANONCE2_MIN}")
    })
}

/// Whether `target` takes the connection of an SV1 miner that logs in as
/// `account`.
pub(crate) async fn try_pool(target: &UpstreamTarget, account: &str) -> anyhow::Result<()> {
    connect_raw(target, account).await.map(drop)
}

impl Session {
    /// The session of a miner that logged in as `login` says, on the upstream
    /// `raw` to `target`. `died_tx` is told when that is gone.
    async fn start(
        raw: RawUpstream,
        target: UpstreamTarget,
        routing: Routing,
        login: Login,
        to_miner: Tx,
        died_tx: mpsc::UnboundedSender<()>,
        orders: Arc<crate::orders::OrderStore>,
    ) -> Arc<Self> {
        let (to_up, rx) = mpsc::unbounded_channel::<String>();
        let session = Arc::new(Session {
            to_miner,
            died_tx,
            orders,
            reconnect: tokio::sync::Notify::new(),
            inner: Mutex::new(Inner {
                active: ActiveUpstream {
                    target,
                    to_up,
                    reader: tokio::spawn(async {}), // placeholders, spawned below
                    writer: tokio::spawn(async {}),
                },
                pending: Unanswered::new(),
                next_request_id: FIRST_REQUEST_ID,
                delivery: Delivery::new(),
                routing,
                version_mask: raw.version_mask,
                told: login.told,
                label: login.worker,
                pending_prelude: Vec::new(),
                upstream_alive: true,
                installed: Instant::now(),
                gate: raw.gate,
            }),
        });
        {
            // The reader waits on this lock, so none of its lines can overtake
            // those of the handshake.
            let mut guard = session.inner.lock().await;
            let i = &mut *guard;
            (i.active.reader, i.active.writer) = match raw.conn {
                RawConn::Sv1(read, write) => (
                    spawn_upstream_reader(session.clone(), read),
                    spawn_writer(write, rx),
                ),
                RawConn::Sv2(up) => {
                    let state = Arc::new(Mutex::new(Sv2UpState {
                        channel_id: up.channel_id,
                        ..Default::default()
                    }));
                    let (read, size) = (up.read, up.extranonce2_size);
                    (
                        spawn_sv2_translate_reader(session.clone(), read, state.clone(), size),
                        spawn_sv2_translate_writer(session.clone(), up.write, state, rx),
                    )
                }
            };
            // The mask goes before the jobs it is for.
            let mask = i.set_version_mask(raw.version_mask);
            let lines = raw.prelude.into_iter();
            let lines: Vec<String> = lines.filter_map(|l| i.gate.line_to_miner(l)).collect();
            for line in mask.into_iter().chain(lines) {
                i.emit(&session.to_miner, line);
            }
        }
        session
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
                session.translate_rejected(seq, None).await;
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
                    session.translate_rejected(seq, None).await;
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
    mut read: crate::proto::sv2::relay::Read,
    state: Arc<Mutex<Sv2UpState>>,
    extranonce2_size: u16,
) -> JoinHandle<()> {
    use crate::proto::sv2::relay::codec::{
        parse_new_extended_job, parse_set_extranonce_prefix, parse_set_new_prev_hash,
        parse_set_target, parse_submit_error, parse_submit_success,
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
                        emit_translate_notify(&session, p, j.clone(), false).await;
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
                        Some(j) => emit_translate_notify(&session, p, j, true).await,
                        None => warn!(job_id = p.job_id, "sv2 pool activates a job it never sent"),
                    }
                }
            } else if mt == mining::MESSAGE_TYPE_SET_EXTRANONCE_PREFIX {
                let active = prev.as_ref().map(|p| p.job_id);
                let waits = |j: &mining::NewExtendedMiningJobOwned| {
                    j.ntime_start.clone().into_inner().is_none() && Some(j.job_id) != active
                };
                if jobs.iter().any(waits) {
                    // It is for the extranonce before, and the miner gets its
                    // jobs with the one in force when they start.
                    warn!("sv2 pool changes the extranonce ahead of a job it announced");
                    break;
                }
                let Some(prefix) = parse_set_extranonce_prefix(&mut f) else {
                    break;
                };
                let prefix = prefix.to_lower_hex_string();
                let mut i = session.inner.lock().await;
                if !i.set_extranonce(&prefix, extranonce2_size.into()) {
                    break;
                }
            } else if mt == mining::MESSAGE_TYPE_CLOSE_CHANNEL {
                warn!("sv2 pool closed the channel of an sv1 miner");
                break;
            } else if mt == mining::MESSAGE_TYPE_SET_TARGET {
                if let Some(t) = parse_set_target(&mut f) {
                    let diff = translate::difficulty_from_target(&t);
                    session
                        .send_or_stash(translate::set_difficulty_to_line(diff))
                        .await;
                }
            } else if mt == mining::MESSAGE_TYPE_SUBMIT_SHARES_SUCCESS {
                if let Some((last_seq, count)) = parse_submit_success(&mut f) {
                    session.translate_accepted(last_seq, count).await;
                }
            } else if mt == mining::MESSAGE_TYPE_SUBMIT_SHARES_ERROR {
                if let Some((seq, code)) = parse_submit_error(&mut f) {
                    session.translate_rejected(seq, Some(code)).await;
                }
            }
        }
        session.mark_upstream_dead().await;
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
    prev: mining::SetNewPrevHashOwned,
    job: mining::NewExtendedMiningJobOwned,
    clean: bool,
) {
    session.set_version_mask(rollable(&job)).await;
    match translate::sv2_job_to_sv1_notify(prev, job, clean) {
        Ok(notify) => {
            session
                .send_or_stash(translate::notify_to_line(notify))
                .await
        }
        Err(e) => warn!(error = %format_args!("{e:#}"), "sv2→sv1 notify translation failed"),
    }
}

impl Session {
    /// See [`Inner::set_version_mask`].
    async fn set_version_mask(&self, mask: u32) {
        let mut i = self.inner.lock().await;
        if let Some(line) = i.set_version_mask(mask) {
            i.emit(&self.to_miner, line);
        }
    }

    /// Pass a line through the gate to the miner, see [`Inner::emit`].
    async fn send_or_stash(&self, line: String) {
        let mut i = self.inner.lock().await;
        if let Some(line) = i.gate.line_to_miner(line) {
            i.emit(&self.to_miner, line);
        }
    }

    /// An SV2 pool acknowledged the shares up to `last_seq`, `count` of them as
    /// accepted: bill them and tell the miner.
    async fn translate_accepted(&self, last_seq: u32, count: u32) {
        let mut i = self.inner.lock().await;
        let acked = take_acked(&mut i.pending, last_seq, count);
        let sent = acked.iter().filter_map(|request| request.share).collect();
        i.book(Acked::new(sent, count), &self.orders);
        for share in acked.into_iter().filter(|r| r.share.is_some()) {
            self.send_submit_result(share.id, true);
        }
    }

    /// The share `seq` was not accepted: by the SV2 pool, with its `reason`, or
    /// without one because it could not be translated and reached no pool.
    async fn translate_rejected(&self, seq: u32, reason: Option<String>) {
        let mut i = self.inner.lock().await;
        let Some(share) = take_one(&mut i.pending, seq) else {
            return;
        };
        if let (Some(reason), Some(order_id)) = (reason, i.routing.order_id()) {
            self.orders.note_rejected(order_id, reason);
        }
        self.send_submit_result(share.id, false);
    }

    /// The upstream ended: its shares stop counting as a rental's sign of life,
    /// and the supervisor takes over.
    async fn mark_upstream_dead(&self) {
        {
            let mut i = self.inner.lock().await;
            // Not alive: left already, and counted.
            let was_alive = std::mem::replace(&mut i.upstream_alive, false);
            if was_alive && i.installed.elapsed() < SHORT_LIVED {
                if let Some(order_id) = i.routing.order_id() {
                    self.orders.leave_pool(order_id, &i.active.target, HANGS_UP);
                }
            }
        }
        let _ = self.died_tx.send(());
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
        if !i.told.subscribed {
            continue;
        }
        if let Some(line) = i.gate.tick() {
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

fn spawn_upstream_reader(session: Arc<Session>, mut lines: Lines<OwnedReadHalf>) -> JoinHandle<()> {
    tokio::spawn(async move {
        while let Ok(Some(line)) = lines.next_line().await {
            if line.trim().is_empty() {
                continue;
            }
            let Ok(msg) = RpcMessage::parse(&line) else {
                continue;
            };
            if !session.on_upstream_msg(msg).await {
                break;
            }
        }
        session.mark_upstream_dead().await;
    })
}

/// A miner that has named its worker.
struct Login {
    worker: String,
    /// The id of its authorize.
    id: Option<Value>,
    told: Told,
    /// Requests it sent before, for its pool.
    held: Vec<RpcMessage>,
}

/// How many requests of a miner without a pool are kept for it.
const HELD_REQUESTS: usize = 16;

/// The worker a `mining.authorize` names.
fn authorizes(msg: &RpcMessage) -> Option<&str> {
    if msg.method.as_deref() != Some("mining.authorize") {
        return None;
    }
    msg.params.as_ref()?.get(0)?.as_str()
}

/// The next line from the miner that is a message, `None` when it is gone.
async fn next_message(lines: &mut Lines<OwnedReadHalf>) -> anyhow::Result<Option<RpcMessage>> {
    while let Some(line) = lines.next_line().await? {
        if line.trim().is_empty() {
            continue;
        }
        match RpcMessage::parse(&line) {
            Ok(msg) => return Ok(Some(msg)),
            Err(_) => {
                let line: String = line.chars().take(100).collect();
                debug!(line, "unparseable from miner");
            }
        }
    }
    Ok(None)
}

/// Answer the miner's handshake until it names its worker. `None` when it leaves
/// before.
async fn log_in(lines: &mut Lines<OwnedReadHalf>, to_miner: &Tx) -> anyhow::Result<Option<Login>> {
    let mut told = Told::default();
    let mut held = Vec::new();
    while let Some(msg) = next_message(lines).await? {
        // What the pool allows shows later; it is told then.
        if let Some(reply) = told.answer(&msg, translate::VERSION_ROLLING_MASK) {
            let _ = to_miner.send(reply.to_line());
        } else if let Some(worker) = authorizes(&msg) {
            return Ok(Some(Login {
                worker: worker.to_string(),
                id: msg.id,
                told,
                held,
            }));
        } else if msg.method.as_deref() == Some("mining.submit") {
            let reply = RpcMessage::refusal(msg.id, 24, "unauthorized worker");
            let _ = to_miner.send(reply.to_line());
        } else if held.len() < HELD_REQUESTS {
            held.push(msg);
        }
    }
    Ok(None)
}

/// Drive one seller miner end to end: answer its handshake, connect to its
/// worker's pool, then relay until either side closes.
pub async fn handle_seller_miner(
    miner: TcpStream,
    peer: String,
    ctx: ProxyContext,
) -> anyhow::Result<()> {
    let (miner_r, miner_w) = miner.into_split();
    let mut lines = Lines::new(miner_r, MINER_LINE);
    let (to_miner, to_miner_rx) = mpsc::unbounded_channel::<String>();
    let (drain_miner, drain_rx) = tokio::sync::oneshot::channel::<()>();
    let mut miner_writer = spawn_draining_writer(miner_w, to_miner_rx, async {
        let _ = drain_rx.await;
    });
    if let Err(e) = serve_miner(&ctx, &peer, &mut lines, to_miner).await {
        warn!(%peer, error = %format_args!("{e:#}"), "dropping the miner");
    }
    // The last lines to the miner (a refusal) still go out, unless the miner
    // stops reading.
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

async fn serve_miner(
    ctx: &ProxyContext,
    peer: &str,
    lines: &mut Lines<OwnedReadHalf>,
    to_miner: Tx,
) -> anyhow::Result<()> {
    let login = tokio::time::timeout(MINER_LOGIN_TIMEOUT, log_in(lines, &to_miner));
    let Some(mut login) = login.await.context("no login in time")?? else {
        return Ok(());
    };
    let worker = login.worker.clone();
    let Some(place) = ctx.place(&worker).await? else {
        let refusal = "unregistered worker — register the rig first";
        let reply = RpcMessage::refusal(login.id.take(), 24, refusal);
        let _ = to_miner.send(reply.to_line());
        warn!(%peer, %worker, "rejected unregistered worker (register-only)");
        return Ok(());
    };
    let reply = RpcMessage::response(login.id.take(), json!(true));
    let _ = to_miner.send(reply.to_line());

    let connect = |target: UpstreamTarget| {
        let account = upstream_worker(&target.user, &worker);
        async move { connect_raw(&target, &account).await }
    };
    let (target, raw) = ctx.connect(&place, connect).await?;
    let upstream = target.url.clone();
    let held = std::mem::take(&mut login.held);
    let (died_tx, died_rx) = mpsc::unbounded_channel::<()>();
    let orders = ctx.orders.clone();
    let session = Session::start(
        raw,
        target,
        place.routing(),
        login,
        to_miner,
        died_tx,
        orders,
    )
    .await;
    ctx.registry
        .insert(worker.clone(), AnySession::Sv1(session.clone()))
        .await;
    let supervisor = tokio::spawn(crate::control::supervise_upstream(
        AnySession::Sv1(session.clone()),
        died_rx,
    ));
    let vardiff = tokio::spawn(run_vardiff(session.clone()));
    let order = place.routing();
    info!(%peer, %worker, %upstream, order = ?order.order_id(), "sv1 relay established");

    // A rent, cancel, change of an order's pools or idle-pool edit stored while
    // the pool was being connected signalled the sessions registered then, not
    // this one; one stored from here on reaches it through its signal.
    let served = if matches!(ctx.place(&worker).await, Ok(Some(now)) if now == place) {
        for msg in held {
            session.on_miner_msg(msg).await;
        }
        relay(&session, peer, &worker, lines).await
    } else {
        info!(%peer, %worker, "order or idle pool changed while connecting; reconnecting the miner");
        Ok(())
    };

    ctx.registry
        .remove_if(&worker, &AnySession::Sv1(session.clone()))
        .await;
    supervisor.abort();
    vardiff.abort();
    let i = session.inner.lock().await;
    i.active.reader.abort();
    i.active.writer.abort();
    served
}

/// Pass the miner's lines on until it leaves or has to.
async fn relay(
    session: &Arc<Session>,
    peer: &str,
    worker: &str,
    lines: &mut Lines<OwnedReadHalf>,
) -> anyhow::Result<()> {
    loop {
        let msg = tokio::select! {
            biased;
            // A bare close reliably makes a miner log in again.
            _ = session.reconnect.notified() => {
                info!(%peer, %worker, "making the miner reconnect");
                return Ok(());
            }
            msg = next_message(lines) => match msg? {
                Some(msg) => msg,
                None => return Ok(()),
            },
        };
        if session.answer_handshake(&msg).await {
            continue;
        }
        let Some(other) = authorizes(&msg) else {
            session.on_miner_msg(msg).await;
            continue;
        };
        // One worker per connection: its shares all go out under one login.
        let reply = if other == worker {
            RpcMessage::response(msg.id, json!(true))
        } else {
            warn!(%peer, %worker, %other, "refused a second worker on one connection");
            let refusal = "this connection already mines as another worker";
            RpcMessage::refusal(msg.id, 24, refusal)
        };
        let _ = session.to_miner.send(reply.to_line());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::probe::tests::Sv1Pool;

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

    /// A session of `worker` on `target`, routed as `routing` says, with what
    /// tells of its upstream's end.
    async fn session_on(
        target: &UpstreamTarget,
        routing: Routing,
        orders: Arc<crate::orders::OrderStore>,
    ) -> (Arc<Session>, mpsc::UnboundedReceiver<()>) {
        let raw = connect_raw(target, &target.user).await.unwrap();
        let login = Login {
            worker: "bc1qSELLER.rig1".into(),
            id: None,
            told: Told::default(),
            held: Vec::new(),
        };
        let (to_miner, _) = mpsc::unbounded_channel::<String>();
        let (died_tx, died) = mpsc::unbounded_channel();
        let target = target.clone();
        let start = Session::start(raw, target, routing, login, to_miner, died_tx, orders);
        (start.await, died)
    }

    #[tokio::test]
    async fn a_share_the_rental_pool_rejects_leaves_its_reason_on_the_order() {
        let target = crate::probe::tests::sv1_pool(Sv1Pool::Silent).await;
        let orders = crate::orders::OrderStore::new(crate::db::test_pool().await);
        let order = orders
            .create("acctA.rig".into(), target.clone(), None, 0, 0.0, 0.0)
            .await
            .unwrap();
        let routing = Routing::Rented { order_id: order.id };
        let (session, _died) = session_on(&target, routing, orders).await;

        // Enough rejects for the rule to end the rental; its detail carries the
        // pool's words.
        for _ in 0..crate::orders::FIRST_ANSWERS {
            let mut submit = RpcMessage::request(json!(7), "mining.submit", json!([]));
            let mut i = session.inner.lock().await;
            i.send_request(&mut submit, Some(1.0));
            drop(i);
            let refusal = RpcMessage::refusal(submit.id, 23, "Low difficulty share");
            session.on_upstream_msg(refusal).await;
        }
        session.orders.flush().await;
        let ended = session.orders.take_finished(crate::orders::now_ms()).await;
        assert_eq!(ended.len(), 1);
        let detail = ended[0].end_detail.as_deref().unwrap();
        assert!(detail.contains("Low difficulty share (23)"), "{detail}");
    }

    #[tokio::test]
    async fn a_miner_stays_until_its_pool_is_back() {
        use crate::probe::tests::{sv1_pool, switchable};
        use std::sync::atomic::Ordering;
        let (target, up) = switchable(&sv1_pool(Sv1Pool::Silent).await).await;
        up.store(true, Ordering::SeqCst);
        let orders = crate::orders::OrderStore::new(crate::db::test_pool().await);
        let (session, died) = session_on(&target, Routing::Idle, orders).await;
        let session_too = AnySession::Sv1(session.clone());
        tokio::spawn(crate::control::supervise_upstream(session_too, died));
        up.store(false, Ordering::SeqCst);
        session.mark_upstream_dead().await;
        let early = tokio::time::timeout(Duration::from_secs(1), session.reconnect.notified());
        assert!(early.await.is_err(), "the pool is still down");
        up.store(true, Ordering::SeqCst);
        tokio::time::timeout(Duration::from_secs(5), session.reconnect.notified())
            .await
            .expect("reconnected after the pool came back");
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
        prefix.push(0x10); // scriptSig length (4 prefix + 12 extranonce)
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
                    extranonce_size: 8,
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
        /// The id of the last job it was sent.
        job: String,
    }

    /// Stands for the last job's id in what a [`MockSv1Miner`] sends.
    const JOB: &str = "the job";

    impl MockSv1Miner {
        async fn connect(addr: std::net::SocketAddr) -> Self {
            Self::from_stream(TcpStream::connect(addr).await.unwrap())
        }
        fn from_stream(tcp: TcpStream) -> Self {
            let _ = tcp.set_nodelay(true);
            let (r, w) = tcp.into_split();
            Self {
                lines: TokioBufReader::new(r).lines(),
                write: w,
                job: String::new(),
            }
        }
        async fn send(&mut self, line: &str) {
            if line.contains(JOB) && self.job.is_empty() {
                self.read_method("mining.notify").await;
            }
            let line = line.replace(JOB, &self.job) + "\n";
            self.write.write_all(line.as_bytes()).await.unwrap();
        }
        /// The next message, or `None` once the connection is closed.
        async fn next(&mut self) -> Option<RpcMessage> {
            loop {
                let line = self.lines.next_line().await.unwrap()?;
                if line.trim().is_empty() {
                    continue;
                }
                let msg = RpcMessage::parse(&line).unwrap();
                if msg.method.as_deref() == Some("mining.notify") {
                    let job = msg.params.as_ref().unwrap()[0].as_str().unwrap();
                    self.job = job.to_string();
                }
                return Some(msg);
            }
        }
        /// Read until a request/notification with `method`; return its params.
        async fn read_method(&mut self, method: &str) -> Value {
            loop {
                let msg = self.next().await.expect("miner stream open");
                if msg.method.as_deref() == Some(method) {
                    return msg.params.unwrap_or(Value::Null);
                }
            }
        }
        /// Read until a response with `id`; return its `result`.
        async fn read_response(&mut self, id: i64) -> Value {
            loop {
                let msg = self.next().await.expect("miner stream open");
                if msg.method.is_none() && msg.id == Some(json!(id)) {
                    return msg.result.unwrap_or(Value::Null);
                }
            }
        }
    }

    /// A proxy context, plus the control API over the same state.
    async fn sv1_proxy_state() -> (ProxyContext, axum::Router) {
        let db = crate::db::test_pool().await;
        let ctx = ProxyContext {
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

    async fn login_sv1(miner: &mut MockSv1Miner, worker: &str) {
        miner
            .send(r#"{"id":2,"method":"mining.subscribe","params":["miner/1"]}"#)
            .await;
        let _ = miner.read_response(2).await;
        miner
            .send(
                &json!({"id": 4, "method": "mining.authorize", "params": [worker, "x"]})
                    .to_string(),
            )
            .await;
        assert_eq!(miner.read_response(4).await, json!(true));
    }

    /// Wait until `worker` is connected and `routing`; returns the pool.
    async fn await_on(registry: &crate::registry::Registry, worker: &str, routing: &str) -> String {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                match registry.aggregated_status(worker).await {
                    Some(st) if st.routing == routing => return st.upstream_url,
                    _ => tokio::time::sleep(Duration::from_millis(10)).await,
                }
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{worker} should be {routing} within 5s"))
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

    #[tokio::test]
    async fn an_sv1_miner_is_logged_in_to_its_pool_as_its_worker() {
        // A strict pool takes the login only as the worker the submits carry.
        let worker = "bc1qSELLER.rig1";
        let pool = crate::probe::tests::sv1_pool(Sv1Pool::JobFor {
            worker: "bc1qBUYER.rig1-bp-proxy".into(),
            height: 2,
            prev: [0; 32],
        })
        .await;
        let proxy = sv1_proxy_with_rigs(&[worker], &pool).await;
        // Whether it waits for each answer or not, and in either order.
        for (order, pipelined) in [([2, 4], false), ([2, 4], true), ([4, 2], true)] {
            let mut miner = MockSv1Miner::connect(proxy).await;
            for id in order {
                let (method, params) = match id {
                    2 => ("mining.subscribe", json!(["miner/1"])),
                    _ => ("mining.authorize", json!([worker, "x"])),
                };
                let request = json!({"id": id, "method": method, "params": params});
                miner.send(&request.to_string()).await;
                if !pipelined {
                    let _ = miner.read_response(id).await;
                }
            }
            tokio::time::timeout(Duration::from_secs(5), miner.read_method("mining.notify"))
                .await
                .unwrap_or_else(|_| panic!("no job: {order:?}, {pipelined}"));
        }
    }

    #[tokio::test]
    async fn an_sv1_miner_whose_pool_is_of_no_use_is_dropped() {
        let worker = "bc1qSELLER.rig1";
        let small = crate::probe::tests::sv1_pool(Sv1Pool::Leaves(4)).await;
        for pool in [down_pool().await, small] {
            let proxy = sv1_proxy_with_rigs(&[worker], &pool).await;
            let mut miner = MockSv1Miner::connect(proxy).await;
            login_sv1(&mut miner, worker).await;
            await_sv1_closed(&mut miner).await;
        }
    }

    /// Log a miner in on a rental whose pool sends `line`, and return every
    /// line the miner gets until the proxy drops it.
    async fn lines_until_dropped(line: &'static str) -> Vec<String> {
        use crate::probe::tests::sv1_pool;
        let worker = "bc1qSELLER.rig1";
        let (ctx, _) = sv1_proxy_state().await;
        let primary = sv1_pool(Sv1Pool::Says(line)).await;
        ctx.orders
            .create(worker.into(), primary, None, 0, 1.0, 0.0)
            .await
            .unwrap();
        let proxy_addr = spawn_sv1_proxy(ctx).await;
        let mut miner = MockSv1Miner::connect(proxy_addr).await;
        login_sv1(&mut miner, worker).await;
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
        let (ctx, _) = sv1_proxy_state().await;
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
        let mut miner = MockSv1Miner::connect(proxy_addr).await;
        login_sv1(&mut miner, worker).await;
        await_sv1_closed(&mut miner).await;
        let mut miner = MockSv1Miner::connect(proxy_addr).await;
        login_sv1(&mut miner, worker).await;
        await_rented_on(&registry, worker, &fallback.url).await;
    }

    /// The same for a miner without extranonce support, which meets the primary
    /// in its handshake, and for a primary that hangs up without a word.
    #[tokio::test]
    async fn a_primary_that_hangs_up_after_the_login_leaves_the_rental_to_its_fallback() {
        use crate::probe::tests::sv1_pool;
        let worker = "bc1qSELLER.rig1";
        let (ctx, _) = sv1_proxy_state().await;
        let primary = sv1_pool(Sv1Pool::HangsUp).await;
        let fallback = sv1_pool(Sv1Pool::Silent).await;
        ctx.orders
            .create(worker.into(), primary, Some(fallback.clone()), 0, 1.0, 0.0)
            .await
            .unwrap();
        let registry = ctx.registry.clone();
        let proxy_addr = spawn_sv1_proxy(ctx).await;
        for _ in 0..6 {
            let mut miner = MockSv1Miner::connect(proxy_addr).await;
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
        let (ctx, _) = sv1_proxy_state().await;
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
        let mut miner = MockSv1Miner::connect(proxy_addr).await;
        login_sv1(&mut miner, worker).await;
        tokio::time::sleep(Duration::from_millis(600)).await;
        let params = json!([worker, "1", "00000000", "65000000", "600d600d"]);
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
            let res = connect_raw(&target, "w").await;
            assert!(res.is_err());
            assert_eq!(connects.load(std::sync::atomic::Ordering::SeqCst), 1);
        }
    }

    /// Shares found on the job a pool sent at difficulty 1000, submitted after
    /// it went to 4000 under `ids`, two of them in flight at a time: what the
    /// order is billed.
    async fn billed_on_a_raising_pool(ids: [i64; 2]) -> (u64, f64) {
        let share = |id: i64| {
            let params = json!(["bc1qSELLER.rig1", JOB, "00000000", "65000000", "600d600d"]);
            json!({"id": id, "method": "mining.submit", "params": params})
        };
        billed_for(ids.map(share)).await
    }

    /// What an order on a [`Sv1Pool::Raises`] is billed for the miner's
    /// `requests`. Each must be answered under the id the miner gave it.
    async fn billed_for(requests: [Value; 2]) -> (u64, f64) {
        use crate::probe::tests::sv1_pool;
        let worker = "bc1qSELLER.rig1";
        let (ctx, _) = sv1_proxy_state().await;
        let orders = ctx.orders.clone();
        let pool = sv1_pool(Sv1Pool::Raises).await;
        let order = orders
            .create(worker.into(), pool, None, 0, 1.0, 0.0)
            .await
            .unwrap();
        let proxy_addr = spawn_sv1_proxy(ctx).await;
        let mut miner = MockSv1Miner::connect(proxy_addr).await;
        login_sv1(&mut miner, worker).await;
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

    /// Pools that read a job id as a number take it in other spellings too. The
    /// proxy cannot tell what such a share is worth, so it is not sent.
    #[tokio::test]
    async fn a_misspelled_job_id_does_not_raise_the_bill() {
        let share = |id: i64, job: Value, extra: &[Value]| {
            let mut params = vec![json!("bc1qSELLER.rig1"), job];
            params.extend(["00000000", "65000000", "600d600d"].map(Value::from));
            params.extend_from_slice(extra);
            json!({"id": id, "method": "mining.submit", "params": params})
        };
        let surplus = [json!("1fffe000"), json!("surplus")];
        let requests = [
            share(4, json!(format!("0{JOB}")), &[]),
            share(5, json!(JOB), &surplus),
        ];
        assert_eq!(billed_for(requests).await, (1, 1000.0));
    }

    #[tokio::test]
    async fn another_requests_answer_does_not_bill_a_share_with_its_id() {
        let params = json!(["bc1qSELLER.rig1", JOB, "00000000", "65000000", "deadbeef"]);
        let bad_share = json!({"id": 5, "method": "mining.submit", "params": params});
        let suggest = json!({"id": 5, "method": "mining.suggest_difficulty", "params": [9000]});
        assert_eq!(billed_for([suggest, bad_share]).await, (0, 0.0));
    }

    #[tokio::test]
    async fn a_rentals_pool_gets_no_share_the_proxy_cannot_prove() {
        // The pool would accept it, and be billed for work nobody saw.
        let share = |id, job, nonce| {
            let params = json!(["bc1qSELLER.rig1", job, "00000000", "65000000", nonce]);
            json!({"id": id, "method": "mining.submit", "params": params})
        };
        let requests = [share(4, "1", "00000000"), share(5, "9", "600d600d")];
        assert_eq!(billed_for(requests).await, (0, 0.0));
    }

    #[tokio::test]
    async fn sv1_shares_under_one_request_id_are_each_billed() {
        assert_eq!(billed_on_a_raising_pool([4, 4]).await, (2, 2000.0));
    }

    /// Every change of who the rig mines for drops its miner, which comes back
    /// where it belongs.
    #[tokio::test]
    async fn a_miner_moves_with_each_start_and_end_of_a_rental() {
        use crate::probe::tests::sv1_pool;
        use axum::body::Body;
        use tower::ServiceExt;
        let worker = "bc1qSELLER.rig1";
        let job = Sv1Pool::Job {
            height: 2,
            prev: [0; 32],
        };
        let (own, other, buyers) = (
            sv1_pool(job.clone()).await,
            sv1_pool(job.clone()).await,
            sv1_pool(job).await,
        );
        let (ctx, app) = sv1_proxy_state().await;
        let rig = crate::store::Rig {
            default_pool: own.clone(),
            rentable: true,
            ..Default::default()
        };
        ctx.sellers.set(worker.into(), rig).await.unwrap();
        let (orders, registry) = (ctx.orders.clone(), ctx.registry.clone());
        tokio::spawn(crate::orders::spawn_expiry(
            orders.clone(),
            registry.clone(),
        ));
        let call = |method: &str, path: String, body: Value| {
            let request = axum::http::Request::builder()
                .method(method)
                .uri(path)
                .header("authorization", "Bearer t")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap();
            let app = app.clone();
            async move {
                let status = app.oneshot(request).await.unwrap().status();
                assert!(status.is_success(), "{status}");
            }
        };
        let seller = format!("/api/sellers/{worker}");
        let idle_on = |pool: &UpstreamTarget, price: f64| {
            json!({"url": pool.url, "user": pool.user, "pass": pool.password,
                "price_per_th_day": price})
        };
        // One unit of work costs 4295 / 8.64e7 of the price.
        let rent = json!({"worker": worker, "url": buyers.url, "user": "b",
            "price_per_th_day": 1e6, "budget": 1.0});
        let proxy_addr = spawn_sv1_proxy(ctx).await;
        let mut miner = MockSv1Miner::connect(proxy_addr).await;
        login_sv1(&mut miner, worker).await;
        assert_eq!(await_on(&registry, worker, "idle").await, own.url);

        // Only the pool of an idle rig matters to its miners.
        call("PUT", seller.clone(), idle_on(&own, 5.0)).await;
        let sent_away = tokio::time::timeout(Duration::from_millis(300), async {
            while let Ok(Some(_)) = miner.lines.next_line().await {}
        });
        assert!(sent_away.await.is_err(), "a new price");
        call("PUT", seller, idle_on(&other, 5.0)).await;
        for step in ["idle", "rented", "cancelled", "rented", "used up"] {
            if step == "rented" {
                // Only a rig that delivers can be rented.
                miner.read_method("mining.notify").await;
                let share = json!([worker, JOB, "00000000", "65000000", "600d600d"]);
                let share = json!({"id": 9, "method": "mining.submit", "params": share});
                miner.send(&share.to_string()).await;
                tokio::time::sleep(Duration::from_millis(100)).await;
                call("POST", "/api/orders".into(), rent.clone()).await;
            }
            let now = crate::orders::now_ms();
            let order = orders.active_for_worker(worker, now).await.unwrap();
            match (step, order) {
                ("cancelled", Some(o)) => {
                    call("DELETE", format!("/api/orders/{}", o.id), json!({})).await
                }
                ("used up", Some(o)) => orders.add_work(&o.id, 1e6, 1),
                _ => {}
            }
            // The expiry looks every 5 s, and has to book the work first.
            tokio::time::timeout(Duration::from_secs(12), await_sv1_closed(&mut miner))
                .await
                .unwrap_or_else(|_| panic!("{step}: the miner stays"));
            miner = MockSv1Miner::connect(proxy_addr).await;
            login_sv1(&mut miner, worker).await;
            let (routing, pool) = match step {
                "rented" => ("rented", &buyers),
                _ => ("idle", &other),
            };
            assert_eq!(
                await_on(&registry, worker, routing).await,
                pool.url,
                "{step}"
            );
        }
    }

    #[tokio::test]
    async fn deleting_a_rig_drops_its_miners() {
        use crate::probe::tests::sv1_pool;
        use tower::ServiceExt;
        let worker = "bc1qSELLER.rig1";
        let pool = sv1_pool(Sv1Pool::Silent).await;
        let (ctx, app) = sv1_proxy_state().await;
        let rig = crate::store::Rig {
            default_pool: pool,
            ..Default::default()
        };
        ctx.sellers.set(worker.into(), rig).await.unwrap();
        let registry = ctx.registry.clone();
        let proxy_addr = spawn_sv1_proxy(ctx).await;
        let mut miner = MockSv1Miner::connect(proxy_addr).await;
        login_sv1(&mut miner, worker).await;
        await_on(&registry, worker, "idle").await;
        let req = axum::http::Request::delete(format!("/api/sellers/{worker}"))
            .header("authorization", "Bearer t")
            .body(axum::body::Body::empty())
            .unwrap();
        assert!(app.oneshot(req).await.unwrap().status().is_success());
        await_sv1_closed(&mut miner).await;
    }

    #[tokio::test]
    async fn a_share_before_the_login_is_refused_and_reaches_no_pool() {
        let (ctx, _) = sv1_proxy_state().await;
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
        let _pool = crate::probe::tests::sv1_pool(Sv1Pool::Silent).await;
        let (ctx, _) = sv1_proxy_state().await;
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
    /// `mining.configure`, and once it is on `pool`.
    async fn version_masks_told(pool: Sv1Pool) -> (String, Option<String>) {
        use crate::probe::tests::sv1_pool;
        let worker = "bc1qSELLER.rig1";
        let (ctx, _) = sv1_proxy_state().await;
        let rig = crate::store::Rig {
            default_pool: sv1_pool(pool).await,
            ..Default::default()
        };
        ctx.sellers.set(worker.into(), rig).await.unwrap();
        let proxy_addr = spawn_sv1_proxy(ctx).await;
        let mut miner = MockSv1Miner::connect(proxy_addr).await;
        miner
            .send(r#"{"id":1,"method":"mining.configure","params":[["version-rolling"],{"version-rolling.mask":"1fffe000"}]}"#)
            .await;
        let first = miner.read_response(1).await["version-rolling.mask"].clone();
        login_sv1(&mut miner, worker).await;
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
            // More than an SV1 miner expects.
            (Rolling::Grants("1fffffe0"), None),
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
    async fn a_pool_that_changes_the_extranonce_keeps_its_miner() {
        let line = concat!(
            r#"{"id":null,"method":"mining.set_extranonce","params":["cafebabe",6]}"#,
            "\n",
            r#"{"id":null,"method":"mining.notify","params":["7","0000000000000000000000000000000000000000000000000000000000000000","0102","0304",[],"20000000","1702f4d5","65000000",true]}"#
        );
        let pool = crate::probe::tests::sv1_pool(Sv1Pool::Says(line)).await;
        let worker = "bc1qSELLER.rig1";
        let proxy = sv1_proxy_with_rigs(&[worker], &pool).await;
        let mut miner = MockSv1Miner::connect(proxy).await;
        login_sv1(&mut miner, worker).await;
        let job = tokio::time::timeout(Duration::from_secs(5), miner.read_method("mining.notify"));
        // The new extranonce1, and a byte of padding: 6 less the miner's 5.
        assert_eq!(job.await.expect("no job")[2], json!("0102cafebabe00"));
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
        let (ctx, _) = sv1_proxy_state().await;
        let rig = crate::store::Rig {
            default_pool: pool,
            ..Default::default()
        };
        ctx.sellers.set(worker.into(), rig).await.unwrap();
        let registry = ctx.registry.clone();
        let proxy_addr = spawn_sv1_proxy(ctx).await;
        let mut miner = MockSv1Miner::connect(proxy_addr).await;
        login_sv1(&mut miner, worker).await;
        let again = json!({"id": 9, "method": "mining.authorize", "params": [worker, "x"]});
        miner.send(&again.to_string()).await;
        assert_eq!(miner.read_response(9).await, json!(true));
        assert_eq!(registry.get_all(worker).await.len(), 1);
    }

    #[tokio::test]
    async fn sv1_shares_sent_while_the_pool_is_gone_are_not_counted_as_submitted() {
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
                    Some("mining.subscribe") => json!([[], "deadbeef", 8]),
                    _ => json!(true),
                };
                let id = msg.id;
                let reply = RpcMessage::response(id, result).to_line();
                w.write_all(reply.as_bytes()).await.unwrap();
            }
            let c1 = "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff1003333333";
            let c2 = "ffffffff0100f2052a010000000000000000";
            let job = json!({"id": null, "method": "mining.notify", "params": [
                "1", "00".repeat(32), c1, c2, [], "20000000", "1702f4d5", "65000000", true
            ]});
            w.write_all(format!("{job}\n").as_bytes()).await.unwrap();
            tokio::time::sleep(Duration::from_millis(200)).await;
            drop(listener);
        });
        let (ctx, _) = sv1_proxy_state().await;
        let orders = ctx.orders.clone();
        let order = orders
            .create(worker.into(), primary.clone(), None, 0, 1.0, 0.0)
            .await
            .unwrap();
        let registry = ctx.registry.clone();
        let proxy_addr = spawn_sv1_proxy(ctx).await;
        let mut miner = MockSv1Miner::connect(proxy_addr).await;
        login_sv1(&mut miner, worker).await;
        await_rented_on(&registry, worker, &primary.url).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        for id in 10..15 {
            let params = json!([worker, JOB, "00000000", "65000000", "600d600d"]);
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
        let fallback = sv1_pool(job).await;
        let (ctx, _) = sv1_proxy_state().await;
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
        login_sv1(&mut miner, worker).await;
        await_rented_on(&registry, worker, &fallback.url).await;
    }

    #[tokio::test]
    async fn a_share_is_credited_at_the_difficulty_the_pool_set_during_and_after_the_handshake() {
        let pool = crate::probe::tests::sv1_pool(Sv1Pool::Retargets).await;
        let (ctx, _) = sv1_proxy_state().await;
        let worker = "bc1qSELLER.rig6";
        let order = ctx
            .orders
            .create(worker.into(), pool.clone(), None, 0, 1.0, 0.0)
            .await
            .unwrap();
        let (registry, orders) = (ctx.registry.clone(), ctx.orders.clone());
        let proxy = spawn_sv1_proxy(ctx).await;
        let mut miner = MockSv1Miner::connect(proxy).await;
        login_sv1(&mut miner, worker).await;
        miner.read_method("mining.notify").await;
        await_rented_on(&registry, worker, &pool.url).await;

        for id in [9, 10] {
            miner
                .send(
                    &json!({"id": id, "method": "mining.submit",
                        "params": [worker, JOB, "00000000", "65000000", "600d600d"]})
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

    /// The address of a proxy with rigs `workers` registered on `pool`.
    async fn sv1_proxy_with_rigs(workers: &[&str], pool: &UpstreamTarget) -> std::net::SocketAddr {
        let (ctx, _) = sv1_proxy_state().await;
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
        let fallback = sv1_pool(job.clone()).await;
        let (ctx, _) = sv1_proxy_state().await;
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

        let mut m1 = MockSv1Miner::connect(proxy_addr).await;
        login_sv1(&mut m1, worker).await;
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
        let mut m2 = MockSv1Miner::connect(proxy_addr).await;
        login_sv1(&mut m2, worker).await;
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
        let (ctx, app) = sv1_proxy_state().await;
        let registry = ctx.registry.clone();
        let worker = "bc1qSELLER.rig1";
        let order = ctx
            .orders
            .create(worker.into(), pool_a.clone(), None, 0, 1.0, 0.0)
            .await
            .unwrap();
        let proxy_addr = spawn_sv1_proxy(ctx).await;

        let mut m1 = MockSv1Miner::connect(proxy_addr).await;
        login_sv1(&mut m1, worker).await;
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

        let mut m2 = MockSv1Miner::connect(proxy_addr).await;
        login_sv1(&mut m2, worker).await;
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
        // The rig's idle pool.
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

        let sv2_target = UpstreamTarget {
            url: sv2_addr.to_string(),
            user: "acctBuyer".into(),
            password: String::new(),
            authority_pubkey: None,
        };
        orders
            .create("bc1qSELLER.rig1".into(), sv2_target, None, 0, 0.0, 0.0)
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
        // A translated job, built from the SV2 future job + prev-hash, with the
        // channel's extranonce prefix in its coinbase.
        let notify =
            tokio::time::timeout(Duration::from_secs(5), miner.read_method("mining.notify"))
                .await
                .expect("miner receives a translated mining.notify");
        let job_id = notify[0].as_str().unwrap().to_string();
        let coinb1 = notify[2].as_str().unwrap();
        assert!(coinb1.ends_with("cccccccc000000"), "{coinb1}");

        // Submit a share: the proxy translates it to SubmitSharesExtended.
        miner
            .send(&format!(
                r#"{{"id":5,"method":"mining.submit","params":["bc1qSELLER.rig1","{job_id}","00000000","65000000","600d600d","00000000"]}}"#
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
        let st = registry.aggregated_status("bc1qSELLER.rig1").await.unwrap();
        assert_eq!(st.routing, "rented");
        assert!(st.accepted_shares >= 1, "accepted share counted");
        assert!(st.delivered_work > 0.0, "delivered work credited");
    }
}
