// SPDX-License-Identifier: AGPL-3.0-or-later

//! SV2 downstream relay with a swappable upstream — the SV2 analogue of the
//! SV1 [`crate::proto::relay`].
//!
//! Full proxy: the proxy is the Noise responder to the miner and the Noise
//! initiator to each upstream pool. It mirrors the miner's channel type
//! (Standard or Extended) onto the upstream, assigns the miner a stable
//! downstream `channel_id`, and maps it to the upstream's `channel_id` on every
//! frame. Most traffic (jobs, prev-hash, shares, set-target, set-extranonce) is
//! forwarded by rewriting just the `channel_id`, and a share's sequence number (see [`crate::proto::sv2::wire`]).
//!
//! An upstream swap ([`crate::proto::sv2::relay::Sv2Session::swap_upstream`]) opens every channel afresh
//! on the new pool and re-points the miners with `SetExtranoncePrefix` +
//! `SetTarget`. Pool changes the miners did not start are followed by a forced
//! reconnect ([`crate::proto::sv2::relay::Sv2Session::force_reconnect`]), so the miners get the new pool
//! through a fresh handshake; the swap keeps the rig's shared upstream current
//! for the members that come back.
//!
//! Multiple mining channels per connection are supported, each mapping its own
//! downstream↔upstream `channel_id`. The first channel of an upstream connection
//! and the re-opens of a switch are awaited before the connection is installed
//! ([`crate::proto::sv2::relay::open_on`]): they show whether the pool takes the
//! login at all. An open on a running upstream is `pending` until the steady
//! reader sees the pool's answer, and an unanswered one retires the rig.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context};
use serde_json::Value;
use tokio::io::AsyncWriteExt;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot, watch, Mutex};
use tokio::task::JoinHandle;
use tracing::{debug, error, info, warn};

use stratum_core::bitcoin::hashes::hex::FromHex;

use crate::proto::lines::Lines;
use crate::proto::sv1::{self, RpcMessage, VersionRolling};
use crate::proto::translate;
use crate::proto::translate::Sv2Share;

use stratum_apps::network_helpers::noise_stream::{NoiseTcpReadHalf, NoiseTcpWriteHalf};
use stratum_apps::network_helpers::{accept_noise_connection, connect_with_noise};
use stratum_core::binary_sv2::{B032Owned, Str0255Owned, U256Owned};
use stratum_core::common_messages_sv2 as common;
use stratum_core::common_messages_sv2::{
    Protocol, SetupConnectionOwned, SetupConnectionSuccessOwned,
};
use stratum_core::mining_sv2 as mining;
use stratum_core::mining_sv2::{
    OpenExtendedMiningChannelOwned, OpenExtendedMiningChannelSuccessOwned,
    OpenMiningChannelErrorOwned, OpenStandardMiningChannelOwned,
    OpenStandardMiningChannelSuccessOwned, SetExtranoncePrefixOwned, SetTargetOwned,
};
use stratum_core::parsers_sv2::{AnyMessageOwned, CommonMessagesOwned, Mining, MiningOwned};
use stratum_core::sv1_api::methods::client_to_server;

use super::keys::NoiseKeys;
use super::wire::{self, Sv2Frame};
use crate::control::{self, AnySession, SessionStatus};
use crate::orders::OrderStore;
use crate::proto::{ProxyContext, LOGIN_TIMEOUT, MINER_LOGIN_TIMEOUT};
use crate::session::{
    await_answer, must_leave, take_acked, take_one, Acked, Delivery, Routing, Unanswered,
    UpstreamTarget, Worth, FIRST_REQUEST_ID, HANGS_UP, SHORT_LIVED,
};
use crate::share_gate::{DeviceEstimate, ShareGate, Verdict};

/// SV2 frame builders/parsers (split out for navigability).
pub(crate) mod codec;
use codec::*;

/// Same-rig bundle registry + idle reaper (split out for navigability).
mod registry;
pub use registry::Sv2RigRegistry;
use registry::{reap_idle_rig, retire_rig};

/// How long the proxy's Noise certificate (responder side) is valid, seconds.
const CERT_VALIDITY: u64 = 3600;
/// SV2 protocol version the proxy speaks.
const SV2_VERSION: u16 = 2;
/// After this many failed rental switches in a row the retry logs at ERROR
/// once (roughly 90 s in), so a rig quietly mining for its seller while an
/// order runs shows up in the journal as more than a WARN per attempt.
const SWITCH_RETRY_ESCALATE_AFTER: u32 = 8;

/// Default window to keep a rig's upstream warm after its last member leaves, so
/// a quick reconnect re-attaches without a fresh Noise handshake + channel reopen.
const DEFAULT_IDLE_GRACE: Duration = Duration::from_secs(30);

pub(crate) type Read = NoiseTcpReadHalf;
pub(crate) type Write = NoiseTcpWriteHalf;

/// The miner's channel-open request, captured to re-open against each upstream.
#[derive(Clone)]
pub(crate) enum OpenSpec {
    Standard {
        request_id: u32,
        nominal_hash_rate: f32,
        max_target: Vec<u8>,
    },
    Extended {
        request_id: u32,
        nominal_hash_rate: f32,
        max_target: Vec<u8>,
        min_extranonce_size: u16,
    },
}

impl OpenSpec {
    pub(crate) fn request_id(&self) -> u32 {
        match self {
            OpenSpec::Standard { request_id, .. } | OpenSpec::Extended { request_id, .. } => {
                *request_id
            }
        }
    }
    fn is_extended(&self) -> bool {
        matches!(self, OpenSpec::Extended { .. })
    }

    /// The share gate for a channel opened with this spec on an upstream that
    /// assigned `extranonce_prefix`, `rollable_extranonce_size` and
    /// `upstream_target` (`None` while a translated SV1 pool has not set a
    /// difficulty yet).
    fn gate(
        &self,
        extranonce_prefix: Vec<u8>,
        rollable_extranonce_size: u16,
        upstream_target: Option<&[u8]>,
    ) -> ShareGate {
        match self {
            OpenSpec::Extended {
                nominal_hash_rate,
                max_target,
                ..
            } => ShareGate::extended(
                extranonce_prefix,
                rollable_extranonce_size,
                upstream_target,
                max_target,
                *nominal_hash_rate,
            ),
            OpenSpec::Standard {
                nominal_hash_rate,
                max_target,
                ..
            } => ShareGate::standard(
                extranonce_prefix,
                upstream_target,
                max_target,
                *nominal_hash_rate,
            ),
        }
    }
}

/// The miner's open + the worker name it authenticated with.
struct MinerOpen {
    spec: OpenSpec,
    worker: String,
}

/// An upstream's channel-open result (success), copied out as owned bytes.
pub(crate) struct ChannelInfo {
    pub(crate) request_id: u32,
    pub(crate) up_channel_id: u32,
    pub(crate) extranonce_prefix: Vec<u8>,
    pub(crate) target: Vec<u8>,
    pub(crate) extranonce_size: u16,
    pub(crate) group_channel_id: u32,
}

// ── transport helpers ───────────────────────────────────────────────

async fn read_one(read: &mut Read) -> anyhow::Result<Sv2Frame> {
    read.read_frame()
        .await
        .map_err(|e| anyhow!("read frame: {e:?}"))
}

/// Why an SV2 probe did not produce an upstream — and the distinction is the
/// whole point.
///
/// The probe answers two different questions at once, and only one of them is
/// about protocols. Collapsing them would make a pool RESTART look like a pool
/// that speaks SV1: the downgrade to translation is permanent (nothing
/// re-probes SV2), so a rig that retried inside the restart window would stay
/// translated for the rest of its session.
pub(crate) enum ProbeFailure {
    /// No TCP connection could be established. The pool is down, restarting or
    /// unroutable, and it has said NOTHING about which protocol it speaks.
    /// Answering that with a protocol downgrade is a category error — the
    /// caller must keep retrying instead.
    Unreachable(anyhow::Error),
    /// The pool accepted the connection but did not complete the SV2 setup: no
    /// Noise handshake, a refusal, or silence until the probe timeout. That IS
    /// a statement about the protocol, so translation is the right answer.
    NotSv2(anyhow::Error),
}

impl ProbeFailure {
    /// The failure itself, for a caller with no other protocol left to try.
    pub(crate) fn into_error(self) -> anyhow::Error {
        match self {
            ProbeFailure::Unreachable(e) | ProbeFailure::NotSv2(e) => e,
        }
    }

    /// The single place a failed probe is judged. A `target` with an authority
    /// key is an SV2 pool: falling back to SV1, which knows no keys, would hand
    /// the work to whoever answers on its address. Otherwise `Err` = propagate, the pool is
    /// not there and must not buy the miner a protocol downgrade; `Ok` = the pool
    /// answered and did not speak SV2, so the caller may translate.
    ///
    /// Both probe sites (initial connect and upstream swap) ask this question.
    /// With the judgement here, a third failure class forces a change in
    /// exactly one exhaustive match, and the sites keep only what legitimately
    /// differs — what they DO to translate.
    fn allow_translation(self, target: &UpstreamTarget) -> anyhow::Result<()> {
        let url = &target.url;
        match self {
            ProbeFailure::Unreachable(e) => {
                Err(e.context("upstream unreachable; not downgrading to SV1"))
            }
            ProbeFailure::NotSv2(e) if target.authority_pubkey.is_some() => Err(e.context(
                format!("{url} does not prove to be the SV2 pool of its key"),
            )),
            ProbeFailure::NotSv2(e) => {
                debug!(url = %url, error = %format_args!("{e:#}"), "upstream not SV2; using SV1 translation");
                Ok(())
            }
        }
    }
}

/// Probe `target` for SV2, classifying a failure by [`ProbeFailure`].
///
/// The timeout lives inside so a pool that accepts TCP and then goes quiet is
/// judged on what it already told us (it answered) rather than on which layer
/// happened to run out of time.
pub(crate) async fn probe_sv2(target: &UpstreamTarget) -> Result<(Read, Write), ProbeFailure> {
    // Refused, unroutable, or not even accepting inside the probe window: the
    // pool is not there. Not a protocol verdict.
    let tcp = crate::proto::connect_tcp(&target.url)
        .await
        .map_err(ProbeFailure::Unreachable)?;
    // Past the TCP connect every failure IS a protocol statement: the pool is
    // there, and it did not speak SV2.
    match tokio::time::timeout(translate::UPSTREAM_PROBE_TIMEOUT, setup_over(tcp, target)).await {
        Ok(Ok(c)) => Ok(c),
        Ok(Err(e)) => Err(ProbeFailure::NotSv2(e)),
        Err(_) => Err(ProbeFailure::NotSv2(anyhow!(
            "upstream {} accepted the connection but did not complete the SV2 setup",
            target.url
        ))),
    }
}

/// The SV2 setup on an already-connected socket: Noise, then `SetupConnection`
/// until its Success.
async fn setup_over(tcp: TcpStream, target: &UpstreamTarget) -> anyhow::Result<(Read, Write)> {
    let authority = super::keys::parse_authority(&target.authority_pubkey)?;
    let stream = connect_with_noise(tcp, authority)
        .await
        .map_err(|e| anyhow!("upstream noise handshake: {e:?}"))?;
    let (mut read, mut write) = stream.into_split();
    write
        .write_frame(setup_connection())
        .await
        .map_err(|e| anyhow!("send SetupConnection: {e:?}"))?;
    loop {
        let f = read_one(&mut read).await?;
        match wire::msg_type(&f) {
            common::MESSAGE_TYPE_SETUP_CONNECTION_SUCCESS => {
                return Ok((read, write));
            }
            common::MESSAGE_TYPE_SETUP_CONNECTION_ERROR => {
                bail!("upstream rejected SetupConnection")
            }
            _ => continue,
        }
    }
}

/// Open one channel on an already-set-up upstream connection, as `request_id`
/// (unique on that connection), and wait for its success, for at most
/// [`LOGIN_TIMEOUT`]. For the first channel of a connection, which carries the
/// login, and for a switch, which needs every channel open before it swaps
/// `active`. A channel opened later is finalized by the steady reader instead.
///
/// `deferred` collects every frame that arrives before this channel's
/// `OpenSuccess` and does not belong to the open itself — see the arm below for
/// why those exist and why they must not be dropped. The caller passes the SAME
/// vec through a whole re-open loop, so the frames stay in arrival order, and
/// hands it to the steady reader afterwards.
pub(crate) async fn open_on(
    read: &mut Read,
    write: &mut Write,
    spec: &OpenSpec,
    request_id: u32,
    account: &str,
    deferred: &mut Vec<Sv2Frame>,
) -> anyhow::Result<ChannelInfo> {
    tokio::time::timeout(
        LOGIN_TIMEOUT,
        open_and_wait(read, write, spec, request_id, account, deferred),
    )
    .await
    .map_err(|_| anyhow!("the pool did not answer the channel open in time"))?
}

async fn open_and_wait(
    read: &mut Read,
    write: &mut Write,
    spec: &OpenSpec,
    request_id: u32,
    account: &str,
    deferred: &mut Vec<Sv2Frame>,
) -> anyhow::Result<ChannelInfo> {
    write
        .write_frame(open_channel_upstream(spec, account, request_id)?)
        .await
        .map_err(|e| anyhow!("send OpenMiningChannel: {e:?}"))?;
    loop {
        let mut f = read_one(read).await?;
        match wire::msg_type(&f) {
            mining::MESSAGE_TYPE_OPEN_EXTENDED_MINING_CHANNEL_SUCCESS
            | mining::MESSAGE_TYPE_OPEN_STANDARD_MINING_CHANNEL_SUCCESS => {
                return parse_open_success(&mut f)
                    .ok_or_else(|| anyhow!("malformed OpenMiningChannelSuccess"));
            }
            mining::MESSAGE_TYPE_OPEN_MINING_CHANNEL_ERROR => {
                let code = parse_open_error(&mut f).map_or_else(String::new, |(_, c)| c);
                return Err(crate::proto::LoginRefused(format!(
                    "OpenMiningChannel refused: {code}"
                ))
                .into());
            }
            _ => {
                // A frame for a channel opened EARLIER on this connection.
                //
                // This function runs once per channel on the SAME connection.
                // The pool sends each channel's first NewExtendedMiningJob (31)
                // + SetNewPrevHash (32) straight after ITS OpenSuccess, which is
                // while we are already waiting for the NEXT channel's success.
                //
                // They cannot be routed yet: the up→down channel map is only
                // complete once every channel is open. So they are buffered here
                // and replayed by the steady reader, which is the same path they
                // would have taken had they arrived a moment later.
                //
                // Dropped, they would leave every channel but the last one
                // without a job: those miners keep hashing a job under an
                // extranonce prefix the pool has since reassigned, and every
                // share comes back job-not-found or difficulty-too-low.
                deferred.push(f);
                continue;
            }
        }
    }
}

fn spawn_writer(mut half: Write, mut rx: mpsc::UnboundedReceiver<Sv2Frame>) -> JoinHandle<()> {
    tokio::spawn(async move {
        while let Some(frame) = rx.recv().await {
            if half.write_frame(frame).await.is_err() {
                break;
            }
        }
    })
}

/// Spawn the steady reader for an upstream connection.
///
/// `deferred` are frames already read off this connection during the channel
/// re-open loop ([`open_on`]). They are replayed FIRST, before anything still in
/// the socket, so a channel's initial job/prev-hash cannot be overtaken by a
/// later one for the same channel. Replaying them from inside this task (rather
/// than from the swap path) is also what keeps them from being dropped as stale:
/// the task takes `inner` per frame, so its first frame lands only after the
/// caller has released the lock with `active.generation` already set.
fn spawn_upstream_reader(
    session: Arc<Sv2Session>,
    generation: u64,
    mut read: Read,
    deferred: Vec<Sv2Frame>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        for frame in deferred {
            session.on_upstream_frame(generation, frame).await;
        }
        while let Ok(frame) = read.read_frame().await {
            session.on_upstream_frame(generation, frame).await;
        }
        // The loop ended = the pool closed/errored (an intentional swap aborts
        // this task before here). Tell the supervisor so it can reconnect/fail over.
        session.mark_upstream_dead(generation).await;
        let _ = session.died_tx.send(generation);
    })
}

// ── session ─────────────────────────────────────────────────────────

/// Which of a rig's miners have to reconnect.
#[derive(Default)]
struct Reconnect {
    /// Goes up each time all of them have to.
    all: u64,
    /// Those that had to on their own, by member id. Ids are not used again.
    members: Vec<u32>,
}

struct ReconnectSignal {
    signal: watch::Receiver<Reconnect>,
    /// [`Reconnect::all`] when this miner subscribed.
    all: u64,
}

impl ReconnectSignal {
    /// Wait until `member` has to reconnect.
    async fn wait(&mut self, member: u32) {
        let meant = |r: &Reconnect| r.all != self.all || r.members.contains(&member);
        // An error means the rig is gone, and its miners with it.
        let _ = self.signal.wait_for(meant).await;
    }
}

struct ActiveUpstream {
    generation: u64,
    target: UpstreamTarget,
    to_up: mpsc::UnboundedSender<Sv2Frame>,
    reader: JoinHandle<()>,
    writer: JoinHandle<()>,
}

/// One mining channel: the stable downstream id the miner sees, the current
/// upstream id behind it, and the open spec (to re-open on a switch).
struct Channel {
    /// The extranonce prefix the pool gave the channel, on a Standard one all
    /// of the extranonce.
    extranonce_prefix: Vec<u8>,
    down_channel_id: u32,
    up_channel_id: u32,
    spec: OpenSpec,
    /// The shares the pool has not answered yet, by the sequence number the
    /// proxy sent them under.
    unanswered: Unanswered<SentShare>,
    next_seq: u32,
    /// The rig member (downstream connection) that opened this channel, so the
    /// pool's per-channel frames route back to the right miner when several
    /// same-rig miners share this upstream.
    owner: u32,
    /// The upstream `group_channel_id` this channel was placed in, or 0 when
    /// ungrouped. A pool may run SEVERAL groups on one connection — ours groups
    /// Extended channels by full extranonce size, so miners asking for different
    /// sizes land in different groups. A group-broadcast job is only valid for
    /// the channels of ITS group, which is why this is per channel and not per
    /// connection.
    up_group_id: u32,
    /// The downstream group id the miner was told in its OpenSuccess. Stable
    /// across upstream swaps (the miner cannot be told a new one), so a re-issued
    /// upstream group id is mapped back onto this.
    down_group_id: u32,
    /// The pool's group id for this channel whatever its kind (0 when
    /// ungrouped). Standard channels keep `up_group_id` at 0 because group jobs
    /// are not theirs, but a group-addressed `SetTarget` applies to them too.
    pool_group_id: u32,
    /// The miner's own target and the proxy's judgement of its shares.
    gate: ShareGate,
}

/// A share on its way to the pool.
struct SentShare {
    /// The sequence number the miner gave it, for the answer.
    miner_seq: u32,
    worth: Worth,
}

impl Channel {
    /// Whether a `CloseChannel` for the pool's id `up_cid`, a channel's or a
    /// group's, ends this one.
    fn is_closed_by(&self, up_cid: u32) -> bool {
        self.up_channel_id == up_cid || (up_cid != 0 && self.pool_group_id == up_cid)
    }

    /// Number a share for the pool, and wait for its answer. Returns the number.
    fn send_share(&mut self, share: SentShare) -> u32 {
        let seq = self.next_seq;
        self.next_seq = seq.wrapping_add(1);
        await_answer(&mut self.unanswered, seq, share);
        seq
    }

    /// The one synthesized channel of a translated SV1 upstream. Its upstream
    /// id is the downstream id (there is no SV2 channel behind it) and it is
    /// ungrouped (there is no SV2 group either).
    fn translated(down_cid: u32, owner: u32, spec: OpenSpec, gate: ShareGate) -> Self {
        Self {
            // Not used: the SV1 side builds each job's coinbase.
            extranonce_prefix: Vec::new(),
            down_channel_id: down_cid,
            up_channel_id: down_cid,
            spec,
            unanswered: Unanswered::new(),
            next_seq: FIRST_REQUEST_ID,
            owner,
            up_group_id: 0,
            down_group_id: 0,
            pool_group_id: 0,
            gate,
        }
    }
}

/// The generation of the upstream a channel open was sent on, its request_id
/// there, and whether the pool opened it. The sender is dropped when that upstream is replaced.
type OpenAnswer = (u64, u32, oneshot::Receiver<bool>);

struct Inner {
    active: ActiveUpstream,
    generation_counter: u64,
    /// All open channels on this connection (one per rig chain, usually one).
    channels: Vec<Channel>,
    /// upstream channel_id → downstream channel_id, for REAL channels only.
    /// Group ids are deliberately NOT in here: a group frame does not go to one
    /// channel, it goes to every member of that group, and each of those needs
    /// the frame rewritten to ITS own downstream group id. See
    /// [`Inner::group_recipients`].
    up_to_down: std::collections::HashMap<u32, u32>,
    /// upstream `group_channel_id` → the downstream group id we handed the
    /// miners of that group.
    ///
    /// A map, not one id per connection: with same-rig miners sharing one
    /// upstream and mixed firmware asking for different extranonce sizes, the
    /// pool opens a SECOND group on the same connection. Collapsing both onto
    /// one downstream id would hand every member both groups' jobs — a job
    /// built for the wrong extranonce layout, which the miner hashes and the
    /// pool rejects.
    group_down: std::collections::HashMap<u32, u32>,
    /// proxy-assigned upstream request_id → (member, spec) for opens awaiting the
    /// upstream's success. Keyed by the UNIQUE upstream request_id (not the
    /// miner's, which can collide across members on a shared upstream); the member
    /// is the connection that asked and the spec keeps the miner's original
    /// request_id for the downstream OpenSuccess.
    pending: std::collections::HashMap<u32, (u32, OpenSpec)>,
    /// Next downstream channel_id to hand out (proxy-assigned, stable).
    next_down_cid: u32,
    /// Next proxy-assigned upstream request_id, unique across the shared upstream
    /// so concurrent same-rig opens don't collide in `pending`.
    next_up_req: u32,
    /// The opens the pool has not answered yet, by request_id. Unlike
    /// `pending` they outlive the member that asked: a miner that gives up
    /// first does not make the pool any less stuck.
    unanswered: HashMap<u32, oneshot::Sender<bool>>,
    /// When the active upstream was installed.
    installed: Instant,
    /// When the active upstream last sent anything.
    heard: Instant,
    /// Downstream miner connections sharing this rig's upstream, keyed by a
    /// rig-local member id; each holds that connection's frame sink. Per-channel
    /// upstream frames route to the owning member; group-broadcast jobs fan out
    /// to all members. Usually one (a 1:1 miner connection); more than one when
    /// several same-rig miners are bundled onto a single upstream.
    members: std::collections::HashMap<u32, mpsc::UnboundedSender<Sv2Frame>>,
    /// Next member id to hand out.
    next_member_id: u32,
    routing: Routing,
    /// The seller's idle pool at connect time. `None` for a rig admitted on its
    /// active order alone (seller row deleted mid-rental): it has nowhere to
    /// idle, so [`Sv2Session::revert`] drops its members instead of swapping.
    default_target: Option<UpstreamTarget>,
    delivery: Delivery,
    label: String,
    /// True when the active upstream is an SV1 pool reached via translation (the
    /// buyer pool speaks SV1 behind this SV2 miner). Jobs/shares are converted;
    /// additional channels are not multiplexed over the single SV1 connection.
    translating: bool,
    /// The rig's upstream supervisor task (reconnect/failover). Owned by the rig,
    /// not any one member, so it survives a single member leaving and is aborted
    /// only when the last member disconnects.
    supervisor: Option<JoinHandle<()>>,
    /// The rig's vardiff ticker, retargeting each channel's miner. Owned and
    /// aborted like the supervisor.
    vardiff: Option<JoinHandle<()>>,
    /// Set by [`retire_rig`]: the rig is out of service and takes no new
    /// upstream, so a switch retry still holding it cannot bring it back.
    retired: bool,
    /// True from an upstream's install until its reader ends; see
    /// [`crate::session::live_rental`].
    upstream_alive: bool,
    /// Bumped each time the rig goes empty. A scheduled idle reaper only fires if
    /// the token still matches, so a rejoin-then-leave round can't be reaped by a
    /// stale earlier reaper.
    idle_token: u64,
}

impl Inner {
    /// Swap in a new active upstream: abort the outgoing reader/writer and
    /// install the new pair under `generation`.
    ///
    /// Every install path goes through here — SV2 initial, SV2 swap,
    /// SV1-translate initial, SV1-translate swap. They differ in how the reader
    /// is built (native vs translating) and in nothing else.
    ///
    /// Taking `&mut self` is the load-bearing part, not ceremony: it can only be
    /// called with the `inner` lock held. [`Sv2Session::on_upstream_frame`] drops
    /// any frame whose generation != `active.generation`, while a spawned reader
    /// starts pulling immediately — so spawning the reader and installing
    /// `active` under ONE continuous hold of the lock is what keeps the new
    /// pool's first job from being discarded as stale. Callers must therefore
    /// spawn the reader inside the same lock scope as this call.
    fn install_active(
        &mut self,
        generation: u64,
        target: UpstreamTarget,
        to_up: mpsc::UnboundedSender<Sv2Frame>,
        reader: JoinHandle<()>,
        writer: JoinHandle<()>,
    ) {
        self.active.reader.abort();
        self.active.writer.abort();
        self.upstream_alive = true;
        self.installed = Instant::now();
        self.active = ActiveUpstream {
            generation,
            target,
            to_up,
            reader,
            writer,
        };
    }

    /// Ask the active upstream to open a channel for `member`. The open is sent
    /// under a proxy-assigned request_id that is unique on this upstream (the
    /// miners' own ids can collide across bundled members) and is finalized by
    /// the steady reader when the pool answers. Returns the pool's answer, for
    /// [`watch_open`].
    fn open_upstream_channel(
        &mut self,
        member: u32,
        spec: &OpenSpec,
    ) -> anyhow::Result<OpenAnswer> {
        let account = crate::proto::relay::upstream_worker(&self.active.target.user, &self.label);
        let up_req = self.take_up_req();
        let frame = open_channel_upstream(spec, &account, up_req)?;
        self.pending.insert(up_req, (member, spec.clone()));
        self.active
            .to_up
            .send(frame)
            .map_err(|_| anyhow!("upstream writer gone"))?;
        let (answered, answer) = oneshot::channel();
        self.unanswered.insert(up_req, answered);
        Ok((self.active.generation, up_req, answer))
    }

    /// A request id no other open on this rig's upstreams has.
    fn take_up_req(&mut self) -> u32 {
        let id = self.next_up_req;
        self.next_up_req += 1;
        id
    }

    /// Tell the miner behind the open `up_req` that it gets no channel, under
    /// its own request_id.
    fn open_refused(&mut self, up_req: u32) {
        if let Some((member, spec)) = self.pending.remove(&up_req) {
            if let (Some(sink), Ok(f)) = (
                self.member_sink(member),
                open_channel_error(spec.request_id(), "upstream rejected channel open"),
            ) {
                let _ = sink.send(f);
            }
        }
    }

    /// The share `seq` of the translated channel, `None` when it is not this
    /// upstream's any more.
    fn take_translated(&mut self, generation: u64, down_cid: u32, seq: u32) -> Option<SentShare> {
        if generation != self.active.generation {
            return None;
        }
        let mut channels = self.channels.iter_mut();
        let c = channels.find(|c| c.down_channel_id == down_cid)?;
        take_one(&mut c.unanswered, seq)
    }

    /// Send a synthesized message to the one member of a translated rig.
    fn send_translated(&self, msg: MiningOwned) {
        if let Some(sink) = self.members.values().next() {
            let _ = sink.send(wire::frame_from(AnyMessageOwned::Mining(msg)));
        }
    }

    /// Book what the pool acknowledged.
    fn book(&mut self, acked: Acked, orders: &OrderStore) {
        self.delivery
            .book(acked, &self.routing, &self.label, orders);
    }

    /// The pool answered the open `up_req`.
    fn open_answered(&mut self, up_req: u32, opened: bool) {
        if let Some(answered) = self.unanswered.remove(&up_req) {
            let _ = answered.send(opened);
        }
    }

    /// The pool opened a channel for `member`: assign a downstream id, map it,
    /// and tell the miner.
    fn channel_opened(&mut self, member: u32, spec: OpenSpec, mut info: ChannelInfo) {
        let down_cid = self.next_down_cid;
        self.next_down_cid += 1;
        // Group first: the channel records the pair, so a later group-broadcast
        // can find its members without a second map.
        let down_group_id = self.map_group(info.group_channel_id, spec.is_extended());
        let up_group_id = if spec.is_extended() {
            info.group_channel_id
        } else {
            0
        };
        let gate = spec.gate(
            info.extranonce_prefix.clone(),
            info.extranonce_size,
            Some(&info.target),
        );
        // The miner hashes against its gate's target, not the pool's.
        info.target = gate.downstream_target().to_vec();
        let reply = open_success_downstream(&spec, down_cid, down_group_id, &info);
        self.register_channel(
            down_cid,
            info.up_channel_id,
            spec,
            member,
            up_group_id,
            down_group_id,
            info.group_channel_id,
            gate,
            info.extranonce_prefix,
        );
        if let (Ok(reply), Some(sink)) = (reply, self.member_sink(member)) {
            let _ = sink.send(reply);
        }
        info!(worker = %self.label, member, down_cid, up_cid = info.up_channel_id, down_group_id, "sv2 channel opened");
    }

    /// The pool ends its connection, or the last channel on it. When it had only
    /// just begun, the rental tries its other pool first next time.
    fn note_short_life(&self, orders: &crate::orders::OrderStore) {
        // Not alive: left already, and counted. Without a channel a pool may
        // well close the connection.
        let in_use = self.upstream_alive && !self.channels.is_empty();
        if in_use && self.installed.elapsed() < SHORT_LIVED {
            if let Some(order_id) = self.routing.order_id() {
                orders.leave_pool(order_id, &self.active.target, HANGS_UP);
            }
        }
    }

    /// The miners with neither a channel nor one being opened.
    fn members_without_channel(&self) -> Vec<u32> {
        let served = |m: u32| {
            self.channels.iter().any(|c| c.owner == m)
                || self.pending.values().any(|(owner, _)| *owner == m)
        };
        let members = self.members.keys().copied();
        members.filter(|m| !served(*m)).collect()
    }

    /// The channel behind `up_cid` is closed, by either side, or each one of the
    /// pool's group with that id.
    fn remove_channel(&mut self, up_cid: u32) {
        self.channels.retain(|c| !c.is_closed_by(up_cid));
        let channels = &self.channels;
        self.up_to_down
            .retain(|up, _| channels.iter().any(|c| c.up_channel_id == *up));
    }

    /// Drop the opens still pending on the upstream being replaced, returning
    /// `(member, request_id)` for each, the id being the miner's own, so the
    /// member can be told to reopen.
    fn take_pending_opens(&mut self) -> Vec<(u32, u32)> {
        self.unanswered.clear();
        self.pending
            .drain()
            .map(|(_, (member, spec))| (member, spec.request_id()))
            .collect()
    }

    fn up_for_down(&self, down_cid: u32) -> Option<u32> {
        self.channels
            .iter()
            .find(|c| c.down_channel_id == down_cid)
            .map(|c| c.up_channel_id)
    }

    #[allow(clippy::too_many_arguments)]
    fn register_channel(
        &mut self,
        down_cid: u32,
        up_cid: u32,
        spec: OpenSpec,
        owner: u32,
        up_group_id: u32,
        down_group_id: u32,
        pool_group_id: u32,
        gate: ShareGate,
        extranonce_prefix: Vec<u8>,
    ) {
        self.up_to_down.insert(up_cid, down_cid);
        self.channels.push(Channel {
            extranonce_prefix,
            down_channel_id: down_cid,
            up_channel_id: up_cid,
            spec,
            unanswered: Unanswered::new(),
            next_seq: FIRST_REQUEST_ID,
            owner,
            up_group_id,
            down_group_id,
            pool_group_id,
            gate,
        });
    }

    /// The channels a job or prev-hash addressed to upstream id `up_cid`
    /// concerns: the one channel with that id, or every Extended channel of
    /// that group.
    fn channels_for_up(&mut self, up_cid: u32) -> impl Iterator<Item = &mut Channel> {
        self.channels.iter_mut().filter(move |c| {
            c.up_channel_id == up_cid
                || (up_cid != 0 && c.up_group_id == up_cid && c.spec.is_extended())
        })
    }

    /// The Standard channels in the pool's group `group`.
    fn standard_in_group(&mut self, group: u32) -> impl Iterator<Item = &mut Channel> {
        self.channels.iter_mut().filter(move |c| {
            group != 0
                && c.pool_group_id == group
                && c.up_channel_id != group
                && !c.spec.is_extended()
        })
    }

    /// A pool may send its jobs to the group alone and leave it to the other
    /// side to work out what each Standard channel in it has to hash. The
    /// miners behind the proxy cannot, so each gets its own job.
    fn group_job_to_standard(&mut self, group: u32, job: &mining::NewExtendedMiningJobOwned) {
        let mut jobs = Vec::new();
        for c in self.standard_in_group(group) {
            match translate::standard_job(job, c.down_channel_id, &c.extranonce_prefix) {
                Ok(job) => {
                    c.gate.on_standard_job(job.clone());
                    jobs.push((c.owner, MiningOwned::NewMiningJob(job)));
                }
                Err(e) => {
                    warn!(error = %format_args!("{e:#}"), "group job not usable for a standard channel")
                }
            }
        }
        self.send_all(jobs);
    }

    /// As [`Self::group_job_to_standard`], for the prev-hash that activates it.
    fn group_prev_hash_to_standard(&mut self, group: u32, prev: &mining::SetNewPrevHashOwned) {
        let mut prevs = Vec::new();
        for c in self.standard_in_group(group) {
            let mut prev = prev.clone();
            prev.channel_id = c.down_channel_id;
            c.gate.on_prev_hash(prev.clone());
            prevs.push((c.owner, MiningOwned::SetNewPrevHash(prev)));
        }
        self.send_all(prevs);
    }

    /// Send each member its message.
    fn send_all(&self, messages: Vec<(u32, MiningOwned)>) {
        for (member, msg) in messages {
            if let Some(sink) = self.member_sink(member) {
                let _ = sink.send(wire::frame_from(AnyMessageOwned::Mining(msg)));
            }
        }
    }

    /// The channels a `SetTarget` addressed to upstream id `up_cid` concerns:
    /// the one channel with that id, or every channel of that group, Standard
    /// ones included.
    fn channels_for_target(&mut self, up_cid: u32) -> impl Iterator<Item = &mut Channel> {
        self.channels.iter_mut().filter(move |c| {
            c.up_channel_id == up_cid || (up_cid != 0 && c.pool_group_id == up_cid)
        })
    }

    /// Who a frame addressed to upstream group `up_cid` must reach: one
    /// `(down_group_id, member)` pair per distinct downstream group in that
    /// upstream group, deduplicated so a member holding two channels of the same
    /// group is written to once.
    ///
    /// Empty means `up_cid` is not a group on this connection — the caller then
    /// treats the frame as per-channel. Standard channels are never grouped
    /// (`up_group_id == 0`), so they can't be picked up here.
    fn group_recipients(&self, up_cid: u32) -> Vec<(u32, u32)> {
        if up_cid == 0 {
            return Vec::new();
        }
        let mut out: Vec<(u32, u32)> = Vec::new();
        for c in self
            .channels
            .iter()
            .filter(|c| c.up_group_id == up_cid && c.spec.is_extended())
        {
            let pair = (c.down_group_id, c.owner);
            if !out.contains(&pair) {
                out.push(pair);
            }
        }
        out
    }

    /// Register a downstream miner connection as a member of this rig, returning
    /// its id. Each member has its own sink; per-channel upstream frames route to
    /// the owning member, group-broadcast jobs fan out to all members.
    fn add_member(&mut self, sink: mpsc::UnboundedSender<Sv2Frame>) -> u32 {
        let id = self.next_member_id;
        self.next_member_id += 1;
        self.members.insert(id, sink);
        id
    }

    /// The sink of a given member, if still attached.
    fn member_sink(&self, member: u32) -> Option<&mpsc::UnboundedSender<Sv2Frame>> {
        self.members.get(&member)
    }

    /// The sink of the member that owns the channel behind `up_cid`, if any.
    fn member_sink_for_up(&self, up_cid: u32) -> Option<&mpsc::UnboundedSender<Sv2Frame>> {
        let owner = self
            .channels
            .iter()
            .find(|c| c.up_channel_id == up_cid)?
            .owner;
        self.members.get(&owner)
    }

    /// Map an Extended channel's upstream `group_channel_id` into the downstream
    /// id namespace and return the downstream group id the miner should see in
    /// its OpenSuccess.
    ///
    /// One downstream id PER upstream group: channels the pool put in different
    /// groups must stay in different groups downstream, or their jobs get
    /// crossed. Re-opens of the same upstream group reuse the id the miners of
    /// that group already know. Returns 0 for ungrouped (`group_channel_id == 0`)
    /// and for Standard channels, whose jobs all come to the channel itself.
    fn map_group(&mut self, up_group_id: u32, is_extended: bool) -> u32 {
        if !is_extended || up_group_id == 0 {
            return 0;
        }
        if let Some(&down) = self.group_down.get(&up_group_id) {
            return down;
        }
        let id = self.next_down_cid;
        self.next_down_cid += 1;
        self.group_down.insert(up_group_id, id);
        id
    }
}

/// A live SV2 seller rig: one swappable upstream shared by one or more same-rig
/// miner connections (members). Per-channel frames route to the owning member;
/// group-broadcast jobs fan out to every member.
pub struct Sv2Session {
    inner: Mutex<Inner>,
    /// Serializes upstream swaps so two concurrent switches (e.g. an API rent and
    /// the expiry revert) can't interleave their connect/install and leave
    /// `active` pointing at one upstream while `routing` describes another. Always
    /// taken before `inner`, never the reverse, so it can't deadlock.
    switch: Mutex<()>,
    /// An upstream reader sends its generation here when its read loop ends on a
    /// dropped/closed pool (an intentional swap aborts the reader, which doesn't
    /// signal). The supervisor task reconnects / fails over to the fallback.
    died_tx: mpsc::UnboundedSender<u64>,
    /// For crediting measured delivered work to the active rental order.
    orders: Arc<OrderStore>,
    /// Fired by [`Sv2Session::force_reconnect`] to drop the miner connections so
    /// they reconnect and re-resolve their upstream from current state. Used for
    /// every pool change the miners did not start: operator changes (idle-pool
    /// edit, rent start, rent end/cancel), recovery after a dropped upstream
    /// ([`crate::control::supervise_upstream`]) and a completed attach retry.
    ///
    /// A `watch` epoch, not a `Notify`: EVERY bundled member holds its own
    /// receiver, so one signal drops all of them (`notify_one` woke exactly one
    /// member of a multi-miner rig), and the retained epoch means a member busy
    /// processing a frame between selects still sees the bump on its next poll.
    reconnect: watch::Sender<Reconnect>,
    /// Single-flight guard for [`Sv2Session::spawn_switch_retry`]: the task
    /// holds it for its lifetime, so several members attaching in the same
    /// second (one failed switch each) start one retry, not one per member.
    retry_switch: Arc<Mutex<()>>,
}

impl Sv2Session {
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
            .ok_or_else(|| anyhow!("order {order_id} not found"))?;
        self.orders
            .connect(&order, |target| self.switch_to(order_id.clone(), target))
            .await
            .map(drop)
    }

    pub async fn revert(self: &Arc<Self>) -> anyhow::Result<()> {
        let default = self.inner.lock().await.default_target.clone();
        match default {
            Some(target) => self.swap_upstream(target, Routing::Idle).await,
            None => {
                // No idle pool to fall back to and the rental is over: staying
                // on the buyer's pool would mine for the buyer unpaid. Drop
                // the members; on reconnect they are refused unless a rig
                // row or a new order exists by then.
                let label = self.inner.lock().await.label.clone();
                warn!(%label, "rig has no idle pool registered; disconnecting its miners instead of reverting");
                self.force_reconnect();
                Ok(())
            }
        }
    }

    /// Drop ALL bundled miner connections so they reconnect and re-resolve
    /// their upstream from current state (the updated idle pool, or an active
    /// rental). The caller must persist the new state (store/order) BEFORE
    /// calling this so the reconnects land on the right pool. Preferred over a
    /// live swap for operator-initiated changes — a fresh handshake gives the
    /// miner the new pool's extranonce/target cleanly instead of relying on a
    /// live re-point.
    pub fn force_reconnect(&self) {
        // The bumped epoch is retained by the watch channel, so a member whose
        // serve loop is between selects (processing a frame) still sees it —
        // and every member has its own receiver, so all of them break.
        self.reconnect
            .send_modify(|signal| signal.all = signal.all.wrapping_add(1));
    }

    /// As [`Self::force_reconnect`], for some of the rig's miners.
    fn reconnect_members(&self, members: Vec<u32>) {
        if !members.is_empty() {
            self.reconnect
                .send_modify(|signal| signal.members.extend(members));
        }
    }

    /// Per-member reconnect-signal receiver for the serve loop. Subscribe
    /// BEFORE resolving order state: a change that fires after subscription is
    /// seen by `changed()`, and one that fired before was already persisted in
    /// the order store, so the fresh resolve right after subscription sees it.
    fn subscribe_reconnect(&self) -> ReconnectSignal {
        let signal = self.reconnect.subscribe();
        let all = signal.borrow().all;
        ReconnectSignal { signal, all }
    }

    /// The session's routing and the pool it relays to, read together.
    pub async fn upstream(&self) -> (Routing, UpstreamTarget) {
        let i = self.inner.lock().await;
        (i.routing.clone(), i.active.target.clone())
    }

    /// See [`AnySession::is_deserted`].
    pub async fn is_deserted(&self) -> bool {
        self.inner.lock().await.members.is_empty()
    }

    /// The rig's routing, if `generation` is still its active upstream.
    pub async fn routing_if_active(&self, generation: u64) -> Option<Routing> {
        let i = self.inner.lock().await;
        (i.active.generation == generation).then(|| i.routing.clone())
    }

    /// The order this rig is routed to, `None` while idle.
    async fn current_order_id(&self) -> Option<String> {
        self.inner
            .lock()
            .await
            .routing
            .order_id()
            .map(str::to_string)
    }

    /// True when the rig has no members and its routing disagrees with
    /// `desired` (the worker's active order, if any) or, without one, with the
    /// seller's `idle` pool: the state between a single-device rig's member
    /// leaving on a rent, cancel or idle-pool edit and reconnecting.
    async fn is_empty_and_stale(
        &self,
        desired: Option<&crate::orders::Order>,
        idle: Option<&UpstreamTarget>,
    ) -> bool {
        let i = self.inner.lock().await;
        // Nobody reconnects a rig without miners, and those left on one whose
        // channels are all closed are on their way out.
        if !i.upstream_alive && (i.members.is_empty() || i.channels.is_empty()) {
            return true;
        }
        if !i.members.is_empty() {
            return false;
        }
        match desired {
            Some(o) => i.routing.order_id() != Some(o.id.as_str()),
            // Idle: stale when it still mines a rental, or a pool other than
            // the seller's idle pool (the seller edited it).
            None => i.routing.order_id().is_some() || idle != Some(&i.active.target),
        }
    }

    /// Align the shared upstream with the current order state before bundling
    /// a new member. A live rig can sit on a stale upstream across a rent or
    /// cancel: the other members hold the rig alive while one reconnects, and
    /// an attach bundles onto whatever the rig currently mines — the order
    /// resolve at connect time only ever picked the upstream for FRESH rigs.
    /// No-op when already aligned. If the swap fails the attach proceeds on
    /// the current upstream and [`Sv2Session::spawn_switch_retry`] keeps
    /// trying: nothing else would. The supervisor only wakes when the ACTIVE
    /// upstream dies, and here the active upstream is the seller's healthy
    /// pool, so a rental that failed to connect once would stay unrouted for
    /// the whole order.
    async fn reconcile_routing(self: &Arc<Self>, desired: Option<&crate::orders::Order>) {
        let current = self.current_order_id().await;
        match (desired, current) {
            (Some(o), current) if current.as_deref() != Some(o.id.as_str()) => {
                info!(order = %o.id, "attach: rig on stale upstream — switching to the active rental");
                if let Err(e) = self.switch_to_order(o.id.clone()).await {
                    warn!(order = %o.id, error = %format_args!("{e:#}"), "attach: switch to rental failed; bundling on current upstream, retrying in the background");
                    self.spawn_switch_retry(o.worker.clone());
                }
            }
            (None, Some(stale)) => {
                info!(order = %stale, "attach: rig still on an ended rental — reverting to the idle pool");
                if let Err(e) = self.revert().await {
                    warn!(error = %format_args!("{e:#}"), "attach: revert to idle failed; bundling on current upstream");
                }
            }
            _ => {}
        }
    }

    /// Keep converging onto the rig's active rental after a failed switch.
    /// Each round re-resolves the order, so a cancel, expiry or exhausted
    /// budget ends the loop, and a switch another path completed meanwhile is
    /// seen on `routing` and not repeated. Holds a `Weak` so a torn-down rig
    /// is not kept alive by its own retry.
    fn spawn_switch_retry(self: &Arc<Self>, worker: String) {
        let Ok(guard) = self.retry_switch.clone().try_lock_owned() else {
            return; // a retry for this rig is already running
        };
        let weak = Arc::downgrade(self);
        tokio::spawn(async move {
            let _guard = guard;
            let mut backoff = Duration::from_millis(500);
            let mut failures = 0u32;
            loop {
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(30));
                let Some(session) = weak.upgrade() else {
                    return;
                };
                if session.inner.lock().await.retired {
                    return;
                }
                let order = match session
                    .orders
                    .active_for_worker(&worker, crate::orders::now_ms())
                    .await
                {
                    Ok(Some(order)) => order,
                    Ok(None) => {
                        info!(%worker, "attach retry: no active rental any more; giving up");
                        return;
                    }
                    Err(_) => continue,
                };
                let current = session.current_order_id().await;
                if current.as_deref() == Some(order.id.as_str()) {
                    return; // converged elsewhere
                }
                match session.switch_to_order(order.id.clone()).await {
                    Ok(()) => {
                        // Same rule as the supervisor's recovery: the members
                        // were live on the old upstream, so drop them for a
                        // fresh handshake instead of a re-point.
                        session.force_reconnect();
                        info!(order = %order.id, failures, "attach retry: rig switched to the active rental");
                        return;
                    }
                    Err(e) => {
                        failures += 1;
                        if failures == SWITCH_RETRY_ESCALATE_AFTER {
                            error!(order = %order.id, error = %format_args!("{e:#}"), failures, "attach retry: rental switch keeps failing; rig still mines for the seller");
                        } else {
                            warn!(order = %order.id, error = %format_args!("{e:#}"), failures, "attach retry: rental switch failed; backing off");
                        }
                    }
                }
            }
        });
    }

    async fn swap_upstream(
        self: &Arc<Self>,
        target: UpstreamTarget,
        routing: Routing,
    ) -> anyhow::Result<()> {
        // Hold the switch lock for the whole swap so concurrent switches run
        // strictly one after another (the last to acquire wins). Released on
        // return.
        let _switch = self.switch.lock().await;
        if self.inner.lock().await.retired {
            bail!("rig is retired");
        }
        // Snapshot the channels to re-open (down_channel_id + spec) + worker.
        // Each channel carries the downstream group id its miner already knows —
        // the new upstream re-issues its own group ids, and each must be mapped
        // back onto the one the miner of THAT channel was told. Carried per
        // channel rather than once per connection: the pool may run several
        // groups here, and the swap must not merge them.
        let (specs, generation, label, members) = {
            let mut i = self.inner.lock().await;
            i.generation_counter += 1;
            let specs: Vec<(u32, u32, OpenSpec, u32, DeviceEstimate)> = i
                .channels
                .iter()
                .map(|c| {
                    (
                        c.down_channel_id,
                        c.owner,
                        c.spec.clone(),
                        c.down_group_id,
                        c.gate.device(),
                    )
                })
                .collect();
            (
                specs,
                i.generation_counter,
                i.label.clone(),
                // Members don't change across an upstream swap; snapshot their
                // sinks (cheap Sender clones) to re-point each one after.
                i.members.clone(),
            )
        };
        // user_identity on the new pool: its account + the miner's worker, tagged.
        let up_ident = crate::proto::relay::upstream_worker(&target.user, &label);
        // Zero channels is NOT an error: the supervisor or a switch retry can
        // swap a rig while its only member is mid-reconnect (the empty
        // grace-window hull between the last member leaving and the next
        // attaching). The new upstream is still connected and installed as
        // `active` + `routing` below (the re-open and re-point loops are no-ops
        // on empty `specs`), so the member that attaches next bundles onto the
        // pool the rig now routes to.

        // Native first: re-open on SV2; if the new pool doesn't answer as SV2,
        // it's an SV1 buyer pool → translate the switch onto it. But an
        // unreachable pool is NOT an SV1 pool: fail, so the supervisor keeps
        // retrying on SV2 instead of downgrading for the rest of the session.
        let (mut read, mut write) = match probe_sv2(&target).await {
            Ok(c) => c,
            Err(f) => {
                f.allow_translation(&target)?;
                return self
                    .swap_to_sv1_translate(target, routing, generation, up_ident)
                    .await;
            }
        };
        let mut new_channels = Vec::with_capacity(specs.len());
        let mut up_to_down = std::collections::HashMap::new();
        let mut group_down = std::collections::HashMap::new();
        let mut repoint = Vec::with_capacity(specs.len());
        // Frames the pool sends for an already-opened channel while we are still
        // opening the next one — its initial job + prev-hash. Accumulated across
        // the whole loop and handed to the steady reader below.
        let mut deferred: Vec<Sv2Frame> = Vec::new();
        for (down_cid, owner, spec, down_group_id, device) in &specs {
            let up_req = self.inner.lock().await.take_up_req();
            let info = open_on(
                &mut read,
                &mut write,
                spec,
                up_req,
                &up_ident,
                &mut deferred,
            )
            .await
            .with_context(|| format!("switch reopen channel {down_cid}"))?;
            up_to_down.insert(info.up_channel_id, *down_cid);
            // Remap the new pool's group id onto the downstream group id THIS
            // channel's miner already knows, so its group-broadcast jobs keep
            // reaching it after the switch. Two channels the old pool had in
            // different groups keep two ids even if the new pool merges them:
            // each miner still only hears about its own.
            let up_group_id = if spec.is_extended() {
                info.group_channel_id
            } else {
                0
            };
            if up_group_id != 0 {
                if *down_group_id == 0 {
                    warn!(
                        worker = %label,
                        down_cid,
                        "extended channel grouped on new upstream but was ungrouped before — group jobs may be dropped"
                    );
                } else {
                    group_down.insert(up_group_id, *down_group_id);
                }
            }
            let gate = spec
                .gate(
                    info.extranonce_prefix.clone(),
                    info.extranonce_size,
                    Some(&info.target),
                )
                .with_device(*device);
            new_channels.push(Channel {
                extranonce_prefix: info.extranonce_prefix.clone(),
                down_channel_id: *down_cid,
                up_channel_id: info.up_channel_id,
                spec: spec.clone(),
                unanswered: Unanswered::new(),
                next_seq: FIRST_REQUEST_ID,
                owner: *owner,
                up_group_id,
                down_group_id: *down_group_id,
                pool_group_id: info.group_channel_id,
                gate,
            });
            repoint.push((*down_cid, *owner, info.extranonce_prefix));
        }

        let (to_up, up_rx) = mpsc::unbounded_channel();

        let abandoned: Vec<(u32, u32)> = {
            let mut i = self.inner.lock().await;
            // Retired while this swap was connecting: install nothing, the
            // new connection is dropped here.
            if i.retired {
                bail!("rig is retired");
            }
            // Reader spawned inside the lock — see `Inner::install_active` for
            // why that ordering is required.
            let writer = spawn_writer(write, up_rx);
            let reader = spawn_upstream_reader(self.clone(), generation, read, deferred);
            i.install_active(generation, target.clone(), to_up, reader, writer);
            i.channels = new_channels;
            i.up_to_down = up_to_down;
            i.group_down = group_down;
            let abandoned = i.take_pending_opens();
            i.routing = routing;
            // Back on a native SV2 upstream: this rig can multiplex again.
            // Left set, `attach_member` would refuse every same-rig miner and
            // the rig would split into standalone sessions. Reaching here
            // means `probe_sv2` accepted the target: the SV1 case returned
            // through `swap_to_sv1_translate` above.
            i.translating = false;
            // Re-point every channel: new extranonce prefix + target. The new
            // upstream then streams jobs + prev-hash per channel, which the
            // reader forwards. Downstream channel ids are unchanged, so the
            // miner does not reconnect. Sent under the lock with each gate's
            // target as it stands now, so a target the new reader already
            // sent is not overwritten by an older one.
            for (down_cid, owner, prefix) in repoint {
                let target = i
                    .channels
                    .iter()
                    .find(|c| c.down_channel_id == down_cid)
                    .map(|c| c.gate.downstream_target());
                if let (Some(sink), Some(target)) = (members.get(&owner), target) {
                    if let Ok(f) = set_extranonce_prefix(down_cid, prefix) {
                        let _ = sink.send(f);
                    }
                    if let Ok(f) = set_target(down_cid, target.to_vec()) {
                        let _ = sink.send(f);
                    }
                }
            }
            abandoned
        };
        refuse_abandoned_opens(&members, abandoned);
        info!(upstream = %target.url, generation, channels = specs.len(), "sv2 upstream switched");
        Ok(())
    }

    /// Forward an upstream frame to the miner (channel-id remapped), crediting
    /// the hashrate window on accepted shares and finalizing additional channel
    /// opens.
    async fn on_upstream_frame(&self, generation: u64, mut frame: Sv2Frame) {
        let mt = wire::msg_type(&frame);
        let mut i = self.inner.lock().await;
        if generation != i.active.generation {
            return; // stale upstream (already swapped away)
        }
        i.heard = Instant::now();

        // A channel opened mid-session succeeded upstream.
        if mt == mining::MESSAGE_TYPE_OPEN_EXTENDED_MINING_CHANNEL_SUCCESS
            || mt == mining::MESSAGE_TYPE_OPEN_STANDARD_MINING_CHANNEL_SUCCESS
        {
            if let Some(info) = parse_open_success(&mut frame) {
                i.open_answered(info.request_id, true);
                if let Some((member, spec)) = i.pending.remove(&info.request_id) {
                    i.channel_opened(member, spec, info);
                } else if let Ok(f) = close_channel_upstream(info.up_channel_id) {
                    // The miner that asked is gone.
                    let _ = i.active.to_up.send(f);
                }
            }
            return;
        }
        // An additional open was rejected. The one that asked may be gone.
        if mt == mining::MESSAGE_TYPE_OPEN_MINING_CHANNEL_ERROR {
            if let Some((req, _)) = parse_open_error(&mut frame) {
                i.open_answered(req, false);
                i.open_refused(req);
            }
            return;
        }

        if !wire::is_channel_scoped(mt) {
            debug!(mt, "dropping non-channel-scoped upstream message");
            return;
        }

        let Some(up_cid) = wire::read_channel_id(&mut frame) else {
            debug!(
                mt,
                "channel-scoped upstream frame too short for a channel_id; dropping"
            );
            return;
        };

        // Trace job/prev-hash flow (job_id = bytes 4..8) at debug level: lets us
        // confirm extended jobs + their SetNewPrevHash reach the miner with
        // matching ids + channel mapping (incl. the group_channel_id remap).
        if matches!(
            mt,
            mining::MESSAGE_TYPE_NEW_MINING_JOB
                | mining::MESSAGE_TYPE_NEW_EXTENDED_MINING_JOB
                | mining::MESSAGE_TYPE_MINING_SET_NEW_PREV_HASH
        ) {
            let job_id = {
                let p = frame.payload();
                if p.len() >= 8 {
                    u32::from_le_bytes([p[4], p[5], p[6], p[7]])
                } else {
                    0
                }
            };
            debug!(
                worker = %i.label,
                mt,
                up_cid,
                down_cid = ?i.up_to_down.get(&up_cid),
                job_id,
                "sv2 job/prev-hash upstream→miner"
            );
        }

        // The miners' gates mirror every job and prev-hash their miners hash.
        match mt {
            mining::MESSAGE_TYPE_NEW_EXTENDED_MINING_JOB => {
                if let Some(job) = parse_new_extended_job(&mut frame) {
                    for c in i.channels_for_up(up_cid) {
                        c.gate.on_extended_job(job.clone());
                    }
                    i.group_job_to_standard(up_cid, &job);
                }
            }
            mining::MESSAGE_TYPE_NEW_MINING_JOB => {
                if let Some(job) = parse_new_mining_job(&mut frame) {
                    for c in i.channels_for_up(up_cid) {
                        c.gate.on_standard_job(job.clone());
                    }
                }
            }
            mining::MESSAGE_TYPE_MINING_SET_NEW_PREV_HASH => {
                if let Some(prev) = parse_set_new_prev_hash(&mut frame) {
                    for c in i.channels_for_up(up_cid) {
                        c.gate.on_prev_hash(prev.clone());
                    }
                    i.group_prev_hash_to_standard(up_cid, &prev);
                }
            }
            mining::MESSAGE_TYPE_SET_EXTRANONCE_PREFIX => {
                if let Some(prefix) = parse_set_extranonce_prefix(&mut frame) {
                    for c in i.channels_for_up(up_cid) {
                        c.gate.set_extranonce_prefix(prefix.clone());
                        c.extranonce_prefix.clone_from(&prefix);
                    }
                }
            }
            _ => {}
        }

        // The pool's target is the gate's upstream bound. The miner hears its own target, and only when it moved,
        // so the pool's SetTarget itself goes no further.
        if mt == mining::MESSAGE_TYPE_SET_TARGET {
            if let Some(target) = parse_set_target(&mut frame) {
                let diff = translate::difficulty_from_target(&target);
                debug!(worker = %i.label, up_cid, diff, "sv2 SetTarget from upstream");
                let mut retarget = Vec::new();
                for c in i.channels_for_target(up_cid) {
                    if let Some(t) = c.gate.set_upstream_target(&target) {
                        retarget.push((c.owner, c.down_channel_id, t));
                    }
                }
                for (owner, down_cid, t) in retarget {
                    if let (Some(sink), Ok(f)) =
                        (i.member_sink(owner), set_target(down_cid, t.to_vec()))
                    {
                        let _ = sink.send(f);
                    }
                }
            }
            return;
        }

        // Bill what the pool accepted, and keep a reject for the rental's pool
        // health. An answer for a channel that is closed is neither: a reject
        // answers shares a departed miner had queued, their jobs long gone.
        let inner = &mut *i;
        let channel = inner
            .channels
            .iter_mut()
            .find(|c| c.up_channel_id == up_cid);
        if let Some(c) = channel {
            // Either answer goes back under the miner's own sequence number.
            if let Some((seq, code)) = parse_submit_error(&mut frame) {
                let Some(share) = take_one(&mut c.unanswered, seq) else {
                    // Nothing waits for it, and the miner would take the number
                    // for one of its own.
                    return;
                };
                if let Some(order_id) = inner.routing.order_id() {
                    self.orders
                        .note_rejected(order_id, code, share.worth.proven);
                }
                wire::rewrite_sequence_number(&mut frame, share.miner_seq);
            } else if let Some((last_seq, count)) = parse_submit_success(&mut frame) {
                let acked = take_acked(&mut c.unanswered, last_seq, count);
                if let Some(last) = acked.last() {
                    wire::rewrite_sequence_number(&mut frame, last.miner_seq);
                }
                let worth = acked.iter().map(|share| share.worth).collect();
                inner.book(Acked::new(worth, count), &self.orders);
            }
        }

        // Forward with the channel id remapped. A frame addressed to a group id
        // (the pool's group-broadcast job + prev-hash) goes to the members of THAT
        // group; a per-channel frame routes only to its owner.
        let recipients = i.group_recipients(up_cid);
        // A Standard miner knows of no group, so it hears of its channel's end.
        let standard = i.standard_in_group(up_cid);
        let standard: Vec<_> = standard.map(|c| (c.down_channel_id, c.owner)).collect();
        if !recipients.is_empty() {
            // Group-broadcast job. Only Extended channels are grouped — Standard
            // members are ungrouped, get their work per channel, and must NOT
            // receive a group-addressed NewExtendedMiningJob (a header-only device
            // cannot process it); `group_recipients` filters them out.
            //
            // One write per distinct downstream group, not one per rig: a member
            // whose channel sits in a different group must not see this job at
            // all. It is built for its own group's extranonce layout, so the
            // wrong member would hash a coinbase it reconstructs differently and
            // every share it finds would be rejected.
            for (down_group_id, member) in recipients {
                if let Some(sink) = i.members.get(&member) {
                    let mut f = frame.clone();
                    wire::rewrite_channel_id(&mut f, down_group_id);
                    let _ = sink.send(f);
                }
            }
        } else if let Some(&down_cid) = i.up_to_down.get(&up_cid) {
            wire::rewrite_channel_id(&mut frame, down_cid);
            if let Some(sink) = i.member_sink_for_up(up_cid) {
                let _ = sink.send(frame.clone());
            } else {
                debug!(up_cid, down_cid, "no member owns this channel; dropping");
            }
        } else if standard.is_empty() {
            debug!(up_cid, "no channel mapping for upstream frame; dropping");
        }
        if mt == mining::MESSAGE_TYPE_CLOSE_CHANNEL {
            for (down_cid, owner) in standard {
                wire::rewrite_channel_id(&mut frame, down_cid);
                if let Some(sink) = i.member_sink(owner) {
                    let _ = sink.send(frame.clone());
                }
            }
            let before = i.channels.len();
            let closes = |c: &&Channel| c.is_closed_by(up_cid);
            if before > 0 && i.channels.iter().filter(closes).count() == before {
                i.note_short_life(&self.orders);
            }
            i.remove_channel(up_cid);
            // Told or not, a miner may leave it at that. Dropped, it comes back
            // and gets a channel.
            self.reconnect_members(i.members_without_channel());
            if i.channels.is_empty() && !i.members.is_empty() {
                // Here again only if the fallback is no better.
                warn!(worker = %i.label, "the pool closed the rig's last channel");
                i.upstream_alive = false;
                i.active.reader.abort();
                let _ = self.died_tx.send(generation);
            }
        }
    }

    pub async fn status(&self) -> SessionStatus {
        let i = self.inner.lock().await;
        i.delivery.status(
            &i.label,
            &i.routing,
            &i.active.target.url,
            control::Protocol::Sv2,
        )
    }

    /// The upstream of `generation` ended; if it is still the active one, its
    /// shares stop counting as a rental's sign of life until the next install.
    async fn mark_upstream_dead(&self, generation: u64) {
        let mut i = self.inner.lock().await;
        if i.active.generation == generation {
            i.note_short_life(&self.orders);
            i.upstream_alive = false;
        }
    }

    /// Leave the upstream of `generation`, of no use to its rental because of
    /// `why`, if it has one.
    async fn leave_pool(&self, generation: u64, why: &'static str) {
        let mut i = self.inner.lock().await;
        if i.active.generation == generation {
            i.upstream_alive = false;
            if let Some(order_id) = i.routing.order_id() {
                self.orders.leave_pool(order_id, &i.active.target, why);
            }
        }
    }

    async fn worker_label(&self) -> String {
        self.inner.lock().await.label.clone()
    }

    pub(crate) fn orders(&self) -> &OrderStore {
        &self.orders
    }

    /// Whether the rig's upstream is an SV1 pool reached via translation (can't
    /// multiplex extra channels, so it can't take bundled members).
    async fn is_translating(&self) -> bool {
        self.inner.lock().await.translating
    }

    /// Attach a same-rig miner connection as a new member and open its first
    /// channel on the shared upstream. The steady reader finalizes the open and
    /// routes the OpenSuccess back to this member. Returns the member id, or
    /// `None` if the rig can't take more members (SV1-translated upstream).
    async fn attach_member(
        &self,
        sink: mpsc::UnboundedSender<Sv2Frame>,
        spec: &OpenSpec,
    ) -> Option<(u32, OpenAnswer)> {
        let mut i = self.inner.lock().await;
        if i.translating {
            return None;
        }
        let member = i.add_member(sink);
        let answer = i.open_upstream_channel(member, spec).unwrap_or_else(|e| {
            // The connection is gone: as good as a refusal.
            warn!(error = %format_args!("{e:#}"), "attach: additional channel open failed");
            let (refuse, answer) = oneshot::channel();
            let _ = refuse.send(false);
            (i.active.generation, 0, answer)
        });
        Some((member, answer))
    }

    /// Detach a member: close its channels on the shared upstream (so the pool
    /// drops just this member from the group) and forget its channels/pending.
    /// Returns true if this was the last member, so the caller tears the rig down.
    async fn detach_member(&self, member: u32) -> bool {
        let mut i = self.inner.lock().await;
        i.members.remove(&member);
        let up_cids: Vec<u32> = i
            .channels
            .iter()
            .filter(|c| c.owner == member)
            .map(|c| c.up_channel_id)
            .collect();
        // A translated upstream's writer passes only shares to the SV1 pool,
        // so the close is dropped there; on an SV2 upstream it releases the
        // channel.
        for up in up_cids {
            if let Ok(f) = close_channel_upstream(up) {
                let _ = i.active.to_up.send(f);
            }
            i.up_to_down.remove(&up);
        }
        i.channels.retain(|c| c.owner != member);
        i.pending.retain(|_, (m, _)| *m != member);
        i.members.is_empty()
    }
}

// ── SV1 upstream translator (combo 4): SV2 miner ↔ SV1 buyer pool ────
//
// The buyer pool may speak SV1 behind an SV2 miner. The proxy is the SV1 client
// to the pool and synthesizes the miner-facing SV2 channel: the SV1 extranonce1
// becomes the channel's extranonce_prefix, `mining.notify` becomes a future
// `NewExtendedMiningJob` + `SetNewPrevHash` (SV2 §7 order), `mining.set_difficulty`
// becomes `SetTarget`, the miner's `SubmitSharesExtended` becomes a `mining.submit`,
// and the pool's result becomes `SubmitSharesSuccess`/`SubmitSharesError`. One
// Extended channel per SV1 connection (a single extranonce1); Standard channels
// and additional channels are refused (loudly), not silently dropped.

/// An SV1 pool connection for translation, positioned after the handshake.
struct Sv1UpConn {
    read: Lines<OwnedReadHalf>,
    write: OwnedWriteHalf,
    extranonce1: Vec<u8>,
    extranonce2_size: u16,
    version_rolling: VersionRolling,
    /// The pool's difficulty from the handshake, `None` when it sets one only
    /// after the authorize.
    initial_diff: Option<f64>,
    /// `set_difficulty`/`notify` notifications seen during the handshake (the
    /// initial difficulty + first job), replayed to the reader on start.
    prelude: Vec<String>,
}

/// A job the translator built for the miner, either channel kind.
enum TranslatedJob {
    Extended(mining::NewExtendedMiningJobOwned),
    Standard(mining::NewMiningJobOwned),
}

/// Per-job state the proxy must remember to translate the miner's submit back to
/// the pool: the pool's string job id, and (Standard only) the `extranonce2` the
/// proxy chose when it built that job's coinbase (a Standard submit carries none).
#[derive(Clone)]
struct Sv1JobInfo {
    version: u32,
    sv1_job_id: String,
    extranonce2: Option<Vec<u8>>,
}

/// How many translated jobs a share may still arrive for.
const TRANSLATED_JOBS: u32 = 64;

/// Shared state between the two SV1-translate driver tasks.
#[derive(Default)]
struct Sv1UpState {
    version_rolling: VersionRolling,
    user_name: String,
    /// Extended channel (miner rolls its own extranonce) vs Standard (the proxy
    /// assembles the coinbase + folds the merkle root and rolls the extranonce2).
    extended: bool,
    /// The SV1 pool's fixed extranonce1 (the coinbase prefix for Standard builds).
    extranonce1: Vec<u8>,
    /// The extranonce2 byte length the SV1 pool allows.
    extranonce2_size: u16,
    /// Rolls a distinct extranonce2 per Standard job → distinct merkle roots.
    next_extranonce2: u64,
    next_job_id: u32,
    job_map: HashMap<u32, Sv1JobInfo>,
    /// The prev-hash of the last job.
    prev_hash: Option<U256Owned>,
}

impl Sv1UpState {
    /// The share `seq` on `job_id` as the pool's `mining.submit`. The session
    /// numbers the shares, so that is the request id too.
    fn submit(
        &self,
        seq: u32,
        job_id: u32,
        mut share: Sv2Share,
    ) -> anyhow::Result<client_to_server::Submit> {
        let job = self.job(job_id)?;
        if let Some(chosen) = job.extranonce2 {
            share.extranonce2 = chosen;
        }
        let mask = self.rolled(share.version, job.version)?;
        let user = self.user_name.clone();
        translate::sv2_submit_to_sv1(share, user, job.sv1_job_id, seq.into(), mask)
    }

    /// The mask to send the version bits of a share with, `None` to leave them
    /// out. A share that rolled other bits than the pool allows has a header the
    /// pool would not arrive at.
    fn rolled(&self, version: u32, job: u32) -> anyhow::Result<Option<u32>> {
        let mask = self.version_rolling.mask();
        if (version ^ job) & !mask != 0 {
            bail!("version {version:08x} rolls more of {job:08x} than the pool allows");
        }
        Ok(match self.version_rolling {
            VersionRolling::Granted(mask) => Some(mask),
            // Without having agreed to them the pool gets them only when needed.
            VersionRolling::Silent if version != job => Some(mask),
            VersionRolling::Silent | VersionRolling::Refused => None,
        })
    }

    fn job(&self, id: u32) -> anyhow::Result<Sv1JobInfo> {
        let job = self.job_map.get(&id).cloned();
        job.ok_or_else(|| anyhow!("job {id} is gone"))
    }
}

/// Connect an SV1 pool for translation: the shared SV1 handshake with the
/// proxy's own version-rolling `configure`, plus what the translator needs from
/// it (granted version mask, extranonce as bytes, initial difficulty). Refuses a
/// pool that cannot serve the channel `spec` asks for.
async fn connect_sv1_upstream(
    target: &UpstreamTarget,
    user_identity: &str,
    spec: &OpenSpec,
) -> anyhow::Result<Sv1UpConn> {
    let conn = sv1::connect_pool(target, Some(user_identity)).await?;
    // The miner on a Standard channel cannot be told not to roll the version.
    let mask = conn.version_rolling.mask();
    if !spec.is_extended() && mask != translate::VERSION_ROLLING_MASK {
        bail!("the pool allows version bits {mask:08x} only, and a standard channel rolls more");
    }
    let initial_diff = conn
        .prelude
        .iter()
        .rev()
        .find_map(|l| translate::set_difficulty_from_line(l));
    Ok(Sv1UpConn {
        extranonce1: Vec::<u8>::from_hex(&conn.extranonce1)
            .map_err(|e| anyhow!("bad extranonce hex: {e}"))?,
        extranonce2_size: conn.extranonce2_size as u16,
        read: conn.read,
        write: conn.write,
        version_rolling: conn.version_rolling,
        initial_diff,
        prelude: conn.prelude,
    })
}

fn share_rejected(channel_id: u32, sequence_number: u32) -> MiningOwned {
    MiningOwned::SubmitSharesError(mining::SubmitSharesErrorOwned {
        channel_id,
        sequence_number,
        error_code: Str0255Owned::try_from("rejected".to_string()).expect("short text"),
    })
}

/// Writer: the miner's share frames → SV1 `mining.submit` lines. A share that
/// cannot be translated reaches no pool, so the miner is told.
fn spawn_sv1_translate_writer(
    session: Arc<Sv2Session>,
    generation: u64,
    down_cid: u32,
    mut write: OwnedWriteHalf,
    state: Arc<Mutex<Sv1UpState>>,
    mut rx: mpsc::UnboundedReceiver<Sv2Frame>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        while let Some(mut f) = rx.recv().await {
            let mt = wire::msg_type(&f);
            let (seq, submit) = {
                let s = state.lock().await;
                match Mining::try_from((mt, f.payload())) {
                    Ok(Mining::SubmitSharesExtended(m)) => {
                        let share = Sv2Share {
                            extranonce2: m.extranonce.as_bytes().to_vec(),
                            ntime: m.ntime,
                            nonce: m.nonce,
                            version: m.version,
                        };
                        (
                            m.sequence_number,
                            s.submit(m.sequence_number, m.job_id, share),
                        )
                    }
                    Ok(Mining::SubmitSharesStandard(m)) => {
                        let share = Sv2Share {
                            extranonce2: Vec::new(),
                            ntime: m.ntime,
                            nonce: m.nonce,
                            version: m.version,
                        };
                        (
                            m.sequence_number,
                            s.submit(m.sequence_number, m.job_id, share),
                        )
                    }
                    _ => continue, // only shares cross to the SV1 pool
                }
            };
            let line = match submit {
                Ok(submit) => translate::submit_to_line(submit),
                Err(e) => {
                    debug!(error = %format_args!("{e:#}"), "sv2→sv1 submit not translatable");
                    session
                        .refuse_untranslatable(generation, down_cid, seq)
                        .await;
                    continue;
                }
            };
            if write.write_all(line.as_bytes()).await.is_err() {
                break;
            }
        }
    })
}

/// Reader: SV1 pool lines → synthesized SV2 frames for the miner (jobs, target,
/// share results), plus accounting. Processes the handshake `prelude` first.
fn spawn_sv1_translate_reader(
    session: Arc<Sv2Session>,
    generation: u64,
    mut read: Lines<OwnedReadHalf>,
    state: Arc<Mutex<Sv1UpState>>,
    down_cid: u32,
    prelude: Vec<String>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        for line in prelude {
            handle_sv1_line(&session, generation, &state, down_cid, line.trim()).await;
        }
        let mut last = String::new();
        let reason = loop {
            let line = match read.next_line().await {
                Ok(Some(line)) => line,
                Ok(None) => break "closed by pool".to_string(),
                Err(e) => break e.to_string(),
            };
            let l = line.trim();
            if l.is_empty() {
                continue;
            }
            last.clear();
            last.extend(l.chars().take(300));
            if let Some(why) = RpcMessage::parse(l).ok().and_then(|m| m.ends_upstream()) {
                session.leave_pool(generation, why).await;
                break why.to_string();
            }
            if RpcMessage::parse(l)
                .is_ok_and(|m| m.method.as_deref() == Some("mining.set_extranonce"))
            {
                // The translated channel is built around the old one.
                break "the pool changes the extranonce".to_string();
            }
            handle_sv1_line(&session, generation, &state, down_cid, l).await;
        };
        // Pool closed/errored (an intentional swap aborts this task first).
        warn!(gen = generation, %reason, last_line = %last, "sv1 upstream connection ended");
        session.mark_upstream_dead(generation).await;
        let _ = session.died_tx.send(generation);
    })
}

async fn handle_sv1_line(
    session: &Arc<Sv2Session>,
    generation: u64,
    state: &Arc<Mutex<Sv1UpState>>,
    down_cid: u32,
    line: &str,
) {
    // mining.notify → a job (+ SetNewPrevHash on a clean/first job). Extended:
    // pass the coinbase parts through (the miner folds). Standard: the proxy
    // chooses an extranonce2, assembles the coinbase + folds the merkle root.
    if let Some(notify) = translate::notify_from_line(line) {
        let (sv2_job_id, as_future, vra, extended, en1, en2) = {
            let mut s = state.lock().await;
            let jid = s.next_job_id;
            s.next_job_id = s.next_job_id.wrapping_add(1);
            s.job_map.remove(&jid.wrapping_sub(TRANSLATED_JOBS));
            let as_future = translate::is_new_block(&notify, &mut s.prev_hash);
            // SV2 has only yes and no. Its yes covers a few bits more than SV1's
            // mask; a share that rolls those is refused here.
            let vra = s.version_rolling == VersionRolling::Granted(translate::VERSION_ROLLING_MASK);
            if s.extended {
                s.job_map.insert(
                    jid,
                    Sv1JobInfo {
                        version: notify.version.0,
                        sv1_job_id: notify.job_id.clone(),
                        extranonce2: None,
                    },
                );
                (jid, as_future, vra, true, Vec::new(), Vec::new())
            } else {
                let mut e2 = vec![0u8; s.extranonce2_size as usize];
                let counter = s.next_extranonce2.to_le_bytes();
                s.next_extranonce2 = s.next_extranonce2.wrapping_add(1);
                let n = e2.len().min(counter.len());
                e2[..n].copy_from_slice(&counter[..n]);
                let en1 = s.extranonce1.clone();
                s.job_map.insert(
                    jid,
                    Sv1JobInfo {
                        version: notify.version.0,
                        sv1_job_id: notify.job_id.clone(),
                        extranonce2: Some(e2.clone()),
                    },
                );
                (jid, as_future, vra, false, en1, e2)
            }
        };
        let built = if extended {
            translate::sv1_notify_to_sv2_job(&notify, down_cid, sv2_job_id, as_future, vra)
                .map(|(j, p)| (TranslatedJob::Extended(j), p))
        } else {
            translate::sv1_notify_to_sv2_standard_job(
                &notify, down_cid, sv2_job_id, &en1, &en2, as_future,
            )
            .map(|(j, p)| (TranslatedJob::Standard(j), p))
        };
        match built {
            Ok((job, prev)) => {
                let job_frame = match &job {
                    TranslatedJob::Extended(j) => wire::frame_from(AnyMessageOwned::Mining(
                        MiningOwned::NewExtendedMiningJob(j.clone()),
                    )),
                    TranslatedJob::Standard(j) => wire::frame_from(AnyMessageOwned::Mining(
                        MiningOwned::NewMiningJob(j.clone()),
                    )),
                };
                let mut frames = vec![job_frame];
                if let Some(p) = prev.clone() {
                    frames.push(wire::frame_from(AnyMessageOwned::Mining(
                        MiningOwned::SetNewPrevHash(p),
                    )));
                }
                session
                    .track_translate_job(generation, down_cid, job, prev, frames)
                    .await;
            }
            Err(e) => warn!(error = %format_args!("{e:#}"), "sv1→sv2 job translation failed"),
        }
        return;
    }
    // mining.set_difficulty → the gate's upstream bound; the miner hears its
    // own target, and only when that moved.
    if let Some(diff) = translate::set_difficulty_from_line(line) {
        session.set_translate_diff(generation, down_cid, diff).await;
        return;
    }
    // A submit response → SubmitSharesSuccess / SubmitSharesError for the miner.
    if let Ok(m) = RpcMessage::parse(line) {
        if m.method.is_some() {
            return;
        }
        let id = m.id.as_ref().and_then(Value::as_u64);
        let Some(seq) = id.and_then(|id| u32::try_from(id).ok()) else {
            return;
        };
        let rejected = match &m.result {
            Some(Value::Bool(true)) => None,
            _ => Some(m.reject_reason()),
        };
        if let Some(reason) = &rejected {
            warn!(error = %reason, "sv1 pool rejected a share");
        }
        session
            .translate_answered(generation, down_cid, seq, rejected)
            .await;
    }
}

impl Sv2Session {
    /// The SV1 pool's `set_difficulty` moves the gate's upstream bound; tell
    /// the miner its new target when that moved too.
    async fn set_translate_diff(&self, generation: u64, down_cid: u32, diff: f64) {
        let mut i = self.inner.lock().await;
        if generation != i.active.generation {
            return;
        }
        let Some(c) = i
            .channels
            .iter_mut()
            .find(|c| c.down_channel_id == down_cid)
        else {
            return;
        };
        let moved = c
            .gate
            .set_upstream_target(&translate::target_from_difficulty(diff));
        // Sent under the lock that moved the gate, so the miner sees targets in
        // the order the gate produced them.
        if let (Some(t), Some(sink)) = (moved, i.members.values().next()) {
            if let Ok(f) = set_target(down_cid, t.to_vec()) {
                let _ = sink.send(f);
            }
        }
    }

    /// Mirror a translated job (and its prev-hash) into the channel's gate and
    /// send its `frames` to the miner, under one hold of the lock: the targets
    /// the gate records for the job are the ones in force when it reaches the
    /// miner.
    async fn track_translate_job(
        &self,
        generation: u64,
        down_cid: u32,
        job: TranslatedJob,
        prev: Option<mining::SetNewPrevHashOwned>,
        frames: Vec<Sv2Frame>,
    ) {
        let mut i = self.inner.lock().await;
        if generation != i.active.generation {
            return;
        }
        if let Some(c) = i
            .channels
            .iter_mut()
            .find(|c| c.down_channel_id == down_cid)
        {
            match job {
                TranslatedJob::Extended(j) => c.gate.on_extended_job(j),
                TranslatedJob::Standard(j) => c.gate.on_standard_job(j),
            }
            if let Some(p) = prev {
                c.gate.on_prev_hash(p);
            }
        }
        // SV1 translation carries a single channel/member; deliver to it.
        if let Some(sink) = i.members.values().next() {
            for f in frames {
                let _ = sink.send(f);
            }
        }
    }

    /// The SV1 pool answered the share `seq`: bill it when `rejected` is
    /// `None`, else remember the reason on the active rental; and tell the
    /// miner.
    async fn translate_answered(
        &self,
        generation: u64,
        down_cid: u32,
        seq: u32,
        rejected: Option<String>,
    ) {
        let mut guard = self.inner.lock().await;
        let i = &mut *guard;
        let Some(share) = i.take_translated(generation, down_cid, seq) else {
            return;
        };
        let answer = match rejected {
            None => {
                i.book(Acked::new(vec![share.worth], 1), &self.orders);
                // Work units, like the proxy's own answers on this channel.
                MiningOwned::SubmitSharesSuccess(mining::SubmitSharesSuccess {
                    channel_id: down_cid,
                    last_sequence_number: share.miner_seq,
                    new_submits_accepted_count: 1,
                    new_shares_sum: share.worth.billed.round().max(1.0) as u64,
                })
            }
            Some(reason) => {
                if let Some(order_id) = i.routing.order_id() {
                    self.orders
                        .note_rejected(order_id, reason, share.worth.proven);
                }
                share_rejected(down_cid, share.miner_seq)
            }
        };
        i.send_translated(answer);
    }

    /// The translator could not send the share `seq`: it reaches no pool, so
    /// the miner is told and nothing waits for an answer.
    async fn refuse_untranslatable(&self, generation: u64, down_cid: u32, seq: u32) {
        let mut i = self.inner.lock().await;
        if let Some(share) = i.take_translated(generation, down_cid, seq) {
            i.send_translated(share_rejected(down_cid, share.miner_seq));
        }
    }

    /// Connect `target` (protocol auto-detected) and install it as the initial
    /// upstream: SV2 passthrough, or SV1 translation.
    async fn connect_and_install_initial(
        self: &Arc<Self>,
        target: UpstreamTarget,
        spec: OpenSpec,
        worker: &str,
        routing: Routing,
        member: u32,
    ) -> anyhow::Result<()> {
        // Native first: try SV2 (reusing its socket on success); if the pool
        // doesn't answer as SV2, it's an SV1 buyer pool → translate.
        // An unreachable pool says nothing about protocols, so it must not buy
        // the miner a permanent downgrade — fail, and let the connect retry.
        let up_ident = crate::proto::relay::upstream_worker(&target.user, worker);
        match probe_sv2(&target).await {
            Ok((read, write)) => {
                self.install_sv2_initial(read, write, spec, &up_ident, target, routing, member)
                    .await
            }
            Err(f) => {
                f.allow_translation(&target)?;
                let conn = connect_sv1_upstream(&target, &up_ident, &spec).await?;
                self.install_sv1_translate_initial(conn, spec, up_ident, target, routing, member)
                    .await
            }
        }
    }

    /// Open the miner's channel on an SV2 pool as `account` and install the
    /// connection. The open carries the login, so a pool that refuses or
    /// ignores it is a failed connect, and the caller's fallback gets its turn.
    #[allow(clippy::too_many_arguments)]
    async fn install_sv2_initial(
        self: &Arc<Self>,
        mut read: Read,
        mut write: Write,
        spec: OpenSpec,
        account: &str,
        target: UpstreamTarget,
        routing: Routing,
        member: u32,
    ) -> anyhow::Result<()> {
        let mut deferred = Vec::new();
        let up_req = self.inner.lock().await.take_up_req();
        let info = open_on(&mut read, &mut write, &spec, up_req, account, &mut deferred).await?;
        let (to_up, up_rx) = mpsc::unbounded_channel::<Sv2Frame>();
        let writer = spawn_writer(write, up_rx);
        let mut i = self.inner.lock().await;
        let reader = spawn_upstream_reader(self.clone(), 0, read, deferred);
        i.install_active(0, target, to_up, reader, writer);
        i.routing = routing;
        i.translating = false;
        i.channel_opened(member, spec, info);
        Ok(())
    }

    /// Install an SV1 translation upstream: open the channel locally (synthesize
    /// the OpenSuccess) and start the driver tasks.
    async fn install_sv1_translate_initial(
        self: &Arc<Self>,
        conn: Sv1UpConn,
        spec: OpenSpec,
        up_ident: String,
        target: UpstreamTarget,
        routing: Routing,
        member: u32,
    ) -> anyhow::Result<()> {
        let (down_cid, sink) = {
            let mut i = self.inner.lock().await;
            let c = i.next_down_cid;
            i.next_down_cid += 1;
            (c, i.member_sink(member).cloned())
        };
        // Reply OpenSuccess to the member before any job (FIFO on its sink): the
        // SV1 extranonce1 is the channel's extranonce_prefix. The builder emits a
        // Standard or Extended success per the channel type the miner opened.
        let pool_target = conn.initial_diff.map(translate::target_from_difficulty);
        let gate = spec.gate(
            conn.extranonce1.clone(),
            conn.extranonce2_size,
            pool_target.as_ref().map(|t| t.as_slice()),
        );
        let info = ChannelInfo {
            request_id: spec.request_id(),
            up_channel_id: down_cid,
            extranonce_prefix: conn.extranonce1.clone(),
            target: gate.downstream_target().to_vec(),
            extranonce_size: conn.extranonce2_size,
            group_channel_id: 0,
        };
        if let Some(sink) = &sink {
            sink.send(open_success_downstream(&spec, down_cid, 0, &info)?)
                .map_err(|_| anyhow!("miner writer gone"))?;
        }
        let channel = Channel::translated(down_cid, member, spec, gate);
        // A fresh session has no earlier upstream, so nothing was pending on it.
        self.install_sv1_translated(conn, up_ident, target, routing, 0, channel)
            .await?;
        Ok(())
    }

    /// Switch the (single) channel onto an SV1 buyer pool via translation.
    async fn swap_to_sv1_translate(
        self: &Arc<Self>,
        target: UpstreamTarget,
        routing: Routing,
        generation: u64,
        up_ident: String,
    ) -> anyhow::Result<()> {
        let (down_cid, owner, spec, members, device) = {
            let i = self.inner.lock().await;
            match i.channels.first() {
                Some(c) => (
                    c.down_channel_id,
                    c.owner,
                    c.spec.clone(),
                    i.members.clone(),
                    c.gate.device(),
                ),
                None => bail!("no channel to switch"),
            }
        };
        let conn = connect_sv1_upstream(&target, &up_ident, &spec)
            .await
            .with_context(|| format!("switch to {}", target.url))?;
        let pool_target = conn.initial_diff.map(translate::target_from_difficulty);
        let gate = spec
            .gate(
                conn.extranonce1.clone(),
                conn.extranonce2_size,
                pool_target.as_ref().map(|t| t.as_slice()),
            )
            .with_device(device);
        let extranonce1 = conn.extranonce1.clone();
        let channel = Channel::translated(down_cid, owner, spec, gate);
        let abandoned = self
            .install_sv1_translated(conn, up_ident, target.clone(), routing, generation, channel)
            .await?;
        // Re-point the channel's owner: new extranonce prefix + target; the
        // reader streams the new pool's first job after. The target is read
        // under the lock as it stands now, so one the reader already sent from
        // the pool's first difficulty is not overwritten by an older one.
        {
            let i = self.inner.lock().await;
            let target = i
                .channels
                .iter()
                .find(|c| c.down_channel_id == down_cid)
                .map(|c| c.gate.downstream_target());
            if let (Some(sink), Some(target)) = (members.get(&owner), target) {
                if let Ok(f) = set_extranonce_prefix(down_cid, extranonce1) {
                    let _ = sink.send(f);
                }
                if let Ok(f) = set_target(down_cid, target.to_vec()) {
                    let _ = sink.send(f);
                }
            }
        }
        refuse_abandoned_opens(&members, abandoned);
        info!(upstream = %target.url, generation, "sv2→sv1 upstream switched (translated)");
        Ok(())
    }

    /// Make the SV1 pool behind `conn` the active upstream, translated onto the
    /// single `channel`. Returns the opens that were still pending on the
    /// upstream it replaces; refuses a retired rig.
    async fn install_sv1_translated(
        self: &Arc<Self>,
        conn: Sv1UpConn,
        up_ident: String,
        target: UpstreamTarget,
        routing: Routing,
        generation: u64,
        channel: Channel,
    ) -> anyhow::Result<Vec<(u32, u32)>> {
        let state = Arc::new(Mutex::new(Sv1UpState {
            version_rolling: conn.version_rolling,
            user_name: up_ident,
            extended: channel.spec.is_extended(),
            extranonce1: conn.extranonce1,
            extranonce2_size: conn.extranonce2_size,
            next_job_id: 1,
            ..Default::default()
        }));
        let mut i = self.inner.lock().await;
        // Retired while this switch was connecting: install nothing, the new
        // connection is dropped here.
        if i.retired {
            bail!("rig is retired");
        }
        let (to_up, up_rx) = mpsc::unbounded_channel::<Sv2Frame>();
        let down_cid = channel.down_channel_id;
        let writer = spawn_sv1_translate_writer(
            self.clone(),
            generation,
            down_cid,
            conn.write,
            state.clone(),
            up_rx,
        );
        // Reader spawned inside the lock — see `Inner::install_active`.
        let reader = spawn_sv1_translate_reader(
            self.clone(),
            generation,
            conn.read,
            state,
            down_cid,
            conn.prelude,
        );
        i.install_active(generation, target, to_up, reader, writer);
        i.channels = vec![channel];
        i.up_to_down = HashMap::from([(down_cid, down_cid)]);
        i.group_down.clear();
        i.routing = routing;
        i.translating = true;
        Ok(i.take_pending_opens())
    }
}

/// Take the rig out of service when its pool does not answer a channel open
/// for [`LOGIN_TIMEOUT`], or refuses one while the rig has no channel: such a
/// pool gives its miners no work, while its connection looks healthy and every
/// miner that comes back would be put onto it again. The miners reconnect and
/// build a fresh rig, which tries the rental's fallback too. While the pool
/// still serves the rig's other channels, only the open is given up.
async fn watch_open(
    ctx: ProxyContext,
    session: Arc<Sv2Session>,
    worker: String,
    (generation, up_req, answer): OpenAnswer,
) {
    let sent = Instant::now();
    let refused = match tokio::time::timeout(LOGIN_TIMEOUT, answer).await {
        Ok(Ok(false)) => true,
        Err(_) => false,
        // Opened, or the upstream was replaced meanwhile.
        Ok(Ok(true) | Err(_)) => return,
    };
    let gate = ctx.sv2_rigs.gate(&worker).await;
    let _hold = gate.lock().await;
    let dropped = {
        let mut i = session.inner.lock().await;
        if i.retired || i.active.generation != generation {
            return;
        }
        // A pool that serves the rig's other miners is not stuck: only the
        // miner that asked goes without.
        if !i.channels.is_empty() && (refused || i.heard > sent) {
            i.open_refused(up_req);
            return;
        }
        // A dead connection is counted by the supervisor already.
        i.routing
            .order_id()
            .filter(|_| i.upstream_alive)
            .map(str::to_string)
    };
    warn!(%worker, refused, "the pool opens no channel; retiring the rig");
    let why = "a channel open the pool did not grant";
    session.leave_pool(generation, why).await;
    if let Some(order_id) = dropped {
        ctx.orders.note_upstream_drop(&order_id);
    }
    session.force_reconnect();
    retire_rig(&ctx.sv2_rigs, &ctx.registry, &session, &worker).await;
}

/// Judge a miner's share frame with its channel's gate. Returns the verdict,
/// the share's sequence number, what it is billed at when the pool accepts it,
/// and whether the gate can follow its job; anything the gate cannot read is
/// forwarded unmeasured.
fn judge_submit(c: &mut Channel, mt: u8, frame: &mut Sv2Frame) -> (Verdict, u32, f64, bool) {
    let (verdict, seq, job_id, billed) = match Mining::try_from((mt, frame.payload())) {
        Ok(Mining::SubmitSharesExtended(share)) => {
            let share = share.into_owned();
            let billed = c.gate.billed(share.job_id);
            let verdict = c.gate.check_extended(&share);
            (verdict, share.sequence_number, share.job_id, billed)
        }
        Ok(Mining::SubmitSharesStandard(share)) => {
            let billed = c.gate.billed(share.job_id);
            let verdict = c.gate.check_standard(&share);
            (verdict, share.sequence_number, share.job_id, billed)
        }
        _ => return (c.gate.unplaced(), 0, c.gate.pool_difficulty(), true),
    };
    (verdict, seq, billed, c.gate.follows(job_id))
}

/// Apply a miner's `UpdateChannel` to its channel's gate. Returns the new
/// miner target when it moved.
fn update_device(i: &mut Inner, down_cid: u32, frame: &mut Sv2Frame) -> Option<[u8; 32]> {
    let c = i
        .channels
        .iter_mut()
        .find(|c| c.down_channel_id == down_cid)?;
    match Mining::try_from((mining::MESSAGE_TYPE_UPDATE_CHANNEL, frame.payload())) {
        Ok(Mining::UpdateChannel(m)) => c
            .gate
            .update_device(m.nominal_hash_rate, m.max_target.as_bytes()),
        _ => None,
    }
}

/// Retarget each channel's miner when its gate's vardiff says so. Runs for the
/// life of the rig.
async fn run_vardiff(session: Arc<Sv2Session>) {
    let mut every = tokio::time::interval(crate::share_gate::VARDIFF_TICK);
    every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        every.tick().await;
        let mut i = session.inner.lock().await;
        let retarget: Vec<(u32, u32, [u8; 32])> = i
            .channels
            .iter_mut()
            .filter_map(|c| c.gate.tick().map(|t| (c.owner, c.down_channel_id, t)))
            .collect();
        for (owner, down_cid, t) in retarget {
            if let (Some(sink), Ok(f)) = (i.member_sink(owner), set_target(down_cid, t.to_vec())) {
                let _ = sink.send(f);
            }
        }
    }
}

/// Answer every open that was pending on a replaced upstream with an error,
/// so the member that asked reopens instead of waiting forever.
fn refuse_abandoned_opens(
    members: &HashMap<u32, mpsc::UnboundedSender<Sv2Frame>>,
    abandoned: Vec<(u32, u32)>,
) {
    for (member, request_id) in abandoned {
        if let Ok(f) = open_channel_error(request_id, "upstream switched; please reopen") {
            if let Some(sink) = members.get(&member) {
                let _ = sink.send(f);
            }
        }
    }
}

// ── connection handler ──────────────────────────────────────────────

/// Drive one SV2 seller miner end to end.
pub async fn handle_seller_miner_sv2(
    miner: TcpStream,
    peer: String,
    ctx: ProxyContext,
    keys: NoiseKeys,
) -> anyhow::Result<()> {
    let stream = accept_noise_connection(miner, keys.public(), keys.secret(), CERT_VALIDITY)
        .await
        .map_err(|e| anyhow!("downstream noise accept: {e:?}"))?;
    let (mut down_read, down_write) = stream.into_split();

    // 1. Miner SetupConnection.
    let setup = tokio::time::timeout(MINER_LOGIN_TIMEOUT, read_one(&mut down_read))
        .await
        .context("no SetupConnection in time")??;
    if wire::msg_type(&setup) != common::MESSAGE_TYPE_SETUP_CONNECTION {
        bail!("expected SetupConnection from miner");
    }

    // 2. Acknowledge setup (flags=0, permissive). Register-only: no upstream is
    //    contacted yet — it is resolved from the worker in the OpenMiningChannel
    //    below, so SV2 needs no bootstrap/fallback pool at all.
    let (to_miner, to_miner_rx) = mpsc::unbounded_channel::<Sv2Frame>();
    let miner_writer = spawn_writer(down_write, to_miner_rx);
    to_miner
        .send(setup_success(0))
        .map_err(|_| anyhow!("miner writer gone"))?;

    // 3. Miner OpenMiningChannel → capture spec + worker.
    //    No limit here: a translator connects first and opens a channel when
    //    its first miner turns up, whenever that is.
    let mut open_frame = read_one(&mut down_read).await?;
    let MinerOpen { spec, worker } =
        parse_miner_open(&mut open_frame).ok_or_else(|| anyhow!("expected OpenMiningChannel"))?;
    // Asked here as well as under the gate below: a gate is kept per worker
    // name, so only a name that is known may have one.
    let known = ctx.sellers.get(&worker).await?.is_some()
        || ctx
            .orders
            .active_for_worker(&worker, crate::orders::now_ms())
            .await?
            .is_some();
    if !known {
        warn!(%peer, %worker, "rejected unregistered worker (register-only)");
        let _ = to_miner.send(open_channel_error(spec.request_id(), "unknown-user")?);
        bail!("unregistered worker {worker} — register the rig first");
    }

    // 4. Bundle onto this rig's existing SV2 upstream if one is live; else build
    //    a fresh session (which becomes the rig if its upstream ends up SV2).
    //    The per-worker gate serializes create-or-attach so two same-rig miners
    //    connecting at once don't each build an upstream.
    let gate = ctx.sv2_rigs.gate(&worker).await;
    let _hold = gate.lock().await;
    let rig = ctx.sv2_rigs.get(&worker).await;
    // Subscribe to the live rig FIRST: a pool change firing from here on breaks
    // the serve loop below, and one that fired earlier was persisted in the
    // order store before the signal, so the resolve right after sees it.
    let rig_rx = rig.as_ref().map(|r| r.subscribe_reconnect());

    // 5. Register-only: the worker is admitted when it has a registered rig
    //    (its idle pool) OR an active order, the same rule the SV1 relay
    //    applies, so a rented rig is still served while the buyer's order runs.
    //    The first channel opens straight on the buyer's pool if a rental is
    //    active (resume on reconnect without an open-then-switch round-trip),
    //    else on the rig's idle pool. `default_target` stays the idle pool, so a
    //    release/revert returns there; with none, the revert drops the members
    //    instead. Resolved under the gate, so a bundle, a retire and a fresh
    //    build all act on the same state.
    let idle_target = ctx.sellers.default_pool(&worker).await?;
    let active_order = ctx
        .orders
        .active_for_worker(&worker, crate::orders::now_ms())
        .await?;
    let (open_target, routing) = match (&active_order, &idle_target) {
        (Some(o), _) => (
            o.target.clone(),
            Routing::Rented {
                order_id: o.id.clone(),
            },
        ),
        (None, Some(idle)) => (idle.clone(), Routing::Idle),
        (None, None) => {
            warn!(%peer, %worker, "rejected unregistered worker (register-only)");
            let _ = to_miner.send(open_channel_error(spec.request_id(), "unknown-user")?);
            bail!("unregistered worker {worker} — register the rig first");
        }
    };

    let attached = match (rig, rig_rx) {
        (Some(rig), Some(reconnect_rx)) => {
            if rig
                .is_empty_and_stale(active_order.as_ref(), idle_target.as_ref())
                .await
            {
                // A memberless rig only exists to keep its upstream warm for
                // a reconnect onto the SAME pool. Routed elsewhere now, it has
                // nothing to offer: retire it and build fresh below, which
                // connects the right pool (SV2 or translated SV1) in one step.
                // Re-pointing it instead fails for an SV1 target (a translated
                // upstream is built around a channel, and an empty rig has
                // none), and the miner would bundle onto the idle pool until a
                // retry moves the rig and drops it a second time.
                rig.force_reconnect();
                retire_rig(&ctx.sv2_rigs, &ctx.registry, &rig, &worker).await;
                info!(%peer, %worker, "empty rig on a stale upstream retired; connecting fresh");
                None
            } else {
                // Align the rig's shared upstream with the resolve, so this
                // member can't bundle onto a stale pre-rent/post-cancel pool.
                rig.reconcile_routing(active_order.as_ref()).await;
                rig.attach_member(to_miner.clone(), &spec)
                    .await
                    .map(|(member, answer)| {
                        let (ctx, watched, worker) = (ctx.clone(), rig.clone(), worker.clone());
                        tokio::spawn(watch_open(ctx, watched, worker, answer));
                        (rig, member, reconnect_rx)
                    })
            }
        }
        _ => None,
    };

    let (session, member_id, mut reconnect_rx) = match attached {
        Some((rig, member, reconnect_rx)) => {
            drop(_hold);
            info!(%peer, %worker, member, "sv2 miner bundled onto existing rig");
            (rig, member, reconnect_rx)
        }
        None => {
            // Build the session with a placeholder upstream, then connect +
            // install the real one — SV2 passthrough or SV1 translation,
            // auto-detected. On primary failure, fall back to the order's pool.
            let (died_tx, died_rx) = mpsc::unbounded_channel::<u64>();
            let (placeholder_to_up, _placeholder_rx) = mpsc::unbounded_channel::<Sv2Frame>();
            let session = Arc::new(Sv2Session {
                switch: Mutex::new(()),
                died_tx,
                orders: ctx.orders.clone(),
                reconnect: watch::channel(Reconnect::default()).0,
                retry_switch: Arc::new(Mutex::new(())),
                inner: Mutex::new(Inner {
                    active: ActiveUpstream {
                        generation: 0,
                        target: open_target.clone(),
                        to_up: placeholder_to_up,
                        reader: tokio::spawn(async {}), // placeholders, installed below
                        writer: tokio::spawn(async {}),
                    },
                    generation_counter: 0,
                    channels: Vec::new(),
                    up_to_down: std::collections::HashMap::new(),
                    group_down: std::collections::HashMap::new(),
                    pending: std::collections::HashMap::new(),
                    next_down_cid: 1,
                    next_up_req: 1,
                    unanswered: HashMap::new(),
                    installed: Instant::now(),
                    heard: Instant::now(),
                    members: std::collections::HashMap::new(),
                    next_member_id: 1,
                    routing: routing.clone(),
                    default_target: idle_target.clone(),
                    delivery: Delivery::new(),
                    label: worker.clone(),
                    translating: false,
                    supervisor: None,
                    vardiff: None,
                    retired: false,
                    upstream_alive: false,
                    idle_token: 0,
                }),
            });

            // Subscribe before the registry insert below: `reconnect_all` can
            // only reach this session once it's registered, so no pool-change
            // signal can slip between registration and our subscription.
            let reconnect_rx = session.subscribe_reconnect();

            // This connection is the rig's first member; its sink owns the
            // initial channel and receives that channel's per-channel frames.
            let member_id = session.inner.lock().await.add_member(to_miner.clone());

            let install = |target| {
                session.connect_and_install_initial(
                    target,
                    spec.clone(),
                    &worker,
                    routing.clone(),
                    member_id,
                )
            };
            let upstream = match &active_order {
                Some(o) => ctx.orders.connect(o, install).await.map(|(pool, ())| pool),
                None => install(open_target.clone())
                    .await
                    .map(|()| open_target.clone()),
            };
            let upstream = match upstream {
                Ok(pool) => pool,
                Err(e) => {
                    let _ = to_miner.send(open_channel_error(
                        spec.request_id(),
                        "upstream rejected channel open",
                    )?);
                    return Err(e);
                }
            };

            ctx.registry
                .insert(worker.clone(), AnySession::Sv2(session.clone()))
                .await;
            // A rent, cancel or idle-pool edit persisted between the resolve
            // and this registration signalled the sessions registered then,
            // not this one. Resolve again; if the miner's place moved, send it
            // round again so it reconnects onto the right pool.
            let order_now = ctx
                .orders
                .active_for_worker(&worker, crate::orders::now_ms())
                .await;
            let moved = match &order_now {
                Ok(Some(o)) => routing.order_id() != Some(o.id.as_str()),
                // Unknown: the reconnect resolves it again.
                Err(_) => true,
                Ok(None) => {
                    routing.order_id().is_some()
                        || !matches!(
                            ctx.sellers.default_pool(&worker).await,
                            Ok(Some(pool)) if pool == open_target
                        )
                }
            };
            if moved {
                info!(%peer, %worker, "order or idle pool changed while connecting; reconnecting the miner");
                session.force_reconnect();
            }
            // Supervisor and vardiff ticker owned by the rig (aborted only on
            // last-member teardown).
            let supervisor = tokio::spawn(crate::control::supervise_upstream(
                AnySession::Sv2(session.clone()),
                died_rx,
            ));
            let vardiff = tokio::spawn(run_vardiff(session.clone()));
            {
                let mut i = session.inner.lock().await;
                i.supervisor = Some(supervisor);
                i.vardiff = Some(vardiff);
            }

            // Become the bundle target for this worker only if the upstream is SV2
            // (a translated SV1 rig can't multiplex) and the slot is still free.
            if !session.is_translating().await {
                ctx.sv2_rigs
                    .insert_if_absent(&worker, session.clone())
                    .await;
            }
            drop(_hold);
            match &active_order {
                Some(o) => {
                    info!(%peer, %worker, member = member_id, upstream = %upstream.url, order = %o.id, "sv2 relay established (rented)")
                }
                None => {
                    info!(%peer, %worker, member = member_id, upstream = %upstream.url, "sv2 relay established (idle)")
                }
            }
            (session, member_id, reconnect_rx)
        }
    };

    // 7. Downstream loop: open additional channels and forward shares/updates
    //    upstream (channel-id remapped per channel).
    let result: anyhow::Result<()> = async {
        loop {
            let mut frame = tokio::select! {
                biased;
                // Operator-initiated pool change → close the connection so the
                // miner reconnects and re-handshakes against the new upstream.
                _ = reconnect_rx.wait(member_id) => {
                    info!(%peer, %worker, "making the miner reconnect");
                    break;
                }
                read = down_read.read_frame() => match read {
                    Ok(f) => f,
                    Err(_) => break,
                },
            };
            let mt = wire::msg_type(&frame);
            if mt == mining::MESSAGE_TYPE_OPEN_STANDARD_MINING_CHANNEL
                || mt == mining::MESSAGE_TYPE_OPEN_EXTENDED_MINING_CHANNEL
            {
                // Additional channel: forward to the active upstream (account
                // rewritten); the upstream reader finalizes it on success. A
                // translated SV1 upstream carries a single extranonce1, so it
                // can't multiplex extra channels — refuse them loudly.
                if let Some(open) = parse_miner_open(&mut frame) {
                    // One worker per connection, as on SV1: the rig's upstream
                    // is logged in as this worker, and its rental would be
                    // billed for the other one's shares.
                    if open.worker != worker {
                        warn!(%peer, %worker, other = %open.worker, "refused a second worker on one connection");
                        let _ = to_miner.send(open_channel_error(
                            open.spec.request_id(),
                            "this connection already mines as another worker",
                        )?);
                        continue;
                    }
                    let mut i = session.inner.lock().await;
                    if i.translating {
                        drop(i);
                        if let Ok(f) = open_channel_error(
                            open.spec.request_id(),
                            "additional channels are not supported on an SV1 upstream",
                        ) {
                            let _ = to_miner.send(f);
                        }
                        continue;
                    }
                    match i.open_upstream_channel(member_id, &open.spec) {
                        Ok(answer) => {
                            let (ctx, rig) = (ctx.clone(), session.clone());
                            tokio::spawn(watch_open(ctx, rig, worker.clone(), answer));
                        }
                        Err(e) => warn!(%worker, error = %format_args!("{e:#}"), "additional channel open failed"),
                    }
                }
            } else if wire::is_channel_scoped(mt) {
                let is_submit = matches!(
                    mt,
                    mining::MESSAGE_TYPE_SUBMIT_SHARES_STANDARD
                        | mining::MESSAGE_TYPE_SUBMIT_SHARES_EXTENDED
                );
                let mut submit_order: Option<(String, bool)> = None;
                {
                    let mut i = session.inner.lock().await;
                    let Some(down_cid) = wire::read_channel_id(&mut frame) else {
                        debug!(
                            "channel-scoped downstream frame too short for a channel_id; dropping"
                        );
                        continue;
                    };
                    if let Some(up_cid) = i.up_for_down(down_cid) {
                        if mt == mining::MESSAGE_TYPE_UPDATE_CHANNEL {
                            // The device's new nominal hashrate and easiest
                            // target size its miner target too; the pool still
                            // receives the update below.
                            if let Some(t) = update_device(&mut i, down_cid, &mut frame) {
                                if let Ok(f) = set_target(down_cid, t.to_vec()) {
                                    let _ = to_miner.send(f);
                                }
                            }
                        }
                        if is_submit {
                            let inner = &mut *i;
                            let Some(channel) = inner
                                .channels
                                .iter_mut()
                                .find(|c| c.down_channel_id == down_cid)
                            else {
                                continue;
                            };
                            let (verdict, seq, billed, followed) =
                                judge_submit(channel, mt, &mut frame);
                            if let Some(d) = verdict.measured() {
                                let rental = crate::session::live_rental(
                                    &inner.routing,
                                    inner.upstream_alive,
                                );
                                inner.delivery.measured(d, rental, &session.orders);
                                if let Some(order_id) = rental {
                                    session.orders.note_proven(order_id, d, billed);
                                }
                            }
                            if let Verdict::Withhold { measured } = verdict {
                                // Met the miner's target, not the pool's: the
                                // pool would reject it, so the proxy answers it.
                                let ok = mining::SubmitSharesSuccess {
                                    channel_id: down_cid,
                                    last_sequence_number: seq,
                                    new_submits_accepted_count: 1,
                                    new_shares_sum: measured.round().max(1.0) as u64,
                                };
                                let _ = to_miner.send(wire::frame_from(AnyMessageOwned::Mining(
                                    MiningOwned::SubmitSharesSuccess(ok),
                                )));
                                continue;
                            }
                            // Without the pool the share goes nowhere, and must
                            // not count as one the pool left unanswered.
                            if !inner.upstream_alive {
                                continue;
                            }
                            if let Some(why) = must_leave(&inner.routing, billed, followed) {
                                warn!(%worker, upstream = %inner.active.target.url, billed, why, "leaving the rental pool");
                                inner.upstream_alive = false;
                                inner.active.reader.abort();
                                if let Some(order_id) = inner.routing.order_id() {
                                    session.orders.leave_pool(order_id, &inner.active.target, why);
                                }
                                let _ = session.died_tx.send(inner.active.generation);
                                continue;
                            }
                            let sent = channel.send_share(SentShare {
                                miner_seq: seq,
                                worth: Worth {
                                    billed,
                                    proven: verdict.measured().is_some(),
                                },
                            });
                            wire::rewrite_sequence_number(&mut frame, sent);
                            inner.delivery.submitted(&inner.label);
                            let proven = verdict.measured().is_some();
                            submit_order =
                                inner.routing.order_id().map(|o| (o.to_string(), proven));
                        }
                        wire::rewrite_channel_id(&mut frame, up_cid);
                        let _ = i.active.to_up.send(frame);
                        if mt == mining::MESSAGE_TYPE_CLOSE_CHANNEL {
                            i.remove_channel(up_cid);
                            if i.translating {
                                // The upstream was made for this one channel.
                                break;
                            }
                        }
                    } else {
                        debug!(
                            down_cid,
                            "no channel mapping for downstream frame; dropping"
                        );
                    }
                }
                if let Some((order_id, proven)) = submit_order {
                    session.orders.add_submitted(&order_id, 1, proven);
                }
            } else {
                debug!(mt, "ignoring non-channel-scoped downstream message");
            }
        }
        Ok(())
    }
    .await;
    if let Err(e) = result {
        debug!(%peer, error = %format_args!("{e:#}"), "sv2 downstream ended");
    }

    // Teardown: detach this member (close its channels on the shared upstream so
    // the pool drops it from the group). Only when it was the LAST member do we
    // tear the whole rig down — other bundled members keep mining.
    let was_last = session.detach_member(member_id).await;
    miner_writer.abort();
    if was_last {
        let label = session.worker_label().await;
        if ctx.sv2_rigs.is_target(&label, &session).await {
            // Bundle-target rig: keep the upstream warm for a grace window so a
            // quick reconnect re-attaches without a fresh handshake. A reaper
            // closes it if it's still idle when the window elapses.
            let token = {
                let mut i = session.inner.lock().await;
                i.idle_token += 1;
                i.idle_token
            };
            info!(%peer, %label, "sv2 rig idle (last member left); grace before close");
            tokio::spawn(reap_idle_rig(
                ctx.sv2_rigs.clone(),
                ctx.registry.clone(),
                session.clone(),
                label,
                token,
                ctx.sv2_rigs.idle_grace,
            ));
        } else {
            // Standalone session (not a bundle target): close immediately — a
            // reconnect couldn't re-attach to it anyway.
            retire_rig(&ctx.sv2_rigs, &ctx.registry, &session, &label).await;
            info!(%peer, %label, "sv2 session closed");
        }
    } else {
        info!(%peer, member = member_id, "sv2 member left; rig keeps running");
    }
    Ok(())
}

#[cfg(test)]
mod tests;
