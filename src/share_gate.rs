// SPDX-License-Identifier: AGPL-3.0-or-later

//! The proxy's own view of every share: which pool target it meets, which
//! miner target it meets, and the miner difficulty that keeps the hashrate
//! measurable.
//!
//! A pool may hand a channel a difficulty far above what the device behind it
//! finds in minutes. Counting only the shares the pool accepts then measures a
//! small rig from a handful of shares per hour, and no window short enough to
//! track a rental can turn that into a number. So the proxy gives the miner a
//! target of its own, sized by vardiff to a steady share rate, hashes every
//! share itself, and:
//!
//! - forwards a share that meets the pool's target, exactly as before;
//! - answers a share that meets only the miner target locally, crediting it to
//!   the hashrate measurement and nothing else;
//! - forwards everything it cannot place, so the pool keeps the last word.
//!
//! Only a share whose hash provably meets the miner target is ever held back.
//! A hash computed wrongly (a job the proxy tracked differently from the miner)
//! is a random number, which meets the miner target practically never, so such
//! a fault forwards every share instead of withholding work. Vardiff counts
//! every share the miner sends, placed or not, so the same fault pulls the
//! miner target toward the pool's rather than easing it toward zero; a gate
//! with no client channel at all leaves the measurement to the pool's accepted
//! work.
//!
//! Targets are per job, as the SV2 Mining Protocol has them (SetTarget applies
//! to jobs sent after it, and to future jobs once they are activated): a share is
//! judged by the targets in force when its job became the miner's work, or by
//! newer easier ones. A block-solving share always
//! goes to the pool.
//!
//! While the miner target rests only on the pool's (no device figure, nothing
//! measured yet), it is exactly the pool's, so nothing changes until vardiff
//! has a reason; and the miner target is never harder than the pool's, or the
//! shares between the two would go unsubmitted while the pool credits each
//! forwarded share at its own easier target.
//!
//! Job tracking, the header hash, stale and duplicate detection come from the
//! `channels_sv2` client channels; the miner difficulty from its classic
//! vardiff. The target comparisons are the proxy's: the client channel is held
//! at the maximum target so it reports the hash of every well-formed share.

use std::collections::{HashMap, VecDeque};
use std::time::Duration;

use stratum_core::binary_sv2::{Sv2OptionOwned, U256Owned};
use stratum_core::bitcoin::hashes::hex::DisplayHex;
use stratum_core::bitcoin::hashes::Hash as _;
use stratum_core::bitcoin::Target;
use stratum_core::channels_sv2::client::extended::ExtendedChannel;
use stratum_core::channels_sv2::client::share_accounting::ShareValidationResult;
use stratum_core::channels_sv2::client::standard::StandardChannel;
use stratum_core::channels_sv2::extranonce_manager::ExtranoncePrefix;
use stratum_core::channels_sv2::merkle_root::merkle_root_from_path;
use stratum_core::channels_sv2::target::{hash_rate_from_target, hash_rate_to_target};
use stratum_core::channels_sv2::{Vardiff, VardiffState};
use stratum_core::mining_sv2::{
    NewExtendedMiningJobOwned, NewMiningJobOwned, SetNewPrevHashOwned, SubmitSharesExtendedOwned,
    SubmitSharesStandard,
};
use stratum_core::sv1_api::{
    methods::client_to_server, methods::server_to_client, utils::HexU32Be,
};
use tracing::debug;

use crate::proto::translate;

/// Share rate the miner target is sized for. Ten a minute puts ~100 shares in
/// the 10-minute hashrate window, a statistical error of about ±10 %.
pub const SHARES_PER_MINUTE: f32 = 10.0;

/// How often the session ticker asks vardiff whether to retarget.
pub const VARDIFF_TICK: Duration = Duration::from_secs(15);

/// How many jobs' targets a gate remembers. The client channel keeps up to 16
/// past jobs per chain tip plus the future ones; a share on a job older than
/// this is judged on the current targets.
const JOB_TARGETS: usize = 64;

/// The longest extranonce, fixed and rolled part together, that a gate can
/// track: what SV2 allows.
pub const MAX_EXTRANONCE: usize = 32;

/// How far a job's time may lie before that of the block's first job. The client
/// channel takes none, a pool whose clock was set back sends some, and miners
/// hash them all the same.
const NTIME_SLACK: u32 = 600;

/// The nonce of a share that tests want proven without mining it, on any job the
/// gate knows.
#[cfg(test)]
pub const PROVEN_NONCE: u32 = 0x600d_600d;

/// How many shares [`ShareGate::work`] looks back on, and how many it needs.
const WORTHS: usize = 32;
const WORTHS_LEAST: usize = 8;

/// What to do with one share.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Verdict {
    /// Send it to the pool. `measured` is the difficulty to credit to the
    /// hashrate measurement when the share provably met the miner target, and
    /// `None` when the proxy could not place it.
    Forward { measured: Option<f64> },
    /// It met the miner target but not the pool's: answer the miner locally
    /// and credit `measured` to the hashrate measurement only.
    Withhold { measured: f64 },
    /// It solves a block, so it goes to the pool whatever its target.
    Block { measured: Option<f64> },
}

impl Verdict {
    /// Whether the gate proved that the share is worth sending.
    pub fn proven(&self) -> bool {
        matches!(self, Verdict::Block { .. }) || self.measured().is_some()
    }

    /// The difficulty this share contributes to the hashrate measurement.
    pub fn measured(&self) -> Option<f64> {
        match *self {
            Verdict::Forward { measured } | Verdict::Block { measured } => measured,
            Verdict::Withhold { measured } => Some(measured),
        }
    }
}

/// The client channel that mirrors the jobs the miner hashes.
#[derive(Debug)]
enum Tracker {
    Extended(Box<ExtendedChannel>),
    Standard(Box<StandardChannel>),
    /// No client channel: it refuses an extranonce prefix plus rollable size
    /// above 32 bytes, which an upstream can assign, or the pool sent more jobs
    /// it refuses than the gate remembers. Every share is forwarded unmeasured.
    Untracked,
}

/// Where the hashrate estimate that sizes the miner target comes from.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Seed {
    /// Only the pool's target: the miner target follows it exactly.
    Pool,
    /// The device's own figure (SV2 nominal hashrate, SV1 suggest_difficulty).
    Device,
    /// Vardiff measured the device; device figures do not override it.
    Measured,
}

/// What a gate knows about its device, carried to the gate built for the
/// same device behind a new upstream.
#[derive(Debug, Clone, Copy)]
pub struct DeviceEstimate {
    estimate: f32,
    seed: Seed,
    peak: f32,
    /// The easiest target the device accepts, as last updated by it.
    device_max: Target,
}

/// The targets in force when a job became the miner's work. Per the SV2 spec
/// (Mining Protocol / SetTarget) a new target applies to jobs sent after it
/// and to future jobs not activated yet; an active job keeps its target, and
/// pools validate it that way.
#[derive(Debug, Clone, Copy)]
struct JobTargets {
    job_id: u32,
    downstream: Target,
    upstream: Target,
    /// The target the share is worth when that is not `upstream`: for a job sent
    /// before the pool set one, the first it sets. See [`ShareGate::billed`].
    worth: Option<Target>,
    /// The job's block version, and the bits of it the miner may roll.
    version: u32,
    version_mask: u32,
}

/// One downstream channel's share gate. See the module docs.
#[derive(Debug)]
pub struct ShareGate {
    tracker: Tracker,
    upstream: Target,
    /// False while `upstream` is only SV1's default difficulty of 1, because
    /// the pool has not set one.
    upstream_set: bool,
    downstream: Target,
    /// The easiest target the device accepts (SV2 `max_target`); the vardiff
    /// target never goes easier than this.
    device_max: Target,
    /// Targets per job, oldest first, at most [`JOB_TARGETS`].
    jobs: VecDeque<JobTargets>,
    /// The jobs for this block the client channel would not take, though they
    /// went to the miner. Nothing found on them can be proven.
    refused: Vec<u32>,
    /// The job that started this block, and the block it builds on.
    tip: Option<(u32, U256Owned)>,
    /// The version bits the pool lets its miners roll in the jobs to come, where
    /// that is less than SV2 allows.
    version_mask: u32,
    /// What the last measured shares were really worth, at most [`WORTHS`].
    worths: VecDeque<f64>,
    vardiff: VardiffState,
    /// Hashrate estimate (H/s) that sizes the miner target.
    estimate: f32,
    seed: Seed,
    /// The highest estimate vardiff measured from placed shares. Vardiff
    /// never takes the estimate below a hundredth of it, so a miner that
    /// pauses and resumes does not come back on a near-zero difficulty.
    peak: f32,
    /// Shares since the last retarget whose hash met a miner target. Vardiff
    /// eases the miner target only while some arrive: shares that come in but
    /// cannot be placed say nothing about the device being too slow.
    placed_since_retarget: u32,
}

fn with_slack(ntime_start: &Sv2OptionOwned<u32>) -> Sv2OptionOwned<u32> {
    let start = ntime_start.clone().into_inner();
    Sv2OptionOwned::new(start.map(|ntime| ntime.saturating_sub(NTIME_SLACK)))
}

fn max_target() -> Target {
    Target::from_le_bytes([0xff; 32])
}

fn target_from_le(bytes: &[u8]) -> Target {
    let mut le = [0xffu8; 32];
    if bytes.len() == 32 {
        le.copy_from_slice(bytes);
    }
    if le == [0; 32] {
        // No hash meets it. The hardest one that any could stands for it: a
        // difficulty out of reach, where zero has none at all.
        le[0] = 1;
    }
    Target::from_le_bytes(le)
}

/// Share difficulty of `target`, in the proxy's accounting units.
fn difficulty(target: Target) -> f64 {
    translate::difficulty_from_target(&target.to_le_bytes())
}

/// The hashrate that finds [`SHARES_PER_MINUTE`] shares at `target`.
fn hashrate_for(target: Target) -> f32 {
    let t: U256Owned = target.to_le_bytes().into();
    hash_rate_from_target(t, SHARES_PER_MINUTE as f64).unwrap_or(0.0) as f32
}

impl ShareGate {
    /// Gate for an Extended channel: the miner rolls `rollable_extranonce_size`
    /// bytes after `extranonce_prefix`. `upstream_target` is the pool's, or
    /// `None` while an SV1 pool has not set a difficulty yet (difficulty 1 by
    /// the protocol's default until it does).
    pub fn extended(
        extranonce_prefix: Vec<u8>,
        rollable_extranonce_size: u16,
        upstream_target: Option<&[u8]>,
        device_max: &[u8],
        nominal_hashrate: f32,
    ) -> Self {
        let channel = ExtranoncePrefix::from_wire(extranonce_prefix)
            .map_err(|e| format!("{e:?}"))
            .and_then(|prefix| {
                ExtendedChannel::new(
                    0,
                    String::new(),
                    prefix,
                    max_target(),
                    nominal_hashrate,
                    true,
                    rollable_extranonce_size,
                    None,
                )
                .map_err(|e| format!("{e:?}"))
            });
        let tracker = match channel {
            Ok(c) => Tracker::Extended(Box::new(c)),
            Err(error) => {
                debug!(error, "share gate: extended channel not tracked");
                Tracker::Untracked
            }
        };
        Self::with_tracker(tracker, upstream_target, device_max, nominal_hashrate)
    }

    /// Gate for a Standard (header-only) channel.
    pub fn standard(
        extranonce_prefix: Vec<u8>,
        upstream_target: Option<&[u8]>,
        device_max: &[u8],
        nominal_hashrate: f32,
    ) -> Self {
        let channel = ExtranoncePrefix::from_wire(extranonce_prefix)
            .map_err(|e| format!("{e:?}"))
            .and_then(|prefix| {
                let target = max_target();
                StandardChannel::new(0, String::new(), prefix, target, nominal_hashrate, None)
                    .map_err(|e| format!("{e:?}"))
            });
        let tracker = match channel {
            Ok(c) => Tracker::Standard(Box::new(c)),
            Err(error) => {
                debug!(error, "share gate: standard channel not tracked");
                Tracker::Untracked
            }
        };
        Self::with_tracker(tracker, upstream_target, device_max, nominal_hashrate)
    }

    fn with_tracker(
        tracker: Tracker,
        upstream_target: Option<&[u8]>,
        device_max: &[u8],
        nominal_hashrate: f32,
    ) -> Self {
        let upstream = match upstream_target {
            Some(t) => target_from_le(t),
            None => Target::from_le_bytes(translate::target_from_difficulty(1.0)),
        };
        let mut gate = Self {
            tracker,
            upstream,
            upstream_set: upstream_target.is_some(),
            downstream: upstream,
            device_max: target_from_le(device_max),
            jobs: VecDeque::new(),
            refused: Vec::new(),
            tip: None,
            version_mask: u32::MAX,
            worths: VecDeque::new(),
            vardiff: VardiffState::new().expect("the system clock is past the epoch"),
            estimate: 0.0,
            seed: Seed::Pool,
            peak: 0.0,
            placed_since_retarget: 0,
        };
        if nominal_hashrate > 0.0 {
            gate.adopt(nominal_hashrate, Seed::Device);
            gate.downstream = gate.desired_downstream();
        } else {
            // Without a device figure the miner starts on the pool's target,
            // exactly what it would mine without the proxy; vardiff walks it
            // down from there.
            gate.estimate = gate.floor(hashrate_for(upstream));
        }
        gate
    }

    fn floor(&self, estimate: f32) -> f32 {
        estimate
            .max(self.vardiff.min_allowed_hashrate())
            .max(self.peak / 100.0)
    }

    fn adopt(&mut self, estimate: f32, seed: Seed) {
        self.estimate = self.floor(estimate);
        self.seed = seed;
    }

    /// Whether the gate can judge shares at all. When it cannot, every share
    /// goes to the pool unmeasured.
    pub fn is_tracking(&self) -> bool {
        !matches!(self.tracker, Tracker::Untracked)
    }

    /// What the gate knows about its device.
    pub fn device(&self) -> DeviceEstimate {
        DeviceEstimate {
            estimate: self.estimate,
            seed: self.seed,
            peak: self.peak,
            device_max: self.device_max,
        }
    }

    /// This gate for a device already known from another gate: the same device
    /// behind a new upstream keeps its miner target instead of restarting from
    /// the pool's. A device known only from its old pool's target starts from
    /// the new pool's.
    pub fn with_device(mut self, device: DeviceEstimate) -> Self {
        self.device_max = device.device_max;
        if device.seed != Seed::Pool {
            self.peak = device.peak;
            self.adopt(device.estimate, device.seed);
            self.downstream = self.desired_downstream();
        }
        self
    }

    /// The device names the target it wants (SV1 `mining.suggest_difficulty`):
    /// size the miner target from it until vardiff has measured the device.
    /// Returns the new miner target when it moved.
    pub fn suggest_target(&mut self, target: &[u8]) -> Option<[u8; 32]> {
        if self.seed == Seed::Measured {
            return None;
        }
        self.adopt(hashrate_for(target_from_le(target)), Seed::Device);
        let desired = self.desired_downstream();
        self.replace_downstream(desired)
    }

    /// The device updated its channel (SV2 `UpdateChannel`): the easiest
    /// target it accepts, and a nominal hashrate that sizes the miner target
    /// until vardiff has measured the device. Returns the new miner target
    /// when it moved.
    pub fn update_device(&mut self, nominal_hashrate: f32, device_max: &[u8]) -> Option<[u8; 32]> {
        self.device_max = target_from_le(device_max);
        if nominal_hashrate > 0.0 && self.seed != Seed::Measured {
            self.adopt(nominal_hashrate, Seed::Device);
        }
        let desired = self.desired_downstream();
        self.replace_downstream(desired)
    }

    /// The target the miner should hash against: the vardiff target, kept no
    /// easier than the device accepts, and never harder than the pool's.
    ///
    /// The pool bound is applied last and wins over the device bound. A miner
    /// target harder than the pool's means the miner never submits the shares
    /// between the two, while the pool credits every forwarded share at its own
    /// easier target: the work is under-counted. A pool that never saw the
    /// device's `max_target` (an SV1 pool behind a translated channel) can set
    /// a target easier than it; the miner then gets the pool's target, as it
    /// would without the proxy.
    fn desired_downstream(&self) -> Target {
        // A gate that cannot judge shares cannot measure an easier target
        // either: the miner hashes what the pool wants.
        if self.seed == Seed::Pool || !self.is_tracking() {
            return self.upstream;
        }
        let wanted = hash_rate_to_target(self.estimate as f64, SHARES_PER_MINUTE as f64)
            .unwrap_or(self.upstream);
        wanted.min(self.device_max).max(self.upstream)
    }

    fn replace_downstream(&mut self, new: Target) -> Option<[u8; 32]> {
        if new == self.downstream {
            return None;
        }
        self.downstream = new;
        Some(new.to_le_bytes())
    }

    /// The pool target a share on `job_id` has to meet: the easier of the one
    /// its job came with and the current one. Pools judge a share by the first,
    /// some also by the second; a job the gate does not know counts as current.
    fn pool_bound(&self, job_id: u32) -> Target {
        self.job(job_id)
            .map_or(self.upstream, |j| j.upstream.max(self.upstream))
    }

    /// The pool's current difficulty.
    pub fn pool_difficulty(&self) -> f64 {
        difficulty(self.upstream)
    }

    /// The difficulty a share on `job_id` is billed at when the pool accepts
    /// it: the easier of what its job is worth and the current one, so no more
    /// than the pool credits.
    pub fn billed(&self, job_id: u32) -> f64 {
        let worth = |j: &JobTargets| j.worth.unwrap_or(j.upstream);
        let job = self.job(job_id).as_ref().map(worth);
        difficulty(job.map_or(self.upstream, |t| t.max(self.upstream)))
    }

    /// The miner target (32 bytes, little-endian).
    pub fn downstream_target(&self) -> [u8; 32] {
        self.downstream.to_le_bytes()
    }

    /// Tell the miner its target as a difficulty (SV1): the miner turns that
    /// difficulty back into a target itself, so the gate judges against the
    /// target that difficulty stands for, not its own unrounded one. Returns
    /// the difficulty to send.
    fn downstream_as_difficulty(&mut self) -> f64 {
        let d = difficulty(self.downstream);
        let told = Target::from_le_bytes(translate::target_from_difficulty(d));
        // `target_from_difficulty` rounds toward the easier target; `max` keeps
        // the gate's own when float error in the difficulty puts `told` a hair
        // harder, so the miner target stays no harder than the pool's.
        self.downstream = told.max(self.downstream);
        d
    }

    /// The pool set a new target. Returns the new miner target when it moved.
    pub fn set_upstream_target(&mut self, target: &[u8]) -> Option<[u8; 32]> {
        self.upstream = target_from_le(target);
        if !self.upstream_set {
            // A pool that sends its job before its first difficulty means the
            // job to be worth that, not SV1's default.
            self.upstream_set = true;
            for job in &mut self.jobs {
                job.worth = Some(self.upstream);
            }
        }
        if self.seed == Seed::Pool {
            self.estimate = self.floor(hashrate_for(self.upstream));
        }
        let desired = self.desired_downstream();
        self.replace_downstream(desired)
    }

    /// The pool moved the channel to a new extranonce prefix.
    pub fn set_extranonce_prefix(&mut self, bytes: Vec<u8>) {
        let prefix = ExtranoncePrefix::from_wire(bytes).map_err(|e| format!("{e:?}"));
        let res = prefix.and_then(|p| match &mut self.tracker {
            Tracker::Extended(c) => c.set_extranonce_prefix(p).map_err(|e| format!("{e:?}")),
            Tracker::Standard(c) => c.set_extranonce_prefix(p).map_err(|e| format!("{e:?}")),
            Tracker::Untracked => Ok(()),
        });
        if let Err(e) = res {
            // The miner takes it, and hashes what the gate cannot rebuild.
            debug!(error = %e, "share gate: extranonce prefix not taken");
            self.tracker = Tracker::Untracked;
        }
    }

    /// Remember the targets in force for a job sent or activated now, and that
    /// its block version is `version`.
    fn note_job(&mut self, job_id: u32, version: u32, version_mask: u32) {
        self.jobs.retain(|j| j.job_id != job_id);
        self.refused.retain(|refused| *refused != job_id);
        if self.jobs.len() >= JOB_TARGETS {
            self.jobs.pop_front();
        }
        self.jobs.push_back(JobTargets {
            job_id,
            downstream: self.downstream,
            upstream: self.upstream,
            worth: None,
            version,
            version_mask,
        });
    }

    /// The pool lets its miners roll the version bits of `mask` only, in the jobs
    /// from here on.
    pub fn set_version_mask(&mut self, mask: u32) {
        self.version_mask = mask;
    }

    /// Whether the pool would arrive at the header of a share on `job_id`.
    fn may_roll(&self, job_id: u32, version: u32) -> bool {
        self.job(job_id)
            .is_none_or(|j| (version ^ j.version) & !j.version_mask == 0)
    }

    fn refuse(&mut self, job_id: u32) {
        if self.refused.len() >= JOB_TARGETS {
            // Forgetting one would hide it. Next to no pool gets here.
            self.tracker = Tracker::Untracked;
            return;
        }
        self.refused.push(job_id);
    }

    /// Whether a share on `job_id` can be proven, as far as the pool is
    /// concerned. A job it never sent is the miner's doing, not the pool's.
    pub fn follows(&self, job_id: u32) -> bool {
        self.is_tracking() && !self.refused.contains(&job_id)
    }

    fn job(&self, job_id: u32) -> Option<JobTargets> {
        self.jobs.iter().rev().find(|j| j.job_id == job_id).copied()
    }

    pub fn on_extended_job(&mut self, job: NewExtendedMiningJobOwned) {
        let job_id = job.job_id;
        self.note_job(job_id, job.version, self.version_mask);
        self.tip.take_if(|(tip, _)| *tip == job_id);
        let mut job = job;
        job.ntime_start = with_slack(&job.ntime_start);
        if let Tracker::Extended(c) = &mut self.tracker {
            // The client channel takes any coinbase, and finds out with the
            // first share that it is none.
            let coinbase = merkle_root_from_path(
                job.coinbase_tx_prefix.as_bytes(),
                job.coinbase_tx_suffix.as_bytes(),
                &vec![0; c.get_full_extranonce_size()],
                job.merkle_path.as_slice(),
            );
            let tracked = coinbase.ok_or("no coinbase".to_string()).and_then(|_| {
                c.on_new_extended_mining_job(job)
                    .map_err(|e| format!("{e:?}"))
            });
            if let Err(error) = tracked {
                debug!(error, "share gate: extended job not tracked");
                self.refuse(job_id);
            }
        }
    }

    pub fn on_standard_job(&mut self, job: NewMiningJobOwned) {
        let job_id = job.job_id;
        self.note_job(job_id, job.version, self.version_mask);
        self.tip.take_if(|(tip, _)| *tip == job_id);
        let mut job = job;
        job.ntime_start = with_slack(&job.ntime_start);
        if let Tracker::Standard(c) = &mut self.tracker {
            if let Err(e) = c.on_new_mining_job(job) {
                debug!(error = ?e, "share gate: standard job not tracked");
                self.refuse(job_id);
            }
        }
    }

    pub fn on_prev_hash(&mut self, prev: SetNewPrevHashOwned) {
        // It activates a future job, which takes the targets in force now, not
        // those from when it was announced.
        let job_id = prev.job_id;
        let tip = Some((job_id, prev.prev_hash.clone()));
        if self.tip == tip {
            // Said twice, to a channel and its group perhaps.
            return;
        }
        let (version, mask) = self
            .job(job_id)
            .map_or((0, u32::MAX), |j| (j.version, j.version_mask));
        self.note_job(job_id, version, mask);
        let mut prev = prev;
        // Twice: the later jobs' slack is counted from this one's.
        prev.ntime_start = prev.ntime_start.saturating_sub(2 * NTIME_SLACK);
        let res = match &mut self.tracker {
            Tracker::Extended(c) => c.on_set_new_prev_hash(prev).map_err(|e| format!("{e:?}")),
            Tracker::Standard(c) => c.on_set_new_prev_hash(prev).map_err(|e| format!("{e:?}")),
            Tracker::Untracked => Ok(()),
        };
        if let Err(e) = res {
            debug!(error = %e, "share gate: prev-hash not tracked");
            self.refuse(job_id);
        } else {
            // Those before it are over.
            self.refused.clear();
            self.tip = tip;
        }
    }

    pub fn check_extended(&mut self, share: &SubmitSharesExtendedOwned) -> Verdict {
        #[cfg(test)]
        if share.nonce == PROVEN_NONCE && self.job(share.job_id).is_some() {
            let measured = Some(difficulty(self.pool_bound(share.job_id)));
            return Verdict::Forward { measured };
        }
        if !self.may_roll(share.job_id, share.version) {
            return self.unplaced();
        }
        let hash = match &mut self.tracker {
            Tracker::Extended(c) => c.validate_share(share.clone()).ok(),
            Tracker::Standard(_) | Tracker::Untracked => None,
        };
        self.judge(share.job_id, hash)
    }

    pub fn check_standard(&mut self, share: &SubmitSharesStandard) -> Verdict {
        #[cfg(test)]
        if share.nonce == PROVEN_NONCE && self.job(share.job_id).is_some() {
            let measured = Some(difficulty(self.pool_bound(share.job_id)));
            return Verdict::Forward { measured };
        }
        if !self.may_roll(share.job_id, share.version) {
            return self.unplaced();
        }
        let hash = match &mut self.tracker {
            Tracker::Standard(c) => c.validate_share(share.clone()).ok(),
            Tracker::Extended(_) | Tracker::Untracked => None,
        };
        self.judge(share.job_id, hash)
    }

    /// The difficulty a share with hash `h` on `job` is credited at: the miner
    /// target its job came with, else the current one, if it met it.
    fn measured_for(&self, h: Target, job: Option<JobTargets>) -> Option<f64> {
        match job {
            Some(j) if h <= j.downstream => Some(difficulty(j.downstream)),
            _ if h <= self.downstream => Some(difficulty(self.downstream)),
            _ => None,
        }
    }

    /// The work behind a share measured at `measured`. A device may keep shares to
    /// itself that are easier than its chips report: on a target easier than
    /// that, each one it does send took more work than the target says. The
    /// easiest of the last ones shows it, as out of n it comes 1/n above the
    /// difficulty that was really mined.
    pub fn work(&self, measured: f64) -> f64 {
        let n = self.worths.len();
        if n < WORTHS_LEAST {
            return measured;
        }
        let easiest = self.worths.iter().copied().fold(f64::INFINITY, f64::min);
        measured.max(easiest * n as f64 / (n + 1) as f64)
    }

    /// A share the gate cannot place (no job, no client channel, not
    /// translatable): forwarded unmeasured, but counted toward the share rate.
    pub fn unplaced(&mut self) -> Verdict {
        self.vardiff.increment_shares_since_last_update();
        Verdict::Forward { measured: None }
    }

    fn judge(&mut self, job_id: u32, validated: Option<ShareValidationResult>) -> Verdict {
        // Every share the miner sends counts toward its share rate, placed or
        // not, so shares the gate cannot place never read as a slow device.
        let (raw, block) = match validated {
            Some(ShareValidationResult::Valid(h)) => (h.to_byte_array(), false),
            Some(ShareValidationResult::BlockFound(h)) => (h.to_byte_array(), true),
            None => return self.unplaced(),
        };
        self.vardiff.increment_shares_since_last_update();
        let h = Target::from_le_bytes(raw);
        let job = self.job(job_id);
        let measured = self.measured_for(h, job);
        if measured.is_some() {
            self.placed_since_retarget += 1;
            if self.worths.len() == WORTHS {
                self.worths.pop_front();
            }
            self.worths.push_back(difficulty(h));
        }
        if block {
            return Verdict::Block { measured };
        }
        if h <= self.pool_bound(job_id) {
            return Verdict::Forward { measured };
        }
        match measured {
            Some(d) => Verdict::Withhold { measured: d },
            None => Verdict::Forward { measured: None },
        }
    }

    #[cfg(test)]
    fn force_downstream(&mut self, target: Target) {
        self.seed = Seed::Device;
        self.downstream = target;
    }

    /// Ask vardiff whether the share rate warrants a new miner target. Returns
    /// it when it moved.
    pub fn tick(&mut self) -> Option<[u8; 32]> {
        if !self.is_tracking() {
            return None;
        }
        let shares = self.vardiff.shares_since_last_update;
        let placed = std::mem::take(&mut self.placed_since_retarget);
        match self
            .vardiff
            .try_vardiff(self.estimate, &self.downstream, SHARES_PER_MINUTE)
        {
            Ok(Some(new_estimate)) if new_estimate < self.estimate && shares > 0 && placed == 0 => {
                // Shares arrive but none could be placed: no evidence the
                // device is slower than its target. Keep the target.
                None
            }
            Ok(Some(new_estimate)) => {
                self.adopt(new_estimate, Seed::Measured);
                // Only an estimate measured from placed shares is evidence of
                // what the device does; one walked down from the pool's or the
                // device's own figure is not, and must not hold the floor up.
                if placed > 0 {
                    self.peak = self.peak.max(self.estimate);
                }
                let desired = self.desired_downstream();
                self.replace_downstream(desired)
            }
            Ok(None) => {
                // No retarget yet: the placed shares still count toward it.
                self.placed_since_retarget += placed;
                None
            }
            Err(e) => {
                self.placed_since_retarget += placed;
                debug!(error = ?e, "share gate: vardiff check failed");
                None
            }
        }
    }
}

/// The extranonce1 every SV1 miner is given, whatever pool it ends up on: a
/// miner wants one before it names its worker, and so before its pool is known.
/// One byte is what pools with little to give hand out themselves.
pub const MINER_EXTRANONCE1: [u8; 1] = [0];
/// The extranonce2 size every SV1 miner is given.
pub const MINER_EXTRANONCE2_SIZE: u16 = 4;
/// The least extranonce2 a pool must leave its miners to serve an SV1 one.
pub const POOL_EXTRANONCE2_MIN: u16 = MINER_EXTRANONCE1.len() as u16 + MINER_EXTRANONCE2_SIZE;

/// How the extranonce of an SV1 miner lies in the one its pool gave the
/// connection. The pool's extranonce1 and what is left over of its extranonce2
/// go to the miner as the end of the coinbase's first part, so the coinbase it
/// builds is the one the pool will.
#[derive(Debug, Clone)]
struct Extranonce {
    /// The pool's extranonce1, then the padding.
    in_coinbase: Vec<u8>,
    /// What the miner's extranonce2 has before it in the pool's.
    before_rolled: Vec<u8>,
}

impl Extranonce {
    /// `None` when the pool leaves too little.
    fn new(extranonce1: &[u8], extranonce2_size: u16) -> Option<Self> {
        let padding = vec![0; usize::from(extranonce2_size.checked_sub(POOL_EXTRANONCE2_MIN)?)];
        Some(Self {
            in_coinbase: [extranonce1, &padding].concat(),
            before_rolled: [padding.as_slice(), &MINER_EXTRANONCE1].concat(),
        })
    }

    /// All that comes before what the miner rolls.
    fn gate_prefix(&self) -> Vec<u8> {
        [self.in_coinbase.as_slice(), &MINER_EXTRANONCE1].concat()
    }
}

/// How many SV1 jobs the gate remembers, oldest dropped first.
const SV1_JOBS: usize = 64;

/// [`ShareGate`] for an SV1 miner, whichever protocol the pool speaks: the
/// `mining.notify` lines the miner receives become the tracked jobs, its
/// `mining.submit` becomes the share checked against them, and the pool's
/// `mining.set_difficulty` becomes the upstream target. The miner sees
/// `set_difficulty` lines carrying the miner target instead.
#[derive(Debug)]
pub struct Sv1Gate {
    gate: ShareGate,
    /// The pool's string job id → the tracked job's id.
    job_ids: HashMap<String, u32>,
    /// `(pool job id, tracked id)` oldest first, for eviction. A pool may send
    /// a job id again; the entry it replaced must not evict the new mapping.
    job_order: VecDeque<(String, u32)>,
    /// Tracked job id → that job's block version and the bits of it the miner
    /// may roll, to rebuild a rolled version.
    job_versions: HashMap<u32, (u32, u32)>,
    next_job_id: u32,
    /// The prev-hash of the last job.
    prev_hash: Option<U256Owned>,
    /// The miner difficulty last sent, so an unchanged one is not repeated.
    sent_difficulty: Option<f64>,
    /// The version bits the miner may roll in the jobs to come.
    version_mask: u32,
    extranonce: Extranonce,
}

impl Sv1Gate {
    /// Gate for an SV1 miner on a pool that gave the connection `extranonce1`
    /// and `extranonce2_size` bytes to roll, behind a pool target
    /// `upstream_target` (`None` until the pool sets a difficulty). `None` when
    /// that is less than [`POOL_EXTRANONCE2_MIN`].
    pub fn new(
        extranonce1: &[u8],
        extranonce2_size: u16,
        upstream_target: Option<[u8; 32]>,
    ) -> Option<Self> {
        let extranonce = Extranonce::new(extranonce1, extranonce2_size)?;
        Some(Self {
            gate: ShareGate::extended(
                extranonce.gate_prefix(),
                MINER_EXTRANONCE2_SIZE,
                upstream_target.as_ref().map(|t| t.as_slice()),
                &[0xff; 32],
                0.0,
            ),
            extranonce,
            job_ids: HashMap::new(),
            job_order: VecDeque::new(),
            job_versions: HashMap::new(),
            next_job_id: 1,
            prev_hash: None,
            sent_difficulty: None,
            version_mask: translate::VERSION_ROLLING_MASK,
        })
    }

    /// The pool moved the connection to another extranonce, for the jobs from here
    /// on. Returns whether it leaves enough.
    pub fn set_extranonce(&mut self, extranonce1: &[u8], extranonce2_size: u16) -> bool {
        let Some(extranonce) = Extranonce::new(extranonce1, extranonce2_size) else {
            return false;
        };
        if extranonce.before_rolled == self.extranonce.before_rolled {
            // The jobs sent before keep theirs.
            self.gate.set_extranonce_prefix(extranonce.gate_prefix());
            self.extranonce = extranonce;
            return true;
        }
        // The shares on earlier jobs would go out with the padding of the later
        // ones, so those jobs are over.
        let pool = self.gate.upstream_set;
        let pool = pool.then(|| self.gate.upstream.to_le_bytes());
        let Some(fresh) = Sv1Gate::new(extranonce1, extranonce2_size, pool) else {
            return false;
        };
        *self = Sv1Gate {
            gate: fresh.gate.with_device(self.gate.device()),
            sent_difficulty: self.sent_difficulty,
            version_mask: self.version_mask,
            ..fresh
        };
        true
    }

    /// The miner's extranonce2 as the pool wants it.
    pub fn extranonce2_for_pool(&self, extranonce2: &str) -> String {
        self.extranonce.before_rolled.to_lower_hex_string() + extranonce2
    }

    /// See [`ShareGate::follows`]; `job_id` is the pool's.
    pub fn follows(&self, job_id: &str) -> bool {
        self.gate.is_tracking()
            && self
                .job_ids
                .get(job_id)
                .is_none_or(|id| self.gate.follows(*id))
    }

    /// The miner was told to roll the bits of `mask`.
    pub fn set_version_mask(&mut self, mask: u32) {
        self.version_mask = mask;
    }

    /// See [`ShareGate::billed`]; `job_id` is the pool's.
    pub fn billed(&self, job_id: &str) -> f64 {
        // Tracked ids start at 1, so 0 is a job the gate does not know.
        let id = self.job_ids.get(job_id).copied().unwrap_or(0);
        self.gate.billed(id)
    }

    /// Process one line on its way to the miner. A `mining.notify` is tracked
    /// and gets the pool's part of the extranonce; a `mining.set_difficulty` is
    /// the pool's and becomes a line carrying the miner difficulty, or nothing
    /// when that did not move.
    pub fn line_to_miner(&mut self, line: String) -> Option<String> {
        if let Some(notify) = translate::notify_from_line(&line) {
            let new_block = self.on_notify(&notify);
            return self.notify_for_miner(&line, new_block);
        }
        if let Some(d) = translate::set_difficulty_from_line(&line) {
            self.gate
                .set_upstream_target(&translate::target_from_difficulty(d));
            return self.difficulty_line();
        }
        Some(line)
    }

    fn notify_for_miner(&self, line: &str, new_block: bool) -> Option<String> {
        let mut notify: serde_json::Value = serde_json::from_str(line).ok()?;
        let params = notify.get_mut("params")?.as_array_mut()?;
        let extranonce = self.extranonce.in_coinbase.to_lower_hex_string();
        let first_part = params.get(2)?.as_str()?.to_string() + &extranonce;
        params[2] = first_part.into();
        // As the gate reads it, whatever way the miner would. On a new block the
        // jobs before are over even if the pool does not say so.
        let clean_jobs = (new_block || translate::clean_jobs(params)).into();
        match params.get_mut(8) {
            Some(given) => *given = clean_jobs,
            None => params.push(clean_jobs),
        }
        Some(format!("{notify}\n"))
    }

    /// A `set_difficulty` line for the current miner difficulty, unless that is
    /// the one the miner already has.
    pub fn difficulty_line(&mut self) -> Option<String> {
        let d = self.gate.downstream_as_difficulty();
        if self.sent_difficulty == Some(d) {
            return None;
        }
        self.sent_difficulty = Some(d);
        Some(translate::set_difficulty_to_line(d))
    }

    /// Returns whether the job starts a new block.
    fn on_notify(&mut self, notify: &server_to_client::Notify) -> bool {
        let id = self.next_job_id;
        self.next_job_id = self.next_job_id.wrapping_add(1);
        if self.job_order.len() >= SV1_JOBS {
            if let Some((old, old_id)) = self.job_order.pop_front() {
                self.job_versions.remove(&old_id);
                if self.job_ids.get(&old) == Some(&old_id) {
                    self.job_ids.remove(&old);
                }
            }
        }
        self.job_ids.insert(notify.job_id.clone(), id);
        self.job_order.push_back((notify.job_id.clone(), id));
        self.job_versions
            .insert(id, (notify.version.0, self.version_mask));
        let as_future = translate::is_new_block(notify, &mut self.prev_hash);
        match translate::sv1_notify_to_sv2_job(notify, 0, id, as_future, true) {
            Ok((job, prev)) => {
                self.gate.on_extended_job(job);
                if let Some(p) = prev {
                    self.gate.on_prev_hash(p);
                }
            }
            Err(e) => {
                debug!(error = %e, "share gate: notify not tracked");
                self.gate.refuse(id);
            }
        }
        as_future
    }

    /// See [`ShareGate::work`].
    pub fn work(&self, measured: f64) -> f64 {
        self.gate.work(measured)
    }

    /// A `mining.submit` the relay could not parse: forwarded unmeasured,
    /// counted toward the share rate.
    pub fn unplaced(&mut self) -> Verdict {
        self.gate.unplaced()
    }

    /// Judge the miner's `mining.submit`.
    pub fn check(&mut self, submit: &client_to_server::Submit) -> Verdict {
        let Some(&id) = self.job_ids.get(&submit.job_id) else {
            return self.gate.unplaced();
        };
        let Some(&(version, mask)) = self.job_versions.get(&id) else {
            return self.gate.unplaced();
        };
        let mut keyed = submit.clone();
        keyed.job_id = id.to_string();
        let mask = submit.version_bits.as_ref().map(|_| HexU32Be(mask));
        match stratum_core::stratum_translation::sv1_to_sv2::build_sv2_submit_shares_extended_from_sv1_submit(
            &keyed, 0, 0, version, mask,
        ) {
            Ok(share) => self.gate.check_extended(&share),
            Err(e) => {
                debug!(error = ?e, "share gate: submit not translatable");
                self.gate.unplaced()
            }
        }
    }

    /// The miner's `mining.suggest_difficulty`: returns the `set_difficulty`
    /// line for the miner when its difficulty moved.
    pub fn suggest_difficulty(&mut self, difficulty: f64) -> Option<String> {
        self.gate
            .suggest_target(&translate::target_from_difficulty(difficulty))?;
        self.difficulty_line()
    }

    /// Ask vardiff whether to retarget; returns the `set_difficulty` line for
    /// the miner when the difficulty moved.
    pub fn tick(&mut self) -> Option<String> {
        self.gate.tick()?;
        self.difficulty_line()
    }
}

#[cfg(test)]
mod tests;
