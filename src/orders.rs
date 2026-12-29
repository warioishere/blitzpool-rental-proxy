// SPDX-License-Identifier: AGPL-3.0-or-later

//! Rental orders (SQLite, `orders` table): a buyer rents a worker's hashrate
//! until a deadline and/or a prepaid budget.
//!
//! Creating an order reconnects the rig's miners onto the buyer's target; a
//! background expiry task reconnects them to the idle pool when the deadline
//! passes or the prepaid budget is consumed. Orders are persisted, so a rental
//! is resumed when the miner reconnects (the relays look up the active order
//! when the worker becomes known) and finished orders are ended after a
//! restart. Measured delivered work (the billing basis) is accumulated here.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use sqlx::SqlitePool;
use tokio::task::JoinHandle;
use tracing::{info, warn};

use crate::proto::sv2::relay::TooFewVersionBits;
use crate::registry::Registry;
use crate::session::{UpstreamTarget, DIFF1_HASHES};
use crate::underpaid::Underpaid;

static SEQ: AtomicU64 = AtomicU64::new(0);

/// Hashes in one TH·day: 1e12 H/s × 86400 s. Used to turn measured work into
/// the billable TH·day quantity.
const HASHES_PER_TH_DAY: f64 = 1e12 * 86_400.0;

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OrderStatus {
    Active,
    Ended,
    Cancelled,
}

impl OrderStatus {
    fn from_db(s: &str) -> OrderStatus {
        match s {
            "active" => OrderStatus::Active,
            "cancelled" => OrderStatus::Cancelled,
            _ => OrderStatus::Ended,
        }
    }
}

/// Why an order left `active`. Serialized kebab-case, the same string the DB
/// stores, so the marketplace can map it to its own wording.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum EndReason {
    /// The rental reached its `until_ms`.
    Deadline,
    /// The measured cost reached the prepaid budget.
    Budget,
    /// Cancelled through the API.
    Cancelled,
    /// The buyer's pool does not take the rig's work: it rejected its first
    /// [`FIRST_ANSWERS`] shares, or for [`PATIENCE_MS`] rejected most of them,
    /// answered none, paid less than half of the work the rig proved, or asked
    /// for a difficulty out of its reach.
    PoolRejectsShares,
    /// The buyer's pool connection dropped [`UNACCEPTED_DROPS_LIMIT`] times
    /// before it accepted a single share, or the proxy had to leave it that often
    /// over [`PATIENCE_MS`] without one.
    PoolConnectionUnstable,
}

impl EndReason {
    fn as_str(self) -> &'static str {
        match self {
            EndReason::Deadline => "deadline",
            EndReason::Budget => "budget",
            EndReason::Cancelled => "cancelled",
            EndReason::PoolRejectsShares => "pool-rejects-shares",
            EndReason::PoolConnectionUnstable => "pool-connection-unstable",
        }
    }

    fn from_db(s: &str) -> Option<EndReason> {
        [
            EndReason::Deadline,
            EndReason::Budget,
            EndReason::Cancelled,
            EndReason::PoolRejectsShares,
            EndReason::PoolConnectionUnstable,
        ]
        .into_iter()
        .find(|r| r.as_str() == s)
    }
}

/// A buyer's pool that rejects this many shares before it accepted one cannot
/// take the rig's work, and the rental ends.
pub const FIRST_ANSWERS: usize = 30;
/// A pool that rejected more than half of its last `ANSWER_WINDOW` answers, and
/// kept it that way for [`PATIENCE_MS`], does not take the rig's work either,
/// whether it stopped accepting (a blocked worker, a changed login) or accepts
/// a share now and then.
///
/// The rules judge answers. A pool that acknowledges in batches, or an outage,
/// leaves shares unanswered for a while and rejects none of them.
pub const ANSWER_WINDOW: usize = 200;
/// How long a pool may misbehave before the rental ends. Only time in which it
/// does counts (see [`Stretch`]). A pool that stalled rejects the shares queued
/// meanwhile all at once, their jobs being gone, and is fine after that.
///
/// Leaving shares without a single answer counts from [`ANSWER_WINDOW`] shares
/// on, far more than a pool acknowledges at once on the few channels of a rig:
/// one that answers nothing may be taking the work for free.
pub const PATIENCE_MS: i64 = 30 * 60 * 1000;
/// The longest an order's miners may need together, on average, for one share
/// the pool accepts, while a block they find still reaches it. The other rules
/// judge by dozens of shares, so a slower pool could go unpaid for days.
const REACHABLE_MS: f64 = 2.0 * 3600.0 * 1000.0;
/// How far back the hashrate looks that [`REACHABLE_MS`] is judged by.
const HASHRATE_MS: f64 = 30.0 * 60.0 * 1000.0;
/// The longest a pool may take to fill a batch before it acknowledges it.
const BATCH_MS: i64 = 2 * 3600 * 1000;
/// How many shares the pool in use must have owed before it can be ending a
/// rental for underpaying: an earlier one may have run up what is open.
const DUE_FROM_THIS_POOL: f64 = 3.0;
/// The longest gap between two events that still counts as one stretch.
const GAP_MS: i64 = 5 * 60 * 1000;

/// How long something has gone on, as the time between its events. A longer
/// pause than [`GAP_MS`], with the rig off or the pool away, does not count.
#[derive(Default, Clone)]
struct Stretch {
    ms: i64,
    last: Option<i64>,
}

impl Stretch {
    fn goes_on(&mut self, now: i64) {
        let gap = self.last.map_or(0, |last| now - last);
        self.ms += gap.clamp(0, GAP_MS);
        self.last = Some(now);
    }
}
/// How many shares the proxy looks back on to see what a rig really mines, and
/// how many it needs.
const FOUND_WINDOW: usize = 32;
const FOUND_LEAST: usize = 8;
/// How long after a primary failed its rental the fallback is tried first.
/// Shorter than the failback takes to find the primary working.
const FAILED_POOL: Duration = Duration::from_secs(60);
/// Upstream drops on a rental, with no share accepted, after which the rental
/// ends.
pub const UNACCEPTED_DROPS_LIMIT: u32 = 10;
/// Connections dropped within this time are one drop.
const ONE_DROP_MS: i64 = 10 * 1000;

/// What the relays saw of a rental's pool beyond the share counters. In memory
/// only; a restart starts the counts over.
#[derive(Default, Clone)]
struct PoolHealth {
    drops: u32,
    last_drop: i64,
    /// Shares the proxy refused since it last proved one.
    refused: usize,
    refusing: Stretch,
    last_reject: Option<String>,
    /// The pool's last answers, at most [`ANSWER_WINDOW`], oldest first: was
    /// the share rejected.
    answers: VecDeque<bool>,
    /// Rejects while more than half of a full window was rejected.
    rejecting: Stretch,
    /// Shares sent since the pool last accepted one, less those it rejected.
    unanswered: u64,
    sending: Stretch,
    /// How often the proxy left the pool since it last accepted a share, and
    /// why it last did.
    left: u32,
    leaving: Stretch,
    left_because: &'static str,
    /// The difficulties that the hashes of the last proven shares met.
    found: VecDeque<f64>,
    /// What the pool paid against the work the rig proved, and how long it has
    /// been too little.
    books: Underpaid,
    underpaying: Stretch,
    /// The pool in use, and how many shares were owed since it took over, or
    /// since the books last cleared if it was not granted a start of its own.
    pool: Option<UpstreamTarget>,
    due: f64,
    fresh_start_used: bool,
    /// Work proven lately, the part of it at a difficulty out of reach, and over
    /// how long: the hashrate of all miners.
    lately: f64,
    lately_hard: f64,
    lately_ms: f64,
    /// How much longer most of the work was out of reach than not.
    out_of_reach: i64,
    last_share: Option<i64>,
    /// The order's accepted share count when its pools were last replaced; zero
    /// for an order still on the pools it was created with. Shares above it are
    /// the current pools' own.
    accepted_before: u64,
}

impl PoolHealth {
    /// The pool answered `shares` shares.
    fn answered(&mut self, shares: u64, rejected: bool, now: i64) {
        for _ in 0..shares.min(ANSWER_WINDOW as u64) {
            if self.answers.len() == ANSWER_WINDOW {
                self.answers.pop_front();
            }
            self.answers.push_back(rejected);
        }
        if self.answers.len() < ANSWER_WINDOW || 2 * self.rejects() <= ANSWER_WINDOW {
            self.rejecting = Stretch::default();
        } else if rejected {
            self.rejecting.goes_on(now);
        } else {
            self.rejecting.last = Some(now);
        }
        if rejected {
            // The others may still wait for the pool to fill its batch.
            self.unanswered = self.unanswered.saturating_sub(shares);
        } else {
            self.unanswered = 0;
        }
        if self.unanswered == 0 {
            self.sending = Stretch::default();
        }
        if !rejected {
            self.left = 0;
            self.leaving = Stretch::default();
        }
    }

    /// `shares` shares went out to the pool.
    fn sent(&mut self, shares: u64, now: i64) {
        self.unanswered += shares;
        self.sending.goes_on(now);
    }

    /// A connection to the pool dropped. A rig's miners may have one each, and
    /// lose them all when the pool restarts once.
    fn dropped(&mut self, now: i64) {
        if self.drops == 0 || !(0..ONE_DROP_MS).contains(&(now - self.last_drop)) {
            self.drops += 1;
            self.last_drop = now;
        }
    }

    /// The rig proved a share, see [`OrderStore::note_proven`].
    fn proven(&mut self, work: f64, difficulty: f64, now: i64) {
        self.refused = 0;
        self.refusing = Stretch::default();
        self.books.proven(work, difficulty);
        self.due += work / difficulty;
        if !self.books.is_proven() || self.due < DUE_FROM_THIS_POOL {
            self.underpaying.last = Some(now);
        } else {
            self.underpaying.goes_on(now);
        }

        let gap = self.last_share.replace(now).map_or(0, |last| now - last);
        let gap = gap.clamp(0, GAP_MS);
        let fade = (-(gap as f64) / HASHRATE_MS).exp();
        self.lately = self.lately * fade + work;
        self.lately_hard *= fade;
        self.lately_ms = self.lately_ms * fade + gap as f64;
        let share_ms = difficulty * self.lately_ms / self.lately;
        if share_ms > REACHABLE_MS {
            self.lately_hard += work;
        }
        // Weighed by work, so that neither an easy minute now and then nor a
        // small miner on an easy channel hides what the others get.
        if 2.0 * self.lately_hard > self.lately {
            self.out_of_reach += gap;
        } else {
            self.out_of_reach = (self.out_of_reach - gap).max(0);
        }
    }

    /// The work behind a share measured at `measured` whose hash met `found`. Chips
    /// keep shares to themselves that are easier than they report: on a target
    /// easier than that, each one that does arrive took more work than the target
    /// says. The easiest of the last ones shows it, as out of n it lies 1/n above
    /// the difficulty that was really mined. Kept for the order, as a pool can
    /// make its miners start over whenever it likes.
    fn work(&mut self, measured: f64, found: f64) -> f64 {
        if self.found.len() == FOUND_WINDOW {
            self.found.pop_front();
        }
        self.found.push_back(found);
        let n = self.found.len();
        if n < FOUND_LEAST {
            return measured;
        }
        let easiest = self.found.iter().copied().fold(f64::INFINITY, f64::min);
        measured.max(easiest * n as f64 / (n + 1) as f64)
    }

    /// The proxy did not send a share on, as it could not prove its work.
    fn refused(&mut self, now: i64) {
        self.refused += 1;
        self.refusing.goes_on(now);
    }

    /// The order's miners are on `pool` now. It need not answer for the pool
    /// before at once: the debt found so far counts against it only when it has
    /// owed a few shares itself. Once per debt, or two pools of the buyer's could
    /// take turns for ever.
    fn moved_to(&mut self, pool: &UpstreamTarget) {
        if self.pool.as_ref() == Some(pool) {
            return;
        }
        if self.pool.replace(pool.clone()).is_none() {
            return;
        }
        if !std::mem::replace(&mut self.fresh_start_used, true) {
            self.due = 0.0;
            self.underpaying = Stretch::default();
            // What the pool before did not answer, this one cannot.
            self.unanswered = 0;
            self.sending = Stretch::default();
        }
    }

    /// The pool accepted shares worth `work`.
    fn paid(&mut self, work: f64) {
        self.books.paid(work);
        // Paying just enough to get below the proof each time does not do.
        if self.books.is_cleared() {
            self.underpaying = Stretch::default();
            self.fresh_start_used = false;
        }
    }

    /// The proxy left the pool because of `why`.
    fn left(&mut self, why: &'static str, now: i64) {
        self.left += 1;
        self.leaving.goes_on(now);
        self.left_because = why;
    }

    fn rejects(&self) -> usize {
        self.answers.iter().filter(|rejected| **rejected).count()
    }

    /// Why the pool does not take the rig's work, if it does not. `accepted`
    /// is what it accepted of this order in total.
    fn refuses_work(&self, accepted: u64) -> Option<String> {
        let (answers, rejects) = (self.answers.len(), self.rejects());
        let first = accepted == 0 && answers >= FIRST_ANSWERS && rejects == answers;
        let most = self.rejecting.ms >= PATIENCE_MS;
        if first || most {
            let reason = self.last_reject.as_deref().unwrap_or("no reason given");
            return Some(format!(
                "{rejects} of the last {answers} shares rejected; pool said: {reason}"
            ));
        }
        let said = match &self.last_reject {
            Some(reason) => format!("; it last rejected one with: {reason}"),
            None => String::new(),
        };
        // Shares may be waiting for a pool that acknowledges many at once. If
        // they wait for too long, that is the rule after this one.
        let waiting = (FIRST_ANSWERS as u64..ANSWER_WINDOW as u64).contains(&self.unanswered)
            && self.sending.ms < BATCH_MS
            && self.underpaying.ms < PATIENCE_MS + BATCH_MS;
        if self.underpaying.ms >= PATIENCE_MS && !waiting {
            return Some(format!(
                "the pool pays for less than half of the work it gets, or its difficulty is far below what the rig reports{said}"
            ));
        }
        if self.out_of_reach >= PATIENCE_MS {
            let detail = "the pool's difficulty is out of reach: more than 2 hours for a share";
            return Some(detail.to_string());
        }
        if self.refused >= FIRST_ANSWERS && self.refusing.ms >= PATIENCE_MS {
            return Some(format!(
                "none of the last {} shares fits the pool's jobs; rig and pool do not work together",
                self.refused
            ));
        }
        let silent = self.unanswered >= ANSWER_WINDOW as u64 && self.sending.ms >= PATIENCE_MS;
        silent.then(|| {
            format!(
                "{} shares sent over {} minutes, none answered by the pool",
                self.unanswered,
                self.sending.ms / 60_000
            )
        })
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Order {
    pub id: String,
    pub worker: String,
    pub target: UpstreamTarget,
    /// Optional fallback pool: while `target` cannot be reached or is of no use
    /// (see [`OrderStore::connect`]), the rented hashrate goes here instead. Either protocol; the proxy translates when it differs from the
    /// rig's.
    pub fallback: Option<UpstreamTarget>,
    pub created_ms: i64,
    /// Auto-revert deadline (epoch ms). `0` = open-ended (no auto-revert).
    pub until_ms: i64,
    pub status: OrderStatus,
    /// When the order left `active` (ended or cancelled), epoch ms. `0` while
    /// still active, or unknown for rows that ended before the `ended_ms`
    /// migration.
    pub ended_ms: i64,
    /// Why the order ended; `None` while active, or for rows that ended before
    /// the `end_reason` migration.
    pub end_reason: Option<EndReason>,
    /// Detail for `end_reason`, e.g. the pool's reject reason.
    pub end_detail: Option<String>,
    /// Delivered work measured by the proxy over this rental, in diff-1 share
    /// units (Σ of accepted-share difficulty). Hashes = `delivered_work * 2^32`;
    /// average delivered hashrate = `delivered_work * 2^32 / elapsed_seconds`.
    /// This is the billing basis (pro-rata on actual delivery).
    pub delivered_work: f64,
    /// Count of accepted shares credited to this rental.
    pub accepted_shares: u64,
    /// Count of shares the miner submitted during this rental. Together with
    /// `accepted_shares` gives the accept-ratio (a fraud/health signal).
    pub submitted_shares: u64,
    /// When the proxy last measured a share this rental's miner found while
    /// routed to it with its pool connection up (epoch ms): validated against
    /// the miner's target, whether it met the pool's or not. `None` until the
    /// first one since the proxy started. A liveness signal for rentals whose pool
    /// accepts shares rarely; not billed, not stored.
    pub last_share_ms: Option<i64>,
    /// Agreed price per TH/day (same currency unit as `budget`, e.g. sats).
    pub price_per_th_day: f64,
    /// Prepaid amount allocated to this rental (same unit as price). `0` = no
    /// limit (open-ended). When the measured cost reaches it, the proxy stops
    /// routing (pay-as-you-hash; no refunds — the credit is consumed).
    pub budget: f64,
}

impl Order {
    /// An order that's currently in effect: active, not past its deadline, and
    /// with prepaid budget remaining.
    pub fn is_live(&self, now: i64) -> bool {
        self.status == OrderStatus::Active
            && (self.until_ms == 0 || self.until_ms > now)
            && !self.funding_exhausted()
    }

    /// Billable cost so far = delivered TH·days × price.
    pub fn cost(&self) -> f64 {
        let th_days = self.delivered_work * DIFF1_HASHES / HASHES_PER_TH_DAY;
        th_days * self.price_per_th_day
    }

    /// Remaining prepaid budget (0 if no budget set or already spent).
    pub fn budget_remaining(&self) -> f64 {
        if self.budget <= 0.0 {
            0.0
        } else {
            (self.budget - self.cost()).max(0.0)
        }
    }

    /// True when a budgeted rental has consumed its prepaid credit.
    pub fn funding_exhausted(&self) -> bool {
        self.budget > 0.0 && self.cost() >= self.budget
    }

    /// Why this active order must end now, if it must. Deadline and budget come
    /// first, then the order's current pools: whether they take the rig's work
    /// ([`PoolHealth::refuses_work`]), and whether a connection to them is of
    /// use.
    fn end_cause(&self, health: &PoolHealth, now: i64) -> Option<(EndReason, Option<String>)> {
        if self.until_ms > 0 && self.until_ms <= now {
            return Some((EndReason::Deadline, None));
        }
        if self.funding_exhausted() {
            return Some((EndReason::Budget, None));
        }
        let accepted = self.accepted_shares.saturating_sub(health.accepted_before);
        if let Some(detail) = health.refuses_work(accepted) {
            return Some((EndReason::PoolRejectsShares, Some(detail)));
        }
        if accepted == 0 && health.drops >= UNACCEPTED_DROPS_LIMIT {
            let detail = format!(
                "pool connection dropped {} times before a share was accepted",
                health.drops
            );
            return Some((EndReason::PoolConnectionUnstable, Some(detail)));
        }
        if health.left >= UNACCEPTED_DROPS_LIMIT && health.leaving.ms >= PATIENCE_MS {
            let detail = format!(
                "left the pool {} times without an accepted share; last because of {}",
                health.left, health.left_because
            );
            return Some((EndReason::PoolConnectionUnstable, Some(detail)));
        }
        None
    }
}

/// Select [`OrderRow`]s; the literal is what follows `FROM orders`, then its
/// bind arguments.
macro_rules! select_orders {
    ($tail:tt $(, $arg:expr)* $(,)?) => {
        sqlx::query_as!(
            OrderRow,
            "SELECT id, worker, target_url, target_user, target_password, target_authority, \
             fallback_url, fallback_user, fallback_password, fallback_authority, \
             created_ms, until_ms, status, ended_ms, end_reason, end_detail, delivered_work, \
             accepted_shares, submitted_shares, price_per_th_day, budget FROM orders"
                + $tail
            $(, $arg)*
        )
    };
}

/// Flat DB row → [`Order`].
struct OrderRow {
    id: String,
    worker: String,
    target_url: String,
    target_user: String,
    target_password: String,
    target_authority: Option<String>,
    fallback_url: Option<String>,
    fallback_user: Option<String>,
    fallback_password: Option<String>,
    fallback_authority: Option<String>,
    created_ms: i64,
    until_ms: i64,
    status: String,
    ended_ms: i64,
    end_reason: Option<String>,
    end_detail: Option<String>,
    delivered_work: f64,
    accepted_shares: i64,
    submitted_shares: i64,
    price_per_th_day: f64,
    budget: f64,
}

impl OrderRow {
    fn into_order(self) -> Order {
        Order {
            id: self.id,
            worker: self.worker,
            target: UpstreamTarget {
                url: self.target_url,
                user: self.target_user,
                password: self.target_password,
                authority_pubkey: self.target_authority,
            },
            fallback: self.fallback_url.map(|url| UpstreamTarget {
                url,
                user: self.fallback_user.unwrap_or_default(),
                password: self.fallback_password.unwrap_or_default(),
                authority_pubkey: self.fallback_authority,
            }),
            created_ms: self.created_ms,
            until_ms: self.until_ms,
            status: OrderStatus::from_db(&self.status),
            ended_ms: self.ended_ms,
            end_reason: self.end_reason.as_deref().and_then(EndReason::from_db),
            end_detail: self.end_detail,
            delivered_work: self.delivered_work,
            accepted_shares: self.accepted_shares as u64,
            submitted_shares: self.submitted_shares as u64,
            last_share_ms: None,
            price_per_th_day: self.price_per_th_day,
            budget: self.budget,
        }
    }
}

/// Why [`OrderStore::create`] could not record an order.
#[derive(Debug, thiserror::Error)]
pub enum CreateOrderError {
    /// The worker already has an active order (one-active-per-worker guard).
    #[error("worker already has an active order")]
    AlreadyActive,
    /// A database error.
    #[error(transparent)]
    Db(sqlx::Error),
}

/// Per-order accounting buffered in memory between DB flushes.
#[derive(Default, Clone, Copy)]
struct WorkDelta {
    work: f64,
    accepted: u64,
    submitted: u64,
}

fn log_read_error(e: &sqlx::Error) {
    warn!(error = %e, "reading orders failed");
}

pub struct OrderStore {
    pool: SqlitePool,
    /// Held for a whole [`OrderStore::flush`]: one that finds the buffer empty
    /// must still wait until what another took out of it is in the database.
    flushing: tokio::sync::Mutex<()>,
    /// Measured work / share counts buffered per order, flushed to the DB
    /// periodically by [`OrderStore::flush`] (one UPDATE per order) instead of
    /// one write per share. The expiry task flushes every tick before checking
    /// budgets, so funding enforcement stays current; a crash loses at most one
    /// flush interval of credit (the buyer is then slightly under-charged).
    pending: Mutex<HashMap<String, WorkDelta>>,
    /// Per-order pool health the share counters do not carry, read by
    /// [`OrderStore::take_finished`].
    health: Mutex<HashMap<String, PoolHealth>>,
    /// Per order the pool that last failed it, and when; see
    /// [`OrderStore::note_pool_failed`]. In memory only.
    failed_pools: Mutex<HashMap<String, (UpstreamTarget, Instant)>>,
    /// Per-order time of the last validated share, see
    /// [`Order::last_share_ms`]. In memory only.
    last_share: Mutex<HashMap<String, i64>>,
    /// Orders ended whose last work may not be booked yet, see
    /// [`OrderStore::list_billed`].
    closing: Mutex<HashSet<String>>,
}

impl OrderStore {
    pub fn new(pool: SqlitePool) -> Arc<Self> {
        Arc::new(Self {
            pool,
            flushing: tokio::sync::Mutex::new(()),
            pending: Mutex::new(HashMap::new()),
            health: Mutex::new(HashMap::new()),
            failed_pools: Mutex::new(HashMap::new()),
            last_share: Mutex::new(HashMap::new()),
            closing: Mutex::new(HashSet::new()),
        })
    }

    /// Whether the order's pool owes for work the rig proved.
    #[cfg(test)]
    pub fn is_owed(&self, id: &str) -> bool {
        let h = self.health.lock().unwrap();
        h.get(id).is_some_and(|h| h.books.is_owed())
    }

    /// Make every later access to the database fail.
    #[cfg(test)]
    pub async fn close_db(&self) {
        self.pool.close().await;
    }

    /// `order` with its in-memory [`Order::last_share_ms`] filled in.
    fn with_last_share(&self, mut order: Order) -> Order {
        order.last_share_ms = self.last_share.lock().unwrap().get(&order.id).copied();
        order
    }

    /// Record a new active rental. Fails with [`CreateOrderError::AlreadyActive`]
    /// if the worker already has an active order — the DB's one-active-per-worker
    /// unique index is the authoritative guard against a double-rent race.
    pub async fn create(
        &self,
        worker: String,
        target: UpstreamTarget,
        fallback: Option<UpstreamTarget>,
        until_ms: i64,
        price_per_th_day: f64,
        budget: f64,
    ) -> Result<Order, CreateOrderError> {
        let now = now_ms();
        let id = format!("o{}-{}", now, SEQ.fetch_add(1, Ordering::Relaxed));
        let status = OrderStatus::Active;
        let fb_url = fallback.as_ref().map(|f| f.url.clone());
        let fb_user = fallback.as_ref().map(|f| f.user.clone());
        let fb_pass = fallback.as_ref().map(|f| f.password.clone());
        let fb_auth = fallback.as_ref().and_then(|f| f.authority_pubkey.clone());
        sqlx::query!(
            "INSERT INTO orders (id, worker, target_url, target_user, target_password, \
             target_authority, fallback_url, fallback_user, fallback_password, fallback_authority, \
             created_ms, until_ms, status, delivered_work, accepted_shares, \
             submitted_shares, price_per_th_day, budget) \
             VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,0,0,0,?,?)",
            id,
            worker,
            target.url,
            target.user,
            target.password,
            target.authority_pubkey,
            fb_url,
            fb_user,
            fb_pass,
            fb_auth,
            now,
            until_ms,
            "active",
            price_per_th_day,
            budget,
        )
        .execute(&self.pool)
        .await
        .map_err(|e| {
            if e.as_database_error()
                .is_some_and(|d| d.is_unique_violation())
            {
                CreateOrderError::AlreadyActive
            } else {
                CreateOrderError::Db(e)
            }
        })?;

        Ok(Order {
            id,
            worker,
            target,
            fallback,
            created_ms: now,
            until_ms,
            status,
            ended_ms: 0,
            end_reason: None,
            end_detail: None,
            delivered_work: 0.0,
            accepted_shares: 0,
            submitted_shares: 0,
            last_share_ms: None,
            price_per_th_day,
            budget,
        })
    }

    // The reads below hand a failed read on as an error: "no order" is an
    // answer callers act on. The marketplace settles a rental whose order it
    // is not shown.

    pub async fn get(&self, id: &str) -> Result<Option<Order>, sqlx::Error> {
        let row = select_orders!(" WHERE id = ?", id)
            .fetch_optional(&self.pool)
            .await
            .inspect_err(log_read_error)?;
        Ok(row.map(|r| self.with_last_share(r.into_order())))
    }

    pub async fn list(&self) -> Result<Vec<Order>, sqlx::Error> {
        let rows = select_orders!("")
            .fetch_all(&self.pool)
            .await
            .inspect_err(log_read_error)?;
        Ok(rows
            .into_iter()
            .map(|r| self.with_last_share(r.into_order()))
            .collect())
    }

    /// The orders still running or about to be ended.
    pub async fn list_active(&self) -> Result<Vec<Order>, sqlx::Error> {
        let rows = select_orders!(" WHERE status = 'active'")
            .fetch_all(&self.pool)
            .await
            .inspect_err(log_read_error)?;
        Ok(rows.into_iter().map(OrderRow::into_order).collect())
    }

    /// All orders for a worker, oldest first — the rental history the
    /// marketplace rig chart renders as bands.
    pub async fn list_for_worker(&self, worker: &str) -> Result<Vec<Order>, sqlx::Error> {
        let rows = select_orders!(" WHERE worker = ? ORDER BY created_ms ASC", worker)
            .fetch_all(&self.pool)
            .await
            .inspect_err(log_read_error)?;
        Ok(rows
            .into_iter()
            .map(|r| self.with_last_share(r.into_order()))
            .collect())
    }

    /// The live order for a worker (used to resume a rental on reconnect). A
    /// failed read is an error, not "no order": taken for that, it would put a
    /// rented rig on the seller's pool.
    pub async fn active_for_worker(
        &self,
        worker: &str,
        now: i64,
    ) -> Result<Option<Order>, sqlx::Error> {
        let rows = select_orders!(
            " WHERE worker = ? AND status = 'active' AND (until_ms = 0 OR until_ms > ?)",
            worker,
            now
        )
        .fetch_all(&self.pool)
        .await
        .inspect_err(log_read_error)?;
        Ok(rows
            .into_iter()
            .map(OrderRow::into_order)
            .find(|o| !o.funding_exhausted()))
    }

    /// Replace an active order's pools; `None` when the order is not active.
    /// Everything else about the order stays. The pool rules start over for
    /// the new pools: the drops, rejects and share counts so far were the
    /// replaced pool's. Only what the buyer's pools owe for proven work stays
    /// open (see [`PoolHealth`]). Like the rest of the pool health this is held
    /// in memory, so after a restart the rules judge the order's whole counts
    /// again.
    pub async fn set_pools(
        &self,
        id: &str,
        target: &UpstreamTarget,
        fallback: Option<&UpstreamTarget>,
    ) -> Result<Option<Order>, sqlx::Error> {
        let fb_url = fallback.map(|f| f.url.as_str());
        let fb_user = fallback.map(|f| f.user.as_str());
        let fb_pass = fallback.map(|f| f.password.as_str());
        let fb_auth = fallback.and_then(|f| f.authority_pubkey.as_deref());
        // Read first: once the pools are stored, nothing may fail any more, or
        // the caller would not move the miners onto them.
        self.flush().await;
        let Some(order) = self.get(id).await? else {
            return Ok(None);
        };
        let updated = sqlx::query!(
            "UPDATE orders SET target_url = ?, target_user = ?, target_password = ?, \
             target_authority = ?, fallback_url = ?, fallback_user = ?, fallback_password = ?, \
             fallback_authority = ? WHERE id = ? AND status = 'active'",
            target.url,
            target.user,
            target.password,
            target.authority_pubkey,
            fb_url,
            fb_user,
            fb_pass,
            fb_auth,
            id,
        )
        .execute(&self.pool)
        .await?
        .rows_affected();
        if updated == 0 {
            return Ok(None);
        }
        let order = Order {
            target: target.clone(),
            fallback: fallback.cloned(),
            ..order
        };
        self.start_rules_over(&order);
        Ok(Some(order))
    }

    /// Start the pool rules over for an active order: they leave out what its
    /// pools have answered so far. Returns the order. Buffered accounting is written first.
    pub async fn restart_pool_rules(&self, id: &str) -> Result<Option<Order>, sqlx::Error> {
        self.flush().await;
        let Some(order) = self.get(id).await? else {
            return Ok(None);
        };
        if order.status == OrderStatus::Active {
            self.start_rules_over(&order);
        }
        Ok(Some(order))
    }

    fn start_rules_over(&self, order: &Order) {
        let mut h = self.health.lock().unwrap();
        let before = h.remove(&order.id).unwrap_or_default();
        let fresh = PoolHealth {
            accepted_before: order.accepted_shares,
            // What the buyer owes does not go away with the pool. A new one
            // that pays clears it.
            books: before.books,
            underpaying: before.underpaying,
            pool: before.pool,
            due: before.due,
            fresh_start_used: before.fresh_start_used,
            lately: before.lately,
            lately_hard: before.lately_hard,
            lately_ms: before.lately_ms,
            out_of_reach: before.out_of_reach,
            last_share: before.last_share,
            ..PoolHealth::default()
        };
        h.insert(order.id.clone(), fresh);
    }

    /// Buffer measured delivered work + accepted shares for an order; written to
    /// the DB by [`OrderStore::flush`]. Hot-path: in-memory only, no DB write.
    pub fn add_work(&self, id: &str, work: f64, accepted_shares: u64) {
        {
            let mut p = self.pending.lock().unwrap();
            let d = p.entry(id.to_string()).or_default();
            d.work += work;
            d.accepted += accepted_shares;
        }
        if accepted_shares > 0 {
            let mut h = self.health.lock().unwrap();
            let e = h.entry(id.to_string()).or_default();
            e.answered(accepted_shares, false, now_ms());
            e.paid(work);
        }
    }

    /// Buffer shares sent to an order's pool (for the accept-ratio); written by
    /// [`OrderStore::flush`]. Hot-path: in-memory only.
    pub fn add_submitted(&self, id: &str, submitted: u64) {
        {
            let mut p = self.pending.lock().unwrap();
            p.entry(id.to_string()).or_default().submitted += submitted;
        }
        let mut h = self.health.lock().unwrap();
        h.entry(id.to_string())
            .or_default()
            .sent(submitted, now_ms());
    }

    /// A share for the order went nowhere, as its work could not be proven.
    pub fn note_refused(&self, id: &str) {
        let mut h = self.health.lock().unwrap();
        h.entry(id.to_string()).or_default().refused(now_ms());
    }

    /// The rig proved a share for the order, sent to the pool or not, measured at
    /// `measured` with a hash that met `found`. The pool owes it at `difficulty`.
    /// Hot-path: in-memory only.
    pub fn note_proven(&self, id: &str, measured: f64, found: f64, difficulty: f64) {
        let mut h = self.health.lock().unwrap();
        let e = h.entry(id.to_string()).or_default();
        let work = e.work(measured, found);
        e.proven(work, difficulty, now_ms());
    }

    /// Count a share the rental's pool rejected and remember its reason; the
    /// latest one becomes the end detail when a pool rule ends the rental.
    pub fn note_rejected(&self, id: &str, reason: String) {
        let mut h = self.health.lock().unwrap();
        let e = h.entry(id.to_string()).or_default();
        e.last_reject = Some(reason);
        e.answered(1, true, now_ms());
    }

    /// Record that a share for this rental was validated at `at_ms`; see
    /// [`Order::last_share_ms`]. Hot-path: in-memory only.
    pub fn note_share(&self, id: &str, at_ms: i64) {
        let mut m = self.last_share.lock().unwrap();
        let t = m.entry(id.to_string()).or_insert(at_ms);
        *t = (*t).max(at_ms);
    }

    /// `pool` failed the order: it could not be connected, or took the login
    /// and was of no use then. For [`FAILED_POOL`] a connect tries the
    /// order's fallback first when it was the primary. Without that, a miner
    /// that waits less than the primary takes to fail, or a primary that fails
    /// only after the login, never gets to the fallback.
    pub fn note_pool_failed(&self, id: &str, pool: &UpstreamTarget) {
        let mut failed = self.failed_pools.lock().unwrap();
        failed.insert(id.to_string(), (pool.clone(), Instant::now()));
    }

    /// The proxy leaves `pool`: it took the login and is of no use to the order,
    /// because of `why`.
    pub fn leave_pool(&self, id: &str, pool: &UpstreamTarget, why: &'static str) {
        self.note_pool_failed(id, pool);
        let mut h = self.health.lock().unwrap();
        h.entry(id.to_string()).or_default().left(why, now_ms());
    }

    /// The order's primary was seen working again.
    pub fn primary_works(&self, id: &str) {
        self.failed_pools.lock().unwrap().remove(id);
    }

    /// Run `connect` against the order's pools, the primary first unless it
    /// just failed, until one takes the connection. Returns that pool and what
    /// `connect` returned for it.
    pub async fn connect<F, Fut, T>(
        &self,
        id: &str,
        (primary, fallback): (&UpstreamTarget, Option<&UpstreamTarget>),
        mut connect: F,
    ) -> anyhow::Result<(UpstreamTarget, T)>
    where
        F: FnMut(UpstreamTarget) -> Fut,
        Fut: std::future::Future<Output = anyhow::Result<T>>,
    {
        let failed = {
            let failed = self.failed_pools.lock().unwrap();
            failed
                .get(id)
                .is_some_and(|(pool, at)| pool == primary && at.elapsed() < FAILED_POOL)
        };
        let (first, second) = match fallback {
            Some(fallback) if failed => (fallback, Some(primary)),
            fallback => (primary, fallback),
        };
        let moved_to = |pool: &UpstreamTarget| {
            let mut h = self.health.lock().unwrap();
            h.entry(id.to_string()).or_default().moved_to(pool);
        };
        let err = match connect(first.clone()).await {
            Ok(t) => {
                moved_to(first);
                return Ok((first.clone(), t));
            }
            Err(e) => e,
        };
        // That is about this one miner, not about the pool.
        if !err.is::<TooFewVersionBits>() {
            self.note_pool_failed(id, first);
        }
        let Some(second) = second else {
            return Err(err);
        };
        warn!(order = %id, pool = %first.url, error = %format!("{err:#}"), "buyer pool failed; trying the rental's other pool");
        let t = connect(second.clone()).await?;
        moved_to(second);
        Ok((second.clone(), t))
    }

    /// Count a dropped connection to the rental's pool.
    pub fn note_upstream_drop(&self, id: &str) {
        let mut h = self.health.lock().unwrap();
        h.entry(id.to_string()).or_default().dropped(now_ms());
    }

    /// Persist the buffered accounting, all of it or none. Returns `false` when
    /// it could not be written; it stays buffered for the next call then.
    pub async fn flush(&self) -> bool {
        let _flushing = self.flushing.lock().await;
        let drained = std::mem::take(&mut *self.pending.lock().unwrap());
        if drained.is_empty() {
            return true;
        }
        let Err(e) = self.book(&drained).await else {
            return true;
        };
        warn!(orders = drained.len(), error = %e, "booking delivered work failed; retrying at the next flush");
        let mut p = self.pending.lock().unwrap();
        for (id, d) in drained {
            let back = p.entry(id).or_default();
            back.work += d.work;
            back.accepted += d.accepted;
            back.submitted += d.submitted;
        }
        false
    }

    async fn book(&self, deltas: &HashMap<String, WorkDelta>) -> sqlx::Result<()> {
        let mut tx = self.pool.begin().await?;
        for (id, d) in deltas {
            let accepted = d.accepted as i64;
            let submitted = d.submitted as i64;
            sqlx::query!(
                "UPDATE orders SET delivered_work = delivered_work + ?, \
                 accepted_shares = accepted_shares + ?, \
                 submitted_shares = submitted_shares + ? WHERE id = ?",
                d.work,
                accepted,
                submitted,
                id
            )
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await
    }

    /// [`OrderStore::list`], as bills may be made of it. Until the shares its
    /// pool accepted while its miners were being taken off are booked, an ended
    /// order still reads as active: the marketplace settles on the first answer
    /// that says otherwise.
    pub async fn list_billed(&self) -> Result<Vec<Order>, sqlx::Error> {
        // Before the read as well: one closed since would show its old cost.
        let closing = self.closing.lock().unwrap().clone();
        let orders = self.list().await?;
        Ok(orders
            .into_iter()
            .map(|order| self.as_billed(order, &closing))
            .collect())
    }

    /// [`OrderStore::get`], like [`OrderStore::list_billed`].
    pub async fn get_billed(&self, id: &str) -> Result<Option<Order>, sqlx::Error> {
        let closing = self.closing.lock().unwrap().clone();
        let order = self.get(id).await?;
        Ok(order.map(|order| self.as_billed(order, &closing)))
    }

    fn as_billed(&self, order: Order, closing: &HashSet<String>) -> Order {
        if !closing.contains(&order.id) && !self.closing.lock().unwrap().contains(&order.id) {
            return order;
        }
        Order {
            status: OrderStatus::Active,
            ended_ms: 0,
            end_reason: None,
            end_detail: None,
            ..order
        }
    }

    /// Book the buffered work, and with it close the orders that have ended. For
    /// a tick after the one that ended them, when their miners are gone.
    pub async fn close_booked(&self) {
        if self.flush().await {
            self.closing.lock().unwrap().clear();
        }
    }

    /// Cancel an active order; returns it (status updated) so the caller can
    /// revert, `None` when the order is not active. One that ended keeps its
    /// [`EndReason`] and end time.
    pub async fn cancel(&self, id: &str) -> Result<Option<Order>, sqlx::Error> {
        // Read first: once the order is cancelled, the caller must get it.
        let Some(existing) = self.get(id).await? else {
            return Ok(None);
        };
        let now = now_ms();
        let reason = EndReason::Cancelled.as_str();
        let updated = sqlx::query!(
            "UPDATE orders SET status = 'cancelled', ended_ms = ?, end_reason = ? \
             WHERE id = ? AND status = 'active'",
            now,
            reason,
            id
        )
        .execute(&self.pool)
        .await?
        .rows_affected();
        if updated == 0 {
            return Ok(None);
        }
        Ok(Some(Order {
            status: OrderStatus::Cancelled,
            ended_ms: now,
            end_reason: Some(EndReason::Cancelled),
            end_detail: None,
            ..existing
        }))
    }

    /// Mark every active order that must end as ended, with its
    /// [`EndReason`], and return them so the caller can revert the
    /// corresponding sessions. See [`Order::end_cause`] for the rules. Also
    /// forgets the in-memory state of orders that are not active: a miner's
    /// last shares can still add to it after its order ended.
    pub async fn take_finished(&self, now: i64) -> Vec<Order> {
        let Ok(active) = self.list_active().await else {
            return Vec::new();
        };
        let mut live: HashSet<String> = active.iter().map(|r| r.id.clone()).collect();

        let mut finished = Vec::new();
        for o in active {
            let health = self
                .health
                .lock()
                .unwrap()
                .get(&o.id)
                .cloned()
                .unwrap_or_default();
            let Some((reason, detail)) = o.end_cause(&health, now) else {
                continue;
            };
            let reason_str = reason.as_str();
            self.closing.lock().unwrap().insert(o.id.clone());
            let res = sqlx::query!(
                "UPDATE orders SET status = 'ended', ended_ms = ?, end_reason = ?, end_detail = ? \
                 WHERE id = ? AND status = 'active'",
                now,
                reason_str,
                detail,
                o.id
            )
            .execute(&self.pool)
            .await;
            let ended = match res {
                // None: cancelled since it was read above.
                Ok(r) => r.rows_affected() > 0,
                // Still active in the DB: the next tick tries again.
                Err(e) => {
                    warn!(order = %o.id, error = %e, "ending the rental failed");
                    false
                }
            };
            if !ended {
                self.closing.lock().unwrap().remove(&o.id);
                continue;
            }
            live.remove(&o.id);
            finished.push(Order {
                status: OrderStatus::Ended,
                ended_ms: now,
                end_reason: Some(reason),
                end_detail: detail,
                ..o
            });
        }
        self.health
            .lock()
            .unwrap()
            .retain(|id, _| live.contains(id));
        // One that still reads as active also still has its last share.
        let closing = self.closing.lock().unwrap().clone();
        self.last_share
            .lock()
            .unwrap()
            .retain(|id, _| live.contains(id) || closing.contains(id));
        self.failed_pools
            .lock()
            .unwrap()
            .retain(|id, _| live.contains(id));
        finished
    }
}

/// Background task: every 5s, revert sessions whose rental has finished
/// (see [`Order::end_cause`]).
pub fn spawn_expiry(orders: Arc<OrderStore>, registry: Arc<Registry>) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(5));
        // The miners of an ended order have a whole tick to be gone.
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            // Persist buffered share accounting before checking budgets, so
            // funding_exhausted sees the just-delivered work.
            orders.close_booked().await;
            for o in orders.take_finished(now_ms()).await {
                // The order is already marked ended, so a reconnect resolves
                // back to the idle pool. Force it rather than a live re-point.
                let sessions = registry.force_reconnect_all(&o.worker).await;
                if sessions > 0 {
                    info!(order = %o.id, worker = %o.worker, sessions, reason = ?o.end_reason, detail = ?o.end_detail, "rental finished → miners reconnecting to default");
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target() -> UpstreamTarget {
        UpstreamTarget {
            url: "buyer:3333".into(),
            user: "b".into(),
            password: "x".into(),
            authority_pubkey: None,
        }
    }

    #[tokio::test]
    async fn last_share_ms_keeps_the_latest_and_starts_empty() {
        let store = OrderStore::new(crate::db::test_pool().await);
        let o = store
            .create("w".into(), target(), None, 0, 1.0, 0.0)
            .await
            .unwrap();
        assert_eq!(o.last_share_ms, None);
        assert_eq!(store.get(&o.id).await.unwrap().unwrap().last_share_ms, None);
        store.note_share(&o.id, 2_000);
        store.note_share(&o.id, 1_000);
        assert_eq!(
            store.get(&o.id).await.unwrap().unwrap().last_share_ms,
            Some(2_000)
        );
    }

    #[tokio::test]
    async fn a_flush_waits_for_the_one_already_writing() {
        let pool = crate::db::test_pool().await;
        let store = OrderStore::new(pool.clone());
        let o = store
            .create("w".into(), target(), None, 0, 1.0, 0.0)
            .await
            .unwrap();
        store.add_work(&o.id, 5.0, 1);
        // The in-memory database has one connection: held here, it keeps the
        // first flush writing.
        let busy = pool.acquire().await.unwrap();
        let first = tokio::spawn({
            let store = store.clone();
            async move { store.flush().await }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        let second = tokio::time::timeout(Duration::from_millis(100), store.flush()).await;
        assert!(second.is_err(), "the work is not in the database yet");
        drop(busy);
        store.flush().await;
        assert_eq!(store.get(&o.id).await.unwrap().unwrap().accepted_shares, 1);
        first.await.unwrap();
    }

    #[tokio::test]
    async fn new_pools_replace_an_active_orders_and_leave_the_rest() {
        let store = OrderStore::new(crate::db::test_pool().await);
        let o = store
            .create("wp".into(), target(), Some(target()), 0, 2.0, 50.0)
            .await
            .unwrap();
        store.add_submitted(&o.id, 3);
        store.add_work(&o.id, 7.0, 2);
        store.flush().await;
        let pool = UpstreamTarget {
            url: "other:4444".into(),
            user: "buyer2".into(),
            password: "pw".into(),
            authority_pubkey: Some("key".into()),
        };

        let got = store.set_pools(&o.id, &pool, None).await.unwrap().unwrap();
        assert_eq!(got.target, pool);
        assert_eq!(got.fallback, None);
        let stored = store.get(&o.id).await.unwrap().unwrap();
        assert_eq!((stored.target, stored.fallback), (pool.clone(), None));
        assert_eq!(stored.id, o.id);
        assert_eq!(stored.created_ms, o.created_ms);
        assert_eq!((stored.price_per_th_day, stored.budget), (2.0, 50.0));
        assert_eq!(stored.delivered_work, 7.0);
        assert_eq!((stored.accepted_shares, stored.submitted_shares), (2, 3));

        // An order that is over keeps the pools it ended on.
        store.cancel(&o.id).await.unwrap().unwrap();
        assert!(store
            .set_pools(&o.id, &target(), None)
            .await
            .unwrap()
            .is_none());
        assert_eq!(store.get(&o.id).await.unwrap().unwrap().target, pool);
    }

    /// `shares` rejects from the order's pool.
    fn reject(store: &OrderStore, id: &str, shares: usize) {
        for _ in 0..shares {
            store.add_submitted(id, 1);
            store.note_rejected(id, "Stale (21)".into());
        }
    }

    fn accept(store: &OrderStore, id: &str, shares: u64) {
        store.add_submitted(id, shares);
        store.add_work(id, shares as f64, shares);
    }

    async fn order(store: &OrderStore, worker: &str) -> String {
        store
            .create(worker.into(), target(), None, 0, 1.0, 0.0)
            .await
            .unwrap()
            .id
    }

    /// The details of the orders that end at `now`.
    async fn ended_at(store: &OrderStore, now: i64) -> Vec<String> {
        store.flush().await;
        let ended = store.take_finished(now).await;
        assert!(ended
            .iter()
            .all(|o| o.end_reason == Some(EndReason::PoolRejectsShares)));
        ended.into_iter().map(|o| o.end_detail.unwrap()).collect()
    }

    #[tokio::test]
    async fn new_pools_answer_for_their_own_shares_only() {
        let store = OrderStore::new(crate::db::test_pool().await);
        // Nearly rejected out by the first pool: the new one starts afresh.
        let id = order(&store, "w1").await;
        reject(&store, &id, FIRST_ANSWERS - 1);
        store.set_pools(&id, &target(), None).await.unwrap();
        reject(&store, &id, FIRST_ANSWERS - 1);
        assert!(ended_at(&store, now_ms()).await.is_empty());
        reject(&store, &id, 1);
        assert_eq!(ended_at(&store, now_ms()).await.len(), 1);
        // What the first pool accepted does not spare the new one.
        let id = order(&store, "w2").await;
        accept(&store, &id, 5);
        store.set_pools(&id, &target(), None).await.unwrap();
        reject(&store, &id, FIRST_ANSWERS);
        assert_eq!(ended_at(&store, now_ms()).await.len(), 1);
    }

    #[tokio::test]
    async fn a_share_the_replaced_pool_accepts_late_is_not_the_new_pools_first() {
        // An accept from the replaced pool lands after the pools are set and
        // before the miners are off it. Restarting the rules once they are
        // leaves it out; otherwise it spares a new pool that accepts nothing.
        let store = OrderStore::new(crate::db::test_pool().await);
        for (worker, restart) in [("w1", true), ("w2", false)] {
            let id = order(&store, worker).await;
            store.set_pools(&id, &target(), None).await.unwrap();
            accept(&store, &id, 1);
            if restart {
                store.restart_pool_rules(&id).await.unwrap().unwrap();
            }
            reject(&store, &id, FIRST_ANSWERS);
            assert_eq!(ended_at(&store, now_ms()).await.len(), restart as usize);
            if restart {
                // An order that is over gets no pool rules.
                store.restart_pool_rules(&id).await.unwrap().unwrap();
                assert!(!store.health.lock().unwrap().contains_key(&id));
            }
        }
    }

    #[tokio::test]
    async fn a_failing_database_loses_no_work_and_hides_no_rental() {
        let pool = crate::db::test_pool().await;
        let store = OrderStore::new(pool.clone());
        let o = store
            .create("wdb".into(), target(), None, 0, 1.0, 0.0)
            .await
            .unwrap();
        store.add_work(&o.id, 7.0, 1);
        store.add_submitted(&o.id, 2);
        store.note_share(&o.id, 5);

        let rename = |from: &str, to: &str| format!("ALTER TABLE {from} RENAME TO {to}");
        sqlx::query(&rename("orders", "away"))
            .execute(&pool)
            .await
            .unwrap();
        store.flush().await;
        assert!(store.active_for_worker("wdb", now_ms()).await.is_err());
        assert!(store.get(&o.id).await.is_err());
        assert!(store.list().await.is_err());
        assert!(store.cancel(&o.id).await.is_err());
        assert!(store.take_finished(now_ms()).await.is_empty());
        sqlx::query(&rename("away", "orders"))
            .execute(&pool)
            .await
            .unwrap();

        store.add_work(&o.id, 1.0, 1);
        store.flush().await;
        let o = store.get(&o.id).await.unwrap().unwrap();
        assert_eq!(o.delivered_work, 8.0);
        assert_eq!((o.accepted_shares, o.submitted_shares), (2, 2));
        assert_eq!(o.last_share_ms, Some(5));
    }

    #[tokio::test]
    async fn an_ended_order_leaves_nothing_in_memory() {
        let store = OrderStore::new(crate::db::test_pool().await);
        let o = store
            .create("wmem".into(), target(), None, 0, 1.0, 0.0)
            .await
            .unwrap();
        store.cancel(&o.id).await.unwrap().unwrap();
        // The miner's last shares, before it reconnects.
        store.note_share(&o.id, 5);
        store.note_rejected(&o.id, "stale".into());
        store.take_finished(now_ms()).await;
        assert!(store.last_share.lock().unwrap().is_empty());
        assert!(store.health.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn create_active_for_worker_and_cancel() {
        let store = OrderStore::new(crate::db::test_pool().await);
        let o = store
            .create("w1".into(), target(), None, 0, 0.0, 0.0)
            .await
            .unwrap(); // open-ended
        assert!(store
            .active_for_worker("w1", now_ms())
            .await
            .unwrap()
            .is_some());
        let cancelled = store.cancel(&o.id).await.unwrap().unwrap();
        assert_eq!(cancelled.status, OrderStatus::Cancelled);
        assert!(store
            .active_for_worker("w1", now_ms())
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn cancel_and_expiry_stamp_ended_ms_and_list_for_worker() {
        let store = OrderStore::new(crate::db::test_pool().await);
        // Cancel stamps ended_ms.
        let o1 = store
            .create("wend".into(), target(), None, 0, 1.0, 0.0)
            .await
            .unwrap();
        let c = store.cancel(&o1.id).await.unwrap().unwrap();
        assert!(c.ended_ms > 0, "cancel sets ended_ms");
        assert_eq!(c.status, OrderStatus::Cancelled);
        assert_eq!(c.end_reason, Some(EndReason::Cancelled));

        // A second order (allowed now the first is cancelled) with a passed
        // deadline is ended by take_finished, which also stamps ended_ms.
        let o2 = store
            .create("wend".into(), target(), None, now_ms() - 1000, 1.0, 0.0)
            .await
            .unwrap();
        let expired = store.take_finished(now_ms()).await;
        assert!(
            expired.iter().any(|o| o.id == o2.id && o.ended_ms > 0),
            "take_finished sets ended_ms"
        );
        // Cancelling it now does not turn it into a cancelled one.
        assert!(store.cancel(&o2.id).await.unwrap().is_none());
        let stored = store.get(&o2.id).await.unwrap().unwrap();
        assert_eq!(stored.end_reason, Some(EndReason::Deadline));
        assert_eq!(
            store.get(&o1.id).await.unwrap().unwrap().end_reason,
            Some(EndReason::Cancelled)
        );

        // Both orders come back for the worker, oldest first, all ended.
        let all = store.list_for_worker("wend").await.unwrap();
        assert_eq!(all.len(), 2);
        assert!(all.iter().all(|o| o.worker == "wend" && o.ended_ms > 0));
        assert_eq!(all[0].id, o1.id, "oldest first");
    }

    #[tokio::test]
    async fn one_active_order_per_worker() {
        let store = OrderStore::new(crate::db::test_pool().await);
        let first = store
            .create("w7".into(), target(), None, 0, 0.0, 0.0)
            .await
            .unwrap();
        // A second active order for the same worker is rejected by the DB guard.
        assert!(matches!(
            store.create("w7".into(), target(), None, 0, 0.0, 0.0).await,
            Err(CreateOrderError::AlreadyActive)
        ));
        // A different worker is unaffected.
        assert!(store
            .create("w8".into(), target(), None, 0, 0.0, 0.0)
            .await
            .is_ok());
        // Once the first ends, the worker can be rented again.
        store.cancel(&first.id).await.unwrap().unwrap();
        assert!(store
            .create("w7".into(), target(), None, 0, 0.0, 0.0)
            .await
            .is_ok());
    }

    #[tokio::test]
    async fn expiry_marks_ended_and_is_returned() {
        let store = OrderStore::new(crate::db::test_pool().await);
        let _past = store
            .create("w2".into(), target(), None, now_ms() - 1000, 0.0, 0.0)
            .await
            .unwrap();
        let _live = store
            .create("w3".into(), target(), None, now_ms() + 60_000, 0.0, 0.0)
            .await
            .unwrap();
        let expired = store.take_finished(now_ms()).await;
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].worker, "w2");
        assert!(store
            .active_for_worker("w3", now_ms())
            .await
            .unwrap()
            .is_some());
        assert!(store.take_finished(now_ms()).await.is_empty());
    }

    #[tokio::test]
    async fn funding_exhausted_ends_the_order() {
        let store = OrderStore::new(crate::db::test_pool().await);
        // price 1.0 per TH·day, prepaid budget 100, open-ended deadline.
        let o = store
            .create("w5".into(), target(), None, 0, 1.0, 100.0)
            .await
            .unwrap();
        assert!(
            store.take_finished(now_ms()).await.is_empty(),
            "fresh order is live"
        );

        let work_for_100_th_days = 100.0 * HASHES_PER_TH_DAY / DIFF1_HASHES;
        store.add_work(&o.id, work_for_100_th_days, 1);
        store.flush().await;

        let after = store.get(&o.id).await.unwrap().unwrap();
        assert!((after.cost() - 100.0).abs() < 1e-6, "cost ≈ budget");
        assert_eq!(after.budget_remaining(), 0.0);

        let ended = store.take_finished(now_ms()).await;
        assert_eq!(ended.len(), 1, "exhausted budget ends the rental");
        assert_eq!(ended[0].id, o.id);
        assert_eq!(ended[0].end_reason, Some(EndReason::Budget));
    }

    #[tokio::test]
    async fn a_pool_that_rejects_its_first_shares_ends_the_rental_with_its_reason() {
        let store = OrderStore::new(crate::db::test_pool().await);
        let id = order(&store, "wp").await;
        reject(&store, &id, FIRST_ANSWERS - 1);
        assert!(ended_at(&store, now_ms()).await.is_empty(), "one short");
        reject(&store, &id, 1);
        let detail = ended_at(&store, now_ms()).await.remove(0);
        assert!(detail.contains("Stale (21)"), "{detail}");
        let stored = store.get(&id).await.unwrap().unwrap();
        assert_eq!(stored.status, OrderStatus::Ended);
        assert_eq!(stored.end_reason, Some(EndReason::PoolRejectsShares));
        assert_eq!(stored.end_detail, Some(detail));
        let live = store.active_for_worker("wp", now_ms()).await.unwrap();
        assert!(live.is_none());
    }

    const MINUTE: i64 = 60 * 1000;

    /// `shares` shares a minute sent for `minutes` from `from` on, the pool
    /// doing `answer` with each minute's.
    fn mine(
        store: &OrderStore,
        id: &str,
        (from, minutes): (i64, i64),
        shares: u64,
        answer: impl Fn(&mut PoolHealth, i64),
    ) {
        let mut h = store.health.lock().unwrap();
        let h = h.entry(id.to_string()).or_default();
        for m in 0..minutes {
            let now = from + m * MINUTE;
            h.sent(shares, now);
            answer(h, now);
        }
    }

    #[test]
    fn a_device_that_hides_its_easy_shares_shows_what_it_really_mines() {
        // The hash of a share at difficulty d meets d / u, u even in 0..1.
        let mut u = 0.5;
        let mut found = |difficulty: f64| {
            u = (u + 0.618_033_988_749_895) % 1.0;
            difficulty / f64::max(u, 1e-6)
        };
        let mut h = PoolHealth::default();
        for n in 0..500 {
            let work = h.work(10.0, found(10.0));
            assert!((10.0..15.0).contains(&work), "{n}: {work}");
        }
        for _ in 0..FOUND_WINDOW {
            h.work(1.0, found(640.0));
        }
        let work = h.work(1.0, found(640.0));
        assert!((600.0..800.0).contains(&work), "{work}");
        // A small miner beside the big one owes for its own.
        assert!(h.work(1.0, found(1.0)) < 20.0);
    }

    #[tokio::test]
    async fn a_rental_whose_shares_never_fit_the_pools_jobs_ends() {
        let store = OrderStore::new(crate::db::test_pool().await);
        let t = now_ms();
        let (never, seldom) = (order(&store, "w1").await, order(&store, "w2").await);
        mine(&store, &never, (t, 32), 0, |h, now| h.refused(now));
        mine(&store, &seldom, (t, 32), 0, |h, now| {
            h.refused(now);
            if now == t + 20 * MINUTE {
                h.proven(1_000.0, 1_000.0, now);
            }
        });
        let ended = ended_at(&store, t).await;
        assert_eq!(ended.len(), 1, "{ended:?}");
        assert!(ended[0].contains("fits the pool's jobs"), "{ended:?}");
    }

    #[tokio::test]
    async fn only_a_pool_that_fails_every_miner_is_put_second() {
        let store = OrderStore::new(crate::db::test_pool().await);
        let pool = |url: &str| UpstreamTarget {
            url: url.into(),
            ..Default::default()
        };
        let (primary, fallback) = (pool("primary"), pool("fallback"));
        let too_few = || TooFewVersionBits {
            granted: 0,
            needed: 1,
        };
        for (err, then) in [
            (anyhow::Error::from(too_few()), &primary),
            (anyhow::anyhow!("down"), &fallback),
        ] {
            let mut err = Some(err);
            let first = |_| std::future::ready(err.take().map_or(Ok(()), Err));
            let pools = (&primary, Some(&fallback));
            let (taken, ()) = store.connect("o", pools, first).await.unwrap();
            assert_eq!(taken, fallback);
            let works = |_| std::future::ready(anyhow::Ok(()));
            let (taken, ()) = store.connect("o", pools, works).await.unwrap();
            assert_eq!(&taken, then);
        }
    }

    #[tokio::test]
    async fn a_burst_of_rejects_after_a_stall_does_not_end_a_delivering_rental() {
        // A pool that stalled for a quarter of an hour rejects what a fast rig
        // sent meanwhile, then goes on as before.
        let store = OrderStore::new(crate::db::test_pool().await);
        let id = order(&store, "wb").await;
        accept(&store, &id, 5_000);
        let t = now_ms();
        mine(&store, &id, (t, 15), 20, |_, _| {});
        let back = t + 15 * MINUTE;
        let burst = |h: &mut PoolHealth, now| h.answered(300, true, now);
        mine(&store, &id, (back, 1), 0, burst);
        assert!(ended_at(&store, back).await.is_empty());
        for m in 0..60 {
            let now = back + m * MINUTE;
            mine(&store, &id, (now, 1), 20, |h, now| {
                h.answered(20, false, now)
            });
            assert!(ended_at(&store, now).await.is_empty(), "minute {m}");
        }
    }

    #[tokio::test]
    async fn time_without_rejects_does_not_count_against_a_pool() {
        let store = OrderStore::new(crate::db::test_pool().await);
        let t = now_ms();
        // After a burst of rejects one rig is switched off, one goes on slowly,
        // and one had twenty bad minutes before it moved to a good fallback.
        let off = order(&store, "w1").await;
        let slow = order(&store, "w2").await;
        for id in [&off, &slow] {
            accept(&store, id, 5_000);
            let burst = |h: &mut PoolHealth, now| h.answered(160, true, now);
            mine(&store, id, (t, 1), 0, burst);
        }
        let good = |h: &mut PoolHealth, now| h.answered(3, false, now);
        mine(&store, &slow, (t, 60), 3, good);
        let moved = order(&store, "w3").await;
        accept(&store, &moved, 5_000);
        let bad = |h: &mut PoolHealth, now| h.answered(20, true, now);
        mine(&store, &moved, (t, 20), 20, bad);
        mine(&store, &moved, (t + 20 * MINUTE, 40), 3, good);
        let ended = ended_at(&store, t + 60 * MINUTE).await;
        assert!(ended.is_empty(), "{ended:?}");
    }

    #[tokio::test]
    async fn a_pool_that_mostly_rejects_ends_the_rental() {
        // One stops accepting, one takes a share now and then.
        for accepted in [0, 1] {
            let store = OrderStore::new(crate::db::test_pool().await);
            let id = order(&store, "ws").await;
            accept(&store, &id, 5_000);
            let t = now_ms();
            let answers = |h: &mut PoolHealth, now| {
                h.answered(20 - accepted, true, now);
                if accepted > 0 {
                    h.answered(accepted, false, now);
                }
            };
            mine(&store, &id, (t, 25), 20, answers);
            assert!(ended_at(&store, t + 25 * MINUTE).await.is_empty());
            mine(&store, &id, (t + 25 * MINUTE, 35), 20, answers);
            assert_eq!(ended_at(&store, t + 60 * MINUTE).await.len(), 1);
        }
    }

    #[tokio::test]
    async fn a_pool_that_answers_nothing_ends_the_rental_in_time() {
        let store = OrderStore::new(crate::db::test_pool().await);
        let never = order(&store, "w1").await;
        let stopped = order(&store, "w2").await;
        accept(&store, &stopped, 5);
        let t = now_ms();
        for id in [&never, &stopped] {
            mine(&store, id, (t, 40), 10, |_, _| {});
        }
        let ended = ended_at(&store, t + 40 * MINUTE).await;
        assert_eq!(ended.len(), 2, "{ended:?}");
        assert!(ended.iter().all(|d| d.contains("none answered")));
    }

    #[tokio::test]
    async fn shares_waiting_for_an_answer_do_not_end_a_healthy_rental() {
        let store = OrderStore::new(crate::db::test_pool().await);
        let t = now_ms();
        // A slow rig on a pool that acknowledges a hundred shares at a time.
        let batches = order(&store, "w1").await;
        mine(&store, &batches, (t, 33), 3, |_, _| {});
        assert!(ended_at(&store, t + 33 * MINUTE).await.is_empty());
        // A rig that is switched off, or cut off from its pool, with shares open.
        let off = order(&store, "w2").await;
        mine(&store, &off, (t, 10), 30, |_, _| {});
        assert!(ended_at(&store, t + 600 * MINUTE).await.is_empty());
        mine(&store, &off, (t + 600 * MINUTE, 5), 30, |_, _| {});
        assert!(ended_at(&store, t + 605 * MINUTE).await.is_empty());
    }

    /// Ten shares of work 1000 proven a minute, a hashrate of 0.7 TH/s, for `minutes` from `from` on, at
    /// pool difficulty 1000, of which the pool pays `paid`.
    fn prove(store: &OrderStore, id: &str, (from, minutes): (i64, i64), paid: u64) {
        mine(store, id, (from, minutes), 0, |h, now| {
            for _ in 0..10 {
                h.proven(1_000.0, 1_000.0, now);
            }
            if paid > 0 {
                h.answered(paid, false, now);
                h.paid(paid as f64 * 1_000.0);
            }
        });
    }

    #[tokio::test]
    async fn a_pool_that_underpays_ends_the_rental_whatever_it_answers() {
        let store = OrderStore::new(crate::db::test_pool().await);
        let t = now_ms();
        for (worker, paid) in [("w0", 0), ("w1", 1), ("w3", 3)] {
            let id = order(&store, worker).await;
            prove(&store, &id, (t, 25), paid);
            assert!(ended_at(&store, t).await.is_empty(), "{worker}");
            prove(&store, &id, (t + 25 * MINUTE, 60), paid);
            let ended = ended_at(&store, t).await;
            assert_eq!(ended.len(), 1, "{worker}");
            assert!(ended[0].contains("less than half"), "{ended:?}");
        }
        // One that loses a share in five is no such pool.
        let fair = order(&store, "w8").await;
        prove(&store, &fair, (t, 3_000), 8);
        // Nor one that stalled for a quarter of an hour, early on.
        let stalled = order(&store, "w9").await;
        prove(&store, &stalled, (t, 15), 0);
        prove(&store, &stalled, (t + 15 * MINUTE, 60), 10);
        assert!(ended_at(&store, t).await.is_empty());
    }

    #[tokio::test]
    async fn changing_the_pool_does_not_settle_what_is_owed() {
        let store = OrderStore::new(crate::db::test_pool().await);
        let t = now_ms();
        let cheats = order(&store, "wc").await;
        let mends = order(&store, "wm").await;
        for id in [&cheats, &mends] {
            prove(&store, id, (t, 25), 0);
            store.set_pools(id, &target(), None).await.unwrap();
        }
        prove(&store, &cheats, (t + 25 * MINUTE, 10), 0);
        prove(&store, &mends, (t + 25 * MINUTE, 60), 10);
        assert_eq!(ended_at(&store, t).await.len(), 1);
        let status = store.get(&mends).await.unwrap().unwrap().status;
        assert_eq!(status, OrderStatus::Active);
    }

    #[tokio::test]
    async fn a_good_pool_does_not_pay_for_the_one_before() {
        let store = OrderStore::new(crate::db::test_pool().await);
        let t = now_ms();
        let id = order(&store, "w1").await;
        mine(&store, &id, (t, 1), 0, |h, _| h.moved_to(&target()));
        prove(&store, &id, (t, 25), 0);
        // The fallback takes over, at a share an hour: none for a while.
        let fallback = UpstreamTarget {
            url: "fallback:1".into(),
            ..target()
        };
        let on = |h: &mut PoolHealth, _| h.moved_to(&fallback);
        mine(&store, &id, (t + 25 * MINUTE, 1), 0, on);
        let slow = |h: &mut PoolHealth, now| h.proven(10_000.0, 600_000.0, now);
        mine(&store, &id, (t + 25 * MINUTE, 170), 0, slow);
        assert!(ended_at(&store, t).await.is_empty());
        // Still nothing after half a day is its own doing.
        mine(&store, &id, (t + 195 * MINUTE, 600), 0, slow);
        assert_eq!(ended_at(&store, t).await.len(), 1);
    }

    #[tokio::test]
    async fn two_pools_taking_turns_do_not_get_a_fresh_start_each() {
        let store = OrderStore::new(crate::db::test_pool().await);
        let t = now_ms();
        let id = order(&store, "w1").await;
        // Ten minutes a share, so neither owes three before the next turn.
        for turn in 0..60 {
            let pool = UpstreamTarget {
                url: format!("pool{}:1", turn % 2),
                ..target()
            };
            let from = t + turn * 25 * MINUTE;
            mine(&store, &id, (from, 1), 0, |h, _| h.moved_to(&pool));
            mine(&store, &id, (from, 25), 0, |h, now| {
                h.proven(1_000.0, 10_000.0, now)
            });
        }
        let ended = ended_at(&store, t).await;
        assert!(ended.concat().contains("less than half"), "{ended:?}");
    }

    #[tokio::test]
    async fn a_batch_lost_with_its_pool_does_not_end_the_rental() {
        // The debt looks proven while the batch is open. Then the connection
        // drops, and an honest fallback pays its first share.
        let store = OrderStore::new(crate::db::test_pool().await);
        let t = now_ms();
        let id = order(&store, "w1").await;
        mine(&store, &id, (t, 75), 1, |h, now| {
            h.moved_to(&target());
            h.proven(1_000.0, 1_000.0, now)
        });
        assert!(ended_at(&store, t).await.is_empty());
        let fallback = UpstreamTarget {
            url: "fallback:1".into(),
            ..target()
        };
        mine(&store, &id, (t + 75 * MINUTE, 60), 1, |h, now| {
            h.moved_to(&fallback);
            h.proven(1_000.0, 1_000.0, now);
            h.answered(1, false, now);
            h.paid(1_000.0);
            let end = h.refuses_work(1);
            assert!(end.is_none(), "{end:?}");
        });
    }

    #[tokio::test]
    async fn an_accepted_share_now_and_then_does_not_pass_for_a_large_batch() {
        // One share paid every three hours, with 60 more open right after it.
        let store = OrderStore::new(crate::db::test_pool().await);
        let t = now_ms();
        let id = order(&store, "w1").await;
        for turn in 0..8 {
            let from = t + turn * 180 * MINUTE;
            mine(&store, &id, (from, 1), 60, |h, now| {
                h.answered(1, false, now);
                h.paid(1_000.0);
                h.sent(60, now);
            });
            mine(&store, &id, (from, 180), 0, |h, now| {
                h.proven(1_000.0, 1_000.0, now)
            });
        }
        let ended = ended_at(&store, t).await;
        assert!(ended.concat().contains("less than half"), "{ended:?}");
    }

    #[tokio::test]
    async fn an_order_closed_while_it_is_read_still_reads_as_active() {
        let store = OrderStore::new(crate::db::test_pool().await);
        let ending = store.create("w1".into(), target(), None, 1, 1.0, 0.0);
        let id = ending.await.unwrap().id;
        store.take_finished(now_ms()).await;
        store.add_work(&id, 1_000.0, 1);
        let closing = store.closing.lock().unwrap().clone();
        let read = store.get(&id).await.unwrap().unwrap();
        store.close_booked().await;
        assert_eq!(store.as_billed(read, &closing).status, OrderStatus::Active);
        let now = store.get_billed(&id).await.unwrap().unwrap();
        assert_eq!((now.status, now.accepted_shares), (OrderStatus::Ended, 1));
    }

    #[tokio::test]
    async fn a_reject_says_nothing_about_the_rest_of_a_batch() {
        let store = OrderStore::new(crate::db::test_pool().await);
        let t = now_ms();
        let id = order(&store, "w1").await;
        mine(&store, &id, (t, 90), 1, |h, now| {
            h.proven(1_000.0, 1_000.0, now);
        });
        mine(&store, &id, (t + 90 * MINUTE, 1), 0, |h, now| {
            h.answered(1, true, now)
        });
        assert!(ended_at(&store, t).await.is_empty());
    }

    #[tokio::test]
    async fn shares_in_a_large_batch_are_not_unpaid() {
        // Two shares a minute, acknowledged a hundred at a time.
        let store = OrderStore::new(crate::db::test_pool().await);
        let t = now_ms();
        let id = order(&store, "w1").await;
        for batch in 0..6 {
            let from = t + batch * 50 * MINUTE;
            mine(&store, &id, (from, 50), 2, |h, now| {
                h.proven(2_000.0, 1_000.0, now)
            });
            let ended = ended_at(&store, t).await;
            assert!(ended.is_empty(), "{ended:?}");
            mine(&store, &id, (from + 50 * MINUTE, 1), 0, |h, now| {
                h.answered(100, false, now);
                h.paid(100_000.0);
            });
        }
    }

    #[tokio::test]
    async fn a_difficulty_out_of_reach_ends_the_rental() {
        let t = now_ms();
        // Minutes in every half hour at a difficulty of days a share, for a
        // rig that does 10,000 a minute; the rest is paid in full.
        for (hard, ends) in [(0, false), (12, false), (20, true), (29, true), (30, true)] {
            let store = OrderStore::new(crate::db::test_pool().await);
            let id = order(&store, "w").await;
            for m in 0..300 {
                let is_hard = m % 30 < hard;
                mine(&store, &id, (t + m * MINUTE, 1), 0, |h, now| {
                    for _ in 0..10 {
                        h.proven(1_000.0, if is_hard { 1e9 } else { 1_000.0 }, now);
                    }
                    if !is_hard {
                        h.answered(10, false, now);
                        h.paid(10_000.0);
                    }
                });
            }
            let ended = ended_at(&store, t).await;
            assert_eq!(ended.len(), usize::from(ends), "{hard} of 30");
            assert!(ended.iter().all(|d| d.contains("out of reach")));
        }
    }

    #[tokio::test]
    async fn what_is_within_reach_depends_on_all_miners_together() {
        let store = OrderStore::new(crate::db::test_pool().await);
        let t = now_ms();
        // Each of a hundred miners needs days for a share.
        for (worker, together_minutes, ends) in [("w0", 100.0, false), ("w1", 140.0, true)] {
            let many = order(&store, worker).await;
            mine(&store, &many, (t, 200), 0, |h, now| {
                for _ in 0..100 {
                    h.proven(1_000.0, together_minutes * 100_000.0, now);
                }
            });
            assert_eq!(
                ended_at(&store, t).await.len(),
                usize::from(ends),
                "{worker}"
            );
        }
        // Nine channels in ten out of reach, the tenth paid.
        let split = order(&store, "w2").await;
        mine(&store, &split, (t, 60), 0, |h, now| {
            for i in 0..10 {
                let at = now + i * 6_000;
                h.proven(1_000.0, if i > 0 { 1e15 } else { 1_000.0 }, at);
            }
            h.answered(1, false, now);
            h.paid(1_000.0);
        });
        assert_eq!(ended_at(&store, t).await.len(), 1);
        // A small miner that is paid in full, at as many shares a minute as the
        // large ones that are not paid at all.
        let hides = order(&store, "w3").await;
        mine(&store, &hides, (t, 60), 0, |h, now| {
            for i in 0..10 {
                let (work, difficulty) = if i % 2 == 0 { (5.0, 5.0) } else { (1e3, 1e15) };
                h.proven(work, difficulty, now + i * 6_000);
            }
            h.answered(5, false, now);
            h.paid(25.0);
        });
        assert_eq!(ended_at(&store, t).await.len(), 1);
    }

    #[tokio::test]
    async fn a_pool_that_is_left_again_and_again_ends_the_rental() {
        // It accepted a share once, so dropped connections alone spare it.
        let store = OrderStore::new(crate::db::test_pool().await);
        let t = now_ms();
        let left = |id: &str, from: i64, minutes: i64, times: u32| {
            let mut h = store.health.lock().unwrap();
            let h = h.entry(id.to_string()).or_default();
            for m in 0..minutes {
                for _ in 0..times {
                    h.left("difficulty 0.000001", from + m * MINUTE);
                }
            }
        };
        let id = order(&store, "wl").await;
        accept(&store, &id, 1);
        left(&id, t, 40, 1);
        store.flush().await;
        let ended = store.take_finished(t + 40 * MINUTE).await;
        assert_eq!(ended.len(), 1);
        assert_eq!(ended[0].end_reason, Some(EndReason::PoolConnectionUnstable));
        let detail = ended[0].end_detail.as_deref().unwrap();
        assert!(detail.contains("difficulty 0.000001"), "{detail}");

        // All miners of a rig sent away at once, and a long outage after it.
        let once = order(&store, "wo").await;
        accept(&store, &once, 1);
        left(&once, t, 1, 50);
        // An accepted share, on this pool or the fallback, settles it.
        let settled = order(&store, "ws").await;
        left(&settled, t, 25, 1);
        accept(&store, &settled, 1);
        left(&settled, t + 25 * MINUTE, 25, 1);
        assert!(ended_at(&store, t + 600 * MINUTE).await.is_empty());
    }

    #[tokio::test]
    async fn dropped_connections_spare_a_rental_with_an_accepted_share() {
        let store = OrderStore::new(crate::db::test_pool().await);
        let id = order(&store, "wa").await;
        accept(&store, &id, 1);
        for _ in 0..10 * UNACCEPTED_DROPS_LIMIT {
            store.note_upstream_drop(&id);
        }
        assert!(ended_at(&store, now_ms()).await.is_empty());
    }

    #[tokio::test]
    async fn a_pool_connection_that_keeps_dropping_ends_the_rental() {
        let store = OrderStore::new(crate::db::test_pool().await);
        let o = store
            .create("wu".into(), target(), None, 0, 1.0, 0.0)
            .await
            .unwrap();
        let t = now_ms();
        let drops = |minute: i64, times: u32| {
            let mut h = store.health.lock().unwrap();
            for _ in 0..times {
                let h = h.entry(o.id.clone()).or_default();
                h.dropped(t + minute * MINUTE);
            }
        };
        // A restart of the pool drops every miner of the rig at once.
        for minute in 0..i64::from(UNACCEPTED_DROPS_LIMIT) - 1 {
            drops(minute, 20);
        }
        assert!(store.take_finished(now_ms()).await.is_empty());
        drops(i64::from(UNACCEPTED_DROPS_LIMIT), 1);
        let ended = store.take_finished(now_ms()).await;
        assert_eq!(ended.len(), 1);
        assert_eq!(ended[0].end_reason, Some(EndReason::PoolConnectionUnstable));
        assert_eq!(
            store.get(&o.id).await.unwrap().unwrap().end_reason,
            Some(EndReason::PoolConnectionUnstable)
        );
    }

    #[test]
    fn end_reasons_round_trip_the_db_string() {
        for r in [
            EndReason::Deadline,
            EndReason::Budget,
            EndReason::Cancelled,
            EndReason::PoolRejectsShares,
            EndReason::PoolConnectionUnstable,
        ] {
            assert_eq!(EndReason::from_db(r.as_str()), Some(r));
            assert_eq!(serde_json::to_value(r).unwrap(), r.as_str());
        }
        assert_eq!(EndReason::from_db("unknown"), None);
    }

    #[tokio::test]
    async fn work_and_submitted_accumulate() {
        let store = OrderStore::new(crate::db::test_pool().await);
        let o = store
            .create("w6".into(), target(), None, 0, 0.0, 0.0)
            .await
            .unwrap();
        store.add_work(&o.id, 2.5, 2);
        store.add_work(&o.id, 1.5, 1);
        store.add_submitted(&o.id, 4);
        store.flush().await;
        let got = store.get(&o.id).await.unwrap().unwrap();
        assert!((got.delivered_work - 4.0).abs() < 1e-9);
        assert_eq!(got.accepted_shares, 3);
        assert_eq!(got.submitted_shares, 4);
    }

    #[tokio::test]
    async fn fallback_pool_round_trips() {
        let store = OrderStore::new(crate::db::test_pool().await);
        let fb = UpstreamTarget {
            url: "fallback:3333".into(),
            user: "fb".into(),
            password: "x".into(),
            authority_pubkey: Some("KEY".into()),
        };
        let o = store
            .create("wf".into(), target(), Some(fb.clone()), 0, 0.0, 0.0)
            .await
            .unwrap();
        assert_eq!(o.fallback, Some(fb.clone()));
        assert_eq!(store.get(&o.id).await.unwrap().unwrap().fallback, Some(fb));
        // No fallback round-trips as None.
        let o2 = store
            .create("wf2".into(), target(), None, 0, 0.0, 0.0)
            .await
            .unwrap();
        assert!(store.get(&o2.id).await.unwrap().unwrap().fallback.is_none());
    }

    #[tokio::test]
    async fn add_work_is_buffered_until_flush() {
        let store = OrderStore::new(crate::db::test_pool().await);
        let o = store
            .create("wb".into(), target(), None, 0, 0.0, 0.0)
            .await
            .unwrap();
        store.add_work(&o.id, 3.0, 2);
        store.add_submitted(&o.id, 5);
        // Buffered — not yet in the DB.
        let before = store.get(&o.id).await.unwrap().unwrap();
        assert_eq!(before.delivered_work, 0.0);
        assert_eq!(before.accepted_shares, 0);
        assert_eq!(before.submitted_shares, 0);
        // Flush coalesces the buffered deltas into one write.
        store.flush().await;
        let after = store.get(&o.id).await.unwrap().unwrap();
        assert!((after.delivered_work - 3.0).abs() < 1e-9);
        assert_eq!(after.accepted_shares, 2);
        assert_eq!(after.submitted_shares, 5);
    }

    #[tokio::test]
    async fn persists_across_reconnect() {
        let pool = crate::db::test_pool().await;
        let id = {
            let store = OrderStore::new(pool.clone());
            store
                .create("w4".into(), target(), None, 0, 0.0, 0.0)
                .await
                .unwrap()
                .id
        };
        let reloaded = OrderStore::new(pool);
        assert!(reloaded.get(&id).await.unwrap().is_some());
    }
}
