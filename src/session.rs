// SPDX-License-Identifier: AGPL-3.0-or-later

//! Protocol-agnostic session model: where a seller's miner is currently
//! routed, plus a rolling window for measuring delivered hashrate.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use tracing::{debug, warn};

use crate::control::{accept_ratio, accept_ratio_low, Protocol, SessionStatus};

/// Difficulty-1 share = 2^32 hashes.
pub const DIFF1_HASHES: f64 = 4_294_967_296.0;

/// Turn a pool address the way buyers and sellers type it into the `host:port`
/// the relays connect with. Miner menus teach `stratum+tcp://host:port`;
/// `TcpStream::connect` takes the whole string as the host name, so the scheme
/// must go before anything is stored, or every connect of the order fails.
///
/// Only the plain-TCP schemes are stripped; anything else (`stratum+ssl://`,
/// `ssl://`, `http://`) names a transport the proxy cannot speak and is refused
/// here, at the API, instead of failing quietly at the next connect.
pub fn normalize_pool_url(raw: &str) -> anyhow::Result<String> {
    let s = raw.trim();
    let s = ["stratum+tcp://", "tcp://"]
        .iter()
        .find_map(|p| {
            s.get(..p.len())
                .filter(|head| head.eq_ignore_ascii_case(p))
                .map(|_| &s[p.len()..])
        })
        .unwrap_or(s);
    if s.contains("://") {
        anyhow::bail!(
            "pool url {raw:?}: only plain tcp is routable (host:port or stratum+tcp://host:port)"
        );
    }
    let Some((host, port)) = s.rsplit_once(':') else {
        anyhow::bail!("pool url {raw:?} needs host:port");
    };
    if host.is_empty() || host.contains('/') || port.parse::<u16>().is_err() {
        anyhow::bail!("pool url {raw:?} is not host:port");
    }
    Ok(s.to_string())
}

/// An upstream the proxy connects to as a client (a pool).
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct UpstreamTarget {
    /// `host:port`.
    pub url: String,
    /// Worker / account name presented to the upstream.
    pub user: String,
    #[serde(default)]
    pub password: String,
    /// SV2 only: the pool's Noise authority public key (base58). When set, the
    /// proxy verifies it during the upstream handshake; when `None`, the link is
    /// encrypted but unauthenticated. Ignored by the SV1 adapter.
    #[serde(default)]
    pub authority_pubkey: Option<String>,
}

/// Where a seller miner's hashrate currently goes.
#[derive(Debug, Clone)]
pub enum Routing {
    /// Not rented — mine on the seller's own default pool.
    Idle,
    /// Rented to an order. The live buyer target is `ActiveUpstream::target`; the
    /// order id is kept here to credit delivered work to the rental. The rental's
    /// deadline + budget live on the [`crate::orders::Order`].
    Rented { order_id: String },
}

impl Routing {
    /// The order this hashrate is credited to, when rented.
    pub fn order_id(&self) -> Option<&str> {
        match self {
            Routing::Idle => None,
            Routing::Rented { order_id } => Some(order_id),
        }
    }
}

/// What one session has delivered: the live hashrate window, lifetime
/// counters, and the accept-ratio health signal over them. Every relay path
/// (SV1, SV2, and both translations) books through this one type.
///
/// Two sources, kept apart: the hashrate window measures every share the
/// proxy validated against the miner's target ([`Delivery::measured`]), the
/// counters and the bill take only what the pool accepted
/// ([`Delivery::accepted`]).
pub struct Delivery {
    hashrate: HashrateWindow,
    /// Lifetime delivered work, diff-1 share units (Σ accepted share difficulty).
    delivered_work: f64,
    accepted_shares: u64,
    submitted_shares: u64,
    /// Edge-trigger so the low-accept-ratio warning is logged once.
    accept_low_logged: bool,
}

impl Delivery {
    pub fn new() -> Self {
        Self {
            hashrate: HashrateWindow::new(Duration::from_secs(600)),
            delivered_work: 0.0,
            accepted_shares: 0,
            submitted_shares: 0,
            accept_low_logged: false,
        }
    }

    /// Count a share the miner submitted. The accept ratio only falls on a
    /// submit, so this is where its warning fires (once per session) — also
    /// for a miner none of whose shares are ever accepted.
    pub fn submitted(&mut self, worker: &str) {
        self.submitted_shares += 1;
        if !self.accept_low_logged && accept_ratio_low(self.accepted_shares, self.submitted_shares)
        {
            self.accept_low_logged = true;
            warn!(
                %worker,
                accepted = self.accepted_shares,
                submitted = self.submitted_shares,
                ratio = accept_ratio(self.accepted_shares, self.submitted_shares),
                "low accept ratio — possible pool under-reporting or misbehaving miner"
            );
        }
    }

    /// Credit `shares` pool-accepted shares worth `work` diff-1 units in
    /// total. Returns `false`, crediting nothing, when `work` is not positive:
    /// the share difficulty is unknown, so there is no measured work to bill.
    pub fn accepted(&mut self, work: f64, shares: u64, worker: &str) -> bool {
        if work <= 0.0 {
            return false;
        }
        self.delivered_work += work;
        self.accepted_shares += shares;
        debug!(%worker, shares, work, "accepted shares");
        true
    }

    /// Book what a pool acknowledged: here, and on the order `routing` names.
    /// The hashrate comes from the shares the gate proves alone: on a seller's
    /// own pool nobody else would notice what the pool makes up.
    pub fn book(
        &mut self,
        acked: Acked,
        routing: &Routing,
        worker: &str,
        orders: &crate::orders::OrderStore,
    ) {
        if self.accepted(acked.work, acked.shares, worker) {
            if let Some(order_id) = routing.order_id() {
                orders.add_work(order_id, acked.work, acked.shares);
            }
        }
        let Some(order_id) = routing.order_id() else {
            return;
        };
        for _ in 0..acked.left_out {
            orders.note_rejected(order_id, LEFT_OUT.into(), true);
        }
    }

    /// Feed the hashrate window one measured share, credited at the
    /// `difficulty` of the miner target it met, and mark `rental` live
    /// ([`crate::orders::Order::last_share_ms`]); see [`live_rental`] for which
    /// rental a share counts for. The share was sent to the rental's pool or
    /// answered on its behalf, a sign of life far sooner than a rarely
    /// accepted pool share.
    pub fn measured(
        &mut self,
        difficulty: f64,
        rental: Option<&str>,
        orders: &crate::orders::OrderStore,
    ) {
        if difficulty <= 0.0 {
            return;
        }
        self.hashrate.record(difficulty);
        if let Some(order_id) = rental {
            orders.note_share(order_id, crate::orders::now_ms());
        }
    }

    /// Snapshot for the control API.
    pub fn status(
        &self,
        worker: &str,
        routing: &Routing,
        upstream_url: &str,
        protocol: Protocol,
    ) -> SessionStatus {
        SessionStatus {
            worker: worker.to_string(),
            routing: match routing {
                Routing::Idle => "idle",
                Routing::Rented { .. } => "rented",
            }
            .to_string(),
            order_id: routing.order_id().map(str::to_string),
            upstream_url: upstream_url.to_string(),
            hashrate_hs: self.hashrate.hashes_per_second(),
            delivered_work: self.delivered_work,
            accepted_shares: self.accepted_shares,
            submitted_shares: self.submitted_shares,
            accept_ratio: accept_ratio(self.accepted_shares, self.submitted_shares),
            accept_ratio_low: accept_ratio_low(self.accepted_shares, self.submitted_shares),
            protocol,
        }
    }
}

/// The rental a measured share is a sign of life for: the order the session
/// routes to, while its connection to that order's pool is up. Without the
/// pool connection a miner keeps hashing its last job and the proxy keeps
/// judging those shares, but nothing reaches the buyer, so they mark nothing.
pub fn live_rental(routing: &Routing, upstream_alive: bool) -> Option<&str> {
    if upstream_alive {
        routing.order_id()
    } else {
        None
    }
}

/// Requests sent to a pool and not answered yet, oldest first, by the number the
/// proxy gave each. The proxy numbers them itself: an answer is worth money, and
/// a miner that picked the numbers could have it matched to another share.
pub type Unanswered<T> = VecDeque<(u32, T)>;

/// The first number given, above those of the proxy's own SV1 handshake.
pub const FIRST_REQUEST_ID: u32 = 10;

/// How many unanswered requests are kept: far more than a pool leaves open that
/// answers at all.
const MAX_UNANSWERED: usize = 10_000;

/// Request `seq` went to the pool.
pub fn await_answer<T>(queue: &mut Unanswered<T>, seq: u32, t: T) {
    if queue.len() >= MAX_UNANSWERED {
        queue.pop_front();
    }
    queue.push_back((seq, t));
}

/// Take what a `SubmitSharesSuccess { last_seq, count }` acknowledges off
/// `queue`: everything up to the share it names. When it names none that is
/// waiting, the oldest `count`.
pub fn take_acked<T>(queue: &mut Unanswered<T>, last_seq: u32, count: u32) -> Vec<T> {
    let named = queue.iter().position(|(seq, _)| *seq == last_seq);
    let n = named.map_or(count as usize, |i| i + 1).min(queue.len());
    queue.drain(..n).map(|(_, t)| t).collect()
}

/// Take the request numbered `seq` off `queue`.
pub fn take_one<T>(queue: &mut Unanswered<T>, seq: u32) -> Option<T> {
    let pos = queue.iter().position(|(s, _)| *s == seq)?;
    queue.remove(pos).map(|(_, t)| t)
}

/// A share on its way to the pool.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Worth {
    /// What it is billed at when accepted.
    pub billed: f64,
    /// Whether the gate proved the work in it.
    pub proven: bool,
}

/// What a pool's acknowledgement comes to.
#[derive(Debug, PartialEq)]
pub struct Acked {
    pub work: f64,
    pub shares: u64,
    /// Proven shares it settled without accepting them.
    pub left_out: u64,
}

impl Acked {
    /// The pool settles `sent` and says it accepted `count` shares. A pool that
    /// accepted fewer than it settles does not say which, so the cheapest are
    /// billed; shares it never got are not.
    pub fn new(mut sent: Vec<Worth>, count: u32) -> Self {
        sent.sort_by(|a, b| a.billed.total_cmp(&b.billed));
        let accepted = (count as usize).min(sent.len());
        let (accepted, left_out) = sent.split_at(accepted);
        Self {
            work: accepted.iter().map(|share| share.billed).sum(),
            shares: accepted.len() as u64,
            left_out: left_out.iter().filter(|share| share.proven).count() as u64,
        }
    }
}

/// What the end rules are told about shares an ack leaves out.
const LEFT_OUT: &str = "acknowledged without being accepted";

/// The lowest pool difficulty a rental runs at. A pool that sets less takes the
/// rig's shares for next to nothing. It is a difficulty of 1 with room for the
/// pools that define that target slightly easier (`0x00000000FFFF_FFFF…`).
const MIN_RENTAL_DIFFICULTY: f64 = 0.999;

/// Why such a pool is left.
const TOO_EASY: &str = "a pool difficulty below 1";

/// Why a pool is left that ends such connections.
pub const HANGS_UP: &str = "connections that end right after the login";

/// A connection that ends sooner than this after the login was of no use: its
/// pool counts as failed, not just as dropped.
pub const SHORT_LIVED: Duration = Duration::from_secs(30);

/// Why such a pool is left.
const UNPROVABLE: &str = "work the proxy cannot follow";

/// Why the session must leave the rental pool it sends a share to, if it must:
/// `billed` is what the share is worth there, and `followed` whether the gate can
/// follow the pool's job. One it cannot follow could pay what it likes, unseen.
/// On a seller's own pool nobody is billed, so it may be as it likes.
pub fn must_leave(routing: &Routing, billed: f64, followed: bool) -> Option<&'static str> {
    routing.order_id()?;
    if !followed {
        return Some(UNPROVABLE);
    }
    (billed < MIN_RENTAL_DIFFICULTY).then_some(TOO_EASY)
}

/// Rolling window of measured-share difficulty → hashrate estimate.
/// `hashrate = Σ(share_diff) * 2^32 / elapsed_seconds`, where `elapsed` is the
/// real span covered by the samples (capped at the window), so the estimate is
/// right within about a minute of (re)connect instead of taking the whole window
/// to warm up.
pub struct HashrateWindow {
    window: Duration,
    samples: VecDeque<(Instant, f64)>,
}

/// Floor for the rate divisor: stops a single early share from spiking the
/// number right after (re)connect, while still converging within ~a minute.
const MIN_RATE_SECS: f64 = 60.0;

impl HashrateWindow {
    pub fn new(window: Duration) -> Self {
        Self {
            window,
            samples: VecDeque::new(),
        }
    }

    /// Record a measured share credited at `difficulty`.
    pub fn record(&mut self, difficulty: f64) {
        self.record_at(Instant::now(), difficulty);
    }

    fn record_at(&mut self, now: Instant, difficulty: f64) {
        self.samples.push_back((now, difficulty));
        self.prune(now);
    }

    fn prune(&mut self, now: Instant) {
        while let Some(&(t, _)) = self.samples.front() {
            if now.duration_since(t) > self.window {
                self.samples.pop_front();
            } else {
                break;
            }
        }
    }

    /// Estimated hashes/second.
    pub fn hashes_per_second(&self) -> f64 {
        self.hashes_per_second_at(Instant::now())
    }

    /// Rate at `now`: Σ(diff)·2^32 divided by the real elapsed span (oldest
    /// sample → now), clamped to `[MIN_RATE_SECS, window]`. Dividing by the
    /// actual span (not the fixed window) means the estimate is correct shortly
    /// after (re)connect; once mining longer than the window, pruning keeps the
    /// oldest sample ~`window` back, so it settles to a rolling window average.
    ///
    /// Samples older than the window are skipped here as well as pruned on
    /// record: a miner that stops submitting reads 0 once its last share has
    /// aged out, instead of holding its last value until the next share.
    fn hashes_per_second_at(&self, now: Instant) -> f64 {
        let mut live = self
            .samples
            .iter()
            .filter(|(t, _)| now.duration_since(*t) <= self.window);
        let Some(&(oldest, first)) = live.next() else {
            return 0.0;
        };
        let sum: f64 = first + live.map(|(_, d)| d).sum::<f64>();
        let span = now
            .duration_since(oldest)
            .as_secs_f64()
            .min(self.window.as_secs_f64())
            .max(MIN_RATE_SECS);
        sum * DIFF1_HASHES / span
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn what_a_pool_accepts_is_no_hashrate() {
        let orders = crate::orders::OrderStore::new(crate::db::test_pool().await);
        let mut d = Delivery::new();
        let worth = Worth {
            billed: 1e15,
            proven: false,
        };
        d.book(Acked::new(vec![worth], 1), &Routing::Idle, "w", &orders);
        assert_eq!(d.accepted_shares, 1);
        assert_eq!(d.hashrate.hashes_per_second(), 0.0);
    }

    #[test]
    fn hashrate_divides_by_elapsed_span_not_full_window() {
        let mut w = HashrateWindow::new(Duration::from_secs(600));
        let start = Instant::now();
        // 6 shares of diff 1000 spread over 200s (every 40s).
        for i in 0..6 {
            w.record_at(start + Duration::from_secs(i * 40), 1000.0);
        }
        let now = start + Duration::from_secs(200);
        // Span 200s (above floor, below window) ⇒ divide by 200, not 600.
        let expected = 6000.0 * DIFF1_HASHES / 200.0;
        assert!((w.hashes_per_second_at(now) - expected).abs() < 1.0);
    }

    #[test]
    fn hashrate_floors_early_estimate() {
        let mut w = HashrateWindow::new(Duration::from_secs(600));
        let start = Instant::now();
        // Two shares within the first 2s — span below the floor ⇒ divide by 60s,
        // so a single early share can't spike the number.
        w.record_at(start, 1000.0);
        w.record_at(start + Duration::from_secs(2), 1000.0);
        let expected = 2000.0 * DIFF1_HASHES / MIN_RATE_SECS;
        assert!((w.hashes_per_second_at(start + Duration::from_secs(2)) - expected).abs() < 1.0);
    }

    #[test]
    fn hashrate_reads_zero_once_the_last_share_ages_out() {
        // One share, then silence: past the window the estimate is 0, not the
        // last share spread over the window forever.
        let mut w = HashrateWindow::new(Duration::from_secs(600));
        let start = Instant::now();
        w.record_at(start, 1_000_000.0);
        let inside = start + Duration::from_secs(300);
        assert!(w.hashes_per_second_at(inside) > 0.0);
        let after = start + Duration::from_secs(601);
        assert_eq!(w.hashes_per_second_at(after), 0.0);
    }

    #[test]
    fn hashrate_caps_at_window_when_mining_longer() {
        let mut w = HashrateWindow::new(Duration::from_secs(600));
        let start = Instant::now();
        // Steady shares every 10s for 700s; pruning keeps only the last ~600s.
        for i in 0..=70 {
            w.record_at(start + Duration::from_secs(i * 10), 1000.0);
        }
        let now = start + Duration::from_secs(700);
        let sum_in_window: f64 = w.samples.iter().map(|(_, d)| d).sum();
        // Span is capped at the 600s window, so divide the in-window sum by 600.
        let expected = sum_in_window * DIFF1_HASHES / 600.0;
        assert!((w.hashes_per_second_at(now) - expected).abs() < 1.0);
    }
}

#[cfg(test)]
mod delivery_tests {
    use super::*;

    async fn orders() -> std::sync::Arc<crate::orders::OrderStore> {
        crate::orders::OrderStore::new(crate::db::test_pool().await)
    }

    fn target() -> UpstreamTarget {
        UpstreamTarget {
            url: "buyer:3333".into(),
            user: "b".into(),
            password: "x".into(),
            authority_pubkey: None,
        }
    }

    #[tokio::test]
    async fn accepted_work_is_booked_and_reported() {
        let orders = orders().await;
        let mut d = Delivery::new();
        d.submitted("w");
        d.submitted("w");
        d.measured(256.0, live_rental(&Routing::Idle, true), &orders);
        d.measured(256.0, live_rental(&Routing::Idle, true), &orders);
        assert!(d.accepted(512.0, 2, "w"));
        let rented = Routing::Rented {
            order_id: "o1".into(),
        };
        let st = d.status("w", &rented, "pool:3333", Protocol::Sv2);
        assert_eq!(st.delivered_work, 512.0);
        assert_eq!(st.accepted_shares, 2);
        assert_eq!(st.submitted_shares, 2);
        assert_eq!(st.routing, "rented");
        assert_eq!(st.order_id.as_deref(), Some("o1"));
        assert!(st.hashrate_hs > 0.0);
    }

    #[tokio::test]
    async fn the_hashrate_comes_from_measured_shares_not_from_the_bill() {
        let orders = orders().await;
        // Pool-accepted work alone moves the bill, not the hashrate; a measured
        // share alone moves the hashrate, not the bill.
        let mut billed = Delivery::new();
        assert!(billed.accepted(1_000_000.0, 1, "w"));
        let st = billed.status("w", &Routing::Idle, "pool:3333", Protocol::Sv2);
        assert_eq!(st.hashrate_hs, 0.0);
        assert_eq!(st.delivered_work, 1_000_000.0);

        let mut measured = Delivery::new();
        measured.measured(4096.0, live_rental(&Routing::Idle, true), &orders);
        let st = measured.status("w", &Routing::Idle, "pool:3333", Protocol::Sv2);
        assert!(st.hashrate_hs > 0.0);
        assert_eq!(st.delivered_work, 0.0);
    }

    #[tokio::test]
    async fn a_measured_share_marks_only_the_rental_it_runs_for() {
        // A share measured while routed to rental A marks A live, not B; one
        // measured while idle (a failed switch leaves the rig on the seller's
        // pool) or while A's pool connection is down marks nothing, so a
        // rental its rig never reaches stays silent.
        let orders = orders().await;
        let a = orders
            .create("w.a".into(), target(), None, 0, 1.0, 0.0)
            .await
            .unwrap();
        let b = orders
            .create("w.b".into(), target(), None, 0, 1.0, 0.0)
            .await
            .unwrap();
        let mut d = Delivery::new();
        let rented_a = Routing::Rented {
            order_id: a.id.clone(),
        };
        d.measured(512.0, live_rental(&Routing::Idle, true), &orders);
        d.measured(512.0, live_rental(&rented_a, false), &orders);
        assert_eq!(
            orders.get(&a.id).await.unwrap().unwrap().last_share_ms,
            None
        );
        assert_eq!(
            orders.get(&b.id).await.unwrap().unwrap().last_share_ms,
            None
        );
        d.measured(512.0, live_rental(&rented_a, true), &orders);
        assert!(orders
            .get(&a.id)
            .await
            .unwrap()
            .unwrap()
            .last_share_ms
            .is_some());
        assert_eq!(
            orders.get(&b.id).await.unwrap().unwrap().last_share_ms,
            None
        );
        assert!(orders
            .list()
            .await
            .unwrap()
            .iter()
            .any(|o| o.id == a.id && o.last_share_ms.is_some()));
    }

    #[test]
    fn a_share_of_unknown_difficulty_books_nothing() {
        let mut d = Delivery::new();
        assert!(!d.accepted(0.0, 1, "w"));
        let st = d.status("w", &Routing::Idle, "pool:3333", Protocol::Sv1);
        assert_eq!(st.accepted_shares, 0);
        assert_eq!(st.delivered_work, 0.0);
        assert_eq!(st.order_id, None);
        assert_eq!(st.routing, "idle");
    }
}

#[cfg(test)]
mod pool_url_tests {
    use super::normalize_pool_url;

    #[test]
    fn the_scheme_miner_menus_teach_is_stripped() {
        assert_eq!(
            normalize_pool_url("stratum+tcp://stratum.braiins.com:3333").unwrap(),
            "stratum.braiins.com:3333"
        );
        assert_eq!(normalize_pool_url("TCP://pool:3333").unwrap(), "pool:3333");
        assert_eq!(normalize_pool_url("  pool:3333 ").unwrap(), "pool:3333");
    }

    #[test]
    fn a_bare_host_port_passes_unchanged() {
        assert_eq!(
            normalize_pool_url("blitzpool.yourdevice.ch:3333").unwrap(),
            "blitzpool.yourdevice.ch:3333"
        );
        assert_eq!(normalize_pool_url("127.0.0.1:1").unwrap(), "127.0.0.1:1");
    }

    #[test]
    fn transports_the_proxy_cannot_speak_are_refused() {
        for bad in [
            "stratum+ssl://pool:3333",
            "ssl://pool:3333",
            "http://pool:3333",
            "pool",
            "pool:",
            ":3333",
            "pool:99999",
            "stratum+tcp://pool:3333/",
            "",
        ] {
            assert!(normalize_pool_url(bad).is_err(), "{bad:?} must be refused");
        }
    }
}

#[cfg(test)]
mod unanswered_tests {
    use super::*;

    fn queue(seqs: &[u32]) -> Unanswered<usize> {
        seqs.iter().enumerate().map(|(i, s)| (*s, i)).collect()
    }

    #[test]
    fn an_ack_takes_everything_up_to_the_share_it_names() {
        let mut q = queue(&[1, 2, 3, 4]);
        assert_eq!(take_acked(&mut q, 3, 3), [0, 1, 2]);
        assert_eq!(q.len(), 1);
        // Shares the pool leaves out of its count are settled by it too.
        let mut q = queue(&[1, 2, 3, 4]);
        assert_eq!(take_acked(&mut q, 3, 2), [0, 1, 2]);
    }

    #[test]
    fn an_ack_that_names_no_waiting_share_takes_the_oldest() {
        let mut q = queue(&[5, 6, 7]);
        assert_eq!(take_acked(&mut q, 0, 2), [0, 1]);
        assert_eq!(take_acked(&mut q, 0, 9), [2], "never more than was sent");
    }

    #[test]
    fn an_ack_bills_no_more_shares_than_counted_and_sent() {
        let ack = |billed: &[f64], count| {
            let worth = |b: &f64| Worth {
                billed: *b,
                proven: *b >= 10.0,
            };
            let acked = Acked::new(billed.iter().map(worth).collect(), count);
            (acked.work, acked.shares, acked.left_out)
        };
        assert_eq!(ack(&[10.0, 30.0], 2), (40.0, 2, 0));
        assert_eq!(ack(&[30.0, 10.0], 1), (10.0, 1, 1));
        assert_eq!(ack(&[10.0], 5), (10.0, 1, 0));
        assert_eq!(ack(&[], 5), (0.0, 0, 0));
        assert_eq!(ack(&[10.0, 2.0], 0), (0.0, 0, 1));
        assert_eq!(ack(&[10.0, 2.0], 1), (2.0, 1, 1));
    }
}
