// SPDX-License-Identifier: AGPL-3.0-or-later

//! Protocol-agnostic control surface over a live session.
//!
//! The registry and control API don't care whether a session speaks SV1 or
//! SV2; they hold an [`AnySession`] and call the same operations. A closed enum,
//! one variant per protocol.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;
use tracing::{info, warn};

use crate::session::{Routing, UpstreamTarget};

/// Minimum submitted-share sample before the accept-ratio is considered
/// meaningful (avoids flagging on early startup noise).
pub const ACCEPT_RATIO_MIN_SAMPLE: u64 = 50;
/// Accept-ratio (accepted/submitted) below which a session is flagged — a
/// possible sign the buyer's pool is under-reporting accepted shares (or the
/// miner is producing many stale/invalid shares). A signal to investigate, not
/// proof; the UI/operator can apply a stricter policy on the raw counts.
pub const ACCEPT_RATIO_THRESHOLD: f64 = 0.75;

/// Accept-ratio = accepted/submitted (1.0 when nothing submitted yet).
pub fn accept_ratio(accepted: u64, submitted: u64) -> f64 {
    if submitted == 0 {
        1.0
    } else {
        accepted as f64 / submitted as f64
    }
}

/// Whether the accept-ratio is low enough to flag (with a meaningful sample).
pub fn accept_ratio_low(accepted: u64, submitted: u64) -> bool {
    submitted >= ACCEPT_RATIO_MIN_SAMPLE
        && accept_ratio(accepted, submitted) < ACCEPT_RATIO_THRESHOLD
}

/// What a miner speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Sv1,
    Sv2,
}

/// API-facing snapshot of a live session.
#[derive(Debug, Clone, serde::Serialize)]
pub struct SessionStatus {
    pub worker: String,
    /// `"idle"` or `"rented"`.
    pub routing: String,
    pub order_id: Option<String>,
    pub upstream_url: String,
    /// Live (windowed) delivered hashrate estimate, hashes/second.
    pub hashrate_hs: f64,
    /// Lifetime delivered work this session, in diff-1 share units (Σ accepted
    /// share difficulty). Per-rental delivered work is tracked on the order.
    pub delivered_work: f64,
    /// Lifetime accepted shares this session.
    pub accepted_shares: u64,
    /// Lifetime shares submitted by the miner this session.
    pub submitted_shares: u64,
    /// accepted/submitted (1.0 if nothing submitted yet).
    pub accept_ratio: f64,
    /// True when the accept-ratio is suspiciously low (possible pool
    /// under-reporting or a misbehaving miner).
    pub accept_ratio_low: bool,
    pub protocol: Protocol,
}

/// A live session of either protocol, addressable by the registry/control API.
#[derive(Clone)]
pub enum AnySession {
    Sv1(Arc<crate::proto::relay::Session>),
    Sv2(Arc<crate::proto::sv2::relay::Sv2Session>),
}

impl AnySession {
    /// The session's routing and the pool it relays to, read together.
    pub async fn upstream(&self) -> (Routing, UpstreamTarget) {
        match self {
            AnySession::Sv1(s) => s.upstream().await,
            AnySession::Sv2(s) => s.upstream().await,
        }
    }

    /// Whether a pool takes this session's miners again: one of its order's, or
    /// the one it idles on. An order that is over leaves nothing to wait for:
    /// the miners are to go where they belong now.
    async fn pool_is_back(&self, routing: &Routing, pool: &UpstreamTarget) -> anyhow::Result<()> {
        let worker = self.status().await.worker;
        let try_pool = |target: UpstreamTarget| {
            let account = crate::proto::relay::upstream_worker(&target.user, &worker);
            async move {
                match self {
                    AnySession::Sv1(_) => crate::proto::relay::try_pool(&target, &account).await,
                    AnySession::Sv2(_) => {
                        crate::proto::sv2::relay::try_pool(&target, &account).await
                    }
                }
            }
        };
        let Some(order_id) = routing.order_id() else {
            return try_pool(pool.clone()).await;
        };
        match self.orders().get(order_id).await? {
            Some(order) if order.is_live(crate::orders::now_ms()) => {
                let pools = (&order.target, order.fallback.as_ref());
                self.orders()
                    .connect(order_id, pools, try_pool)
                    .await
                    .map(drop)
            }
            _ => Ok(()),
        }
    }

    /// The order store this session credits its rental work to.
    fn orders(&self) -> &crate::orders::OrderStore {
        match self {
            AnySession::Sv1(s) => s.orders(),
            AnySession::Sv2(s) => s.orders(),
        }
    }

    pub fn protocol(&self) -> Protocol {
        match self {
            AnySession::Sv1(_) => Protocol::Sv1,
            AnySession::Sv2(_) => Protocol::Sv2,
        }
    }

    /// Whether its last miner is gone, and the rig only waits for one to return.
    async fn is_deserted(&self) -> bool {
        match self {
            AnySession::Sv1(_) => false,
            AnySession::Sv2(s) => s.is_deserted().await,
        }
    }

    /// Drop the miner connection so it reconnects and re-resolves its upstream
    /// from current state. Callers MUST persist the new pool/rental state before
    /// calling this. Used for operator-initiated pool changes (idle-pool edit,
    /// rent start, rent end/cancel) so the miner gets a clean handshake on the
    /// new pool instead of a live re-point it may not honor (wasted shares).
    pub fn force_reconnect(&self) {
        match self {
            AnySession::Sv1(s) => s.force_reconnect(),
            AnySession::Sv2(s) => s.force_reconnect(),
        }
    }

    pub async fn status(&self) -> SessionStatus {
        match self {
            AnySession::Sv1(s) => s.status().await,
            AnySession::Sv2(s) => s.status().await,
        }
    }

    /// Same underlying session instance? (registry eviction guard)
    pub fn ptr_eq(&self, other: &AnySession) -> bool {
        match (self, other) {
            (AnySession::Sv1(a), AnySession::Sv1(b)) => Arc::ptr_eq(a, b),
            (AnySession::Sv2(a), AnySession::Sv2(b)) => Arc::ptr_eq(a, b),
            _ => false,
        }
    }
}

/// Move every miner of `worker` onto the pools its order names now: retire
/// its SV2 bundle rig, whose routing names the order and not the pool (a
/// reconnecting miner would bundle back onto the rig's current upstream), and
/// drop every session for a fresh handshake. Returns how many sessions
/// were dropped.
pub async fn reconnect_worker(
    registry: &crate::registry::Registry,
    sv2_rigs: &crate::proto::sv2::relay::Sv2RigRegistry,
    worker: &str,
) -> usize {
    let retired = sv2_rigs.retire(registry, worker).await;
    registry.force_reconnect_all(worker).await + usize::from(retired)
}

/// Per-session supervisor: when the active upstream drops, wait with capped
/// backoff for a pool that takes the miners (one of the order's while rented,
/// the seller's idle pool while idle), and then reconnect them.
///
/// The reconnect is the same rule every operator path follows: a miner gets a
/// new pool through a fresh handshake, on a fresh session.
///
/// `died` tells of the drop. Nothing is done for a rig without miners: the next
/// one to come builds a fresh rig. A drop while rented counts toward the order's
/// pool health ([`crate::orders::OrderStore::note_upstream_drop`]).
pub async fn supervise_upstream(session: AnySession, mut died: mpsc::UnboundedReceiver<()>) {
    // One upstream for life, so there is one drop to handle.
    if died.recv().await.is_none() || session.is_deserted().await {
        return;
    }
    let protocol = session.protocol();
    let (routing, pool) = session.upstream().await;
    if let Some(order_id) = routing.order_id() {
        session.orders().note_upstream_drop(order_id);
    }
    warn!(?protocol, pool = %pool.url, "upstream dropped; waiting for a pool");
    let mut backoff = Duration::from_millis(500);
    while !session.is_deserted().await {
        match session.pool_is_back(&routing, &pool).await {
            Ok(()) => {
                info!(?protocol, "pool is back: reconnecting miners");
                session.force_reconnect();
                return;
            }
            Err(e) => {
                warn!(?protocol, error = %format_args!("{e:#}"), "no pool yet; backing off");
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(30));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accept_ratio_basic() {
        assert_eq!(accept_ratio(0, 0), 1.0); // nothing submitted yet
        assert_eq!(accept_ratio(9, 10), 0.9);
        assert_eq!(accept_ratio(0, 10), 0.0);
    }

    #[test]
    fn accept_ratio_flag_needs_sample_and_low_ratio() {
        // Below threshold but too few samples → not flagged.
        assert!(!accept_ratio_low(0, 10));
        // Enough samples, healthy ratio → not flagged.
        assert!(!accept_ratio_low(95, 100));
        // Enough samples, low ratio → flagged.
        assert!(accept_ratio_low(40, 100));
        // Exactly at the minimum sample, zero accepted → flagged.
        assert!(accept_ratio_low(0, ACCEPT_RATIO_MIN_SAMPLE));
    }
}
