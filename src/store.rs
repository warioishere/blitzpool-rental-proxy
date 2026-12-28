// SPDX-License-Identifier: AGPL-3.0-or-later

//! Persistent rig/seller store (SQLite, `rigs` table): each seller miner's
//! worker name → its [`Rig`] (default pool + marketplace listing).
//!
//! Set via the API; the relays read the idle pool when a miner's worker
//! becomes known. A worker with neither a row nor an active order is refused
//! (register-only). The marketplace fields (advertised hashrate, price) are
//! what a buyer sees.

use std::collections::HashMap;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use sqlx::SqlitePool;

use tracing::warn;

use crate::session::UpstreamTarget;

/// A seller's registered rig: where it mines while idle, plus the listing the
/// marketplace shows (capacity + price). Billing combines `price_per_th_day`
/// with the proxy's measured delivered work.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Rig {
    /// Pool the rig mines on while idle (not rented).
    pub default_pool: UpstreamTarget,
    /// Advertised nominal hashrate in TH/s (what the seller claims, e.g. 220).
    #[serde(default)]
    pub advertised_ths: f64,
    /// Listed price per TH/s per day (the chosen price).
    #[serde(default)]
    pub price_per_th_day: f64,
    /// Acceptable price range per TH/s per day (for negotiation / auto-accept).
    #[serde(default)]
    pub price_min_per_th_day: f64,
    #[serde(default)]
    pub price_max_per_th_day: f64,
    /// Seller's payout address (e.g. BTC/LN) for rental earnings.
    #[serde(default)]
    pub payout_address: Option<String>,
    /// Whether the rig is currently listed for rent. A registered rig always
    /// idle-mines on its own pool; this only gates marketplace listing + new
    /// rentals. Defaults to true (a freshly registered rig is rentable).
    #[serde(default = "default_true")]
    pub rentable: bool,
    /// Optional cap on a single rental's duration, in seconds. `0` = no cap
    /// (open-ended rentals allowed). Enforced at order creation.
    #[serde(default)]
    pub max_rental_secs: i64,
}

fn default_true() -> bool {
    true
}

pub struct SellerStore {
    pool: SqlitePool,
}

fn log_read_error(e: &sqlx::Error) {
    warn!(error = %e, "reading rigs failed");
}

impl SellerStore {
    pub fn new(pool: SqlitePool) -> Arc<Self> {
        Arc::new(Self { pool })
    }

    pub async fn get(&self, worker: &str) -> sqlx::Result<Option<Rig>> {
        let row = sqlx::query_as!(
            RigRow,
            "SELECT worker, pool_url, pool_user, pool_password, pool_authority, advertised_ths, \
             price_per_th_day, price_min_per_th_day, price_max_per_th_day, payout_address, rentable, \
             max_rental_secs \
             FROM rigs WHERE worker = ?",
            worker
        )
        .fetch_optional(&self.pool)
        .await
        .inspect_err(log_read_error)?;
        Ok(row.map(|r| r.into_rig().1))
    }

    /// The rig's idle/default pool (what the relay routes to when not rented).
    pub async fn default_pool(&self, worker: &str) -> sqlx::Result<Option<UpstreamTarget>> {
        Ok(self.get(worker).await?.map(|r| r.default_pool))
    }

    pub async fn set(&self, worker: String, rig: Rig) -> sqlx::Result<()> {
        let rentable = rig.rentable as i64;
        sqlx::query!(
            "INSERT INTO rigs (worker, pool_url, pool_user, pool_password, pool_authority, \
             advertised_ths, price_per_th_day, price_min_per_th_day, price_max_per_th_day, payout_address, rentable, \
             max_rental_secs) \
             VALUES (?,?,?,?,?,?,?,?,?,?,?,?) \
             ON CONFLICT(worker) DO UPDATE SET \
               pool_url=excluded.pool_url, pool_user=excluded.pool_user, \
               pool_password=excluded.pool_password, pool_authority=excluded.pool_authority, \
               advertised_ths=excluded.advertised_ths, price_per_th_day=excluded.price_per_th_day, \
               price_min_per_th_day=excluded.price_min_per_th_day, \
               price_max_per_th_day=excluded.price_max_per_th_day, payout_address=excluded.payout_address, \
               rentable=excluded.rentable, max_rental_secs=excluded.max_rental_secs",
            worker,
            rig.default_pool.url,
            rig.default_pool.user,
            rig.default_pool.password,
            rig.default_pool.authority_pubkey,
            rig.advertised_ths,
            rig.price_per_th_day,
            rig.price_min_per_th_day,
            rig.price_max_per_th_day,
            rig.payout_address,
            rentable,
            rig.max_rental_secs,
        )
        .execute(&self.pool)
        .await
        .map(|_| ())
    }

    /// Toggle whether a rig is listed for rent. Returns `false` if no such rig.
    pub async fn set_rentable(&self, worker: &str, rentable: bool) -> sqlx::Result<bool> {
        let flag = rentable as i64;
        let res = sqlx::query!(
            "UPDATE rigs SET rentable = ? WHERE worker = ?",
            flag,
            worker
        )
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn remove(&self, worker: &str) -> sqlx::Result<bool> {
        let res = sqlx::query!("DELETE FROM rigs WHERE worker = ?", worker)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn list(&self) -> sqlx::Result<HashMap<String, Rig>> {
        let rows = sqlx::query_as!(
            RigRow,
            "SELECT worker, pool_url, pool_user, pool_password, pool_authority, advertised_ths, \
             price_per_th_day, price_min_per_th_day, price_max_per_th_day, payout_address, rentable, \
             max_rental_secs FROM rigs"
        )
        .fetch_all(&self.pool)
        .await
        .inspect_err(log_read_error)?;
        Ok(rows.into_iter().map(RigRow::into_rig).collect())
    }

    /// All rigs belonging to a seller: the worker exactly equals `address`, or
    /// it starts with `address.` (the `<address>.<rig-label>` convention). Used
    /// by the seller dashboard to list that seller's own rigs.
    pub async fn list_for_seller(&self, address: &str) -> sqlx::Result<HashMap<String, Rig>> {
        let prefix = format!("{address}.%");
        let rows = sqlx::query_as!(
            RigRow,
            "SELECT worker, pool_url, pool_user, pool_password, pool_authority, advertised_ths, \
             price_per_th_day, price_min_per_th_day, price_max_per_th_day, payout_address, rentable, \
             max_rental_secs \
             FROM rigs WHERE worker = ? OR worker LIKE ?",
            address,
            prefix
        )
        .fetch_all(&self.pool)
        .await
        .inspect_err(log_read_error)?;
        Ok(rows.into_iter().map(RigRow::into_rig).collect())
    }
}

/// Flat `rigs` row → `(worker, Rig)`.
struct RigRow {
    worker: String,
    pool_url: String,
    pool_user: String,
    pool_password: String,
    pool_authority: Option<String>,
    advertised_ths: f64,
    price_per_th_day: f64,
    price_min_per_th_day: f64,
    price_max_per_th_day: f64,
    payout_address: Option<String>,
    rentable: i64,
    max_rental_secs: i64,
}

impl RigRow {
    fn into_rig(self) -> (String, Rig) {
        (
            self.worker,
            Rig {
                default_pool: UpstreamTarget {
                    url: self.pool_url,
                    user: self.pool_user,
                    password: self.pool_password,
                    authority_pubkey: self.pool_authority,
                },
                advertised_ths: self.advertised_ths,
                price_per_th_day: self.price_per_th_day,
                price_min_per_th_day: self.price_min_per_th_day,
                price_max_per_th_day: self.price_max_per_th_day,
                payout_address: self.payout_address,
                rentable: self.rentable != 0,
                max_rental_secs: self.max_rental_secs,
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rig(url: &str) -> Rig {
        Rig {
            default_pool: UpstreamTarget {
                url: url.into(),
                user: "acct".into(),
                password: "x".into(),
                authority_pubkey: None,
            },
            advertised_ths: 220.0,
            price_per_th_day: 0.05,
            price_min_per_th_day: 0.04,
            price_max_per_th_day: 0.06,
            payout_address: Some("bc1qPAYOUT".into()),
            rentable: true,
            max_rental_secs: 0,
        }
    }

    #[tokio::test]
    async fn set_get_remove() {
        let store = SellerStore::new(crate::db::test_pool().await);
        assert!(store.get("w1").await.unwrap().is_none());
        store.set("w1".into(), rig("poolA:3333")).await.unwrap();
        let got = store.get("w1").await.unwrap().unwrap();
        assert_eq!(got.default_pool.url, "poolA:3333");
        assert_eq!(got.advertised_ths, 220.0);
        assert!(got.rentable, "freshly set rig is rentable");
        assert_eq!(
            store.default_pool("w1").await.unwrap().unwrap().url,
            "poolA:3333"
        );
        assert!(store.remove("w1").await.unwrap());
        assert!(!store.remove("w1").await.unwrap());
        assert!(store.get("w1").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn rentable_toggle() {
        let store = SellerStore::new(crate::db::test_pool().await);
        store.set("w9".into(), rig("poolA:3333")).await.unwrap();
        assert!(store.get("w9").await.unwrap().unwrap().rentable);
        assert!(store.set_rentable("w9", false).await.unwrap());
        assert!(!store.get("w9").await.unwrap().unwrap().rentable);
        assert!(store.set_rentable("w9", true).await.unwrap());
        assert!(store.get("w9").await.unwrap().unwrap().rentable);
        // Unknown rig → no row updated.
        assert!(!store.set_rentable("ghost", false).await.unwrap());
    }

    #[tokio::test]
    async fn list_for_seller_matches_address_and_dotted_rigs() {
        let store = SellerStore::new(crate::db::test_pool().await);
        store.set("bc1qA".into(), rig("p:1")).await.unwrap();
        store.set("bc1qA.rig1".into(), rig("p:1")).await.unwrap();
        store.set("bc1qA.rig2".into(), rig("p:1")).await.unwrap();
        store.set("bc1qB.rig1".into(), rig("p:1")).await.unwrap();
        let mine = store.list_for_seller("bc1qA").await.unwrap();
        assert_eq!(mine.len(), 3, "bare address + its dotted rigs");
        assert!(mine.contains_key("bc1qA"));
        assert!(mine.contains_key("bc1qA.rig1"));
        assert!(!mine.contains_key("bc1qB.rig1"), "other seller excluded");
    }

    #[tokio::test]
    async fn upsert_overwrites() {
        let store = SellerStore::new(crate::db::test_pool().await);
        store.set("w2".into(), rig("poolB:3333")).await.unwrap();
        let mut updated = rig("poolC:3333");
        updated.price_per_th_day = 0.09;
        store.set("w2".into(), updated).await.unwrap();
        let got = store.get("w2").await.unwrap().unwrap();
        assert_eq!(got.default_pool.url, "poolC:3333");
        assert_eq!(got.price_per_th_day, 0.09);
        assert_eq!(store.list().await.unwrap().len(), 1);
    }
}
