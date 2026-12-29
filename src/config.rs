// SPDX-License-Identifier: AGPL-3.0-or-later

//! Boot-time configuration of the Stratum listener. Rigs and orders are
//! runtime state (SQLite, steered through the control API).
//!
//!   RENTAL_PROXY_LISTEN     (default 0.0.0.0:3333) — the one downstream port;
//!                           SV1 and SV2 are told apart per connection.
//!   RENTAL_PROXY_POOL_URL   host:port of the SV1 handshake-bootstrap pool
//!   RENTAL_PROXY_POOL_USER  account at that pool; the handshake uses it only
//!                           when the pool speaks SV2 alone (it subscribes to
//!                           an SV1 pool without logging in)
//!   RENTAL_PROXY_POOL_PASS  (default "x")
//!   RENTAL_PROXY_POOL_AUTHORITY  that pool's SV2 authority key (base58)
//!
//! The README lists the variables read elsewhere too.

use anyhow::Context;

use crate::proto::sv2::keys::parse_authority;
use crate::session::{normalize_pool_url, UpstreamTarget};

#[derive(Debug, Clone)]
pub struct Config {
    /// Address the downstream Stratum server listens on for sellers' miners.
    pub listen: String,
    /// SV1 handshake-bootstrap pool (see [`crate::proto::ProxyContext`]).
    /// `None` when unset: SV1 miners are then refused, SV2 works.
    pub default_upstream: Option<UpstreamTarget>,
}

impl Config {
    pub fn from_env() -> anyhow::Result<Self> {
        Self::from(|name| std::env::var(name).ok())
    }

    /// The configuration `var` gives; an empty value counts as unset.
    fn from(var: impl Fn(&str) -> Option<String>) -> anyhow::Result<Self> {
        let var = |name: &str| var(name).filter(|v| !v.trim().is_empty());
        let default_upstream = match var("RENTAL_PROXY_POOL_URL") {
            None => None,
            Some(url) => {
                let authority_pubkey = var("RENTAL_PROXY_POOL_AUTHORITY");
                parse_authority(&authority_pubkey).context("RENTAL_PROXY_POOL_AUTHORITY")?;
                Some(UpstreamTarget {
                    url: normalize_pool_url(&url).context("RENTAL_PROXY_POOL_URL")?,
                    user: var("RENTAL_PROXY_POOL_USER").unwrap_or_default(),
                    password: var("RENTAL_PROXY_POOL_PASS").unwrap_or_else(|| "x".into()),
                    authority_pubkey,
                })
            }
        };
        Ok(Self {
            listen: var("RENTAL_PROXY_LISTEN").unwrap_or_else(|| "0.0.0.0:3333".into()),
            default_upstream,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with(vars: &[(&str, &str)]) -> anyhow::Result<Config> {
        Config::from(|name| {
            let mut vars = vars.iter();
            vars.find(|(n, _)| *n == name).map(|(_, v)| v.to_string())
        })
    }

    #[test]
    fn the_bootstrap_pool_is_checked_at_boot() {
        assert!(with(&[]).unwrap().default_upstream.is_none());
        let url = |url| with(&[("RENTAL_PROXY_POOL_URL", url)]);
        assert!(url(" ").unwrap().default_upstream.is_none(), "empty");
        let pool = url("stratum+tcp://pool:3333").unwrap().default_upstream;
        assert_eq!(pool.unwrap().url, "pool:3333");
        assert!(url("pool").is_err(), "no port");
        let bad_key = [
            ("RENTAL_PROXY_POOL_URL", "pool:3333"),
            ("RENTAL_PROXY_POOL_AUTHORITY", "nokey"),
        ];
        assert!(with(&bad_key).is_err());
    }
}
