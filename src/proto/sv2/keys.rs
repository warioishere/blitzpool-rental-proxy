// SPDX-License-Identifier: AGPL-3.0-or-later

//! The proxy's SV2 Noise authority keypair.
//!
//! The proxy is the Noise responder to the miner, so it needs a static
//! authority keypair, in the base58 secret-key encoding used across the SV2
//! ecosystem. The public key is what a miner pins to authenticate the proxy;
//! miners that connect without pinning (`None` authority) work regardless.

use std::io::{ErrorKind, Write};
use std::os::unix::fs::OpenOptionsExt;

use anyhow::Context;
use secp256k1::{Secp256k1, SecretKey};
use stratum_apps::key_utils::{Secp256k1PublicKey, Secp256k1SecretKey};

/// The proxy's Noise authority keypair (responder side).
#[derive(Clone)]
pub struct NoiseKeys {
    secret: SecretKey,
}

impl NoiseKeys {
    /// Generate a fresh random keypair.
    pub fn generate() -> Self {
        let secp = Secp256k1::new();
        let (secret, _public) = secp.generate_keypair(&mut rand::thread_rng());
        Self { secret }
    }

    /// Parse from the base58 secret-key string used by the SV2 tooling.
    pub fn from_secret_str(s: &str) -> anyhow::Result<Self> {
        let parsed: Secp256k1SecretKey = s
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid SV2 secret key (expected base58)"))?;
        Ok(Self { secret: parsed.0 })
    }

    /// Resolve the proxy's Noise authority key, in order of preference:
    /// 1. `RENTAL_PROXY_SV2_SECRET` — an explicit base58 secret.
    /// 2. `RENTAL_PROXY_SV2_SECRET_FILE` — a file holding the secret; created
    ///    (0600) with a fresh key on first boot, then reused. This gives the
    ///    proxy a **stable identity across restarts** so SV2 miners can pin it.
    /// 3. Otherwise a fresh ephemeral key (changes every restart).
    ///
    /// A configured key that cannot be used is an error. Under another key the
    /// proxy would look fine and turn away every miner that pins this one.
    pub fn from_env_or_generate() -> anyhow::Result<Self> {
        let var = |name| std::env::var(name).ok().filter(|v| !v.trim().is_empty());
        if let Some(secret) = var("RENTAL_PROXY_SV2_SECRET") {
            return Self::from_secret_str(secret.trim()).context("RENTAL_PROXY_SV2_SECRET");
        }
        if let Some(path) = var("RENTAL_PROXY_SV2_SECRET_FILE") {
            let path = path.trim();
            return Self::from_file_or_create(path)
                .with_context(|| format!("RENTAL_PROXY_SV2_SECRET_FILE {path}"));
        }
        let k = Self::generate();
        tracing::warn!(
            public_key = %k.public_b58(),
            "generated EPHEMERAL SV2 Noise authority key — it changes on restart; \
             set RENTAL_PROXY_SV2_SECRET_FILE to persist it"
        );
        Ok(k)
    }

    /// Load the secret from `path`; when there is no such file, or an empty one,
    /// generate a key and persist it (0600).
    fn from_file_or_create(path: &str) -> anyhow::Result<Self> {
        let contents = match std::fs::read_to_string(path) {
            Err(e) if e.kind() == ErrorKind::NotFound => String::new(),
            contents => contents?,
        };
        if !contents.trim().is_empty() {
            let k = Self::from_secret_str(contents.trim())?;
            tracing::info!(public_key = %k.public_b58(), path, "loaded persisted SV2 Noise authority key");
            return Ok(k);
        }
        let k = Self::generate();
        let secret: String = k.secret().into();
        // Under its name only once it is whole: a part of a key would stop
        // every later start.
        let new = format!("{path}.new");
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&new)?;
        writeln!(file, "{secret}")?;
        file.sync_all()?;
        std::fs::rename(&new, path)?;
        tracing::info!(public_key = %k.public_b58(), path, "generated + persisted SV2 Noise authority key");
        Ok(k)
    }

    /// The key_utils secret wrapper (consumed by `accept_noise_connection`).
    pub fn secret(&self) -> Secp256k1SecretKey {
        Secp256k1SecretKey(self.secret)
    }

    /// The key_utils public wrapper (consumed by `accept_noise_connection`).
    pub fn public(&self) -> Secp256k1PublicKey {
        Secp256k1PublicKey::from(Secp256k1SecretKey(self.secret))
    }

    /// Base58 encoding of the public key (for logging / pinning).
    pub fn public_b58(&self) -> String {
        self.public().into()
    }
}

/// Parse a pool's Noise authority public key (base58) for upstream
/// authentication. `None`/empty → unauthenticated (encrypted only).
pub fn parse_authority(pubkey: &Option<String>) -> anyhow::Result<Option<Secp256k1PublicKey>> {
    match pubkey.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => {
            let key: Secp256k1PublicKey = s
                .parse()
                .map_err(|_| anyhow::anyhow!("invalid pool authority public key (base58)"))?;
            Ok(Some(key))
        }
        None => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_then_public_is_stable() {
        let k = NoiseKeys::generate();
        // public derivation is deterministic from the secret
        assert_eq!(k.public_b58(), k.public_b58());
        assert!(!k.public_b58().is_empty());
    }

    #[test]
    fn secret_str_roundtrips() {
        let k = NoiseKeys::generate();
        let s: String = k.secret().into();
        let reparsed = NoiseKeys::from_secret_str(&s).expect("reparse");
        assert_eq!(k.public_b58(), reparsed.public_b58());
    }

    #[test]
    fn file_persist_is_stable_across_calls() {
        let path = std::env::temp_dir().join(format!("srp_sv2_key_{}.b58", std::process::id()));
        let p = path.to_str().unwrap();
        let _ = std::fs::remove_file(&path);
        // First call generates + writes; second call must reload the same key.
        let first = NoiseKeys::from_file_or_create(p).unwrap().public_b58();
        let second = NoiseKeys::from_file_or_create(p).unwrap().public_b58();
        assert_eq!(
            first, second,
            "persisted key must be stable across restarts"
        );
        // A damaged file is reported and left as it is.
        std::fs::write(&path, "damaged").unwrap();
        assert!(NoiseKeys::from_file_or_create(p).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "damaged");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_key_for_an_empty_file_is_private_and_an_unusable_path_is_an_error() {
        use std::os::unix::fs::PermissionsExt;
        let path = std::env::temp_dir().join(format!("srp_sv2_new_{}.b58", std::process::id()));
        std::fs::write(&path, "\n").unwrap();
        NoiseKeys::from_file_or_create(path.to_str().unwrap()).unwrap();
        assert!(!std::fs::read_to_string(&path).unwrap().trim().is_empty());
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let _ = std::fs::remove_file(&path);
        assert!(NoiseKeys::from_file_or_create("/nonexistent/key").is_err());
    }
}
