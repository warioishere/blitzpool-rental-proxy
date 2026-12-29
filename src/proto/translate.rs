// SPDX-License-Identifier: AGPL-3.0-or-later

//! Stratum V1 ↔ Stratum V2 job/share translation for the bidirectional upstream.
//!
//! The proxy is a fixed-protocol server to the seller's miner, but the buyer's
//! pool may speak either protocol. When they differ the upstream path translates
//! between them so shares still flow end to end:
//!
//! - **SV1 miner ↔ SV2 pool**: SV2 `NewExtendedMiningJob`+`SetNewPrevHash` become
//!   a `mining.notify`, `SetTarget` becomes `mining.set_difficulty`, and a
//!   `mining.submit` becomes `SubmitSharesExtended`. These conversions are
//!   provided by `stratum_translation`.
//! - **SV2 miner ↔ SV1 pool**: the inverse, built here — `mining.notify` becomes
//!   `NewExtendedMiningJob`(+`SetNewPrevHash`), `mining.set_difficulty` becomes
//!   `SetTarget`, and `SubmitSharesExtended` becomes a `mining.submit`.
//!
//! Byte order follows the SV2 spec: targets are 32-byte little-endian; the SV1
//! `mining.notify` prev-hash per-word swap is handled by the SV1 `PrevHash`
//! newtype (so the SV2 `prev_hash` is its natural internal order). Share
//! difficulty uses the Bitcoin "bdiff" convention (difficulty 1 = the
//! `0x00000000FFFF0000…0000` target), the same number pools and miners display —
//! so a miner reads back exactly the difficulty the pool set (no off-by-one), and
//! the threshold the miner sees agrees with the work the proxy credits.

use anyhow::{anyhow, Result};

use primitive_types::U256 as BigU256;
use stratum_core::binary_sv2::{Seq0255Owned, Sv2OptionOwned, U256Owned};
use stratum_core::channels_sv2::merkle_root::merkle_root_from_path;
use stratum_core::mining_sv2::{
    NewExtendedMiningJobOwned, NewMiningJobOwned, SetNewPrevHashOwned, SubmitSharesExtended,
    SubmitSharesStandard,
};
use stratum_core::stratum_translation::sv2_to_sv1;
use stratum_core::sv1_api::{
    json_rpc,
    methods::{client_to_server, server_to_client},
    utils::{Extranonce, HexU32Be},
};

/// How long to wait for a native-protocol upstream connect before concluding the
/// pool speaks the *other* protocol and switching to translation. Detection is
/// folded into the connect: the native attempt is tried first (and its socket
/// reused on success); only on its failure/timeout is the other protocol tried.
pub const UPSTREAM_PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);

/// Default BIP320 version-rolling mask advertised to miners and used to extract
/// the version-rolling bits from a submitted SV2 version field.
pub const VERSION_ROLLING_MASK: u32 = 0x1fff_e000;

// ── difficulty / target ─────────────────────────────────────────────

/// Share difficulty implied by a 32-byte little-endian `target`, in the Bitcoin
/// "bdiff" convention — difficulty 1 is the `0x00000000FFFF0000…0000` target.
/// This is the same number pools and miners report (it matches rust-bitcoin's
/// `Target::difficulty_float`, hence a miner reads back exactly what the pool
/// set). Returns 0.0 for a wrong-length, zero, or otherwise non-finite target.
pub fn difficulty_from_target(target: &[u8]) -> f64 {
    if target.len() != 32 {
        return 0.0;
    }
    let mut le = [0u8; 32];
    le.copy_from_slice(target);
    let d = stratum_core::bitcoin::Target::from_le_bytes(le).difficulty_float();
    if d.is_finite() {
        d
    } else {
        0.0 // zero target → infinite difficulty; report 0.0 as the error sentinel
    }
}

/// The 32-byte little-endian target for a share `difficulty`, in the Bitcoin
/// bdiff convention: `target = floor(diff1 / difficulty)` where `diff1` is the
/// difficulty-1 target `0x00000000FFFF0000…0000` (= rust-bitcoin `Target::MAX`).
/// Inverse of [`difficulty_from_target`], exact for difficulties that are
/// multiples of 1/65536; any other difficulty yields the next easier target,
/// never a harder one, so a share the pool's exact target accepts is never
/// judged short of it. A non-positive / non-finite difficulty (or one below the
/// representable minimum) yields the maximum target (no threshold).
pub fn target_from_difficulty(difficulty: f64) -> [u8; 32] {
    if !difficulty.is_finite() || difficulty <= 0.0 {
        return [0xff; 32];
    }
    let diff1 = BigU256::from_big_endian(&stratum_core::bitcoin::Target::MAX.to_be_bytes());
    // Scale the (possibly fractional) difficulty to an integer denominator so the
    // division is exact-integer; SCALE = 2^16 gives ample sub-integer resolution
    // and keeps diff1*SCALE (~2^240) comfortably within 256 bits.
    const SCALE: u64 = 1 << 16;
    let denom = (difficulty * SCALE as f64).floor();
    if denom < 1.0 {
        return [0xff; 32]; // difficulty below ~1/SCALE → no real threshold
    }
    let numerator = diff1 * BigU256::from(SCALE);
    let target = numerator / BigU256::from(denom as u128);
    target.to_little_endian()
}

// ── SV2 → SV1 (SV1 miner ↔ SV2 pool) ────────────────────────────────

/// Convert an SV2 job + prev-hash into an SV1 `mining.notify` (handles the SV2
/// coinbase's BIP141 stripping internally).
pub fn sv2_job_to_sv1_notify(
    prev_hash: SetNewPrevHashOwned,
    job: NewExtendedMiningJobOwned,
    clean_jobs: bool,
) -> Result<server_to_client::Notify> {
    sv2_to_sv1::build_sv1_notify_from_sv2(prev_hash, job, clean_jobs)
        .map_err(|e| anyhow!("sv2 job → sv1 notify: {e:?}"))
}

/// Serialize an SV1 `mining.notify` to a wire line (newline-terminated).
pub fn notify_to_line(notify: server_to_client::Notify) -> String {
    let msg: json_rpc::Message = notify.into();
    let mut s = serde_json::to_string(&msg).unwrap_or_else(|_| "{}".into());
    s.push('\n');
    s
}

/// Serialize an SV1 `mining.set_difficulty` to a wire line (newline-terminated),
/// via the SV1 library's `SetDifficulty` message.
pub fn set_difficulty_to_line(value: f64) -> String {
    let msg: json_rpc::Message = server_to_client::SetDifficulty { value }.into();
    let mut s = serde_json::to_string(&msg).unwrap_or_else(|_| "{}".into());
    s.push('\n');
    s
}

// ── SV1 → SV2 (SV2 miner ↔ SV1 pool) ────────────────────────────────

/// Parse an SV1 `mining.notify` line into a typed notify (the prev-hash word
/// swap is undone by the `PrevHash` newtype). Returns `None` if the line is not
/// a well-formed `mining.notify`.
pub fn notify_from_line(line: &str) -> Option<server_to_client::Notify> {
    let mut params = notification_params(line, "mining.notify")?;
    // The nine standard params; anything a pool appends is not the job.
    if let Some(a) = params.as_array_mut() {
        a.truncate(9);
    }
    server_to_client::Notify::try_from(json_rpc::Notification {
        method: "mining.notify".to_string(),
        params,
    })
    .ok()
}

/// Parse an SV1 `mining.set_difficulty` line into its difficulty value (the
/// first parameter, a number or a numeric string). Shares are billed by it, so
/// a string that parses to NaN or infinity is not one.
pub fn set_difficulty_from_line(line: &str) -> Option<f64> {
    let params = notification_params(line, "mining.set_difficulty")?;
    let first = params.as_array()?.first()?;
    first
        .as_f64()
        .or_else(|| first.as_str()?.trim().parse::<f64>().ok())
        .filter(|d| d.is_finite())
}

/// The params of an SV1 line carrying `method`, read the way pools send it:
/// an `id` field (null or not) is tolerated, as the relay's own line handling
/// tolerates it. Each caller decides which params it needs.
fn notification_params(line: &str, method: &str) -> Option<serde_json::Value> {
    let v: serde_json::Value = serde_json::from_str(line.trim()).ok()?;
    if v.get("method")?.as_str()? != method {
        return None;
    }
    v.get("params").cloned()
}

/// Whether `notify` starts a new block, given the prev-hash of the job before,
/// which it replaces. Most pools say so with `clean_jobs`; the prev-hash is what
/// makes it true.
pub fn is_new_block(notify: &server_to_client::Notify, last: &mut Option<U256Owned>) -> bool {
    let prev_hash = Some(notify.prev_hash.0.clone());
    let changed = *last != prev_hash;
    *last = prev_hash;
    notify.clean_jobs || changed
}

/// Build an SV2 `NewExtendedMiningJob` (and, for a block change, the activating
/// `SetNewPrevHash`) from an SV1 `mining.notify`.
///
/// Per SV2 §7 a block-change job is a **future** job: it is sent first with an
/// empty `ntime_start` and then activated by `SetNewPrevHash`. A same-block job is
/// immediate (`ntime_start` set, no prev-hash). The caller decides `as_future`
/// ([`is_new_block`]). `job_id` is the proxy-assigned SV2 id; the caller maps it back to the
/// pool's string job id for the eventual `mining.submit`.
pub fn sv1_notify_to_sv2_job(
    notify: &server_to_client::Notify,
    channel_id: u32,
    job_id: u32,
    as_future: bool,
    version_rolling_allowed: bool,
) -> Result<(NewExtendedMiningJobOwned, Option<SetNewPrevHashOwned>)> {
    let merkle_path: Vec<U256Owned> = notify.merkle_branch.iter().map(|m| m.0.clone()).collect();
    let coinbase_tx_prefix = Vec::<u8>::from(notify.coin_base1.clone());
    let coinbase_tx_suffix = Vec::<u8>::from(notify.coin_base2.clone());

    let job = NewExtendedMiningJobOwned {
        channel_id,
        job_id,
        ntime_start: Sv2OptionOwned::new(if as_future { None } else { Some(notify.time.0) }),
        version: notify.version.0,
        version_rolling_allowed,
        merkle_path: Seq0255Owned::new(merkle_path).map_err(|e| anyhow!("merkle_path: {e:?}"))?,
        coinbase_tx_prefix: coinbase_tx_prefix
            .try_into()
            .map_err(|_| anyhow!("coinbase prefix too long"))?,
        coinbase_tx_suffix: coinbase_tx_suffix
            .try_into()
            .map_err(|_| anyhow!("coinbase suffix too long"))?,
    };

    let prev_hash = if as_future {
        Some(SetNewPrevHashOwned {
            channel_id,
            job_id,
            prev_hash: notify.prev_hash.0.clone(),
            ntime_start: notify.time.0,
            nbits: notify.bits.0,
        })
    } else {
        None
    };
    Ok((job, prev_hash))
}

/// Build an SV2 `NewMiningJob` (Standard channel) from an SV1 `mining.notify`.
///
/// A Standard channel is header-only: the miner can't build the coinbase, so the
/// proxy assembles it (`coinb1 + extranonce1 + extranonce2 + coinb2`), folds the
/// merkle path to a complete `merkle_root`, and hands that to the miner. The
/// caller owns the `extranonce2` it chose for this job and replays it when the
/// miner's `SubmitSharesStandard` is translated back to a `mining.submit`.
pub fn sv1_notify_to_sv2_standard_job(
    notify: &server_to_client::Notify,
    channel_id: u32,
    job_id: u32,
    extranonce1: &[u8],
    extranonce2: &[u8],
    as_future: bool,
) -> Result<(NewMiningJobOwned, Option<SetNewPrevHashOwned>)> {
    let coinb1 = Vec::<u8>::from(notify.coin_base1.clone());
    let coinb2 = Vec::<u8>::from(notify.coin_base2.clone());
    let mut full_extranonce = extranonce1.to_vec();
    full_extranonce.extend_from_slice(extranonce2);
    let path: Vec<Vec<u8>> = notify
        .merkle_branch
        .iter()
        .map(|m| m.0.as_bytes().to_vec())
        .collect();
    let root = merkle_root_from_path(&coinb1, &coinb2, &full_extranonce, &path)
        .ok_or_else(|| anyhow!("coinbase did not deserialize as a transaction"))?;
    let merkle_root = U256Owned::from(root);
    let job = NewMiningJobOwned {
        channel_id,
        job_id,
        ntime_start: Sv2OptionOwned::new(if as_future { None } else { Some(notify.time.0) }),
        version: notify.version.0,
        merkle_root,
    };
    let prev_hash = if as_future {
        Some(SetNewPrevHashOwned {
            channel_id,
            job_id,
            prev_hash: notify.prev_hash.0.clone(),
            ntime_start: notify.time.0,
            nbits: notify.bits.0,
        })
    } else {
        None
    };
    Ok((job, prev_hash))
}

/// The job of a Standard channel out of its group's `job`: the coinbase with the
/// channel's `extranonce_prefix`, folded up to the merkle root.
pub fn standard_job(
    job: &NewExtendedMiningJobOwned,
    channel_id: u32,
    extranonce_prefix: &[u8],
) -> Result<NewMiningJobOwned> {
    let root = merkle_root_from_path(
        job.coinbase_tx_prefix.as_bytes(),
        job.coinbase_tx_suffix.as_bytes(),
        extranonce_prefix,
        job.merkle_path.as_slice(),
    )
    .ok_or_else(|| anyhow!("coinbase did not deserialize as a transaction"))?;
    Ok(NewMiningJobOwned {
        channel_id,
        job_id: job.job_id,
        ntime_start: job.ntime_start.clone(),
        version: job.version,
        merkle_root: U256Owned::from(root),
    })
}

/// Convert an SV2 `SubmitSharesStandard` into an SV1 `mining.submit`. The
/// `extranonce2` is the one the proxy chose when it built that job's coinbase
/// (a Standard submit carries no extranonce — the miner never saw it).
pub fn sv2_standard_submit_to_sv1(
    submit: &SubmitSharesStandard,
    user_name: String,
    job_id: String,
    extranonce2: Vec<u8>,
    id: u64,
    version_rolling_mask: Option<u32>,
) -> Result<client_to_server::Submit> {
    let extra_nonce2 =
        Extranonce::try_from(extranonce2).map_err(|e| anyhow!("extranonce: {e:?}"))?;
    Ok(client_to_server::Submit {
        user_name,
        job_id,
        extra_nonce2,
        time: HexU32Be(submit.ntime),
        nonce: HexU32Be(submit.nonce),
        version_bits: version_rolling_mask.map(|mask| HexU32Be(submit.version & mask)),
        id,
    })
}

/// Convert an SV2 `SubmitSharesExtended` into an SV1 `mining.submit`.
///
/// The SV2 `extranonce` is the miner-rolled part only (the prefix is fixed at
/// channel open), which is exactly the SV1 `extranonce2`. When the upstream pool
/// negotiated version rolling, `version_rolling_mask` is set and the SV1
/// `version_bits` carry the rolled bits (`version & mask`); otherwise no version
/// rolling is in play and `version_bits` is omitted.
pub fn sv2_submit_to_sv1(
    submit: &SubmitSharesExtended<'_>,
    user_name: String,
    job_id: String,
    id: u64,
    version_rolling_mask: Option<u32>,
) -> Result<client_to_server::Submit> {
    let extra_nonce2 = Extranonce::try_from(submit.extranonce.as_bytes().to_vec())
        .map_err(|e| anyhow!("extranonce: {e:?}"))?;
    Ok(client_to_server::Submit {
        user_name,
        job_id,
        extra_nonce2,
        time: HexU32Be(submit.ntime),
        nonce: HexU32Be(submit.nonce),
        version_bits: version_rolling_mask.map(|mask| HexU32Be(submit.version & mask)),
        id,
    })
}

/// Serialize an SV1 `mining.submit` to a wire line (newline-terminated).
pub fn submit_to_line(submit: client_to_server::Submit) -> String {
    let msg: json_rpc::Message = submit.into();
    let mut s = serde_json::to_string(&msg).unwrap_or_else(|_| "{}".into());
    s.push('\n');
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use stratum_core::bitcoin::hashes::{sha256d, Hash};
    use stratum_core::channels_sv2::merkle_root::merkle_root_from_path;
    use stratum_core::sv1_api::utils::{HexBytes, MerkleNode, PrevHash};

    /// Assemble a minimal valid legacy (non-witness) coinbase transaction whose
    /// scriptSig contains an `en_len`-byte extranonce region, and return its
    /// `(coinb1, coinb2)` split at that region — i.e. the SV1 `mining.notify`
    /// coinbase parts. `coinb1 + extranonce + coinb2` is a byte-valid tx.
    fn legacy_coinbase(en_len: usize) -> (Vec<u8>, Vec<u8>) {
        // scriptSig = OP_PUSH3 + 3 height bytes + extranonce region.
        let script_prefix = [0x03u8, 0x33, 0x33, 0x33];
        let script_sig_len = script_prefix.len() + en_len;
        assert!(
            script_sig_len <= 100,
            "coinbase scriptSig must be ≤ 100 bytes"
        );

        let mut coinb1 = Vec::new();
        coinb1.extend_from_slice(&1u32.to_le_bytes()); // version
        coinb1.push(0x01); // input count
        coinb1.extend_from_slice(&[0u8; 32]); // prevout hash
        coinb1.extend_from_slice(&0xffff_ffffu32.to_le_bytes()); // prevout index
        coinb1.push(script_sig_len as u8); // scriptSig length (varint < 0xfd)
        coinb1.extend_from_slice(&script_prefix); // scriptSig up to the extranonce
                                                  // ── extranonce goes here ──
        let mut coinb2 = Vec::new();
        coinb2.extend_from_slice(&0xffff_ffffu32.to_le_bytes()); // sequence
        coinb2.push(0x01); // output count
        coinb2.extend_from_slice(&5_000_000_000u64.to_le_bytes()); // value (50 BTC)
        coinb2.push(0x00); // empty scriptPubKey (length 0)
        coinb2.extend_from_slice(&0u32.to_le_bytes()); // locktime
        (coinb1, coinb2)
    }

    fn sample_notify(clean: bool, merkle_branch: Vec<MerkleNode>) -> server_to_client::Notify {
        let (coinb1, coinb2) = legacy_coinbase(8);
        server_to_client::Notify {
            job_id: "abc123".to_string(),
            prev_hash: PrevHash(U256Owned::from([0x11u8; 32])),
            coin_base1: HexBytes::from(coinb1),
            coin_base2: HexBytes::from(coinb2),
            merkle_branch,
            version: HexU32Be(0x2000_0000),
            bits: HexU32Be(0x1707_2cf6),
            time: HexU32Be(0x6500_0000),
            clean_jobs: clean,
        }
    }

    /// A segwit (BIP141) coinbase split reserving 8 extranonce bytes: version +
    /// marker/flag + 1 input (scriptSig: push3 height + 8-byte extranonce) + 2
    /// outputs (reward + witness commitment) + a 34-byte witness + locktime. The
    /// extranonce sits between the returned prefix and suffix.
    fn witness_coinbase() -> (Vec<u8>, Vec<u8>) {
        let mut prefix = Vec::new();
        prefix.extend_from_slice(&1u32.to_le_bytes()); // version
        prefix.push(0x00); // segwit marker
        prefix.push(0x01); // segwit flag
        prefix.push(0x01); // input count
        prefix.extend_from_slice(&[0u8; 32]); // prevout hash
        prefix.extend_from_slice(&0xffff_ffffu32.to_le_bytes()); // prevout index
        prefix.push(0x0c); // scriptSig length = 12 (push3+3 height + 8 extranonce)
        prefix.extend_from_slice(&[0x03, 0x33, 0x33, 0x33]); // OP_PUSH3 + height

        let mut suffix = Vec::new();
        suffix.extend_from_slice(&0xffff_ffffu32.to_le_bytes()); // sequence
        suffix.push(0x02); // output count
        suffix.extend_from_slice(&5_000_000_000u64.to_le_bytes()); // out0 value
        suffix.push(0x00); // out0 empty scriptPubKey
        suffix.extend_from_slice(&0u64.to_le_bytes()); // out1 value (commitment)
        suffix.push(0x26); // out1 scriptPubKey length = 38
        suffix.extend_from_slice(&[0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed]); // OP_RETURN witness commitment header
        suffix.extend_from_slice(&[0u8; 32]); // commitment
        suffix.push(0x01); // witness item count
        suffix.push(0x20); // witness item length (32)
        suffix.extend_from_slice(&[0u8; 32]); // witness reserved value
        suffix.extend_from_slice(&0u32.to_le_bytes()); // locktime
        (prefix, suffix)
    }

    fn merkle_fold_direct(coinbase: &[u8], branch: &[[u8; 32]]) -> Vec<u8> {
        let mut root = sha256d::Hash::hash(coinbase).to_byte_array().to_vec();
        for node in branch {
            let mut buf = root.clone();
            buf.extend_from_slice(node);
            root = sha256d::Hash::hash(&buf).to_byte_array().to_vec();
        }
        root
    }

    #[test]
    fn segwit_job_strips_to_a_consistent_sv1_coinbase() {
        // A real SV2 pool sends a segwit (witness) coinbase. The SV2→SV1 builder
        // must strip BIP141 so a *direct-hashing* SV1 miner (which never
        // deserializes) folds the SAME merkle root the SV2 pool computes from the
        // witness coinbase's txid. A wrong strip diverges the two → rejected share.
        let (wprefix, wsuffix) = witness_coinbase();
        let branch = [[0x07u8; 32], [0x5cu8; 32]]; // multi-branch merkle path
        let job = NewExtendedMiningJobOwned {
            channel_id: 1,
            job_id: 1,
            ntime_start: Sv2OptionOwned::new(None),
            version: 0x2000_0000,
            version_rolling_allowed: true,
            merkle_path: Seq0255Owned::new(branch.iter().map(|b| U256Owned::from(*b)).collect())
                .unwrap(),
            coinbase_tx_prefix: wprefix.clone().try_into().unwrap(),
            coinbase_tx_suffix: wsuffix.clone().try_into().unwrap(),
        };
        let prev = SetNewPrevHashOwned {
            channel_id: 1,
            job_id: 1,
            prev_hash: U256Owned::from([0x11u8; 32]),
            ntime_start: 0x6500_0000,
            nbits: 0x207f_ffff,
        };
        let notify = sv2_job_to_sv1_notify(prev, job, true).unwrap();

        // SV1 miner side: assemble the (stripped) legacy coinbase + direct fold.
        let coinb1 = Vec::<u8>::from(notify.coin_base1.clone());
        let coinb2 = Vec::<u8>::from(notify.coin_base2.clone());
        let extranonce = [0xAA, 0xBB, 0xCC, 0xDD, 0x00, 0x00, 0x00, 0x01];
        let mut legacy = coinb1.clone();
        legacy.extend_from_slice(&extranonce);
        legacy.extend_from_slice(&coinb2);
        let miner_root = merkle_fold_direct(&legacy, &branch);

        // SV2 pool side: txid via deserialize(witness) + the same fold.
        let path: Vec<Vec<u8>> = branch.iter().map(|b| b.to_vec()).collect();
        let pool_root = merkle_root_from_path(&wprefix, &wsuffix, &extranonce, &path)
            .expect("witness coinbase must deserialize");
        assert_eq!(
            miner_root, pool_root,
            "stripped SV1 coinbase folds to the witness txid merkle root"
        );
    }

    #[test]
    fn target_and_difficulty_round_trip() {
        for d in [0.5_f64, 1.0, 100.0, 8192.0, 1_000_000.0] {
            let t = target_from_difficulty(d);
            let back = difficulty_from_target(&t);
            let rel = (back - d).abs() / d;
            assert!(
                rel < 1e-3,
                "difficulty {d} round-tripped to {back} (rel {rel})"
            );
        }
        // Non-positive difficulty → max target (no threshold).
        assert_eq!(target_from_difficulty(0.0), [0xff; 32]);
    }

    #[test]
    fn uses_bitcoin_bdiff_convention() {
        // diff 1 → the Bitcoin difficulty-1 target 0x00000000FFFF0000…0000
        // (big-endian). This is the convention pools/miners display, so a miner
        // reads back the pool's number exactly (no off-by-one).
        let mut be = target_from_difficulty(1.0);
        be.reverse();
        let mut expected = [0u8; 32];
        expected[4] = 0xff;
        expected[5] = 0xff;
        assert_eq!(
            be, expected,
            "diff-1 target must be the bdiff diff-1 target"
        );
        assert!((difficulty_from_target(&target_from_difficulty(1.0)) - 1.0).abs() < 1e-9);

        // The motivating case: a pool difficulty of 10000 must round-trip to a
        // target a miner reads back as 10000 (not 9999) — same bdiff base both ends.
        let back = difficulty_from_target(&target_from_difficulty(10000.0));
        assert!(
            (back - 10000.0).abs() < 0.5,
            "10000 round-tripped to {back}"
        );
    }

    #[test]
    fn sv1_notify_round_trips_through_sv2() {
        // A clean (future) job with one merkle node. Convert SV1 notify → SV2
        // job+prev-hash, then back via the authoritative SV2→SV1 builder, and
        // assert every field survives — this proves the inverse is byte-exact
        // (esp. the prev-hash word swap, version/bits/ntime, coinbase, merkle).
        let original = sample_notify(true, vec![MerkleNode(U256Owned::from([0x03u8; 32]))]);
        let (job, prev) = sv1_notify_to_sv2_job(&original, 1, 7, true, true).unwrap();
        let prev = prev.expect("clean job emits a SetNewPrevHash");

        let back = sv2_job_to_sv1_notify(prev, job, true).unwrap();

        assert_eq!(
            String::from(back.prev_hash.clone()),
            String::from(original.prev_hash.clone())
        );
        assert_eq!(back.coin_base1, original.coin_base1);
        assert_eq!(back.coin_base2, original.coin_base2);
        assert_eq!(back.version, original.version);
        assert_eq!(back.bits, original.bits);
        assert_eq!(back.time, original.time);
        assert_eq!(back.merkle_branch.len(), 1);
        assert_eq!(
            back.merkle_branch[0].0.as_bytes(),
            original.merkle_branch[0].0.as_bytes()
        );
        assert!(back.clean_jobs);
    }

    #[test]
    fn same_block_job_is_immediate_not_future() {
        let notify = sample_notify(false, vec![]);
        let (job, prev) = sv1_notify_to_sv2_job(&notify, 3, 9, false, true).unwrap();
        assert!(prev.is_none(), "same-block job emits no prev-hash");
        assert_eq!(
            job.ntime_start.clone().into_inner(),
            Some(notify.time.0),
            "immediate job carries the job ntime"
        );
    }

    #[test]
    fn sv2_submit_translates_to_sv1_submit() {
        let submit = SubmitSharesExtended {
            channel_id: 5,
            sequence_number: 42,
            job_id: 9,
            nonce: 0xdead_beef,
            ntime: 0x6500_0001,
            version: 0x2123_4000,
            extranonce: (&[0u8; 32][..4]).try_into().unwrap(),
        };
        let s = sv2_submit_to_sv1(
            &submit,
            "bc1qX.rig".into(),
            "job7".into(),
            11,
            Some(VERSION_ROLLING_MASK),
        )
        .unwrap();
        assert_eq!(s.user_name, "bc1qX.rig");
        assert_eq!(s.job_id, "job7");
        assert_eq!(s.nonce.0, 0xdead_beef);
        assert_eq!(s.time.0, 0x6500_0001);
        assert_eq!(s.id, 11);
        // version_bits = version & mask (the rolled bits only).
        assert_eq!(
            s.version_bits.unwrap().0,
            0x2123_4000 & VERSION_ROLLING_MASK
        );
        assert_eq!(s.extra_nonce2.0.as_bytes().len(), 4);

        // No mask negotiated → no version_bits.
        let s2 = sv2_submit_to_sv1(&submit, "w".into(), "j".into(), 1, None).unwrap();
        assert!(s2.version_bits.is_none());
    }

    #[test]
    fn translated_job_rebuilds_a_valid_header_that_can_meet_a_target() {
        // The whole combo-4 job pipeline at the byte level: SV1 notify → SV2 job,
        // then reassemble coinbase (prefix+extranonce+suffix) → merkle root →
        // 80-byte header → SHA256d, and confirm a nonce can meet an easy target.
        let notify = sample_notify(true, vec![]);
        let (job, prev) = sv1_notify_to_sv2_job(&notify, 1, 1, true, true).unwrap();
        let prev = prev.unwrap();

        // Pool prefix (extranonce1) + miner part (extranonce2) = 8-byte region.
        let extranonce: Vec<u8> = vec![0xAA, 0xBB, 0xCC, 0xDD, 0x00, 0x00, 0x00, 0x00];
        let empty_path: Vec<Vec<u8>> = vec![];
        let merkle_root = merkle_root_from_path(
            job.coinbase_tx_prefix.as_bytes(),
            job.coinbase_tx_suffix.as_bytes(),
            &extranonce,
            &empty_path,
        )
        .expect("reassembled coinbase must deserialize as a valid transaction");
        assert_eq!(merkle_root.len(), 32);

        // Build the 80-byte header from the translated job/prev-hash fields.
        let mut header = Vec::with_capacity(80);
        header.extend_from_slice(&job.version.to_le_bytes());
        header.extend_from_slice(prev.prev_hash.as_bytes()); // internal order
        header.extend_from_slice(&merkle_root);
        header.extend_from_slice(&prev.ntime_start.to_le_bytes());
        header.extend_from_slice(&prev.nbits.to_le_bytes());
        let nonce_off = header.len();
        header.extend_from_slice(&0u32.to_le_bytes()); // nonce placeholder
        assert_eq!(header.len(), 80);

        // Easy target (~2^254): grinding a few nonces must find a hash ≤ target.
        let mut target = [0xffu8; 32];
        target[31] = 0x3f; // most-significant byte (little-endian) capped
        let mut found = false;
        for nonce in 0u32..100_000 {
            header[nonce_off..nonce_off + 4].copy_from_slice(&nonce.to_le_bytes());
            let hash = sha256d::Hash::hash(&header).to_byte_array();
            if le_leq(&hash, &target) {
                found = true;
                break;
            }
        }
        assert!(
            found,
            "no nonce met the easy target — header reconstruction is wrong"
        );
    }

    /// `a ≤ b` for two 32-byte little-endian numbers.
    fn le_leq(a: &[u8], b: &[u8]) -> bool {
        for i in (0..32).rev() {
            if a[i] != b[i] {
                return a[i] < b[i];
            }
        }
        true
    }

    #[test]
    fn notify_line_serializes_and_parses_back() {
        let original = sample_notify(true, vec![MerkleNode(U256Owned::from([0x07u8; 32]))]);
        let line = notify_to_line(original.clone());
        assert!(line.ends_with('\n'), "wire line must be newline-terminated");
        let parsed = notify_from_line(&line).expect("round-trips back to a notify");
        assert_eq!(parsed.job_id, original.job_id);
        assert_eq!(
            String::from(parsed.prev_hash),
            String::from(original.prev_hash.clone())
        );
        assert_eq!(parsed.coin_base1, original.coin_base1);
        assert_eq!(parsed.coin_base2, original.coin_base2);
        assert_eq!(parsed.version, original.version);
        assert_eq!(parsed.bits, original.bits);
        assert_eq!(parsed.time, original.time);
        assert_eq!(parsed.merkle_branch.len(), 1);
        assert!(parsed.clean_jobs);
        // A non-notify line is rejected.
        assert!(notify_from_line("{\"id\":1,\"result\":true}").is_none());
    }

    #[test]
    fn set_difficulty_line_parses() {
        let line = "{\"method\":\"mining.set_difficulty\",\"params\":[1024.0]}";
        assert_eq!(set_difficulty_from_line(line), Some(1024.0));
        assert_eq!(
            set_difficulty_from_line("{\"method\":\"mining.notify\",\"params\":[]}"),
            None
        );
        // Round-trips through the library-built line.
        let l = set_difficulty_to_line(2048.0);
        assert!(l.ends_with('\n'));
        assert_eq!(set_difficulty_from_line(&l), Some(2048.0));
    }

    #[test]
    fn submit_line_is_a_valid_mining_submit() {
        let submit = SubmitSharesExtended {
            channel_id: 1,
            sequence_number: 0,
            job_id: 3,
            nonce: 0x1234_5678,
            ntime: 0x6500_0000,
            version: 0x2000_0000,
            extranonce: (&[1u8, 2, 3, 4]).try_into().unwrap(),
        };
        let s = sv2_submit_to_sv1(
            &submit,
            "acct.rig".into(),
            "9".into(),
            5,
            Some(VERSION_ROLLING_MASK),
        )
        .unwrap();
        let line = submit_to_line(s);
        assert!(line.ends_with('\n'));
        let msg: json_rpc::Message = serde_json::from_str(line.trim()).unwrap();
        let json_rpc::Message::StandardRequest(req) = msg else {
            panic!("mining.submit must be a request");
        };
        assert_eq!(req.method, "mining.submit");
        assert_eq!(req.id, 5);
        let params = req.params.as_array().unwrap();
        assert_eq!(params[0], "acct.rig");
        assert_eq!(params[1], "9");
        assert_eq!(params[2], "01020304"); // extranonce2 hex
    }

    #[test]
    fn standard_job_builds_a_mineable_merkle_root() {
        // A Standard channel job carries a complete merkle_root the proxy folds
        // from coinb1 + extranonce1 + extranonce2 + coinb2. Confirm it matches an
        // independent fold (multi-branch) and that the resulting header can mine.
        let branch = vec![
            MerkleNode(U256Owned::from([0x07u8; 32])),
            MerkleNode(U256Owned::from([0x5cu8; 32])),
        ];
        let notify = sample_notify(true, branch); // legacy_coinbase reserves 8 extranonce bytes
        let en1 = [0xAA, 0xBB, 0xCC, 0xDD];
        let en2 = [0x00, 0x00, 0x00, 0x01];
        let (job, prev) = sv1_notify_to_sv2_standard_job(&notify, 1, 1, &en1, &en2, true).unwrap();
        let prev = prev.expect("future job emits a prev-hash");

        let coinb1 = Vec::<u8>::from(notify.coin_base1.clone());
        let coinb2 = Vec::<u8>::from(notify.coin_base2.clone());
        let mut full = en1.to_vec();
        full.extend_from_slice(&en2);
        let path: Vec<Vec<u8>> = notify
            .merkle_branch
            .iter()
            .map(|m| m.0.as_bytes().to_vec())
            .collect();
        let expected = merkle_root_from_path(&coinb1, &coinb2, &full, &path).unwrap();
        assert_eq!(
            job.merkle_root.as_bytes(),
            expected.as_slice(),
            "merkle root matches"
        );

        let mut header = Vec::with_capacity(80);
        header.extend_from_slice(&job.version.to_le_bytes());
        header.extend_from_slice(prev.prev_hash.as_bytes());
        header.extend_from_slice(job.merkle_root.as_bytes());
        header.extend_from_slice(&prev.ntime_start.to_le_bytes());
        header.extend_from_slice(&prev.nbits.to_le_bytes());
        let noff = header.len();
        header.extend_from_slice(&0u32.to_le_bytes());
        let mut target = [0xffu8; 32];
        target[31] = 0x3f;
        let mut found = false;
        for nonce in 0u32..100_000 {
            header[noff..noff + 4].copy_from_slice(&nonce.to_le_bytes());
            if le_leq(&sha256d::Hash::hash(&header).to_byte_array(), &target) {
                found = true;
                break;
            }
        }
        assert!(found, "the standard-channel header must be mineable");
    }

    #[test]
    fn standard_submit_translates_to_sv1_submit() {
        let submit = SubmitSharesStandard {
            channel_id: 2,
            sequence_number: 7,
            job_id: 3,
            nonce: 0xabcd_1234,
            ntime: 0x6500_0002,
            version: 0x2000_2000,
        };
        let s = sv2_standard_submit_to_sv1(
            &submit,
            "w.rig".into(),
            "jid".into(),
            vec![9, 8, 7, 6],
            4,
            Some(VERSION_ROLLING_MASK),
        )
        .unwrap();
        assert_eq!(s.job_id, "jid");
        assert_eq!(s.nonce.0, 0xabcd_1234);
        assert_eq!(s.time.0, 0x6500_0002);
        assert_eq!(
            s.extra_nonce2.0.as_bytes(),
            &[9, 8, 7, 6],
            "extranonce2 is the proxy-chosen one"
        );
        assert_eq!(
            s.version_bits.unwrap().0,
            0x2000_2000 & VERSION_ROLLING_MASK
        );
    }
}
