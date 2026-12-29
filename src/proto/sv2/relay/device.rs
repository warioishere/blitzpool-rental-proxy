// SPDX-License-Identifier: AGPL-3.0-or-later

//! What an SV2 miner says about itself when it connects, and what that means for
//! mining on an SV1 pool.

use stratum_core::parsers_sv2::CommonMessages;

use super::Sv2Frame;
use crate::proto::sv2::wire;
use crate::proto::translate::{SV2_VERSION_ROLLING_MASK, VERSION_ROLLING_MASK};

/// `SetupConnection.flags`: the miner needs jobs it may roll the version of.
const REQUIRES_VERSION_ROLLING: u32 = 1 << 2;

/// How long a device has to get by on a job. Most pools send the next one after
/// about 30 seconds.
const JOB_SECS: f64 = 30.0;

/// The device behind an SV2 connection.
#[derive(Debug, Default)]
pub(super) struct Device {
    needs_rolling: bool,
    /// The hashes it gets out of a job with the version bits usual in SV1, when it
    /// is known to go on with SV2's other bits after that.
    usual_hashes: Option<f64>,
}

impl Device {
    /// The device that sent `setup`.
    pub(super) fn of(setup: &mut Sv2Frame) -> Self {
        let mt = wire::msg_type(setup);
        match CommonMessages::try_from((mt, setup.payload())) {
            Ok(CommonMessages::SetupConnection(s)) => {
                let text = |s: &[u8]| String::from_utf8_lossy(s).into_owned();
                let vendor = text(s.vendor.as_bytes());
                let hardware = text(s.hardware_version.as_bytes());
                Self::new(&vendor, &hardware, s.flags)
            }
            _ => Self::default(),
        }
    }

    fn new(vendor: &str, hardware: &str, flags: u32) -> Self {
        let needs_rolling = flags & REQUIRES_VERSION_ROLLING != 0;
        // Bitaxe firmware sets the flag since it rolls all of SV2's bits. The usual
        // ones are rolled by the chips, and make 2^48 headers of a job. A chip
        // whose cores are not a power of two leaves some of them out.
        let covered = match hardware {
            // It has the firmware roll them, starting with the other bits.
            "BM1397" => 0.0,
            "BM1366" => 0.83,
            "BM1368" => 0.59,
            "BM1372/BM1373" => 0.2,
            _ => 0.94,
        };
        let is_wide = needs_rolling && vendor == "bitaxe";
        Self {
            needs_rolling,
            usual_hashes: is_wide.then_some(covered * 2f64.powi(48)),
        }
    }

    /// The version bits a pool has to let the device roll when it mines at
    /// `hash_rate`.
    pub(super) fn version_bits(&self, hash_rate: f32) -> u32 {
        let lasts = |hashes: f64| hashes >= f64::from(hash_rate) * JOB_SECS;
        if self.usual_hashes.is_some_and(|hashes| !lasts(hashes)) {
            SV2_VERSION_ROLLING_MASK
        } else if self.needs_rolling {
            VERSION_ROLLING_MASK
        } else {
            0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_device_needs_the_bits_it_uses_up_within_a_job() {
        const WIDE: u32 = SV2_VERSION_ROLLING_MASK;
        const USUAL: u32 = VERSION_ROLLING_MASK;
        let bitaxe = |chip, terahash: f32| {
            let device = Device::new("bitaxe", chip, REQUIRES_VERSION_ROLLING);
            device.version_bits(terahash * 1e12)
        };
        for (board, chip, terahash, needs) in [
            ("Max", "BM1397", 0.28, WIDE),
            ("Ultra", "BM1366", 0.43, USUAL),
            ("Hex", "BM1366", 2.6, USUAL),
            ("Supra", "BM1368", 0.62, USUAL),
            ("SupraHex", "BM1368", 3.75, USUAL),
            ("Gamma", "BM1370", 1.07, USUAL),
            ("GammaTurbo", "BM1370", 2.14, USUAL),
            ("GammaHex", "BM1370", 8.4, USUAL),
            ("GammaHex, overclocked", "BM1370", 9.5, WIDE),
            ("NajaDuo", "BM1372/BM1373", 4.5, WIDE),
        ] {
            assert_eq!(bitaxe(chip, terahash), needs, "{board}");
        }
        // Firmware that sticks to the usual bits does not set the flag, and of
        // others nothing is known.
        assert_eq!(Device::new("bitaxe", "BM1397", 0).version_bits(1e12), 0);
        let other = Device::new("other", "x", REQUIRES_VERSION_ROLLING);
        assert_eq!(other.version_bits(1e14), USUAL);
    }
}
