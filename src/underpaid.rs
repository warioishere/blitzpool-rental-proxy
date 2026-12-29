// SPDX-License-Identifier: AGPL-3.0-or-later

//! Does a rental's pool pay for the work it gets?
//!
//! The buyer picks the pool, and may run it. It alone says which shares it
//! accepts, so counting its answers cannot show a pool that leaves most shares
//! unanswered, or sets a difficulty that hides them. The share gate can: it
//! hashes every share itself, so the work a rig delivers is proven without the
//! pool.
//!
//! What a pool owes for proven work is a matter of luck, more so the higher its
//! difficulty: `work` proven at pool difficulty `d` is worth `work / d` accepted
//! shares of `d` on average. [`Underpaid`] weighs what was paid against that,
//! for a pool that pays only half of what it owes. By bad luck such a pool gets
//! to [`PROOF`] about once in a million times its luck turns, which over weeks
//! of mining does happen. One that pays 60 % or more practically never does.
//!
//! The weight is the exponent of the Chernoff bound for the lower tail of the
//! payments, kept for a range of scales because the best one depends on the
//! difficulty. A difficulty out of the rig's reach adds nothing to any of them,
//! so a pool cannot buy time by raising it now and then. No weight falls below
//! zero: having paid well for days is no credit for paying nothing now.

/// One scale per factor of 4 in difficulty, from 1 to 4^24 (about 3e14).
const SCALES: usize = 25;
/// ln(1e6), and ln(25) for having [`SCALES`] tries.
const PROOF: f64 = 13.8 + 3.2;

#[derive(Debug, Clone, Default)]
pub struct Underpaid {
    weights: [f64; SCALES],
}

/// The scale's step per unit of paid work.
fn theta(scale: usize) -> f64 {
    0.25_f64.powi(scale as i32)
}

impl Underpaid {
    /// The rig proved `work` while the pool's shares were worth `difficulty`.
    pub fn proven(&mut self, work: f64, difficulty: f64) {
        if difficulty <= 0.0 {
            return;
        }
        let half_due = work / difficulty / 2.0;
        for (scale, weight) in self.weights.iter_mut().enumerate() {
            *weight -= half_due * (-theta(scale) * difficulty).exp_m1();
            // Above the proof more of it changes nothing, except how long a
            // pool that pays again would take to clear itself.
            *weight = weight.min(PROOF + 3.0);
        }
    }

    /// The pool accepted shares worth `work`.
    pub fn paid(&mut self, work: f64) {
        for (scale, weight) in self.weights.iter_mut().enumerate() {
            *weight = (*weight - theta(scale) * work).max(0.0);
        }
    }

    /// Whether anything at all is open.
    #[cfg(test)]
    pub fn is_owed(&self) -> bool {
        self.weights.iter().any(|weight| *weight > 0.0)
    }

    /// Whether the doubt is mostly gone.
    pub fn is_cleared(&self) -> bool {
        self.weights.iter().all(|weight| *weight < PROOF / 2.0)
    }

    /// Whether the pool pays less than half of what it owes, beyond doubt.
    pub fn is_proven(&self) -> bool {
        self.weights.iter().any(|weight| *weight >= PROOF)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{rngs::StdRng, Rng, SeedableRng};

    /// A rig proving shares of difficulty 100, `n` of them, on a pool at
    /// `difficulty(i)` that pays each share it is owed with probability `pays`.
    /// Returns after how many the pool is found out.
    fn mine(
        seed: u64,
        n: usize,
        difficulty: impl Fn(usize) -> f64,
        pays: impl Fn(usize) -> f64,
    ) -> Option<usize> {
        let mut rng = StdRng::seed_from_u64(seed);
        let mut books = Underpaid::default();
        for i in 0..n {
            let d = difficulty(i);
            books.proven(100.0, d);
            if rng.gen::<f64>() < pays(i) * 100.0 / d {
                books.paid(d);
            }
            if books.is_proven() {
                return Some(i);
            }
        }
        None
    }

    #[test]
    fn an_honest_pool_is_never_found_out() {
        for seed in 0..12 {
            // Steady, with 3 % of the shares lost, for 200 owed shares and
            // more; and vardiff wandering between easy and hard.
            for d in [100.0, 1_000.0, 10_000.0] {
                let n = 200 * (d as usize / 100).max(20);
                assert_eq!(mine(seed, n, |_| d, |_| 0.97), None, "{d}");
            }
            let wanders = |i: usize| 100.0 * 4_f64.powi(((i / 700) % 6) as i32);
            assert_eq!(mine(seed, 20_000, wanders, |_| 0.97), None);
            let settles = |i: usize| if i < 5_000 { 1_000_000.0 } else { 400.0 };
            assert_eq!(mine(seed, 20_000, settles, |_| 0.97), None);
        }
    }

    #[test]
    fn a_pool_that_pays_nothing_is_found_out_after_a_few_dozen_shares() {
        for d in [100.0, 1_000.0, 100_000.0] {
            let found = mine(1, 1_000_000, |_| d, |_| 0.0).unwrap();
            let owed = found as f64 * 100.0 / d;
            assert!((30.0..50.0).contains(&owed), "{owed} shares at {d}");
        }
    }

    #[test]
    fn a_pool_that_pays_a_little_is_found_out() {
        for seed in 0..10 {
            for (pays, within) in [(0.01, 60.0), (0.1, 120.0), (0.25, 500.0)] {
                let found = mine(seed, 1_000_000, |_| 1_000.0, |_| pays).unwrap();
                assert!(found as f64 / 10.0 < within, "{pays}: {found}");
            }
        }
    }

    #[test]
    fn having_paid_is_no_credit() {
        let found = mine(1, 200_000, |_| 1_000.0, |i| f64::from(i < 100_000)).unwrap();
        assert!((100_000..101_000).contains(&found), "{found}");
    }

    #[test]
    fn raising_the_difficulty_now_and_then_does_not_hide_it() {
        // Nothing is paid; one share in five is proven at a huge difficulty.
        let hides = |i: usize| if i.is_multiple_of(5) { 1e13 } else { 1_000.0 };
        let found = mine(1, 100_000, hides, |_| 0.0).unwrap();
        assert!(found < 600, "{found}");
    }

    #[test]
    fn shares_accepted_at_a_lowered_difficulty_do_not_hide_it() {
        // Every share is accepted, at a hundredth of what it proves.
        let mut books = Underpaid::default();
        for _ in 0..50 {
            books.proven(100.0, 1.0);
            books.paid(1.0);
        }
        assert!(books.is_proven());
    }

    #[test]
    fn a_pool_that_pays_again_clears_itself_sooner_than_it_stalled() {
        let mut books = Underpaid::default();
        for _ in 0..400 {
            books.proven(1_000.0, 1_000.0);
        }
        assert!(books.is_proven());
        let paid = (0..).find(|_| {
            books.proven(1_000.0, 1_000.0);
            books.paid(1_000.0);
            !books.is_proven()
        });
        assert!(paid.unwrap() < 100, "{paid:?}");
    }
}
