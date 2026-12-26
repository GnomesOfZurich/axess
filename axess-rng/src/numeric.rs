//! Seeded numeric generator for sampling and simulation (`numeric`
//! feature).
//!
//! [`NumericRng`] draws `u64` and uniform `f64` values and is
//! reproducible from a seed. It is not cryptographic: keys and tokens
//! come from [`crate::SecureRng`].

/// Reproducible generator of `u64` and uniform `f64` draws; each draw
/// takes `&mut self` and advances the state.
///
/// Implemented by [`Xoshiro256pp`], and for tests by `MockNumericRng` in
#[cfg_attr(feature = "testing", doc = " [`crate::testing`].")]
#[cfg_attr(not(feature = "testing"), doc = " `crate::testing`.")]
pub trait NumericRng {
    /// Generate the next `u64` sample.
    fn next_u64(&mut self) -> u64;

    /// Generate a uniform `f64` in `[0, 1)`.
    ///
    /// Uses the upper 53 bits of `next_u64` for full f64 mantissa precision.
    #[inline]
    fn next_uniform(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 * (1.0 / (1u64 << 53) as f64)
    }
}

// ── xoshiro256++ PRNG ────────────────────────────────────────────────────
//
// High-quality, fast, small-state (256-bit) PRNG by Blackman & Vigna (2019).
// Period: 2^256 - 1. Passes all BigCrush tests. Chosen over LCG for its
// statistical properties in Monte Carlo simulation.

/// xoshiro256++ 256-bit PRNG.
///
/// Two generators built from the same seed yield the same sequence.
#[derive(Debug, Clone)]
pub struct Xoshiro256pp {
    s: [u64; 4],
}

impl Xoshiro256pp {
    /// Seed from a single `u64` using SplitMix64 expansion.
    pub fn new(seed: u64) -> Self {
        let mut sm = seed;
        let mut s = [0u64; 4];
        for slot in &mut s {
            *slot = splitmix64(&mut sm);
        }
        Self { s }
    }
}

impl NumericRng for Xoshiro256pp {
    #[inline]
    fn next_u64(&mut self) -> u64 {
        let result = (self.s[0].wrapping_add(self.s[3]))
            .rotate_left(23)
            .wrapping_add(self.s[0]);

        let t = self.s[1] << 17;
        self.s[2] ^= self.s[0];
        self.s[3] ^= self.s[1];
        self.s[1] ^= self.s[2];
        self.s[0] ^= self.s[3];
        self.s[2] ^= t;
        self.s[3] = self.s[3].rotate_left(45);

        result
    }
}

/// SplitMix64: used only for seeding xoshiro256++ from a single `u64`.
fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E3779B97F4A7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB);
    z ^ (z >> 31)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The first outputs of the reference `splitmix64.c`
    /// (<https://prng.di.unimi.it/splitmix64.c>) from one state, as the
    /// `rand_xoshiro` crate records them too.
    #[test]
    fn splitmix64_gives_the_outputs_of_its_reference() {
        let mut state = 1_477_776_061_723_855_037;
        let expected: [u64; 10] = [
            1_985_237_415_132_408_290,
            2_979_275_885_539_914_483,
            13_511_426_838_097_143_398,
            8_488_337_342_461_049_707,
            15_141_737_807_933_549_159,
            17_093_170_987_380_407_015,
            16_389_528_042_912_955_399,
            13_177_319_091_862_933_652,
            10_841_969_400_225_389_492,
            17_094_824_097_954_834_098,
        ];
        for (i, want) in expected.into_iter().enumerate() {
            assert_eq!(splitmix64(&mut state), want, "output {i}");
        }
    }

    /// The first outputs of the reference `xoshiro256plusplus.c`
    /// (<https://prng.di.unimi.it/xoshiro256plusplus.c>) from the state
    /// 1, 2, 3, 4, as the `rand_xoshiro` crate records them too.
    #[test]
    fn xoshiro256pp_gives_the_outputs_of_its_reference() {
        let mut rng = Xoshiro256pp { s: [1, 2, 3, 4] };
        let expected: [u64; 10] = [
            41_943_041,
            58_720_359,
            3_588_806_011_781_223,
            3_591_011_842_654_386,
            9_228_616_714_210_784_205,
            9_973_669_472_204_895_162,
            14_011_001_112_246_962_877,
            12_406_186_145_184_390_807,
            15_849_039_046_786_891_736,
            10_450_023_813_501_588_000,
        ];
        for (i, want) in expected.into_iter().enumerate() {
            assert_eq!(rng.next_u64(), want, "output {i}");
        }
    }

    /// The state is the first four words SplitMix64 gives from the seed, in
    /// their order, as the authors of xoshiro advise.
    #[test]
    fn the_seed_expands_to_four_splitmix64_words_in_order() {
        let rng = Xoshiro256pp::new(1_477_776_061_723_855_037);
        assert_eq!(
            rng.s,
            [
                1_985_237_415_132_408_290,
                2_979_275_885_539_914_483,
                13_511_426_838_097_143_398,
                8_488_337_342_461_049_707,
            ]
        );
    }

    /// A uniform draw is the upper 53 bits of the word over 2^53: the top
    /// word stays below one and the lowest 11 bits do not count.
    #[test]
    fn a_uniform_draw_is_the_upper_53_bits() {
        struct Fixed(u64);
        impl NumericRng for Fixed {
            fn next_u64(&mut self) -> u64 {
                self.0
            }
        }
        assert_eq!(Fixed(0).next_uniform(), 0.0);
        assert_eq!(Fixed((1 << 11) - 1).next_uniform(), 0.0);
        assert_eq!(Fixed(1 << 11).next_uniform(), f64::EPSILON / 2.0);
        assert_eq!(Fixed(1 << 63).next_uniform(), 0.5);
        assert_eq!(Fixed(u64::MAX).next_uniform(), 1.0 - f64::EPSILON / 2.0);
    }

    #[test]
    fn deterministic_seeding() {
        let mut a = Xoshiro256pp::new(42);
        let mut b = Xoshiro256pp::new(42);
        for _ in 0..100 {
            assert_eq!(a.next_u64(), b.next_u64());
        }
    }

    #[test]
    fn different_seeds_differ() {
        let mut a = Xoshiro256pp::new(1);
        let mut b = Xoshiro256pp::new(2);
        let va: Vec<u64> = (0..10).map(|_| a.next_u64()).collect();
        let vb: Vec<u64> = (0..10).map(|_| b.next_u64()).collect();
        assert_ne!(va, vb);
    }

    #[test]
    fn uniform_in_range() {
        let mut rng = Xoshiro256pp::new(42);
        for _ in 0..10_000 {
            let u = rng.next_uniform();
            assert!((0.0..1.0).contains(&u), "uniform out of range: {u}");
        }
    }

    #[test]
    fn uniform_default_impl_matches_manual_shift() {
        // The default `next_uniform` impl derives from `next_u64`; verify
        // that a wrapper type that implements only `next_u64` sees the
        // same uniform stream as the concrete `Xoshiro256pp`.
        struct Wrap(Xoshiro256pp);
        impl NumericRng for Wrap {
            fn next_u64(&mut self) -> u64 {
                self.0.next_u64()
            }
        }
        let mut direct = Xoshiro256pp::new(7);
        let mut wrapped = Wrap(Xoshiro256pp::new(7));
        for _ in 0..1_000 {
            assert_eq!(direct.next_uniform(), wrapped.next_uniform());
        }
    }
}
