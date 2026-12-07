//! The base-fee functions: against an independent exact model, known answers (computed by
//! `docs/plans/s7_model.py`, an independent Python model, never by the code), totality, the
//! floor, the empty-slot catch-up, and the devnet's spike and decay.

mod common;

use common::*;
use proptest::prelude::*;
use selendra_fee_params::{
    FeeParams, MAX_MIN_BASE_FEE_PER_GAS, base_fee_after_empty_slots, next_base_fee,
    next_base_fee_per_dimension,
};
use selendra_modules_api::{Amount, BlockGasInfo, GasPrice, GasUnit};

fn step(limit: u64, used: u64, base: u128, d: u8, e: u8, floor: u128) -> u128 {
    next_base_fee_per_dimension(limit, used, Amount::new(base), d, e, Amount::new(floor)).get()
}

// -------------------------------------------------------------------------------------------
// The oracle: `⌊a · b / c⌋` with a 192-bit product (three `u64` limbs, schoolbook) and a
// shift-and-subtract long division. No `U256`: the code under test uses it.

/// `a · b` as three little-endian `u64` limbs.
fn wide_product(a: u128, b: u64) -> [u64; 3] {
    let a_limbs = [a as u64, (a >> 64) as u64];
    let mut out = [0u64; 3];
    let mut carry: u128 = 0;
    for (index, limb) in a_limbs.into_iter().enumerate() {
        let product = u128::from(limb) * u128::from(b) + carry;
        out[index] = product as u64;
        carry = product >> 64;
    }
    out[2] = carry as u64;
    out
}

/// `⌊n / divisor⌋` of the 192-bit `n`, bit by bit; `divisor` is at most `2^72`, so the
/// remainder (below `2 · divisor`) fits a `u128`. Saturates at `u128::MAX`.
fn wide_div_saturating(n: [u64; 3], divisor: u128) -> u128 {
    assert!(divisor > 0);
    let mut quotient = [0u64; 3];
    let mut remainder: u128 = 0;
    for bit in (0..192).rev() {
        remainder = (remainder << 1) | u128::from((n[bit / 64] >> (bit % 64)) & 1);
        if remainder >= divisor {
            remainder -= divisor;
            quotient[bit / 64] |= 1 << (bit % 64);
        }
    }
    if quotient[2] != 0 {
        u128::MAX
    } else {
        u128::from(quotient[0]) | (u128::from(quotient[1]) << 64)
    }
}

/// The brief's update with the oracle's arithmetic.
fn model(limit: u64, used: u64, base: u128, d: u8, e: u8, floor: u128) -> u128 {
    let target = limit / u64::from(e);
    if target == 0 || used == target {
        return base.max(floor);
    }
    let delta = used.abs_diff(target);
    let divisor = u128::from(target) * u128::from(d);
    let change = wide_div_saturating(wide_product(base, delta), divisor);
    let next = if used > target {
        base.saturating_add(change.max(1))
    } else {
        base - change
    };
    next.max(floor)
}

/// Upstream's `compute_delta_limbs` (`sov-chain-state/src/gas.rs`), for the case it documents:
/// `target · d ≤ u64::MAX`. Used only to show where it differs from the exact floor.
fn upstream_limb_change(delta: u64, target: u64, base: u128, d: u8) -> u128 {
    let hi = base >> 64;
    let lo = base & u128::from(u64::MAX);
    let divisor = u128::from(target) * u128::from(d);
    let hi_mul = hi * u128::from(delta);
    let hi_res = hi_mul / divisor;
    if hi_res > u128::from(u64::MAX) {
        return u128::MAX;
    }
    let hi_rem = hi_mul % divisor;
    let low_res = lo * u128::from(delta) / divisor;
    (hi_res << 64)
        .saturating_add((hi_rem << 64) / divisor)
        .saturating_add(low_res)
}

/// Values worth testing at: small, near the ends, and anything.
fn interesting_u128() -> impl Strategy<Value = u128> {
    prop_oneof![
        any::<u128>(),
        0u128..1_000,
        (u128::MAX - 1_000)..=u128::MAX,
        (u128::from(u64::MAX) - 1_000..=u128::from(u64::MAX) + 1_000),
    ]
}

fn interesting_u64() -> impl Strategy<Value = u64> {
    prop_oneof![any::<u64>(), 0u64..1_000, (u64::MAX - 1_000)..=u64::MAX]
}

proptest! {
    /// The code agrees with the oracle for every `u64` limit and gas used, `u128` fee and
    /// floor, `D` and `E` in `1..=255`.
    #[test]
    fn next_base_fee_matches_exact_model(
        limit in interesting_u64(),
        used_sel in prop_oneof![Just(None), any::<u64>().prop_map(Some)],
        base in interesting_u128(),
        d in 1u8..=255,
        e in 1u8..=255,
        floor in interesting_u128(),
        around in -3i64..=3,
    ) {
        // `used` is anything, or near the target (where the sign of the delta flips).
        let target = limit / u64::from(e);
        let used = used_sel.unwrap_or_else(|| target.saturating_add_signed(around));
        prop_assert_eq!(
            step(limit, used, base, d, e, floor),
            model(limit, used, base, d, e, floor)
        );
    }

    /// The fee is never below the floor, whatever the parent's fee (also one below the floor)
    /// and usage were.
    #[test]
    fn base_fee_never_below_floor(
        limit in 10_000_000u64..=u64::MAX,
        used in any::<u64>(),
        base in interesting_u128(),
        d in 1u8..=255,
        e in 1u8..=255,
        floor in 1u128..=MAX_MIN_BASE_FEE_PER_GAS[0].get(),
    ) {
        prop_assert!(step(limit, used, base, d, e, floor) >= floor);
        // Through the parameters: both dimensions.
        let params = FeeParams::new(
            gas(limit), gas(10_000_000), gas(100_000), price(floor), d, e, burn(10),
        ).unwrap();
        let parent = BlockGasInfo::with_usage(
            gas(limit), price(base), GasUnit::from([used, used.wrapping_add(1)]),
        );
        for fee in next_base_fee(&parent, &params).dimensions() {
            prop_assert!(fee.get() >= floor);
        }
    }

    /// `n` empty slots are `n` updates with no gas used (valid parameters: limit ≥ E).
    #[test]
    fn empty_slots_match_step_by_step(
        limit in 10_000_000u64..=u64::MAX,
        base in interesting_u128(),
        d in 1u8..=255,
        e in 1u8..=255,
        floor in 1u128..=MAX_MIN_BASE_FEE_PER_GAS[0].get(),
        n in 0u64..300,
    ) {
        let params = FeeParams::new(
            gas(limit), gas(10_000_000), gas(100_000), price(floor), d, e, burn(10),
        ).unwrap();
        let mut stepped = price(base);
        for _ in 0..n {
            let parent = BlockGasInfo::with_usage(gas(limit), stepped, gas(0));
            stepped = next_base_fee(&parent, &params);
        }
        prop_assert_eq!(base_fee_after_empty_slots(price(base), n, &params), stepped);
    }
}

// -------------------------------------------------------------------------------------------
// Known answers: `python3 docs/plans/s7_model.py` (limit, used, base, D, E, floor -> next).

#[test]
fn next_base_fee_known_answers() {
    const U64: u64 = u64::MAX;
    #[rustfmt::skip]
    let cases: [(u64, u64, u128, u8, u8, u128, u128); 17] = [
        (100, 100, 100, 8, 2, 1, 112),
        (100, 0, 10_000, 8, 2, 1, 8_750),
        (100, 51, 0, 8, 2, 1, 1),
        (100, 50, 10_000, 8, 2, 1, 10_000),
        (1_000, 700, 123_456_789, 48, 2, 1, 124_485_595),
        (1_000, 100, 123_456_789, 48, 2, 1, 121_399_176),
        // The parent's fee is below the raised floor: the floor wins.
        (1_000, 100, 123_456_789, 48, 2, 125_000_000, 125_000_000),
        (100_000_000_000, 100_000_000_000, 1_000_000_000, 48, 2, 100_000_000, 1_020_833_333),
        (100_000_000_000, 0, 1_000_000_000, 48, 2, 100_000_000, 979_166_667),
        (U64, U64, 113_427_455_640_312_821_154_458_202_477_256_070_485, 255, 1, 1,
            113_427_455_640_312_821_154_458_202_477_256_070_485),
        (U64, 0, 113_427_455_640_312_821_154_458_202_477_256_070_485, 255, 1, 1,
            112_982_642_088_782_182_640_126_993_840_090_360_405),
        (U64, U64, 1_000_000_000_000_000_000_000_000_000_000, 255, 2, 1,
            1_003_921_568_627_450_980_392_582_040_067),
        (U64, 1, 1_000_000_000_000_000_000_000_000_000_007, 255, 255, 1,
            996_078_431_372_549_019_662_053_245_887),
        (U64, U64, u128::MAX - 1, 1, 2, 1, u128::MAX),
        (U64, 9_223_372_036_854_775_812, 70_000_000_000_000_000_000_000_000_000_000_000_003, 200, 2, 1,
            70_000_000_000_000_000_000_189_735_380_184_963_278),
        (1_000_000_000, 1_000_000_000, 1_267_650_600_228_229_401_496_703_217_721, 48, 2, 1,
            1_294_059_987_732_984_180_694_551_201_423),
        (9_223_372_036_854_775_808, 9_223_372_036_854_775_808,
            170_141_183_460_469_231_750_134_047_789_593_657_345, 3, 2, 1,
            226_854_911_280_625_642_333_512_063_719_458_209_793),
    ];
    for (limit, used, base, d, e, floor, expected) in cases {
        assert_eq!(
            step(limit, used, base, d, e, floor),
            expected,
            "limit {limit} used {used} base {base} D {d} E {e} floor {floor}"
        );
    }
}

/// Upstream's limb arithmetic floors each partial quotient, so its change is sometimes one
/// below the exact floor. Here (limit 100, used 1, base `2^64 + 1`, D 8, E 2): the exact change is
/// 2259726149029420073 (Python), upstream's 2259726149029420072, so the exact fee is one *lower*
/// than upstream's (`...544` against `...545`). This is a deliberate difference.
#[test]
fn exact_change_differs_from_upstream_limb_arithmetic() {
    let base: u128 = (1 << 64) + 1;
    let (limit, used, d, e) = (100, 1, 8, 2);
    let target = limit / u64::from(e);
    assert_eq!(
        upstream_limb_change(target - used, target, base, d),
        2_259_726_149_029_420_072
    );
    assert_eq!(
        step(limit, used, base, d, e, 1),
        16_187_017_924_680_131_544,
        "exact: the base less 2259726149029420073"
    );
    assert_eq!(base - 2_259_726_149_029_420_072, 16_187_017_924_680_131_545);
    assert_eq!(
        model(limit, used, base, d, e, 1),
        16_187_017_924_680_131_544
    );
}

/// P6-01 and P6-03: no input panics, and no `target · D ≤ u64::MAX` precondition. A target times
/// `D` above `u64::MAX` gives the exact answer, a zero target (or a zero `D` or `E`) leaves
/// the fee unchanged (raised to the floor), and the fee saturates at `u128::MAX`.
#[test]
fn next_base_fee_is_total() {
    // target = (2^64 − 1) / 1, D = 255: target · D is about 2^72, above `u64::MAX` (upstream
    // asserted `target · D ≤ u64::MAX` on every block). Python: 1272621779052653830522719449136
    // for base 2^100, used = limit, and 1262679421403804972471225937904 for used = 0.
    assert_eq!(
        step(u64::MAX, u64::MAX, 1 << 100, 255, 2, 1),
        1_272_621_779_052_653_830_522_719_449_136
    );
    assert_eq!(
        step(u64::MAX, 0, 1 << 100, 255, 1, 1),
        1_262_679_421_403_804_972_471_225_937_904
    );
    // A zero target: unchanged, or the floor if that is higher (no division by zero).
    assert_eq!(step(1, 5, 77, 8, 2, 3), 77);
    assert_eq!(step(1, 5, 77, 8, 2, 100), 100);
    assert_eq!(step(0, 0, 0, 8, 2, 1), 1);
    assert_eq!(step(0, 0, 0, 8, 2, 0), 0);
    // A zero `D` or `E` cannot be in valid parameters, but the function is total.
    assert_eq!(step(100, 100, 50, 0, 2, 1), 50);
    assert_eq!(step(100, 100, 50, 8, 0, 1), 50);
    // The fee saturates.
    assert_eq!(step(u64::MAX, u64::MAX, u128::MAX, 1, 2, 1), u128::MAX);
    assert_eq!(step(u64::MAX, u64::MAX, u128::MAX - 1, 8, 2, 1), u128::MAX);
    assert_eq!(step(u64::MAX, u64::MAX, 1 << 127, 1, 2, 1), u128::MAX);
    // And never panics at the extremes.
    for limit in [0, 1, 2, u64::MAX] {
        for used in [0, 1, u64::MAX / 2, u64::MAX] {
            for base in [0, 1, u128::MAX] {
                for (d, e) in [(0, 0), (1, 1), (255, 255), (255, 1), (1, 255)] {
                    let _ = step(limit, used, base, d, e, 0);
                    let _ = step(limit, used, base, d, e, u128::MAX);
                }
            }
        }
    }
}

// -------------------------------------------------------------------------------------------
// Empty slots

/// P6-02: `n = u64::MAX` returns at once, at the floor (upstream looped once per slot). Without
/// the stop at the fixed point this test does not finish.
#[test]
fn empty_slots_stop_at_floor() {
    let params = devnet_params();
    assert_eq!(
        base_fee_after_empty_slots(price(1_000_000_000), u64::MAX, &params),
        price(100_000_000)
    );
    // The largest fee, the largest denominator: still bounded (about 89 · 255 steps).
    let big = FeeParams::new(
        gas(u64::MAX),
        gas(10_000_000),
        gas(100_000),
        price(1),
        255,
        2,
        burn(0),
    )
    .unwrap();
    assert_eq!(
        base_fee_after_empty_slots(price(u128::MAX), u64::MAX, &big),
        price(255 - 1)
    );
    // A fee below the floor goes to the floor and stays.
    assert_eq!(
        base_fee_after_empty_slots(price(5), u64::MAX, &params),
        price(100_000_000)
    );
    // No slots, no change (also below the floor).
    assert_eq!(base_fee_after_empty_slots(price(5), 0, &params), price(5));
    // One slot below the floor: the floor.
    assert_eq!(
        base_fee_after_empty_slots(price(5), 1, &params),
        price(100_000_000)
    );
}

/// The other fixed point: `fee < D`, so `⌊fee / D⌋ = 0` and the fee stops above a lower floor.
/// Python: `empty_steps(40, 10**6, 48, 1) = 40`, with floor 30: 40, and `(47, 5, 48, 1) = 47`.
#[test]
fn empty_slots_stop_below_the_denominator() {
    let params = FeeParams::new(
        gas(10_000_000),
        gas(10_000_000),
        gas(100_000),
        price(1),
        48,
        2,
        burn(10),
    )
    .unwrap();
    assert_eq!(
        base_fee_after_empty_slots(price(40), u64::MAX, &params),
        price(40)
    );
    assert_eq!(base_fee_after_empty_slots(price(47), 5, &params), price(47));
    let floored = FeeParams::new(
        gas(10_000_000),
        gas(10_000_000),
        gas(100_000),
        price(30),
        48,
        2,
        burn(10),
    )
    .unwrap();
    assert_eq!(
        base_fee_after_empty_slots(price(40), u64::MAX, &floored),
        price(40)
    );
    // Each dimension on its own.
    let mixed = GasPrice::from([Amount::new(40), Amount::new(10_u128.pow(20))]);
    let after = base_fee_after_empty_slots(mixed, u64::MAX, &params);
    assert_eq!(after.dimensions()[0], Amount::new(40));
    assert_eq!(after.dimensions()[1], Amount::new(47));
}

// -------------------------------------------------------------------------------------------
// The devnet's spike and decay

/// The devnet parameters from 1 gwei: 60 full blocks (1 s each), then 600 empty slots, against
/// `docs/plans/s7_model.py`.
#[test]
fn fee_spike_and_decay_at_1s_blocks() {
    let params = devnet_params();
    let limit = params.block_gas_limit();
    let mut fee = price(1_000_000_000);
    // The first blocks, by hand: ×(1 + 1/48), rounded down: 1_020_833_333, then the next change
    // is ⌊1_020_833_333 / 48⌋ = 21_267_361.
    let parent = BlockGasInfo::with_usage(limit, fee, limit);
    fee = next_base_fee(&parent, &params);
    assert_eq!(fee, price(1_020_833_333));
    fee = next_base_fee(&BlockGasInfo::with_usage(limit, fee, limit), &params);
    assert_eq!(fee, price(1_020_833_333 + 21_267_361));
    for _ in 2..60 {
        fee = next_base_fee(&BlockGasInfo::with_usage(limit, fee, limit), &params);
    }
    assert_eq!(fee, price(3_445_803_850), "after 60 full blocks");

    for (slots, expected) in [
        (100, 419_713_202),
        (200, 100_000_000),
        (300, 100_000_000),
        (400, 100_000_000),
        (500, 100_000_000),
        (600, 100_000_000),
    ] {
        assert_eq!(
            base_fee_after_empty_slots(fee, slots, &params),
            price(expected),
            "after {slots} empty slots"
        );
    }
    // The first empty slot at the floor is the 169th; the 168th is still above it.
    assert_eq!(
        base_fee_after_empty_slots(fee, 168, &params),
        price(100_277_366)
    );
    assert_eq!(
        base_fee_after_empty_slots(fee, 169, &params),
        price(100_000_000)
    );
    // And the same slot by slot, through the block update with no gas used.
    let mut stepped = fee;
    for slot in 1..=169 {
        stepped = next_base_fee(&BlockGasInfo::with_usage(limit, stepped, gas(0)), &params);
        if slot == 168 {
            assert_eq!(stepped, price(100_277_366));
        }
    }
    assert_eq!(stepped, price(100_000_000));
}
