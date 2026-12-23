//! `affordable_evm_gas` and `evm_gas_charge` (P5-46, U1, U2): known answers, and the proof
//! obligation that the gas it returns can be charged to a meter.

use proptest::prelude::*;
use selendra_evm::{
    CHUNK_BYTES, EVM_GAS_RATIO, RECEIPT_BASE_BYTES, RlpLimit, affordable_evm_gas, evm_gas_charge,
    executed_event_reserve, largest_fitting, log_storage_gas, max_leaves_len, pending_cost,
    rlp_effective_gas_limit, rlp_target_total,
};
use selendra_modules_api::test_utils::{DistinctCostSpec, TestSpec};
use selendra_modules_api::{Amount, BasicGasMeter, GasArray, GasPrice, GasUnit, Spec};

fn amounts(a: u128, b: u128) -> [Amount; 2] {
    [Amount::new(a), Amount::new(b)]
}

#[test]
fn affordable_evm_gas_known_answers() {
    let funds = |n: u128| Some(Amount::new(n));
    // Gas bound: the smaller of 1,000 / 1 and 500 / 1.
    assert_eq!(
        affordable_evm_gas([1_000, 500], None, amounts(0, 0), [1, 1]),
        500
    );
    // A ratio of 2 in one dimension: 1,000 / 2.
    assert_eq!(
        affordable_evm_gas([1_000, 5_000], None, amounts(0, 0), [2, 1]),
        500
    );
    // A dimension with ratio 0 imposes no bound; no ratio at all affords nothing.
    assert_eq!(
        affordable_evm_gas([1, 800], None, amounts(0, 0), [0, 2]),
        400
    );
    assert_eq!(affordable_evm_gas([9, 9], None, amounts(0, 0), [0, 0]), 0);
    // Funds bound: 3 + 5 = 8 a gas; 8,000 / 8 = 1,000.
    assert_eq!(
        affordable_evm_gas([u64::MAX; 2], funds(8_000), amounts(3, 5), [1, 1]),
        1_000
    );
    assert_eq!(
        affordable_evm_gas([u64::MAX; 2], funds(7), amounts(3, 5), [1, 1]),
        0
    );
    // The smaller of the two bounds.
    assert_eq!(
        affordable_evm_gas([100, 100], funds(8_000), amounts(3, 5), [1, 1]),
        100
    );
    // Free gas: only the gas bounds.
    assert_eq!(
        affordable_evm_gas([700, 900], funds(0), amounts(0, 0), [1, 1]),
        700
    );
    // P5-46: no gas left, some funds: nothing (upstream returned `u64::MAX`).
    assert_eq!(
        affordable_evm_gas([0, 0], funds(1_000_000), amounts(3, 5), [1, 1]),
        0
    );
    // A price that overflows the per-gas value affords nothing.
    assert_eq!(
        affordable_evm_gas([9, 9], funds(1), amounts(u128::MAX, 1), [1, 1]),
        0
    );
    // A meter without a budget is bounded by what a `u128` value holds.
    assert_eq!(
        affordable_evm_gas([u64::MAX; 2], None, amounts(u128::MAX, 0), [1, 1]),
        1
    );
}

#[test]
fn evm_gas_charge_is_checked() {
    assert_eq!(evm_gas_charge(21_000, [1, 2]), Some([21_000, 42_000]));
    assert_eq!(evm_gas_charge(0, [u64::MAX, 7]), Some([0, 0]));
    // U1: no truncation to `u32`; an overflow is `None`.
    assert_eq!(evm_gas_charge(1 << 33, [1, 1]), Some([1 << 33; 2]));
    assert_eq!(evm_gas_charge(u64::MAX, [1, 2]), None);
}

/// The meter a call with this gas, funds and price runs on.
fn meter(remaining: [u64; 2], funds: Option<u128>, price: [u128; 2]) -> BasicGasMeter<TestSpec> {
    let gas_price = GasPrice::from(price.map(Amount::new));
    let gas = GasUnit::from(remaining);
    match funds {
        Some(funds) => BasicGasMeter::new_with_funds_and_gas(Amount::new(funds), gas, gas_price),
        None => BasicGasMeter::new_with_gas(gas, gas_price),
    }
}

proptest! {
    /// With small prices (up to 999 per dimension) and ratios (up to 4), and remaining gas and
    /// funds anywhere up to `u64::MAX` (so that the gas bound and the funds bound each bind
    /// often, and the answer is often large):
    /// - `g = affordable_evm_gas(..)` charged as `g × ratio` per dimension succeeds on a
    ///   [`BasicGasMeter`] with that gas, funds and price;
    /// - one more EVM gas, `g + 1`, is refused (or overflows the charge) whenever some ratio is
    ///   non-zero (with none, nothing is charged for any gas) and `g < u64::MAX`: then the gas
    ///   or the funds are the binding bound, there is no other cap here.
    #[test]
    fn what_is_affordable_can_be_charged_and_one_more_cannot(
        remaining in prop::array::uniform2(any::<u64>()),
        funds in prop::option::of(any::<u64>().prop_map(u128::from)),
        price in prop::array::uniform2(0u128..1000),
        ratio in prop::array::uniform2(0u64..=4),
    ) {
        let g = affordable_evm_gas(remaining, funds.map(Amount::new), price.map(Amount::new), ratio);
        let charge = evm_gas_charge(g, ratio).expect("the affordable gas does not overflow");
        let mut ok = meter(remaining, funds, price);
        prop_assert!(ok.charge_gas(GasUnit::from(charge)).is_ok(), "g = {g}");
        let more = g.checked_add(1).and_then(|more| evm_gas_charge(more, ratio));
        if let (Some(more), true) = (more, ratio != [0, 0]) {
            let mut refused = meter(remaining, funds, price);
            prop_assert!(refused.charge_gas(GasUnit::from(more)).is_err(), "g + 1 = {}", g + 1);
        }
    }

    /// With huge prices (up to `u128::MAX / 4`) what is affordable can still be charged.
    #[test]
    fn what_is_affordable_can_be_charged_at_huge_prices(
        remaining in prop::array::uniform2(any::<u64>()),
        funds in prop::option::of(any::<u128>()),
        price in prop::array::uniform2(0u128..=u128::MAX / 4),
        ratio in prop::array::uniform2(0u64..=4),
    ) {
        let g = affordable_evm_gas(remaining, funds.map(Amount::new), price.map(Amount::new), ratio);
        let charge = evm_gas_charge(g, ratio).expect("the affordable gas does not overflow");
        let mut meter = meter(remaining, funds, price);
        prop_assert!(meter.charge_gas(GasUnit::from(charge)).is_ok(), "g = {g}");
    }

    /// A price per gas that overflows `u128` affords nothing, whatever the funds and the gas.
    #[test]
    fn a_price_per_gas_that_overflows_affords_nothing(
        remaining in prop::array::uniform2(any::<u64>()),
        funds in any::<u128>(),
        price in prop::array::uniform2((u128::MAX / 2 + 1)..=u128::MAX),
    ) {
        let g = affordable_evm_gas(remaining, Some(Amount::new(funds)), price.map(Amount::new), [1, 1]);
        prop_assert_eq!(g, 0);
    }
}

// -------------------------------------------------------------------------------------------
// The pending entries' charge and the bound on the leaves (Phase 7 S4b)

/// The schedule of the test spec: the cache's put costs one gas unit in each dimension, and so
/// does each byte, so the answers can be written out. `put(k, s) = 1 + (k + s)`.
#[test]
fn pending_cost_known_answers() {
    let costs = &<TestSpec as Spec>::GAS_SCHEDULE.state;
    assert_eq!(costs.cache_put, GasUnit::from([1, 1]));
    assert_eq!(costs.cache_put_per_byte, GasUnit::from([1, 1]));
    let cost = |len| pending_cost::<TestSpec>(len);
    // The block entry (3-byte key, 288): 292. The transaction entry (11, 16): 28. Then one chunk
    // (15 + 8 + len) per `CHUNK_BYTES`: 1 + 23 + len.
    assert_eq!(cost(1_000), GasUnit::from([292 + 28 + 24 + 1_000; 2]));
    assert_eq!(
        cost(CHUNK_BYTES),
        GasUnit::from([292 + 28 + 24 + CHUNK_BYTES; 2])
    );
    // One byte more is a second chunk.
    assert_eq!(
        cost(CHUNK_BYTES + 1),
        GasUnit::from([292 + 28 + 2 * 24 + CHUNK_BYTES + 1; 2])
    );
    assert_eq!(
        cost(3 * CHUNK_BYTES),
        GasUnit::from([292 + 28 + 3 * 24 + 3 * CHUNK_BYTES; 2])
    );
    // No leaves: the two fixed entries.
    assert_eq!(cost(0), GasUnit::from([320; 2]));
    // An overflow is the most gas.
    assert_eq!(cost(u64::MAX), GasUnit::from([u64::MAX; 2]));
}

proptest! {
    /// The closed form is the sum of the puts it stands for: `put(3, 288) + put(11, 16)` and
    /// `put(15, 8 + len)` for each chunk (the last one shorter).
    #[test]
    fn pending_cost_is_the_sum_of_its_puts(len in 1u64..(10 * CHUNK_BYTES)) {
        let put = |key: u64, size: u64| 1 + key + size;
        let mut total = put(3, 288) + put(11, 16);
        let mut left = len;
        while left > 0 {
            let chunk = left.min(CHUNK_BYTES);
            total += put(15, 8 + chunk);
            left -= chunk;
        }
        prop_assert_eq!(pending_cost::<TestSpec>(len), GasUnit::from([total; 2]));
    }
}

#[test]
fn max_leaves_len_known_answers() {
    assert_eq!(RECEIPT_BASE_BYTES, 280);
    assert_eq!(max_leaves_len(100, 80), 100 + 280 + 10);
    assert_eq!(max_leaves_len(100, 7), 100 + 280);
    assert_eq!(max_leaves_len(0, 1 << 24), 280 + (1 << 21));
    // Saturating.
    assert_eq!(max_leaves_len(u64::MAX, u64::MAX), u64::MAX);
}

/// The lemma behind the bound: a log's RLP is at most `41 + 33·topics + data` bytes, `LOG` costs
/// `375 + 375·topics + 8·data` gas, and the RLP is at most the gas over 8.
#[test]
fn a_log_rlp_is_at_most_its_gas_over_eight() {
    use alloy_primitives::{Address, B256, Bytes, Log, LogData};
    for topics in 0..=4usize {
        for data in [0usize, 1, 55, 56, 1 << 16, 1 << 24] {
            let log = Log {
                address: Address::from([7; 20]),
                data: LogData::new(
                    vec![B256::from([9; 32]); topics],
                    Bytes::from(vec![5u8; data]),
                )
                .unwrap(),
            };
            let rlp = alloy_rlp::encode(&log).len();
            let gas = 375 + 375 * topics + 8 * data;
            assert!(
                rlp <= 41 + 33 * topics + data,
                "{topics} topics, {data} bytes: {rlp}"
            );
            assert!(
                rlp <= gas / 8,
                "{topics} topics, {data} bytes: {rlp} > {}",
                gas / 8
            );
        }
    }
}

/// P7-36: `largest_fitting` finds the largest `g` in `[0, upper]` that fits: the edges.
#[test]
fn largest_fitting_known_answers() {
    // An upper bound of 0 is 0, and the predicate is not needed.
    assert_eq!(largest_fitting(0, |_| false), 0);
    assert_eq!(largest_fitting(0, |_| true), 0);
    // Everything fits: the upper bound, `u64::MAX` included (no overflow).
    assert_eq!(largest_fitting(1, |_| true), 1);
    assert_eq!(largest_fitting(1_000, |_| true), 1_000);
    assert_eq!(largest_fitting(u64::MAX, |_| true), u64::MAX);
    // Nothing above 0 fits.
    assert_eq!(largest_fitting(1, |g| g == 0), 0);
    assert_eq!(largest_fitting(1_000, |g| g == 0), 0);
    assert_eq!(largest_fitting(u64::MAX, |g| g == 0), 0);
    // A threshold.
    assert_eq!(largest_fitting(100, |g| g <= 37), 37);
    assert_eq!(largest_fitting(100, |g| g <= 99), 99);
    assert_eq!(largest_fitting(u64::MAX, |g| g < u64::MAX), u64::MAX - 1);
}

/// P7-36: at most 64 evaluations of the predicate, and the result is the threshold.
#[test]
fn largest_fitting_is_logarithmic() {
    use std::cell::Cell;
    let calls = Cell::new(0u32);
    let result = largest_fitting(u64::MAX, |g| {
        calls.set(calls.get() + 1);
        g <= 123_456_789
    });
    assert_eq!(result, 123_456_789);
    assert!(calls.get() <= 64, "{} calls", calls.get());
}

proptest! {
    /// P7-36: for a monotone predicate (a threshold), the result is `min(threshold, upper)`.
    #[test]
    fn largest_fitting_finds_the_threshold(upper in any::<u64>(), threshold in any::<u64>()) {
        prop_assert_eq!(largest_fitting(upper, |g| g <= threshold), upper.min(threshold));
    }
}

// -------------------------------------------------------------------------------------------
// P7-51: an `Rlp` call's overhead is absorbed only into the intrinsic gas and the logs' storage

/// `rlp_target_total(g, used, I, L) = g × ratio + (used − (I × ratio + L))⁺`, by hand (the ratio
/// is `[1, 1]`):
/// - 41,000 EVM gas, 69,811 used, `I` 29,000, no logs: `41,000 + (69,811 − 29,000) = 81,811`;
/// - the same with 250 of log storage: `41,000 + (69,811 − 29,250) = 81,561`;
/// - an overhead below the intrinsic gas is absorbed whole: used 10,000, `I` 21,000, 21,000 gas:
///   `21,000 + 0`;
/// - the dimensions are independent: used `[100, 50]`, `I` 10, logs `[5, 100]` and 7 EVM gas give
///   `[7 + (100 − 15), 7 + 0] = [92, 7]`;
/// - an overflow is `None`.
#[test]
fn rlp_target_total_known_answers() {
    assert_eq!(EVM_GAS_RATIO, [1, 1]);
    assert_eq!(
        rlp_target_total(41_000, [69_811; 2], 29_000, [0; 2]),
        Some([81_811; 2])
    );
    assert_eq!(
        rlp_target_total(41_000, [69_811; 2], 29_000, [250; 2]),
        Some([81_561; 2])
    );
    assert_eq!(
        rlp_target_total(21_000, [10_000; 2], 21_000, [0; 2]),
        Some([21_000; 2])
    );
    assert_eq!(rlp_target_total(7, [100, 50], 10, [5, 100]), Some([92, 7]));
    assert_eq!(rlp_target_total(u64::MAX, [u64::MAX; 2], 0, [0; 2]), None);
    assert_eq!(rlp_target_total(1, [0; 2], u64::MAX, [0; 2]), Some([1; 2]));
    assert_eq!(rlp_target_total(0, [0; 2], 0, [u64::MAX; 2]), Some([0; 2]));
}

/// `log_storage_gas` is `min(cache_put_per_byte, 8 × ratio) × (receipt_len − 280)⁺`: nothing up
/// to the base length, then per byte; a schedule's dearer byte (`DistinctCostSpec`: 197 and 199)
/// is capped at 8 (P7-98).
#[test]
fn log_storage_gas_known_answers() {
    assert_eq!(RECEIPT_BASE_BYTES, 280);
    for (len, bytes) in [(0u64, 0u64), (279, 0), (280, 0), (281, 1), (1_280, 1_000)] {
        assert_eq!(
            log_storage_gas::<TestSpec>(len),
            GasUnit::from([bytes, bytes])
        );
        assert_eq!(
            log_storage_gas::<DistinctCostSpec>(len),
            GasUnit::from([8 * bytes, 8 * bytes])
        );
    }
}

/// **The Phase 12 calibration constraint**: the `LOG` gas pays for storing all the logs' bytes
/// only if `cache_put_per_byte[d] ≤ 8 × EVM_GAS_RATIO[d]` (a log's RLP is at most its `LOG` gas
/// over 8); above it the sender pays the rest as overhead (`log_storage_gas` caps what is
/// absorbed). It holds for the spec's schedule (1 against 8); a recalibration that breaks it must
/// be refused here.
#[test]
fn cache_put_per_byte_is_at_most_eight_times_the_ratio() {
    let per_byte: [u64; 2] = TestSpec::GAS_SCHEDULE.state.cache_put_per_byte.into();
    for (cost, ratio) in per_byte.into_iter().zip(EVM_GAS_RATIO) {
        assert!(cost <= 8 * ratio, "cache_put_per_byte {cost} > 8 × {ratio}");
    }
    // The first line of the lemma, with the real numbers: a log's RLP (at most `41 + 33·topics +
    // data`) is at most its gas (`375 + 375·topics + 8·data`) over 8.
    for topics in 0..=4u64 {
        let (rlp, gas) = (41 + 33 * topics, 375 + 375 * topics);
        assert!(8 * rlp <= gas);
    }
}

/// The reserve `R(g)` of a call with the gas limit `g`: the event's and the pending entries'.
fn reserve<S: Spec<Gas = GasUnit<2>>>(leaf_bound: u64, g: u64) -> [u64; 2] {
    executed_event_reserve::<S>()
        .checked_combine(pending_cost::<S>(max_leaves_len(leaf_bound, g)))
        .unwrap()
        .into()
}

proptest! {
    /// The meter's total after an `Rlp` call's charge, `max(target, used)` (the charge is the
    /// target less `used`, saturating at 0), is at least `used` (nothing is ever refunded), at
    /// least `g × ratio`, and, for `g ≥ I` (the EVM always spends its intrinsic gas), at most
    /// `g × ratio + (used − I × ratio)⁺`: the overhead above the intrinsic gas is all that is paid
    /// on top (the logs' storage only lowers it).
    #[test]
    fn the_rlp_total_is_bounded_by_the_overhead_above_the_intrinsic_gas(
        intrinsic in 21_000u64..1_000_000,
        extra in 0u64..2_000_000,
        used in proptest::array::uniform2(0u64..4_000_000),
        logs in proptest::array::uniform2(0u64..500_000),
    ) {
        let gas_used = intrinsic + extra;
        let target = rlp_target_total(gas_used, used, intrinsic, logs).unwrap();
        let charge: [u64; 2] = std::array::from_fn(|d| target[d].saturating_sub(used[d]));
        let total: [u64; 2] = std::array::from_fn(|d| used[d] + charge[d]);
        let [evm, initial] = [gas_used, intrinsic].map(|gas| evm_gas_charge(gas, EVM_GAS_RATIO).unwrap());
        for d in 0..2 {
            prop_assert!(total[d] >= used[d]);
            prop_assert!(total[d] >= evm[d]);
            let above = i128::from(used[d]) - i128::from(initial[d]);
            prop_assert!(i128::from(total[d]) - i128::from(evm[d]) <= above.max(0));
            // The logs only ever lower the total.
            let without = rlp_target_total(gas_used, used, intrinsic, [0; 2]).unwrap();
            prop_assert!(target[d] <= without[d]);
        }
    }

    /// If `u0 + R(gl) − m × ⌊gl / 8⌋ ≤ I × ratio` (`m = min(cache_put_per_byte, 8 × ratio)`) in
    /// every dimension, the effective gas limit is the signed one: the worst case is `gl × ratio`,
    /// and the meter built on the signed gas limit has exactly `gl × ratio − u0` left. Otherwise
    /// it is at most the signed one.
    #[test]
    fn the_effective_limit_is_the_signed_one_when_the_overhead_fits_the_intrinsic_gas(
        gl in 21_000u64..=(1 << 24),
        intrinsic in 21_000u64..120_000,
        u0 in 0u64..200_000,
        leaf_bound in 100u64..4_000,
    ) {
        prop_assume!(intrinsic <= gl && u0 <= gl);
        let ratio = EVM_GAS_RATIO;
        let reserve = reserve::<TestSpec>(leaf_bound, gl);
        let per_byte: [u64; 2] = TestSpec::GAS_SCHEDULE.state.cache_put_per_byte.into();
        let premise = (0..2).all(|d| u0 + reserve[d] - per_byte[d] * (gl / 8) <= intrinsic * ratio[d]);
        let limit = RlpLimit::<TestSpec> {
            upper: gl,
            intrinsic,
            leaf_bound,
            entry: GasUnit::from([u0; 2]),
            remaining_gas: GasUnit::from([gl - u0; 2]),
            remaining_funds: None,
            gas_price: GasPrice::ZEROED,
        };
        let effective = rlp_effective_gas_limit::<TestSpec>(&limit);
        prop_assert!(effective <= gl);
        if premise {
            prop_assert_eq!(effective, gl);
        }
    }
}

proptest! {
    /// P7-100: on [`DistinctCostSpec`], where a log byte's storage costs more than the 8 a byte
    /// the effective limit leaves to the `LOG` gas, with `W(g) = g × ratio + (u0 + R(g) −
    /// I × ratio − 8 × ⌊g / 8⌋)⁺` and `fits(g)` iff `(W(g) − u0)⁺` is within the meter:
    /// - `fits` is monotone downward in `g`;
    /// - the effective limit fits (if not 0) and one more does not (unless the signed limit
    ///   binds);
    /// - on the success path both totals, `g_used × ratio + (used_end − I × ratio − L)⁺` and
    ///   `used_end`, are at most `W(effective)`, for any logs the `LOG` gas pays for.
    #[test]
    fn the_effective_limit_bounds_the_success_totals_when_log_storage_is_dear(
        gl in 21_000u64..=(1 << 24),
        intrinsic in 21_000u64..120_000,
        u0 in 0u64..200_000,
        leaf_bound in 100u64..4_000,
        (below, above) in (0u64..=(1 << 24), 0u64..=(1 << 24)),
        (log_share, used_share, byte_share) in (0u64..=4, 0u64..=4, 0u64..=4),
    ) {
        prop_assume!(intrinsic <= gl && u0 <= gl);
        let ratio = EVM_GAS_RATIO;
        let worst = |g: u64| -> [u64; 2] {
            let reserve = reserve::<DistinctCostSpec>(leaf_bound, g);
            std::array::from_fn(|d| {
                let absorbed = intrinsic * ratio[d] + 8 * ratio[d] * (g / 8);
                g * ratio[d] + (u0 + reserve[d]).saturating_sub(absorbed)
            })
        };
        let fits = |g: u64| (0..2).all(|d| worst(g)[d].saturating_sub(u0) <= gl - u0);
        let (low, high) = (below.min(above), below.max(above));
        prop_assert!(!fits(high) || fits(low), "fits({high}) but not fits({low})");

        let effective = rlp_effective_gas_limit::<DistinctCostSpec>(&RlpLimit {
            upper: gl,
            intrinsic,
            leaf_bound,
            entry: GasUnit::from([u0; 2]),
            remaining_gas: GasUnit::from([gl - u0; 2]),
            remaining_funds: None,
            gas_price: GasPrice::ZEROED,
        });
        prop_assert!(effective <= gl);
        prop_assert!(effective == 0 || fits(effective));
        prop_assert!(effective == gl || !fits(effective + 1));
        // Monotone at the boundary too.
        prop_assert!(low > effective || effective == 0 || fits(low));
        prop_assert!(high <= effective || high > gl || !fits(high));

        if effective >= intrinsic {
            // Shares in quarters, so the extremes come up often.
            let log_gas = (effective - intrinsic) * log_share / 4;
            let gas_used = intrinsic + (effective - intrinsic) * used_share / 4;
            let receipt_len = (RECEIPT_BASE_BYTES + log_gas / 8) * byte_share / 4;
            let event: [u64; 2] = executed_event_reserve::<DistinctCostSpec>().into();
            let pending: [u64; 2] =
                pending_cost::<DistinctCostSpec>(leaf_bound + receipt_len).into();
            let used_end = std::array::from_fn(|d| u0 + event[d] + pending[d]);
            let logs = log_storage_gas::<DistinctCostSpec>(receipt_len).into();
            let target = rlp_target_total(gas_used, used_end, intrinsic, logs).unwrap();
            let bound = worst(effective);
            for d in 0..2 {
                prop_assert!(target[d] <= bound[d], "{target:?} above {bound:?}");
                prop_assert!(used_end[d] <= bound[d], "{used_end:?} above {bound:?}");
            }
        }
    }
}

/// The effective limit, by hand. The schedule is the real one (`cache_put` 1, `cache_put_per_byte`
/// 1, `event_base` 1, `event_per_byte` 1, ratio `[1, 1]`), the transaction leaf bound 500, the
/// signed limit 60,000, `I` 27,000 and the gas used at entry `u0` 30,000:
///
/// ```text
/// R(g) = event 1 + 1·128 = 129, plus pending_cost(500 + 280 + ⌊g/8⌋) = 344 + 780 + ⌊g/8⌋
///      = 1,253 + ⌊g/8⌋
/// Y(g) = u0 + R(g) − ⌊g/8⌋ = 30,000 + 1,253 = 31,253 (constant: one chunk)
/// W(g) = g + (31,253 − 27,000) = g + 4,253
/// fits(g) iff W(g) − u0 ≤ 60,000 − u0, i.e. g ≤ 55,747
/// ```
///
/// With funds that pay for at most 50,000 gas at the price 1 + 1 (`[1, 1]`): `(W − u0) × 2 ≤
/// funds` bounds `g` by `(funds / 2 + u0) − 4,253`; funds 50,000 give `25,000 + 30,000 − 4,253 =
/// 50,747`.
#[test]
fn the_effective_limit_known_answers() {
    let limit = |funds: Option<u128>| RlpLimit::<TestSpec> {
        upper: 60_000,
        intrinsic: 27_000,
        leaf_bound: 500,
        entry: GasUnit::from([30_000; 2]),
        remaining_gas: GasUnit::from([30_000; 2]),
        remaining_funds: funds.map(Amount::new),
        gas_price: GasPrice::from([Amount::new(1), Amount::new(1)]),
    };
    assert_eq!(rlp_effective_gas_limit::<TestSpec>(&limit(None)), 55_747);
    assert_eq!(
        rlp_effective_gas_limit::<TestSpec>(&limit(Some(50_000))),
        50_747
    );
    // An overhead inside the intrinsic gas: nothing is taken off the signed limit.
    let roomy = RlpLimit::<TestSpec> {
        intrinsic: 60_000,
        ..limit(None)
    };
    assert_eq!(rlp_effective_gas_limit::<TestSpec>(&roomy), 60_000);
}
