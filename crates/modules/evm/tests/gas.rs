//! `affordable_evm_gas` and `evm_gas_charge` (P5-46, U1, U2): known answers, and the proof
//! obligation that the gas it returns can be charged to a meter.

use proptest::prelude::*;
use selendra_evm::{
    CHUNK_BYTES, RECEIPT_BASE_BYTES, affordable_evm_gas, evm_gas_charge, largest_fitting,
    max_leaves_len, pending_cost,
};
use selendra_modules_api::test_utils::TestSpec;
use selendra_modules_api::{Amount, BasicGasMeter, GasPrice, GasUnit, Spec};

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
