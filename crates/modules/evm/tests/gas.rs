//! `affordable_evm_gas` and `evm_gas_charge` (P5-46, U1, U2): known answers, and the proof
//! obligation that the gas it returns can be charged to a meter.

use proptest::prelude::*;
use selendra_evm::{affordable_evm_gas, evm_gas_charge};
use selendra_modules_api::test_utils::TestSpec;
use selendra_modules_api::{Amount, BasicGasMeter, GasPrice, GasUnit};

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
