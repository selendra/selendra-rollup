//! The pure arithmetic of EVM gas (Phase 7, D1-B): how much EVM gas a transaction may run with,
//! and what an amount of EVM gas costs in Selendra's gas dimensions.

use selendra_modules_api::{Amount, GAS_DIMENSIONS};

/// The EVM gas a transaction can pay for: the most `g` such that charging `g × ratio[d]` in
/// every dimension `d` succeeds on a meter with `remaining` gas, `funds` (if it has a budget)
/// and gas price `price`.
///
/// - **Gas bound**: `min` over the dimensions with `ratio[d] > 0` of `remaining[d] / ratio[d]`
///   (`0` if no dimension has a ratio).
/// - **Funds bound**: `per_gas = Σ price[d] × ratio[d]` in checked `u128` (an overflow gives
///   the bound `0`); if `per_gas` is zero there is none, else `funds / per_gas`, saturated to
///   `u64`. A meter without a budget (`None`) is bounded by what a `u128` value can hold
///   (`u128::MAX / per_gas`): the meter refuses a charge whose value overflows.
///
/// The result is the smaller bound. It is never `u64::MAX` out of a zero gas (upstream returned
/// `u64::MAX` when the meter's gas was zero but its funds were not: U2, P5-46).
///
/// **Proof obligation**: for every `g <= affordable_evm_gas(..)`, charging the gas
/// `evm_gas_charge(g, ratio)` on a fresh `BasicGasMeter` with that remaining gas, funds and
/// price succeeds (a property test pins it). Gas already used by the meter is in `remaining`
/// and `funds`; the meter's running total value is the only thing not accounted for, and
/// `u128::MAX / per_gas` bounds a fresh meter.
pub fn affordable_evm_gas(
    remaining: [u64; GAS_DIMENSIONS],
    funds: Option<Amount>,
    price: [Amount; GAS_DIMENSIONS],
    ratio: [u64; GAS_DIMENSIONS],
) -> u64 {
    let gas_bound = remaining
        .iter()
        .zip(ratio)
        .filter_map(|(remaining, ratio)| remaining.checked_div(ratio))
        .min()
        .unwrap_or(0);
    let funds_bound = match per_gas_value(price, ratio) {
        None => 0,
        Some(0) => u64::MAX,
        Some(per_gas) => {
            let funds = funds.map_or(u128::MAX, Amount::get);
            u64::try_from(funds / per_gas).unwrap_or(u64::MAX)
        }
    };
    gas_bound.min(funds_bound)
}

/// What one EVM gas costs: `Σ price[d] × ratio[d]`, checked; `None` on overflow.
fn per_gas_value(price: [Amount; GAS_DIMENSIONS], ratio: [u64; GAS_DIMENSIONS]) -> Option<u128> {
    let mut sum: u128 = 0;
    for (price, ratio) in price.iter().zip(ratio) {
        sum = sum.checked_add(price.get().checked_mul(u128::from(ratio))?)?;
    }
    Some(sum)
}

/// The gas to charge for `gas_used` EVM gas: `gas_used × ratio[d]` in every dimension, checked
/// in `u64` (U1: upstream cast to `u32` and truncated); `None` if one product overflows.
pub fn evm_gas_charge(
    gas_used: u64,
    ratio: [u64; GAS_DIMENSIONS],
) -> Option<[u64; GAS_DIMENSIONS]> {
    let mut charge = [0; GAS_DIMENSIONS];
    for (charge, ratio) in charge.iter_mut().zip(ratio) {
        *charge = gas_used.checked_mul(ratio)?;
    }
    Some(charge)
}
