//! The base fee's update: pure, total and exact functions (EIP-1559, per gas dimension).
//!
//! Chain-state calls [`next_base_fee`] with the [`FeeParams`](crate::FeeParams) in effect at the
//! new block's height. [`base_fee_after_empty_slots`] is unused since the 2026-12-29 decision (no
//! gap decay with a rollup block per preferred batch). Replaces upstream's
//! `sov-chain-state/src/gas.rs`.

use alloy_primitives::U256;
use selendra_modules_api::{Amount, BlockGasInfo, GAS_DIMENSIONS, Gas};

use crate::FeeParams;

/// The next base fee of one gas dimension, from the parent block's `limit` and `used` gas, its
/// `base` fee, the denominator `D` and the elasticity `E` (`FeeParams`' rules 1 and 2), and the
/// `floor`: EIP-1559 (<https://eips.ethereum.org/EIPS/eip-1559>).
///
/// ```text
/// target = limit / E
/// if target == 0 or used == target: next = base
/// else change = ⌊ base · |used − target| / (target · D) ⌋
///      used > target: next = base + max(change, 1)   (saturating)
///      used < target: next = base − change           (change ≤ base / D ≤ base)
/// return max(next, floor)
/// ```
///
/// Total and exact: the product and the quotient are computed in 256 bits, so every `u64` and
/// `u128` input has its exact answer (a quotient above `u128::MAX` saturates), and nothing panics.
/// The floor applies in every case, also when the parent's fee was below a floor raised since.
/// `target == 0` (a parent block built with invalid parameters; `limit < E`) leaves the fee
/// unchanged, as do a zero `D` or `E` (never in valid parameters): nothing divides by zero.
///
/// Differences from upstream's `compute_base_fee_per_gas_unidimensional`: upstream split `base`
/// into two 64-bit limbs and floored each partial quotient, so its change could be one less than
/// the exact floor (`tests/base_fee.rs` pins a case); and it needed
/// `target · D ≤ u64::MAX`, which it checked with an `assert!` on every block (P6-01). The exact
/// form needs neither. Upstream's floor was 1; ours is the configured minimum base fee.
#[must_use]
pub fn next_base_fee_per_dimension(
    limit: u64,
    used: u64,
    base: Amount,
    base_fee_max_change_denominator: u8,
    elasticity_multiplier: u8,
    floor: Amount,
) -> Amount {
    let unchanged = base.max(floor);
    let Some(target) = limit.checked_div(u64::from(elasticity_multiplier)) else {
        return unchanged;
    };
    if target == 0 || used == target || base_fee_max_change_denominator == 0 {
        return unchanged;
    }
    let delta = used.abs_diff(target);
    // `base · delta` is below 2^192 and `target · D` below 2^72: no overflow, and the divisor is
    // not zero (checked above).
    let change = U256::from(base.get())
        .checked_mul(U256::from(delta))
        .and_then(|product| {
            let divisor =
                U256::from(target).checked_mul(U256::from(base_fee_max_change_denominator))?;
            product.checked_div(divisor)
        })
        .map_or(u128::MAX, |change| {
            u128::try_from(change).unwrap_or(u128::MAX)
        });
    let next = if used > target {
        base.saturating_add(Amount::new(change.max(1)))
    } else {
        Amount::new(base.get().saturating_sub(change))
    };
    next.max(floor)
}

/// The base fee of the block after `parent`: each dimension's update
/// ([`next_base_fee_per_dimension`]) independently, with the parent's own gas limit and gas used
/// (as upstream's `compute_base_fee_per_gas` with one slot), and `params`' denominator,
/// elasticity and floor.
#[must_use]
pub fn next_base_fee<G: Gas>(parent: &BlockGasInfo<G>, params: &FeeParams<G>) -> G::Price {
    let limit: [u64; GAS_DIMENSIONS] = (*parent.gas_limit()).into();
    let used: [u64; GAS_DIMENSIONS] = (*parent.gas_used()).into();
    let floor: [Amount; GAS_DIMENSIONS] = params.min_base_fee_per_gas().into();
    let mut fee: [Amount; GAS_DIMENSIONS] = (*parent.base_fee_per_gas()).into();
    for (((fee, limit), used), floor) in fee.iter_mut().zip(limit).zip(used).zip(floor) {
        *fee = next_base_fee_per_dimension(
            limit,
            used,
            *fee,
            params.base_fee_max_change_denominator(),
            params.elasticity_multiplier(),
            floor,
        );
    }
    G::Price::from(fee)
}

/// One dimension of [`base_fee_after_empty_slots`].
fn decay_one(
    mut fee: Amount,
    empty_slots: u64,
    base_fee_max_change_denominator: u8,
    floor: Amount,
) -> Amount {
    for _ in 0..empty_slots {
        let Some(decrease) = fee
            .get()
            .checked_div(u128::from(base_fee_max_change_denominator))
        else {
            return fee.max(floor);
        };
        let next = Amount::new(fee.get().saturating_sub(decrease)).max(floor);
        if next == fee {
            break;
        }
        fee = next;
    }
    fee
}

/// The base fee after `empty_slots` slots in which no block was produced: per dimension, `fee =
/// max(fee − ⌊fee / D⌋, floor)` repeated `empty_slots` times, which is what
/// [`next_base_fee_per_dimension`] gives for `used = 0` (`delta = target`, so `change =
/// ⌊fee / D⌋`) when the gas limit is at least the elasticity (valid parameters).
///
/// It stops as soon as the fee stops changing: at the floor, or when `fee < D` so `⌊fee / D⌋ =
/// 0` (both fixed points). The fee shrinks by a factor `(1 − 1/D)` per step while `fee ≥ D`, so
/// at most about `D · ln(2¹²⁸) ≈ 89 · D` steps are taken (at most about 22 700 at `D = 255`,
/// about 4 300 at `D = 48`), whatever `empty_slots` is. Upstream looped once per slot with no
/// bound (P6-02): a long gap in the data layer's slots was a long loop in the block hook.
#[must_use]
pub fn base_fee_after_empty_slots<G: Gas>(
    base_fee: G::Price,
    empty_slots: u64,
    params: &FeeParams<G>,
) -> G::Price {
    let floor: [Amount; GAS_DIMENSIONS] = params.min_base_fee_per_gas().into();
    let mut fee: [Amount; GAS_DIMENSIONS] = base_fee.into();
    for (fee, floor) in fee.iter_mut().zip(floor) {
        *fee = decay_one(
            *fee,
            empty_slots,
            params.base_fee_max_change_denominator(),
            floor,
        );
    }
    G::Price::from(fee)
}
