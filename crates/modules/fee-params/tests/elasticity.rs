//! Upstream's gas elasticity tests (`sov-chain-state/src/tests/gas_elasticity_unidimensional.rs`
//! and `gas_elasticity_multidimensional.rs`, c7046e2), ported to the pure functions with
//! upstream's constants: denominator 8, elasticity 2, floor 1 (`constants.toml:179-194`).
//! `docs/provenance.md` maps each test.

mod common;

use common::*;
use selendra_fee_params::{FeeParams, next_base_fee, next_base_fee_per_dimension};
use selendra_modules_api::{Amount, BlockGasInfo, GasPrice, GasUnit};

/// Upstream's `BASE_FEE_MAX_CHANGE_DENOMINATOR`.
const D: u8 = 8;
/// Upstream's `ELASTICITY_MULTIPLIER`.
const E: u8 = 2;

fn update(limit: u64, used: u64, base: u128) -> u128 {
    next_base_fee_per_dimension(limit, used, Amount::new(base), D, E, Amount::new(1)).get()
}

// -------------------------------------------------------------------------------------------
// Unidimensional

/// `test_zero_base_fee_is_clamped_to_one`: a zero fee (and a zero limit, so a zero target) is
/// raised to the floor, 1.
#[test]
fn test_zero_base_fee_is_clamped_to_one() {
    assert_eq!(update(0, 0, 0), 1);
}

/// `test_zero_base_fee_gas_above_target`: from zero, a block above the target gives 1 (the
/// increase is at least 1).
#[test]
fn test_zero_base_fee_gas_above_target() {
    const GAS_LIMIT: u64 = 100;
    let gas_target = GAS_LIMIT / u64::from(E);
    assert_eq!(update(GAS_LIMIT, gas_target + 1, 0), 1);
}

/// `test_base_fee_target_reached`: at the target the fee does not change.
#[test]
fn test_base_fee_target_reached() {
    const INITIAL_BASE_FEE_PER_GAS: u128 = 10_000;
    const GAS_LIMIT: u64 = 100;
    let gas_target = GAS_LIMIT / u64::from(E);
    assert_eq!(
        update(GAS_LIMIT, gas_target, INITIAL_BASE_FEE_PER_GAS),
        INITIAL_BASE_FEE_PER_GAS
    );
}

/// `test_base_fee_increases_if_gas_used_is_twice_target`: twice the target raises the fee by
/// `fee / D`, whatever the limit is.
#[test]
fn test_base_fee_increases_if_gas_used_is_twice_target() {
    const INITIAL_BASE_FEE_PER_GAS: u128 = 100;
    let expected = INITIAL_BASE_FEE_PER_GAS + INITIAL_BASE_FEE_PER_GAS / u128::from(D);
    let gas_limit: u64 = 100;
    let gas_target = gas_limit / u64::from(E);
    assert_eq!(
        update(gas_limit, 2 * gas_target, INITIAL_BASE_FEE_PER_GAS),
        expected
    );

    let new_gas_limit: u64 = 100 * gas_limit;
    let new_gas_target = new_gas_limit / u64::from(E);
    assert_eq!(
        update(new_gas_limit, 2 * new_gas_target, INITIAL_BASE_FEE_PER_GAS),
        expected
    );
}

/// `test_base_fee_increases_if_gas_used_is_twice_target_near_overflow`: the same near the top
/// of the fee and limit ranges.
#[test]
fn test_base_fee_increases_if_gas_used_is_twice_target_near_overflow() {
    const INITIAL_BASE_FEE_PER_GAS: u128 = u128::MAX / 2;
    let expected = INITIAL_BASE_FEE_PER_GAS + INITIAL_BASE_FEE_PER_GAS / u128::from(D);
    let gas_limit: u64 = u64::MAX / 8;
    let gas_target = gas_limit / u64::from(E);
    assert_eq!(
        update(gas_limit, 2 * gas_target, INITIAL_BASE_FEE_PER_GAS),
        expected
    );

    let new_gas_limit: u64 = 100;
    let new_gas_target = new_gas_limit / u64::from(E);
    assert_eq!(
        update(new_gas_limit, 2 * new_gas_target, INITIAL_BASE_FEE_PER_GAS),
        expected
    );
}

/// `test_base_fee_increase_saturates_at_max`: the increase saturates at `u128::MAX`.
#[test]
fn test_base_fee_increase_saturates_at_max() {
    const INITIAL_BASE_FEE_PER_GAS: u128 = u128::MAX - 1;
    let gas_limit: u64 = u64::MAX / 8;
    let gas_target = gas_limit / u64::from(E);
    assert_eq!(
        update(gas_limit, 2 * gas_target, INITIAL_BASE_FEE_PER_GAS),
        u128::MAX
    );
}

/// `test_base_fee_increase_handles_remainder_correctly`: a fee just above `2^64` (its low limb
/// small), where upstream's limb arithmetic had to carry a remainder.
#[test]
fn test_base_fee_increase_handles_remainder_correctly() {
    const INITIAL_BASE_FEE_PER_GAS: u128 = (u64::MAX as u128) + 11;
    let expected = INITIAL_BASE_FEE_PER_GAS + INITIAL_BASE_FEE_PER_GAS / u128::from(D);
    let gas_limit: u64 = u64::MAX / 8;
    let gas_target = gas_limit / u64::from(E);
    assert_eq!(
        update(gas_limit, 2 * gas_target, INITIAL_BASE_FEE_PER_GAS),
        expected
    );
}

/// `base_fee_decreases_if_gas_used_is_half_target`: half the target lowers the fee by
/// `fee / (2 D)`, whatever the limit is.
#[test]
fn base_fee_decreases_if_gas_used_is_half_target() {
    const INITIAL_BASE_FEE_PER_GAS: u128 = 10_000;
    let expected = INITIAL_BASE_FEE_PER_GAS - INITIAL_BASE_FEE_PER_GAS / u128::from(D) / 2;
    let gas_limit: u64 = 100;
    let gas_target = gas_limit / u64::from(E);
    assert_eq!(
        update(gas_limit, gas_target / 2, INITIAL_BASE_FEE_PER_GAS),
        expected
    );
    // 10 000 − 625.
    assert_eq!(expected, 9_375);

    let new_gas_limit: u64 = 100 * gas_limit;
    let new_gas_target = new_gas_limit / u64::from(E);
    assert_eq!(
        update(new_gas_limit, new_gas_target / 2, INITIAL_BASE_FEE_PER_GAS),
        expected
    );
}

/// `base_fee_does_not_drop_below_one_with_override_constants`: upstream's case overrode the
/// denominator to 1 through an environment variable; here it is an ordinary case with `D = 1`:
/// the fee falls to its floor, 1, and not below it (limit 2, so target 1, used 0).
#[test]
fn base_fee_does_not_drop_below_one_with_denominator_one() {
    let floor = Amount::new(1);
    assert_eq!(
        next_base_fee_per_dimension(2, 0, Amount::new(1), 1, 2, floor),
        floor
    );
    // The whole fee is the change with `D = 1`: from 10 the fee goes to the floor too.
    assert_eq!(
        next_base_fee_per_dimension(2, 0, Amount::new(10), 1, 2, floor),
        floor
    );
}

// -------------------------------------------------------------------------------------------
// Multidimensional

/// Upstream's `BlockGasInfo::new(block_gas_limit, [100, 100])`, upstream's block gas limit
/// (`BLOCK_GAS_LIMIT = [1e11, 1e11]`).
const INITIAL_BASE_FEE_PER_GAS: u128 = 100;
const BLOCK_GAS_LIMIT: u64 = 100_000_000_000;
/// The gas used is moved by `gas_target / 2` (upstream's `GAS_DELTA_FRACTION`: `2`).
const GAS_DELTA: u64 = BLOCK_GAS_LIMIT / 2 / 2;

/// Upstream's constants as parameters: the denominator 8, the elasticity 2, the floor 1.
fn upstream_params() -> FeeParams<GasUnit<2>> {
    FeeParams::new(
        gas(BLOCK_GAS_LIMIT),
        gas(1_000_000_000),
        gas(500_000),
        price(1),
        D,
        E,
        burn(10),
    )
    .unwrap()
}

/// Upstream's `test_helper`: the base fee after a block that used `gas_used`.
fn helper(gas_used: [u64; 2]) -> GasPrice<2> {
    let parent = BlockGasInfo::with_usage(
        gas(BLOCK_GAS_LIMIT),
        price(INITIAL_BASE_FEE_PER_GAS),
        GasUnit::from(gas_used),
    );
    next_base_fee(&parent, &upstream_params())
}

fn target() -> u64 {
    BLOCK_GAS_LIMIT / u64::from(E)
}

/// `test_base_fee_does_not_change_if_target_is_reached`.
#[test]
fn test_base_fee_does_not_change_if_target_is_reached() {
    assert_eq!(helper([target(); 2]), price(INITIAL_BASE_FEE_PER_GAS));
}

/// `test_base_fee_increases_if_above_target`: it rises, by more than 1. Exactly:
/// `⌊100 · 2.5e10 / (5e10 · 8)⌋ = 6` (independent model).
#[test]
fn test_base_fee_increases_if_above_target() {
    let computed = helper([target() + GAS_DELTA; 2]);
    assert_eq!(computed, price(106));
    for fee in computed.dimensions() {
        assert!(fee.get() > INITIAL_BASE_FEE_PER_GAS + 1);
    }
}

/// `test_base_fee_decreases_if_below_target`: it falls: `100 − 6 = 94`.
#[test]
fn test_base_fee_decreases_if_below_target() {
    let computed = helper([target() - GAS_DELTA; 2]);
    assert_eq!(computed, price(94));
}

/// `test_base_fee_varies_accross_each_dimension`: each dimension updates alone (above the target
/// in dimension 0, below it in dimension 1).
#[test]
fn test_base_fee_varies_accross_each_dimension() {
    let computed = helper([target() + GAS_DELTA, target() - GAS_DELTA]);
    assert_eq!(
        computed,
        GasPrice::from([Amount::new(106), Amount::new(94)])
    );
}
