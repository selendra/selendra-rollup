//! The conversions between an Ethereum transaction's fee fields and Selendra's tip (Phase 7, D6),
//! pure and public: the RLP authenticator and `GASPRICE` use them, and so will the receipts (S9)
//! and the RPC endpoints (Phase 13).
//!
//! Selendra's transaction has a per-dimension gas price and a tip in basis points of the base fee
//! (`max_priority_fee_bips`); Ethereum's has a price per EVM gas (`max_fee_per_gas`) and a tip per
//! EVM gas (`max_priority_fee_per_gas`). `base_fee` below is the EVM base fee per gas
//! ([`evm_base_fee`](crate::evm_base_fee) of the gas price and [`EVM_GAS_RATIO`](crate::EVM_GAS_RATIO)).
//! Every function is total: checked or provably in range arithmetic, no float, no panic.

use selendra_modules_api::PriorityFeeBips;

/// Basis points in 100%.
const BIPS: u128 = PriorityFeeBips::BASIS_POINTS as u128;

/// The tip, in basis points of the base fee, that expresses an Ethereum transaction's fee fields:
/// the largest `bips` with [`tip_per_gas`]`(base_fee, bips)` at most Ethereum's tip, `min(
/// max_priority_fee_per_gas, max_fee_per_gas − base_fee)`, computed as `⌊t × 10,000 / base_fee⌋`.
///
/// - `0` if `base_fee` is `0`: a zero price charges nothing, so there is no tip to express. A tip
///   the sender signed is lost then, which favours the payer.
/// - `0` if `max_fee_per_gas < base_fee`: the reservation refuses such a transaction (its gas
///   limit's value is above its `max_fee`), and execution refuses it too
///   ([`EvmError::MaxFeePerGasBelowBaseFee`](crate::EvmError::MaxFeePerGasBelowBaseFee)).
/// - Otherwise `t = min(max_priority_fee_per_gas, max_fee_per_gas − base_fee)` and the result is
///   `⌊t × 10,000 / base_fee⌋`, at most `u64::MAX`. If `t × 10,000` overflows a `u128` the result
///   is `u64::MAX`: then `t × 10,000 > u128::MAX ≥ u64::MAX × base_fee` (as `base_fee < 2^64`), so
///   the quotient is above `u64::MAX` and the cap applies. The division rounds down, which
///   favours the payer.
///
/// For a legacy or EIP-2930 transaction both fee fields are its `gas_price`.
pub fn priority_fee_bips(
    base_fee: u64,
    max_fee_per_gas: u128,
    max_priority_fee_per_gas: u128,
) -> PriorityFeeBips {
    let base = u128::from(base_fee);
    if base == 0 || max_fee_per_gas < base {
        return PriorityFeeBips::ZERO;
    }
    // `max_fee_per_gas >= base`: no underflow.
    let tip = max_priority_fee_per_gas.min(max_fee_per_gas.saturating_sub(base));
    let Some(scaled) = tip.checked_mul(BIPS) else {
        return PriorityFeeBips(u64::MAX);
    };
    // `base != 0`.
    PriorityFeeBips(u64::try_from(scaled / base).unwrap_or(u64::MAX))
}

/// The per-gas floor of a tip of `bips`: `⌊base_fee × bips / 10,000⌋`. The product of two `u64`s
/// fits a `u128`, so nothing overflows. It is **not** what a transaction pays per gas: the
/// settlement's tip is `⌊gas_value × bips / 10,000⌋` over the whole `gas_value = gas_used ×
/// base_fee`, which rounds once, not per gas (and is capped by the funds left).
pub fn tip_per_gas(base_fee: u64, bips: PriorityFeeBips) -> u128 {
    u128::from(base_fee).saturating_mul(u128::from(bips.0)) / BIPS
}

/// Ethereum's effective gas price: `base_fee + min(max_priority_fee_per_gas, max_fee_per_gas −
/// base_fee)`, or `None` if `max_fee_per_gas < base_fee` (the transaction is not valid in the
/// block). The sum is at most `max_fee_per_gas`, so it fits a `u128` and nothing overflows.
///
/// It is the `GASPRICE` an `Rlp` call sees, and the `effectiveGasPrice` of its receipt (S9, Phase 13).
///
/// **What is paid.** The payer pays at most `gas_used × effective_gas_price`: the base fee's value
/// `gas_used × base_fee` plus the settlement's tip, `⌊gas_value × bips / 10,000⌋` with `bips =`
/// [`priority_fee_bips`]. That tip is at most `gas_used × min(max_priority_fee_per_gas,
/// max_fee_per_gas − base_fee)` and below it by less than `gas_used × base_fee / 10,000 + 1`
/// (the rounding is in the payer's favour; a property test pins both). The SEL actually charged
/// is the settlement's, never more than `gas_used ×` this price.
pub fn effective_gas_price(
    base_fee: u64,
    max_fee_per_gas: u128,
    max_priority_fee_per_gas: u128,
) -> Option<u128> {
    let base = u128::from(base_fee);
    let room = max_fee_per_gas.checked_sub(base)?;
    // `base + min(prio, room) <= base + room = max_fee_per_gas`: no overflow.
    base.checked_add(max_priority_fee_per_gas.min(room))
}
