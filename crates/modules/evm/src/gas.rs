//! The pure arithmetic of EVM gas (Phase 7, D1-B): how much EVM gas a transaction may run with,
//! and what an amount of EVM gas costs in Selendra's gas dimensions.

use selendra_modules_api::{Amount, GAS_DIMENSIONS, GasArray, Spec};

use crate::pending::{
    BLOCK_KEY_BYTES, CHUNK_BYTES, CHUNK_KEY_BYTES, ENTRY_KEY_BYTES, PENDING_BLOCK_SIZE,
    PENDING_ENTRY_SIZE,
};

/// What a receipt leaf takes at most without its logs: the type byte (1), the list header (at
/// most 5), the status (1), the cumulative gas (at most 9), the bloom (259) and the logs list's
/// header (at most 5).
pub const RECEIPT_BASE_BYTES: u64 = 280;

/// The most bytes the encoded leaves (the transaction's and the receipt's) of one transaction
/// take, for an effective gas limit `gas_limit`: `transaction_leaf_bound + RECEIPT_BASE_BYTES +
/// ⌊gas_limit / 8⌋` (saturating). `transaction_leaf_bound` is the transaction leaf's length with
/// the gas limit taken as `u64::MAX` (RLP lengths grow with the integer, so it bounds the real
/// length).
///
/// **Lemma.** A log's RLP is at most `41 + 33·topics + data` bytes (list header at most 9,
/// address 21, topics header at most 2, data header at most 9), and `LOG` costs
/// `375 + 375·topics + 8·data` EVM gas. `41 ≤ 375 / 8` and `33 ≤ 375 / 8`, so the logs' RLP is at most the gas
/// spent on `LOG`s over 8, which is at most `gas_limit / 8` (the gas spent is at most the gas
/// limit; the logs of a reverted frame are dropped). The gas limit is used, not the gas used:
/// refunds make the gas used smaller than the gas spent. S8: a precompile that emits logs must
/// keep the lemma.
pub fn max_leaves_len(transaction_leaf_bound: u64, gas_limit: u64) -> u64 {
    transaction_leaf_bound
        .saturating_add(RECEIPT_BASE_BYTES)
        .saturating_add(gas_limit / 8)
}

/// What the end hook's work for one transaction costs, paid by the transaction when it runs: the
/// charge of the cache puts of its pending entries for leaves of total length `leaves_len`
/// (`n = ⌈leaves_len / CHUNK_BYTES⌉` chunks), with `put(k, s) = cache_put + cache_put_per_byte ·
/// (k + s)`:
///
/// `put(3, 288) + put(11, 16) + Σ over the chunks of put(15, 8 + len)`
/// `= (2 + n)·cache_put + cache_put_per_byte·(3 + 288 + 11 + 16 + n·(15 + 8) + leaves_len)`.
///
/// This is exactly what the puts charge. Checked: an overflow gives the most gas.
pub fn pending_cost<S: Spec>(leaves_len: u64) -> S::Gas {
    let costs = &S::GAS_SCHEDULE.state;
    let chunks = leaves_len.div_ceil(CHUNK_BYTES);
    let bytes = [
        BLOCK_KEY_BYTES.checked_add(PENDING_BLOCK_SIZE),
        ENTRY_KEY_BYTES.checked_add(PENDING_ENTRY_SIZE),
        chunks.checked_mul(CHUNK_KEY_BYTES + 8),
        Some(leaves_len),
    ]
    .into_iter()
    .try_fold(0u64, |sum, part| sum.checked_add(part?));
    let puts = chunks.checked_add(2);
    puts.zip(bytes)
        .and_then(|(puts, bytes)| {
            costs
                .cache_put
                .checked_scalar_product(puts)
                .zip(costs.cache_put_per_byte.checked_scalar_product(bytes))
        })
        .and_then(|(base, per_byte)| base.checked_combine(per_byte))
        .unwrap_or(S::Gas::MAX)
}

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

/// The largest `g` in `[0, upper]` for which `fits(g)` holds, by binary search (at most 64
/// iterations: the range halves each time).
///
/// `fits` must be monotone downward: `fits(g)` implies `fits(g')` for every `g' < g`, and
/// `fits(0)` holds (it is never called with `0`: the search starts from it). The effective gas
/// limit uses it with `fits(g) = g <= affordable(reserve(g))`: the reserve grows with `g`, so what
/// is affordable after it shrinks. Arithmetic is saturating or checked on a range that never
/// leaves `[0, upper]`, so nothing overflows (`upper = u64::MAX` included).
pub fn largest_fitting(upper: u64, fits: impl Fn(u64) -> bool) -> u64 {
    let (mut low, mut high) = (0u64, upper);
    // Invariant: `fits(low)`, and nothing above `high` fits.
    while low < high {
        // `low < mid <= high`: the half-width rounded up.
        let mid = low.saturating_add(high.saturating_sub(low).div_ceil(2));
        if fits(mid) {
            low = mid;
        } else {
            high = mid.saturating_sub(1);
        }
    }
    low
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
