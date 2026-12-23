//! The pure arithmetic of EVM gas (Phase 7, D1-B): how much EVM gas a transaction may run with,
//! and what an amount of EVM gas costs in Selendra's gas dimensions.

use selendra_modules_api::{Amount, GAS_DIMENSIONS, Gas, GasArray, Spec};

use crate::EVM_GAS_RATIO;
use crate::execute::call_reserve;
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

/// What one byte of a receipt's logs is absorbed at, `m`: `min(cache_put_per_byte[d],
/// 8 × EVM_GAS_RATIO[d])` per dimension, the storage cost of the byte capped at what the `LOG`
/// gas pays for it (a log's RLP is at most its `LOG` gas over 8, [`max_leaves_len`]).
fn log_byte_gas<S: Spec>() -> S::Gas {
    let per_byte: [u64; GAS_DIMENSIONS] = S::GAS_SCHEDULE.state.cache_put_per_byte.into();
    S::Gas::from(std::array::from_fn(|d| {
        per_byte[d].min(EVM_GAS_RATIO[d].saturating_mul(8))
    }))
}

/// The gas the logs' storage costs an `Rlp` call and its `LOG` gas pays for, `L`: `m ×
/// (receipt_len −` [`RECEIPT_BASE_BYTES`]`)⁺` per dimension, from the actual receipt leaf (`0`
/// where none was built), with `m = min(cache_put_per_byte[d], 8 × EVM_GAS_RATIO[d])`. The
/// overflow of the checked product (never, at the bounds of a block) gives `0`, the value that
/// charges the most.
///
/// **Lemma (why an `Rlp` call may absorb `L`).** The receipt's length without its logs is at most
/// [`RECEIPT_BASE_BYTES`], so `receipt_len − 280` is at most the logs' RLP, which is at most the
/// gas the `LOG` opcodes spent over 8 (the lemma of [`max_leaves_len`]). So
/// `L ≤ m × LOG gas / 8 ≤ LOG gas × EVM_GAS_RATIO` in every dimension: the gas the transaction
/// paid for its logs, in the EVM's gas, covers `L`. This holds by construction, for every
/// schedule. Where `cache_put_per_byte[d] > 8 × EVM_GAS_RATIO[d]` the rest of the logs' storage
/// is overhead like any other: the effective limit leaves room for it and the sender pays it.
/// (Phase 12 calibration keeps `cache_put_per_byte[d] ≤ 8 × EVM_GAS_RATIO[d]`, so that `LOG`
/// gas covers it all; a test pins it.)
pub fn log_storage_gas<S: Spec>(receipt_len: u64) -> S::Gas {
    log_byte_gas::<S>()
        .checked_scalar_product(receipt_len.saturating_sub(RECEIPT_BASE_BYTES))
        .unwrap_or(S::Gas::ZEROED)
}

/// The meter's total after an `Rlp` call's EVM gas is charged, per dimension (D1's promise): with
/// `used` the gas the meter has used just before it (everything the call and the pre-execution
/// work charged), `intrinsic` the transaction's initial gas `I` (revm's, not the floor) and
/// `logs` the log storage gas `L` ([`log_storage_gas`]):
///
/// `gas_used × ratio + (used − (intrinsic × ratio + logs))⁺`.
///
/// The native overhead is absorbed only into the intrinsic gas and the log storage the `LOG`
/// opcodes paid for; the overhead above them is paid on top of the EVM gas. The charge is
/// `total − used`, saturating at `0`. `None` on an overflow of a checked product or sum.
pub fn rlp_target_total(
    gas_used: u64,
    used: [u64; GAS_DIMENSIONS],
    intrinsic: u64,
    logs: [u64; GAS_DIMENSIONS],
) -> Option<[u64; GAS_DIMENSIONS]> {
    let evm = evm_gas_charge(gas_used, EVM_GAS_RATIO)?;
    let initial = evm_gas_charge(intrinsic, EVM_GAS_RATIO)?;
    let mut total = [0u64; GAS_DIMENSIONS];
    for (((total, evm), initial), (used, logs)) in total
        .iter_mut()
        .zip(evm)
        .zip(initial)
        .zip(used.into_iter().zip(logs))
    {
        let absorbed = initial.checked_add(logs)?;
        *total = evm.checked_add(used.saturating_sub(absorbed))?;
    }
    Some(total)
}

/// What an `Rlp` call's effective gas limit is computed from ([`rlp_effective_gas_limit`]).
pub struct RlpLimit<S: Spec> {
    /// The most the limit can be: the least of the signed gas limit, the block's and the
    /// transaction cap.
    pub upper: u64,
    /// The transaction's initial gas `I` (revm's, not the floor).
    pub intrinsic: u64,
    /// The transaction leaf's length bound (see [`max_leaves_len`]).
    pub leaf_bound: u64,
    /// The gas the meter has used at the call's entry, `u0`.
    pub entry: S::Gas,
    /// The gas the meter has left.
    pub remaining_gas: S::Gas,
    /// The funds the meter has left (`None`: no budget).
    pub remaining_funds: Option<Amount>,
    /// The meter's gas price.
    pub gas_price: <S::Gas as Gas>::Price,
}

/// The worst-case total gas of an `Rlp` call run with the gas limit `g`, `W(g)`:
/// `g × ratio + (u0 + R(g) − I × ratio − m × ⌊g / 8⌋)⁺` per dimension (`u0` the gas used at
/// entry, `R(g)` the reserve, `I` the intrinsic gas, `m` as in [`log_storage_gas`]). `None` on an
/// overflow.
fn rlp_worst_case_total<S: Spec>(limit: &RlpLimit<S>, g: u64) -> Option<[u64; GAS_DIMENSIONS]> {
    let evm = evm_gas_charge(g, EVM_GAS_RATIO)?;
    let initial = S::Gas::from(evm_gas_charge(limit.intrinsic, EVM_GAS_RATIO)?);
    let log_room = log_byte_gas::<S>().checked_scalar_product(g / 8)?;
    let absorbed: [u64; GAS_DIMENSIONS] = initial.checked_combine(log_room)?.into();
    let base: [u64; GAS_DIMENSIONS] = limit
        .entry
        .checked_combine(call_reserve::<S>(limit.leaf_bound, g))?
        .into();
    let mut total = [0u64; GAS_DIMENSIONS];
    for ((total, evm), (base, absorbed)) in total
        .iter_mut()
        .zip(evm)
        .zip(base.into_iter().zip(absorbed))
    {
        *total = evm.checked_add(base.saturating_sub(absorbed))?;
    }
    Some(total)
}

/// The effective gas limit of an `Rlp` call: the largest `g` in `[0, upper]` such that the worst
/// case of running with it, from the call's entry, fits the meter: `fits(g)` iff
/// `cost(g) = (W(g) − u0)⁺` is at most the meter's remaining gas in every dimension and its value
/// at the gas price at most the remaining funds (`rlp_worst_case_total`, private, is `W`).
///
/// **Why every outcome pays at most `W(effective)`.** Let `m = min(cache_put_per_byte,
/// 8 × ratio)` per dimension ([`log_storage_gas`]) and `Y(g) = u0 + R(g) − m × ⌊g / 8⌋`, so
/// `W(g) = g × ratio + (Y(g) − I × ratio)⁺`.
/// - `R(g) − m × ⌊g / 8⌋` is non-decreasing in `g`: `R` is the event's reserve plus
///   [`pending_cost`] of `bound + 280 + ⌊g / 8⌋` bytes, which grows by `cache_put_per_byte ≥ m`
///   per byte and by a whole chunk's cost when the chunk count grows, so subtracting `m` a byte
///   never subtracts more than was added. `W` is therefore monotone in `g`, and so is
///   `cost` and `fits` (a larger value fits no better; an overflow is "does not fit"), as
///   [`largest_fitting`] requires.
/// - `Y(g)` bounds `used_end − L`: the actual pending entries cost `pending_cost(tx_len +
///   receipt_len)` and the event at most its reserve, and `tx_len ≤ bound`, `receipt_len ≤ 280 +
///   ⌊g / 8⌋` (the lemma of [`max_leaves_len`]), so with `L = m × (receipt_len − 280)⁺` the
///   quantity `pending + event − L` is at most `R(g) − m × ⌊g / 8⌋` (by the monotonicity above,
///   and `L = 0` when `receipt_len ≤ 280`).
/// - So on the success path the total `max(g_used × ratio + (used_end − I × ratio − L)⁺, used_end)`
///   is at most `W(effective)`: the first term because `g_used ≤ effective` and `used_end − L ≤
///   Y`; the second because `used_end ≤ Y + L`, `L ≤ ratio × LOG gas` (by construction of `m`,
///   for every schedule: [`log_storage_gas`]) and `I + LOG gas ≤ effective` (the intrinsic and the logs' gas are
///   both spent from the limit). A failure after the run has `L = 0`, `used_end = u0` (nothing
///   was charged yet) and `g ≤ effective`, so its total is at most `W` too; a validation failure
///   pays `max(min(effective, 21,000) × ratio, u0)`, at most `max(W(effective), u0)`.
///
/// **Lemma.** If `Y(g) ≤ I × ratio` for `g` the signed limit (about: `u0 + R(0) ≤ I × ratio`,
/// ignoring the chunk steps), then `W(g) = g × ratio`, the cost from entry is `g × ratio − u0`,
/// and the meter built on the signed gas limit has exactly that left, so the effective limit is
/// the signed one. Otherwise the EVM runs with less gas than signed: a Phase 12 calibration item
/// (the overhead should stay below the intrinsic gas times the ratio).
pub fn rlp_effective_gas_limit<S: Spec>(limit: &RlpLimit<S>) -> u64 {
    largest_fitting(limit.upper, |g| {
        let Some(worst) = rlp_worst_case_total::<S>(limit, g) else {
            return false;
        };
        let entry: [u64; GAS_DIMENSIONS] = limit.entry.into();
        let mut cost = [0u64; GAS_DIMENSIONS];
        for ((cost, worst), entry) in cost.iter_mut().zip(worst).zip(entry) {
            *cost = worst.saturating_sub(entry);
        }
        let cost = S::Gas::from(cost);
        limit.remaining_gas.checked_sub(cost).is_some()
            && cost
                .checked_value(limit.gas_price)
                .is_some_and(|value| limit.remaining_funds.is_none_or(|funds| value <= funds))
    })
}
