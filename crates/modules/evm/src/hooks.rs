//! The block hooks, and the pure helpers that turn Selendra's gas dimensions into the EVM's.
//!
//! Hooks are unmetered and O(1): a fixed number of reads and writes per block, none panics. A
//! read or write on a [`BlockState`] cannot fail; any `Err` or `None` takes the documented
//! fallback.

use selendra_modules_api::{Amount, BlockState, ChainInfo, GAS_DIMENSIONS, Spec};
use selendra_primitives::EthereumAddress;
use selendra_state::{
    AccessoryStateReaderAndWriter, ProvableNamespace, StateRoot, Storage, VersionReader,
};

use crate::pending::{self, CHUNK_BYTES, PendingBlock, PendingTxEntry};
use crate::{
    BlockRange, ChunkPosition, CreationPolicy, EMPTY_TRIE_ROOT, Evm, EvmBlockEnv, EvmFork, EvmHash,
    EvmHeader, MAX_EVM_TX_GAS, MAX_PRUNED_PER_FINALIZE, MIN_CODE_SIZE_LIMIT, PrecompileSet,
    TxPosition,
};

/// How many EVM gas one unit of each of Selendra's gas dimensions is worth (Phase 7, D1-B): a
/// transaction's EVM gas is charged `gas × ratio[d]` in dimension `d`, the EVM base fee is
/// `Σ price[d] × ratio[d]` and the EVM block gas limit is `min limit[d] / ratio[d]`.
///
/// A placeholder, like the gas schedule's: `[1, 1]` until Phase 12 measures the proving cost per
/// EVM gas (upstream's `[1, 0]` ignored the proving dimension).
pub const EVM_GAS_RATIO: [u64; GAS_DIMENSIONS] = [1, 1];

// A ratio of all zeros would make EVM gas free: the gas limit could not be derived.
const _: () = {
    let mut any = false;
    let mut d = 0;
    while d < GAS_DIMENSIONS {
        if EVM_GAS_RATIO[d] > 0 {
            any = true;
        }
        d += 1;
    }
    assert!(any, "EVM_GAS_RATIO needs a non-zero entry");
};

/// The EVM base fee per gas for the per-dimension base fee `price`: `Σ price[d] × ratio[d]`, in
/// checked `u128` arithmetic; `None` if the sum exceeds `u64::MAX` (`u64::MAX` itself is
/// `Some`).
///
/// The `None` is unreachable with sane fee parameters. The block environment answers it with a
/// zero gas limit (nothing fits); the fee enforcer validates and charges against the native
/// per-dimension price (D1-B), not only this derived number (S6). Upstream's
/// `expect` on a value above `u64` is gone (U8).
pub fn evm_base_fee(price: [Amount; GAS_DIMENSIONS], ratio: [u64; GAS_DIMENSIONS]) -> Option<u64> {
    let mut sum: u128 = 0;
    for (price, ratio) in price.iter().zip(ratio) {
        let term = price.0.checked_mul(u128::from(ratio))?;
        sum = sum.checked_add(term)?;
    }
    u64::try_from(sum).ok()
}

/// The EVM block gas limit for the per-dimension block gas limit `limit`: the smallest
/// `⌊limit[d] / ratio[d]⌋` over the dimensions with `ratio[d] > 0` (`0` if there is none).
pub fn evm_gas_limit(limit: [u64; GAS_DIMENSIONS], ratio: [u64; GAS_DIMENSIONS]) -> u64 {
    limit
        .iter()
        .zip(ratio)
        .filter_map(|(limit, ratio)| limit.checked_div(ratio))
        .min()
        .unwrap_or(0)
}

/// The block environment's defaults when the configuration or the fork schedule is missing
/// (corrupt state; genesis sets both): the genesis network values.
const DEFAULT_FORK: EvmFork = EvmFork::Prague;

impl<S: Spec, C: ChainInfo<S>> Evm<S, C> {
    /// The begin-block hook: seals the parent's header, then writes the block's environment.
    ///
    /// 1. **Seal the parent.** If `head` exists, `head.number + 1` is this block's height **and**
    ///    its state root is zero (a zero state root means "not sealed yet": a real user root is a
    ///    hash, never zero): its state root becomes the user root of `visible_hash`, `head` is
    ///    written back, `block_hashes[head.number]` is its hash, and
    ///    `block_hashes[head.number − 256]` is deleted (so the 256 blocks before this one stay).
    ///    Otherwise (corrupt state, or a repeated begin at the same height) nothing is sealed, so
    ///    a sealed header's hash never changes. The environment's `parent_hash` is the hash of
    ///    `head` whenever `head.number + 1` is this height.
    ///    The runner passes the root after the previous block, so header `h − 1`'s state root is
    ///    the state after block `h − 1`. In the rollup (Phase 8, D4) the visible root is the
    ///    pre-state root of the block's visible slot, so the header's root repeats across a
    ///    slot's blocks and lags as far as the visible slot lags the true slot: about one slot
    ///    normally, at worst the deferral window (`DEFERRED_SLOTS_COUNT` slots) before the
    ///    forced catch-up.
    /// 2. **The block environment**, written every block: see [`EvmBlockEnv`]. The time is the
    ///    chain info's, never before the parent's; the base fee is the chain info's through
    ///    [`EVM_GAS_RATIO`]; the gas limit derives from `fee_params` (`0` if it cannot: no EVM
    ///    transaction fits, a corrupt input stops the EVM, not the chain). The gas limit is `0`
    ///    whenever any input is unavailable (the chain info's base fee or time, the fee
    ///    parameters, the configuration, the schedule) or the EVM base fee does not fit a `u64`;
    ///    the other fields keep their fallbacks, so a zero gas limit marks a fallback
    ///    environment. The per-transaction cap `tx_gas_cap` (`min` of [`MAX_EVM_TX_GAS`] and the
    ///    fee parameters' `max_tx_gas` through the ratio) is `0` in a fallback environment too.
    ///    The coinbase, code size limit, creation policy and fork come from the configuration and
    ///    the schedule (the genesis defaults if either is missing); `PREVRANDAO` is the visible
    ///    user root, which the sequencer can predict (it is not random). A missing `head` makes
    ///    the parent values `0`.
    ///
    /// Natively, sealing block 0 also records it (M12): see `record_genesis_block`.
    pub(crate) fn begin_block(
        &mut self,
        visible_hash: &<S::Storage as selendra_state::Storage>::Root,
        state: &mut BlockState<'_, S>,
    ) {
        let height = state.rollup_height_to_access().get();
        let root = EvmHash::from_bytes(visible_hash.namespace_root(ProvableNamespace::User));
        let head = self.head.get(state).ok().flatten();

        // 1. Seal the parent.
        let mut parent_hash = EvmHash::default();
        let mut sealed = head;
        if let Some(mut parent) = head.filter(|head| head.number.checked_add(1) == Some(height)) {
            // Only an unsealed header (zero state root) is sealed: a repeated begin at this
            // height must not reseal it with a different root.
            if parent.state_root == EvmHash::default() {
                parent.state_root = root;
                let _ = self.head.set(&parent, state);
                let _ = self.block_hashes.set(&parent.number, &parent.hash(), state);
                // Block 0's record (S9, M12): natively only, from the sealed header in hand.
                #[cfg(feature = "native")]
                if parent.number == 0 {
                    let Ok(()) = self.record_genesis_block(&parent, state);
                }
                if let Some(expired) = parent.number.checked_sub(crate::BLOCK_HASH_WINDOW) {
                    let _ = self.block_hashes.delete(&expired, state);
                }
            }
            parent_hash = parent.hash();
            sealed = Some(parent);
        }

        // 2. The block environment.
        let (parent_timestamp, parent_base_fee) =
            sealed.map_or((0, 0), |head| (head.timestamp, head.base_fee));
        let chain_time = self.chain_info.block_timestamp(state);
        let timestamp = chain_time.map_or(parent_timestamp, |time| time.max(parent_timestamp));
        let chain_base_fee = self
            .chain_info
            .base_fee_per_gas(state)
            .and_then(|price| evm_base_fee(price.into(), EVM_GAS_RATIO));
        let base_fee = chain_base_fee.unwrap_or(parent_base_fee);
        let config = self.config.get(state).ok().flatten();
        let fork = self
            .forks
            .get(state)
            .ok()
            .flatten()
            .map(|forks| *forks.get_at(state.rollup_height_to_access()));
        let (derived_gas_limit, derived_tx_gas_cap) = match self
            .fee_params
            .params_at(state.rollup_height_to_access(), state)
            .ok()
        {
            Some(params) => (
                Some(evm_gas_limit(
                    params.block_gas_limit().into(),
                    EVM_GAS_RATIO,
                )),
                Some(evm_gas_limit(params.max_tx_gas().into(), EVM_GAS_RATIO).min(MAX_EVM_TX_GAS)),
            ),
            None => (None, None),
        };
        // Any unavailable input (or a base fee that does not fit) makes this a fallback
        // environment: gas limit 0, so nothing runs on the parent's stale values.
        let (gas_limit, tx_gas_cap) = match (
            &config,
            &fork,
            derived_gas_limit.zip(derived_tx_gas_cap),
            chain_time,
            chain_base_fee,
        ) {
            (Some(_), Some(_), Some(limits), Some(_), Some(_)) => limits,
            _ => (0, 0),
        };
        let env = EvmBlockEnv {
            number: height,
            timestamp,
            coinbase: config.map_or(EthereumAddress::new([0; 20]), |config| config.coinbase),
            base_fee,
            gas_limit,
            tx_gas_cap,
            prevrandao: root,
            fork: fork.unwrap_or(DEFAULT_FORK),
            max_code_size: config.map_or(MIN_CODE_SIZE_LIMIT, |config| config.max_code_size),
            creation_policy: config
                .map_or(CreationPolicy::Everyone, |config| config.creation_policy),
            precompiles: config.map_or(PrecompileSet::EMPTY, |config| config.precompiles),
            parent_hash,
        };
        let _ = self.block_env.set(&env, state);
    }

    /// The end-block hook: writes `head` as block `h`'s header, from the block environment and
    /// the block's pending transactions. If the environment is missing or is not block `h`'s, it
    /// writes nothing.
    ///
    /// The state root stays zero (the next begin hook seals it). The transactions root is the
    /// ordered trie root of the transactions' leaves (the Selendra transactions of the
    /// `Execute` calls that ran), the receipts root that of the receipts' leaves, the bloom is
    /// the OR of the receipts' blooms and the gas used is the last cumulative gas (all from the
    /// per-block cache's [`PendingBlock`](crate::pending), which counts only for this height:
    /// another number reads as an empty block). An empty block has the empty trie root twice, a
    /// zero bloom and no gas used.
    ///
    /// **Bounds (U7).** The hook is unmetered, so every step is bounded by work the block's
    /// transactions paid for. The count is at most `env.gas_limit / 21_000`: every transaction
    /// in the block used at least 21,000 gas and the cumulative is capped by the block's gas
    /// limit (M3). Every byte read was put by a charged cache put, whose price covers the hook's
    /// work on it (the reserve of each `Execute`). The hook writes nothing to the cache.
    ///
    /// A transaction whose entry or a chunk is missing, or whose chunks do not add up to its
    /// entry's lengths, is left out of the roots. That is unreachable: one transaction's puts
    /// commit or revert together, and nothing else writes these keys. It never panics.
    pub(crate) fn end_block(&mut self, state: &mut BlockState<'_, S>) {
        let height = state.rollup_height_to_access().get();
        let Some(env) = self
            .block_env
            .get(state)
            .ok()
            .flatten()
            .filter(|env| env.number == height)
        else {
            return;
        };
        let pending = PendingBlock::at_height(state.cache_get(&pending::block_key()), height);
        let (tx_leaves, receipt_leaves, _gas_prices) = pending_leaves(&pending, state);
        let header = EvmHeader {
            parent_hash: env.parent_hash,
            coinbase: env.coinbase,
            state_root: EvmHash::default(),
            transactions_root: ordered_root(&tx_leaves),
            receipts_root: ordered_root(&receipt_leaves),
            logs_bloom: pending.bloom,
            number: env.number,
            gas_limit: env.gas_limit,
            gas_used: pending.gas_used,
            timestamp: env.timestamp,
            prevrandao: env.prevrandao,
            base_fee: env.base_fee,
        };
        let _ = self.head.set(&header, state);
        // The block's records (S9, M1): natively only, from the leaves already read, into
        // Accessory state. Nothing provable depends on it (M3).
        #[cfg(feature = "native")]
        {
            let Ok(()) =
                self.record_block(&header, &tx_leaves, &receipt_leaves, &_gas_prices, state);
        }
    }

    /// The finalize hook's work (S9, M1, M7): seals the unsealed block with `root` and prunes.
    /// Natively only (the trait's contract: the zk guest never calls the finalize hook). `kept`
    /// is [`BLOCK_RECORDS_KEPT`](crate::BLOCK_RECORDS_KEPT); tests pass a small one.
    ///
    /// 1. No unsealed block: nothing is done (pruning waits for the next block).
    /// 2. **Seal.** The header's state root becomes the user root of `root`, exactly as the next
    ///    begin hook seals `head` (M2: the hash equals `BLOCKHASH`'s). The block's record is
    ///    written under its number, its hash indexes its number, and the unsealed block is
    ///    deleted.
    ///    If a record of the same number exists with more transactions (a re-run of the height),
    ///    the transactions past the new count are pruned first (`prune_transaction`).
    /// 3. **Range.** Absent: `{n, n}`; else `last = max(last, n)` (a lower `n` is a re-run: the
    ///    records are overwritten and the range is kept).
    /// 4. **Prune.** While `first + kept <= last`, at most
    ///    [`MAX_PRUNED_PER_FINALIZE`] blocks from `first` are removed with their records (see
    ///    `prune_block`); `kept` `0` counts as `1`, so the block just sealed is never pruned.
    ///    Then the range is written.
    ///
    /// Unmetered; no panic: every missing piece is skipped and every loop is bounded by a stored
    /// count or a constant.
    pub(crate) fn finalize_records(
        &mut self,
        root: &<S::Storage as Storage>::Root,
        kept: u64,
        state: &mut impl AccessoryStateReaderAndWriter,
    ) {
        let Ok(unsealed) = self.unsealed_block.get(state);
        let Some(mut record) = unsealed else {
            return;
        };
        record.header.state_root =
            EvmHash::from_bytes(root.namespace_root(ProvableNamespace::User));
        let number = record.header.number;
        let hash = record.header.hash();
        // A re-run of the height with fewer transactions: the old run's records past the new
        // count would linger (bounded by the old record's count).
        let Ok(old) = self.blocks.get(&number, state);
        if let Some(old) = old {
            for index in record.tx_count..old.tx_count {
                self.prune_transaction(
                    TxPosition {
                        block: number,
                        index,
                    },
                    state,
                );
            }
        }
        let Ok(()) = self.blocks.set(&number, &record, state);
        let Ok(()) = self.block_numbers.set(&hash, &number, state);
        let Ok(()) = self.unsealed_block.delete(state);

        let Ok(range) = self.block_range.get(state);
        let mut range = match range {
            Some(range) => BlockRange {
                first: range.first,
                last: range.last.max(number),
            },
            None => BlockRange {
                first: number,
                last: number,
            },
        };
        let kept = kept.max(1);
        for _ in 0..MAX_PRUNED_PER_FINALIZE {
            // `first + kept <= last`; an overflowing sum is never reached by `last`.
            let prunable = range
                .first
                .checked_add(kept)
                .is_some_and(|end| end <= range.last);
            if !prunable {
                break;
            }
            self.prune_block(range.first, state);
            // `first < last` here: no overflow.
            range.first = range.first.saturating_add(1);
        }
        let Ok(()) = self.block_range.set(&range, state);
    }

    /// Removes block `number`'s record, its hash's index entry and each of its transactions
    /// (`prune_transaction`). An index entry is removed only if it still points at what is
    /// pruned; a missing piece is skipped (a missing block record leaves its transactions, whose
    /// count it holds, as they are). The loop is bounded by the record's `tx_count`.
    fn prune_block(&mut self, number: u64, state: &mut impl AccessoryStateReaderAndWriter) {
        let Ok(record) = self.blocks.get(&number, state);
        let Some(record) = record else {
            return;
        };
        let hash = record.header.hash();
        let Ok(indexed) = self.block_numbers.get(&hash, state);
        if indexed == Some(number) {
            let Ok(()) = self.block_numbers.delete(&hash, state);
        }
        for index in 0..record.tx_count {
            self.prune_transaction(
                TxPosition {
                    block: number,
                    index,
                },
                state,
            );
        }
        let Ok(()) = self.blocks.delete(&number, state);
    }

    /// Removes the transaction at `position`: its chunks (`⌈(tx_len + receipt_len) / CHUNK_BYTES⌉`
    /// of them, from its record), its hash's index entry if it still points here, and its record.
    /// A missing record skips the transaction.
    fn prune_transaction(
        &mut self,
        position: TxPosition,
        state: &mut impl AccessoryStateReaderAndWriter,
    ) {
        let Ok(record) = self.transactions.get(&position, state);
        let Some(record) = record else {
            return;
        };
        let Ok(indexed) = self.tx_positions.get(&record.hash, state);
        if indexed == Some(position) {
            let Ok(()) = self.tx_positions.delete(&record.hash, state);
        }
        let chunks = record
            .tx_len
            .saturating_add(record.receipt_len)
            .div_ceil(CHUNK_BYTES);
        for chunk in 0..chunks {
            let Ok(chunk) = u32::try_from(chunk) else {
                break;
            };
            let at = ChunkPosition {
                block: position.block,
                index: position.index,
                chunk,
            };
            let Ok(()) = self.tx_chunks.delete(&at, state);
        }
        let Ok(()) = self.transactions.delete(&position, state);
    }
}

/// The ordered trie root of `leaves`: the empty trie's root if there are none.
fn ordered_root(leaves: &[Vec<u8>]) -> EvmHash {
    if leaves.is_empty() {
        return EMPTY_TRIE_ROOT;
    }
    alloy_consensus::proofs::ordered_trie_root_encoded(leaves).into()
}

/// The leaves of the block's pending transactions and receipts and the calls' gas prices, in
/// order. A transaction whose pieces are missing or inconsistent is left out (unreachable).
fn pending_leaves<S: Spec>(
    pending: &PendingBlock,
    state: &BlockState<'_, S>,
) -> (Vec<Vec<u8>>, Vec<Vec<u8>>, Vec<u128>) {
    let mut tx_leaves = Vec::new();
    let mut receipt_leaves = Vec::new();
    let mut gas_prices = Vec::new();
    for index in 0..pending.count {
        if let Some((tx_leaf, receipt_leaf, gas_price)) = pending_transaction(index, state) {
            tx_leaves.push(tx_leaf);
            receipt_leaves.push(receipt_leaf);
            gas_prices.push(gas_price);
        }
    }
    (tx_leaves, receipt_leaves, gas_prices)
}

/// The two leaves of transaction `index`: its chunks joined, then split at the transaction's
/// length. `None` if an entry or a chunk is missing or the lengths do not add up.
fn pending_transaction<S: Spec>(
    index: u64,
    state: &BlockState<'_, S>,
) -> Option<(Vec<u8>, Vec<u8>, u128)> {
    let entry = *state.cache_get::<PendingTxEntry>(&pending::entry_key(index))?;
    let total = entry.tx_len.checked_add(entry.receipt_len)?;
    let mut bytes = Vec::new();
    for chunk in 0..total.div_ceil(CHUNK_BYTES) {
        let chunk =
            state.cache_get::<Vec<u8>>(&pending::chunk_key(index, u32::try_from(chunk).ok()?))?;
        bytes.extend_from_slice(chunk);
    }
    if u64::try_from(bytes.len()).ok()? != total {
        return None;
    }
    let receipt_leaf = bytes.split_off(usize::try_from(entry.tx_len).ok()?);
    Some((bytes, receipt_leaf, entry.gas_price))
}
