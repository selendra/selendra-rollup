//! The read functions over the EVM block history (Phase 7 S9, M8-M11): what Phase 13's JSON-RPC
//! calls. They return Selendra's records (never RPC types, JSON or tags), read Accessory state
//! only, and are native only, except the pure functions ([`block_rewards`],
//! [`suggested_gas_price`]) and the types.
//!
//! Absent and pruned read as `None`. No function panics; every loop is bounded by a constant, by
//! a stored count or by the block range of the query.

use alloy_primitives::Log;
#[cfg(feature = "native")]
use alloy_primitives::{Bloom, BloomInput};
use selendra_primitives::EthereumAddress;

use crate::{EvmHash, EvmTxRecord, TxPosition};

/// The most blocks a log query spans: `to − from + 1` (M9).
pub const MAX_LOG_BLOCK_RANGE: u64 = 10_000;
/// The most logs a query returns: more is an error, not a truncation (M9).
pub const MAX_LOG_RESULTS: usize = 10_000;
/// The most bytes of logs a query returns: more is an error, not a truncation. A log counts
/// `20 + 32 × topics + data` bytes (its address, topics and data).
pub const MAX_LOG_RESULT_BYTES: usize = 32 * 1024 * 1024;
/// The most addresses a log filter lists (geth's limit).
pub const MAX_LOG_FILTER_ADDRESSES: usize = 1_000;
/// The most topics a log filter lists per position (geth's limit).
pub const MAX_LOG_FILTER_TOPICS: usize = 1_000;
/// The most blocks a fee history spans: more is capped (M10), like geth.
pub const MAX_FEE_HISTORY_BLOCKS: u64 = 1_024;
/// The most percentiles a fee history takes.
pub const MAX_FEE_HISTORY_PERCENTILES: usize = 100;
/// The percentiles are in basis points: 10,000 is the 100th.
const PERCENTILE_BIPS: u32 = 10_000;

/// The priority fee per gas Selendra suggests (M11): zero. There is no tip auction: the
/// preferred sequencer includes transactions in arrival order. Phase 11 TODO: if the sequencer
/// orders by tip, switch to a percentile oracle over the fee history.
pub const SUGGESTED_PRIORITY_FEE_PER_GAS: u128 = 0;

/// The gas price Selendra suggests for the next block: its base fee plus
/// [`SUGGESTED_PRIORITY_FEE_PER_GAS`] (M11).
pub fn suggested_gas_price(next_base_fee: u64) -> u128 {
    u128::from(next_base_fee).saturating_add(SUGGESTED_PRIORITY_FEE_PER_GAS)
}

/// A transaction's receipt as stored in its leaf (`[type byte] ++ rlp([status, cumulative_gas_used,
/// logs_bloom, logs])`, no type byte for a legacy transaction's).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvmReceipt {
    /// The transaction's EIP-2718 type (`0` for a legacy transaction, `0x53` for an `Execute`).
    pub tx_type: u8,
    /// Whether the transaction succeeded (receipt status `1`).
    pub success: bool,
    /// The EVM gas the block had used up to and including this transaction.
    pub cumulative_gas_used: u64,
    /// The receipt's logs bloom.
    pub logs_bloom: [u8; 256],
    /// The transaction's logs, in execution order.
    pub logs: Vec<Log>,
}

/// A transaction of the block history with its receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvmTransaction {
    /// Where the transaction is.
    pub position: TxPosition,
    /// The hash of the block it is in.
    pub block_hash: EvmHash,
    /// Its record: the hash, the sender and the other derived fields.
    pub record: EvmTxRecord,
    /// The transaction's EIP-2718 leaf: the signed bytes of an `Rlp` call, a Selendra
    /// transaction (type `0x53`) for an `Execute`.
    pub tx: Vec<u8>,
    /// The receipt.
    pub receipt: EvmReceipt,
}

/// Which logs a query asks for: a block range, addresses and four topic positions.
///
/// An empty address list and an empty topic list for a position match anything. Otherwise the
/// log's address must be in `addresses` and, for each position with topics, the log must have a
/// topic at that position that is among them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogFilter {
    /// The first block (inclusive).
    pub from_block: u64,
    /// The last block (inclusive).
    pub to_block: u64,
    /// The emitting addresses (at most [`MAX_LOG_FILTER_ADDRESSES`]).
    pub addresses: Vec<EthereumAddress>,
    /// The topics wanted at positions 0 to 3 (each at most [`MAX_LOG_FILTER_TOPICS`]).
    pub topics: [Vec<EvmHash>; 4],
}

/// A log with where it was emitted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvmLog {
    /// The emitting contract.
    pub address: EthereumAddress,
    /// The topics (at most four).
    pub topics: Vec<EvmHash>,
    /// The data.
    pub data: Vec<u8>,
    /// The block's number.
    pub block_number: u64,
    /// The block's hash.
    pub block_hash: EvmHash,
    /// The transaction's hash.
    pub tx_hash: EvmHash,
    /// The transaction's index in the block.
    pub tx_index: u64,
    /// The log's index in the block (all the block's logs, in order).
    pub log_index: u64,
}

/// Why a log query was refused. The checks run in this order.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LogQueryError {
    /// `from_block` is above `to_block`.
    #[error("the first block {from} is above the last block {to}")]
    InvalidRange {
        /// The first block asked for.
        from: u64,
        /// The last block asked for.
        to: u64,
    },
    /// The range spans more than [`MAX_LOG_BLOCK_RANGE`] (10,000) blocks.
    #[error("the range {from}..={to} spans more than {MAX_LOG_BLOCK_RANGE} blocks")]
    RangeTooLarge {
        /// The first block asked for.
        from: u64,
        /// The last block asked for.
        to: u64,
    },
    /// The filter lists more than [`MAX_LOG_FILTER_ADDRESSES`] (1,000) addresses.
    #[error("the filter lists {len} addresses, more than {MAX_LOG_FILTER_ADDRESSES}")]
    TooManyAddresses {
        /// How many it lists.
        len: usize,
    },
    /// A topic position lists more than [`MAX_LOG_FILTER_TOPICS`] (1,000) topics.
    #[error("topic position {position} lists {len} topics, more than {MAX_LOG_FILTER_TOPICS}")]
    TooManyTopics {
        /// The position (0 to 3).
        position: usize,
        /// How many topics it lists.
        len: usize,
    },
    /// No block is recorded, or the range ends after the newest sealed block.
    #[error("the range ends after the newest recorded block ({last:?})")]
    BeyondHead {
        /// The newest sealed block, if any.
        last: Option<u64>,
    },
    /// The range starts before the oldest block kept.
    #[error("the range starts before the oldest recorded block {first}")]
    Pruned {
        /// The oldest block kept.
        first: u64,
    },
    /// More than [`MAX_LOG_RESULTS`] (10,000) logs match.
    #[error("more than {MAX_LOG_RESULTS} logs match")]
    TooManyResults,
    /// The matching logs hold more than [`MAX_LOG_RESULT_BYTES`] (32 MiB): each counts
    /// `20 + 32 × topics + data` bytes.
    #[error("the matching logs hold more than {MAX_LOG_RESULT_BYTES} bytes")]
    TooManyResultBytes,
}

/// Why a fee history was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FeeHistoryError {
    /// More than [`MAX_FEE_HISTORY_PERCENTILES`] (100) percentiles.
    #[error("{len} percentiles, more than {MAX_FEE_HISTORY_PERCENTILES}")]
    TooManyPercentiles {
        /// How many were asked for.
        len: usize,
    },
    /// A percentile is above 10,000 basis points, or below the one before it.
    #[error("percentile {index} is not in 0..=10000 basis points and non-decreasing")]
    InvalidPercentile {
        /// The index of the offending percentile.
        index: usize,
    },
    /// A block of the history is not recorded (the newest asked for, or one inside the range).
    #[error("block {number} is not recorded")]
    BlockNotFound {
        /// The block's number.
        number: u64,
    },
}

/// A fee history (`eth_feeHistory`'s source), in Selendra's types.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvmFeeHistory {
    /// The oldest block of the history (`0` for an empty one).
    pub oldest_block: u64,
    /// The base fee of each block, then the next block's (one more than the blocks).
    pub base_fees: Vec<u64>,
    /// Each block's `(gas_used, gas_limit)`: the gas used ratio is their quotient (Phase 13
    /// divides).
    pub gas_used_and_limit: Vec<(u64, u64)>,
    /// Each block's rewards at the percentiles asked for, per gas (`None` if none were).
    pub rewards: Option<Vec<Vec<u128>>>,
}

/// The rewards of one block at `percentiles_bips` (geth's `oracle.processBlock`).
///
/// `transactions` are the block's `(tip, gas_used)` pairs in position order, `tip` being the
/// effective gas price less the base fee. An empty block has zeros. Otherwise they are sorted
/// by tip, ascending (ties by position), and for each percentile `p` (in basis points):
/// `threshold = ⌊block_gas_used × p / 10,000⌋`; walk from the first with `sum = gas_used[0]`
/// while `sum < threshold` and there is a next one, adding its gas; the reward is the tip where
/// the walk stops. Integers only.
pub fn block_rewards(
    percentiles_bips: &[u32],
    block_gas_used: u64,
    transactions: &[(u128, u64)],
) -> Vec<u128> {
    if transactions.is_empty() {
        return vec![0; percentiles_bips.len()];
    }
    let mut sorted: Vec<(u128, u64)> = transactions.to_vec();
    // Stable: equal tips keep their positions' order.
    sorted.sort_by_key(|(tip, _)| *tip);
    percentiles_bips
        .iter()
        .map(|percentile| {
            let threshold = u128::from(block_gas_used).saturating_mul(u128::from(*percentile))
                / u128::from(PERCENTILE_BIPS);
            let mut index = 0usize;
            let mut sum = sorted.first().map_or(0, |(_, gas)| u128::from(*gas));
            while sum < threshold && index.saturating_add(1) < sorted.len() {
                index = index.saturating_add(1);
                sum = sum.saturating_add(sorted.get(index).map_or(0, |(_, gas)| u128::from(*gas)));
            }
            sorted.get(index).map_or(0, |(tip, _)| *tip)
        })
        .collect()
}

/// Whether a log matches the filter's addresses and topics (not its block range).
#[cfg(feature = "native")]
fn log_matches(filter: &LogFilter, log: &Log) -> bool {
    if !filter.addresses.is_empty()
        && !filter
            .addresses
            .iter()
            .any(|address| address.as_bytes() == log.address.as_slice())
    {
        return false;
    }
    filter.topics.iter().enumerate().all(|(position, wanted)| {
        wanted.is_empty()
            || log
                .data
                .topics()
                .get(position)
                .is_some_and(|topic| wanted.iter().any(|wanted| wanted.to_bytes() == topic.0))
    })
}

/// Whether a block header's bloom is all zero: the block has no logs.
#[cfg(feature = "native")]
fn bloom_is_empty(bloom: &[u8; 256]) -> bool {
    bloom.iter().all(|byte| *byte == 0)
}

/// Whether `bloom` may hold a log matching the filter: some wanted address, and for each
/// position with topics some wanted topic, is in it. A false negative is impossible.
#[cfg(feature = "native")]
fn bloom_may_match(bloom: &Bloom, filter: &LogFilter) -> bool {
    let address = filter.addresses.is_empty()
        || filter
            .addresses
            .iter()
            .any(|address| bloom.contains_input(BloomInput::Raw(address.as_bytes())));
    address
        && filter.topics.iter().all(|wanted| {
            wanted.is_empty()
                || wanted
                    .iter()
                    .any(|topic| bloom.contains_input(BloomInput::Raw(topic.as_ref())))
        })
}

/// What a log counts towards [`MAX_LOG_RESULT_BYTES`]: its address, topics and data.
#[cfg(feature = "native")]
fn log_result_bytes(log: &Log) -> usize {
    20usize
        .saturating_add(32usize.saturating_mul(log.data.topics().len()))
        .saturating_add(log.data.data.len())
}

/// Where a transaction's receipt leaf is in its chunks: `(first chunk, end chunk, offset)`, the
/// receipt starting `offset` bytes into the first chunk and ending in the chunk before the end.
/// `None` if the lengths overflow.
#[cfg(feature = "native")]
pub(crate) fn receipt_chunks(tx_len: u64, receipt_len: u64) -> Option<(u64, u64, u64)> {
    let total = tx_len.checked_add(receipt_len)?;
    Some((
        tx_len / crate::CHUNK_BYTES,
        total.div_ceil(crate::CHUNK_BYTES),
        tx_len % crate::CHUNK_BYTES,
    ))
}

/// The receipt in a receipt leaf: `None` if it is not exactly one.
#[cfg(feature = "native")]
pub(crate) fn decode_receipt(leaf: &[u8]) -> Option<EvmReceipt> {
    use alloy_consensus::{Receipt, ReceiptWithBloom};
    use alloy_rlp::Decodable;

    let (&first, rest) = leaf.split_first()?;
    // A list header starts a legacy receipt; anything else is the type byte.
    let (tx_type, mut buf) = if first >= 0xc0 {
        (0, leaf)
    } else {
        (first, rest)
    };
    let decoded = <ReceiptWithBloom<Receipt<Log>> as Decodable>::decode(&mut buf).ok()?;
    if !buf.is_empty() {
        return None;
    }
    Some(EvmReceipt {
        tx_type,
        success: decoded.receipt.status.coerce_status(),
        cumulative_gas_used: decoded.receipt.cumulative_gas_used,
        logs_bloom: decoded.logs_bloom.0.0,
        logs: decoded.receipt.logs,
    })
}

#[cfg(feature = "native")]
mod native {
    use core::convert::Infallible;

    use alloy_primitives::Bloom;
    use selendra_modules_api::{ChainInfo, Spec};
    use selendra_state::{Accessory, StateReader};

    use super::{
        EvmFeeHistory, EvmLog, EvmReceipt, EvmTransaction, FeeHistoryError, LogFilter,
        LogQueryError, MAX_FEE_HISTORY_BLOCKS, MAX_FEE_HISTORY_PERCENTILES, MAX_LOG_BLOCK_RANGE,
        MAX_LOG_FILTER_ADDRESSES, MAX_LOG_FILTER_TOPICS, MAX_LOG_RESULT_BYTES, MAX_LOG_RESULTS,
        PERCENTILE_BIPS, block_rewards, bloom_is_empty, bloom_may_match, decode_receipt,
        log_matches, log_result_bytes, receipt_chunks,
    };
    use crate::{
        BlockRange, CHUNK_BYTES, ChunkPosition, Evm, EvmBlockRecord, EvmHash, EvmTxRecord,
        TxPosition,
    };

    impl<S: Spec, C: ChainInfo<S>> Evm<S, C> {
        /// The range of sealed blocks whose records are kept; `None` before the first block is
        /// sealed.
        pub fn block_range(
            &self,
            state: &mut impl StateReader<Accessory, Error = Infallible>,
        ) -> Option<BlockRange> {
            self.block_range.get(state).ok().flatten()
        }

        /// The newest sealed block's number.
        pub fn latest_block_number(
            &self,
            state: &mut impl StateReader<Accessory, Error = Infallible>,
        ) -> Option<u64> {
            self.block_range(state).map(|range| range.last)
        }

        /// The sealed block `number`: `None` if it is absent or pruned.
        pub fn block_by_number(
            &self,
            number: u64,
            state: &mut impl StateReader<Accessory, Error = Infallible>,
        ) -> Option<EvmBlockRecord> {
            self.blocks.get(&number, state).ok().flatten()
        }

        /// The sealed block with this hash: `None` if it is unknown, pruned, or the index entry
        /// does not lead to a block with this hash.
        pub fn block_by_hash(
            &self,
            hash: &EvmHash,
            state: &mut impl StateReader<Accessory, Error = Infallible>,
        ) -> Option<EvmBlockRecord> {
            let number = self.block_numbers.get(hash, state).ok().flatten()?;
            self.block_by_number(number, state)
                .filter(|record| record.header.hash() == *hash)
        }

        /// The transaction at `position` with its receipt: `None` if the transaction or its
        /// block is absent or pruned, the index is not below the block's `tx_count`, or any
        /// piece is missing or inconsistent.
        pub fn transaction_at(
            &self,
            position: TxPosition,
            state: &mut impl StateReader<Accessory, Error = Infallible>,
        ) -> Option<EvmTransaction> {
            let block = self.block_by_number(position.block, state)?;
            // A record past the block's count is a leftover of an earlier run of the height.
            if position.index >= block.tx_count {
                return None;
            }
            self.transaction_in(position, block.header.hash(), state)
        }

        /// The transaction with this hash: `None` if it is unknown or pruned.
        pub fn transaction_by_hash(
            &self,
            hash: &EvmHash,
            state: &mut impl StateReader<Accessory, Error = Infallible>,
        ) -> Option<EvmTransaction> {
            let position = self.tx_positions.get(hash, state).ok().flatten()?;
            self.transaction_at(position, state)
                .filter(|transaction| transaction.record.hash == *hash)
        }

        /// The transactions of block `number`, in order (`tx_count` of them): `None` if the
        /// block is absent or pruned or any transaction is missing.
        pub fn block_transactions(
            &self,
            number: u64,
            state: &mut impl StateReader<Accessory, Error = Infallible>,
        ) -> Option<Vec<EvmTransaction>> {
            let block = self.block_by_number(number, state)?;
            let hash = block.header.hash();
            let mut transactions = Vec::new();
            for index in 0..block.tx_count {
                let position = TxPosition {
                    block: number,
                    index,
                };
                transactions.push(self.transaction_in(position, hash, state)?);
            }
            Some(transactions)
        }

        /// The transaction at `position` of the block with hash `block_hash`.
        fn transaction_in(
            &self,
            position: TxPosition,
            block_hash: EvmHash,
            state: &mut impl StateReader<Accessory, Error = Infallible>,
        ) -> Option<EvmTransaction> {
            let record = self.transactions.get(&position, state).ok().flatten()?;
            self.assemble(position, block_hash, record, state)
        }

        /// Reads a transaction's chunks, joins them, splits them at `tx_len` and decodes the
        /// receipt. `None` if a chunk is missing or the lengths or the receipt do not fit.
        fn assemble(
            &self,
            position: TxPosition,
            block_hash: EvmHash,
            record: EvmTxRecord,
            state: &mut impl StateReader<Accessory, Error = Infallible>,
        ) -> Option<EvmTransaction> {
            let total = record.tx_len.checked_add(record.receipt_len)?;
            let mut bytes = Vec::new();
            for chunk in 0..total.div_ceil(CHUNK_BYTES) {
                let at = ChunkPosition {
                    block: position.block,
                    index: position.index,
                    chunk: u32::try_from(chunk).ok()?,
                };
                bytes.extend_from_slice(&self.tx_chunks.get(&at, state).ok().flatten()?);
            }
            if u64::try_from(bytes.len()).ok()? != total {
                return None;
            }
            let receipt_leaf = bytes.split_off(usize::try_from(record.tx_len).ok()?);
            let receipt: EvmReceipt = decode_receipt(&receipt_leaf)?;
            Some(EvmTransaction {
                position,
                block_hash,
                record,
                tx: bytes,
                receipt,
            })
        }

        /// The logs matching `filter`, in block, transaction and log order.
        ///
        /// A block whose header bloom is empty (no logs) or cannot match is skipped without
        /// reading its transactions. A transaction whose log count is known to be zero (the next
        /// record's first log index equals its own; the last transaction of a block is always
        /// read) or whose receipt's bloom cannot match is skipped too, and a transaction's logs
        /// are read from its receipt's chunks only, not its leaf.
        ///
        /// # Errors
        /// The filter is refused, in this order: [`LogQueryError::InvalidRange`],
        /// [`RangeTooLarge`](LogQueryError::RangeTooLarge),
        /// [`TooManyAddresses`](LogQueryError::TooManyAddresses),
        /// [`TooManyTopics`](LogQueryError::TooManyTopics),
        /// [`BeyondHead`](LogQueryError::BeyondHead), [`Pruned`](LogQueryError::Pruned); or more
        /// than 10,000 logs ([`TooManyResults`](LogQueryError::TooManyResults)) or more than
        /// 32 MiB of logs ([`TooManyResultBytes`](LogQueryError::TooManyResultBytes), a log
        /// counting `20 + 32 × topics + data` bytes) match.
        pub fn logs(
            &self,
            filter: &LogFilter,
            state: &mut impl StateReader<Accessory, Error = Infallible>,
        ) -> Result<Vec<EvmLog>, LogQueryError> {
            self.logs_capped(filter, MAX_LOG_RESULTS, MAX_LOG_RESULT_BYTES, state)
        }

        /// [`logs`](Self::logs) with the result caps as parameters (tests reach them without
        /// 32 MiB of logs).
        pub(crate) fn logs_capped(
            &self,
            filter: &LogFilter,
            max_results: usize,
            max_bytes: usize,
            state: &mut impl StateReader<Accessory, Error = Infallible>,
        ) -> Result<Vec<EvmLog>, LogQueryError> {
            let (from, to) = (filter.from_block, filter.to_block);
            if from > to {
                return Err(LogQueryError::InvalidRange { from, to });
            }
            // `to >= from`: no underflow; `to − from + 1 > MAX` without the overflow of `+ 1`.
            if to - from >= MAX_LOG_BLOCK_RANGE {
                return Err(LogQueryError::RangeTooLarge { from, to });
            }
            if filter.addresses.len() > MAX_LOG_FILTER_ADDRESSES {
                return Err(LogQueryError::TooManyAddresses {
                    len: filter.addresses.len(),
                });
            }
            for (position, topics) in filter.topics.iter().enumerate() {
                if topics.len() > MAX_LOG_FILTER_TOPICS {
                    return Err(LogQueryError::TooManyTopics {
                        position,
                        len: topics.len(),
                    });
                }
            }
            let range = self.block_range(state);
            let Some(range) = range.filter(|range| to <= range.last) else {
                return Err(LogQueryError::BeyondHead {
                    last: self.latest_block_number(state),
                });
            };
            if from < range.first {
                return Err(LogQueryError::Pruned { first: range.first });
            }

            let mut logs = Vec::new();
            let mut bytes = 0usize;
            for number in from..=to {
                let Some(block) = self.block_by_number(number, state) else {
                    continue;
                };
                if block.tx_count == 0
                    || bloom_is_empty(&block.header.logs_bloom)
                    || !bloom_may_match(&Bloom::new(block.header.logs_bloom), filter)
                {
                    continue;
                }
                let block_hash = block.header.hash();
                let mut current = self.tx_record_at(number, 0, state);
                for index in 0..block.tx_count {
                    // `index < tx_count`: no overflow.
                    let next = index
                        .checked_add(1)
                        .filter(|next| *next < block.tx_count)
                        .and_then(|next| self.tx_record_at(number, next, state));
                    let record = std::mem::replace(&mut current, next);
                    let Some(record) = record else {
                        continue;
                    };
                    // The next transaction's first log index less this one's is its log count.
                    if current.as_ref().is_some_and(|next| {
                        next.log_index_start.saturating_sub(record.log_index_start) == 0
                    }) {
                        continue;
                    }
                    let position = TxPosition {
                        block: number,
                        index,
                    };
                    let Some(receipt) = self.receipt_of(position, &record, state) else {
                        continue;
                    };
                    if !bloom_may_match(&Bloom::new(receipt.logs_bloom), filter) {
                        continue;
                    }
                    for (offset, log) in (0u64..).zip(&receipt.logs) {
                        if !log_matches(filter, log) {
                            continue;
                        }
                        bytes = bytes.saturating_add(log_result_bytes(log));
                        if logs.len() >= max_results {
                            return Err(LogQueryError::TooManyResults);
                        }
                        if bytes > max_bytes {
                            return Err(LogQueryError::TooManyResultBytes);
                        }
                        logs.push(EvmLog {
                            address: log.address.into(),
                            topics: log.data.topics().iter().map(|t| (*t).into()).collect(),
                            data: log.data.data.to_vec(),
                            block_number: number,
                            block_hash,
                            tx_hash: record.hash,
                            tx_index: index,
                            log_index: record.log_index_start.saturating_add(offset),
                        });
                    }
                }
            }
            Ok(logs)
        }

        /// The record of the transaction at `index` of block `block`.
        fn tx_record_at(
            &self,
            block: u64,
            index: u64,
            state: &mut impl StateReader<Accessory, Error = Infallible>,
        ) -> Option<EvmTxRecord> {
            self.transactions
                .get(&TxPosition { block, index }, state)
                .ok()
                .flatten()
        }

        /// A transaction's receipt, read from its receipt's chunks only (from the one the
        /// receipt starts in): `None` if a chunk is missing or the lengths or the receipt do
        /// not fit.
        fn receipt_of(
            &self,
            position: TxPosition,
            record: &EvmTxRecord,
            state: &mut impl StateReader<Accessory, Error = Infallible>,
        ) -> Option<EvmReceipt> {
            let (first, end, offset) = receipt_chunks(record.tx_len, record.receipt_len)?;
            let mut bytes = Vec::new();
            for chunk in first..end {
                let at = ChunkPosition {
                    block: position.block,
                    index: position.index,
                    chunk: u32::try_from(chunk).ok()?,
                };
                bytes.extend_from_slice(&self.tx_chunks.get(&at, state).ok().flatten()?);
            }
            // The chunks hold the receipt after `offset` bytes of the transaction's tail.
            let receipt_leaf = bytes.get(usize::try_from(offset).ok()?..)?;
            if u64::try_from(receipt_leaf.len()).ok()? != record.receipt_len {
                return None;
            }
            decode_receipt(receipt_leaf)
        }

        /// The fee history of the `block_count` blocks ending at `newest` (`eth_feeHistory`).
        ///
        /// `block_count` is capped at 1,024 and `0` gives an empty history. `percentiles_bips`
        /// are in basis points (`0..=10_000`, non-decreasing, at most 100); the rewards are
        /// computed as geth does ([`block_rewards`]). The history starts at the older of the
        /// count's first block and the oldest block kept. The last base fee is the next block's
        /// if it is recorded, else `next_base_fee` (the caller knows it from the chain state).
        ///
        /// # Errors
        /// More than 100 percentiles, a percentile above 10,000 or below the one before it, or
        /// `newest` (or a block between) not recorded.
        pub fn fee_history(
            &self,
            block_count: u64,
            newest: u64,
            percentiles_bips: &[u32],
            next_base_fee: u64,
            state: &mut impl StateReader<Accessory, Error = Infallible>,
        ) -> Result<EvmFeeHistory, FeeHistoryError> {
            if block_count == 0 {
                return Ok(EvmFeeHistory {
                    oldest_block: 0,
                    base_fees: Vec::new(),
                    gas_used_and_limit: Vec::new(),
                    rewards: None,
                });
            }
            if percentiles_bips.len() > MAX_FEE_HISTORY_PERCENTILES {
                return Err(FeeHistoryError::TooManyPercentiles {
                    len: percentiles_bips.len(),
                });
            }
            let mut previous = 0;
            for (index, percentile) in percentiles_bips.iter().enumerate() {
                if *percentile > PERCENTILE_BIPS || *percentile < previous {
                    return Err(FeeHistoryError::InvalidPercentile { index });
                }
                previous = *percentile;
            }
            let newest_block = self
                .block_by_number(newest, state)
                .ok_or(FeeHistoryError::BlockNotFound { number: newest })?;
            let count = block_count.min(MAX_FEE_HISTORY_BLOCKS);
            // `count >= 1`: no underflow.
            let wanted_oldest = newest.saturating_sub(count - 1);
            let oldest = self
                .block_range(state)
                .map_or(wanted_oldest, |range| wanted_oldest.max(range.first));

            let mut base_fees = Vec::new();
            let mut gas_used_and_limit = Vec::new();
            let mut rewards = Vec::new();
            for number in oldest..=newest {
                let block = if number == newest {
                    newest_block
                } else {
                    self.block_by_number(number, state)
                        .ok_or(FeeHistoryError::BlockNotFound { number })?
                };
                let header = block.header;
                base_fees.push(header.base_fee);
                gas_used_and_limit.push((header.gas_used, header.gas_limit));
                if !percentiles_bips.is_empty() {
                    let mut tips = Vec::new();
                    for index in 0..block.tx_count {
                        let position = TxPosition {
                            block: number,
                            index,
                        };
                        if let Some(record) = self.transactions.get(&position, state).ok().flatten()
                        {
                            let tip = record
                                .effective_gas_price
                                .saturating_sub(u128::from(header.base_fee));
                            tips.push((tip, record.gas_used));
                        }
                    }
                    rewards.push(block_rewards(percentiles_bips, header.gas_used, &tips));
                }
            }
            let next_fee = newest
                .checked_add(1)
                .and_then(|next| self.block_by_number(next, state))
                .map_or(next_base_fee, |block| block.header.base_fee);
            base_fees.push(next_fee);
            Ok(EvmFeeHistory {
                oldest_block: oldest,
                base_fees,
                gas_used_and_limit,
                rewards: (!percentiles_bips.is_empty()).then_some(rewards),
            })
        }
    }
}

#[cfg(all(test, feature = "native"))]
mod tests {
    use super::receipt_chunks;
    use crate::CHUNK_BYTES as C;

    /// P7-68 (d): where a receipt starts: the chunk `⌊tx_len / CHUNK_BYTES⌋`, `tx_len mod
    /// CHUNK_BYTES` bytes in; and where its chunks end.
    #[test]
    fn the_receipt_chunks_by_hand() {
        assert_eq!(receipt_chunks(10, 20), Some((0, 1, 10)));
        assert_eq!(receipt_chunks(C - 1, 1), Some((0, 1, C - 1)));
        // The leaf ends on a chunk boundary: the receipt is the next chunk's.
        assert_eq!(receipt_chunks(C, 5), Some((1, 2, 0)));
        assert_eq!(receipt_chunks(C + 3, C), Some((1, 3, 3)));
        assert_eq!(receipt_chunks(5, C), Some((0, 2, 5)));
        assert_eq!(receipt_chunks(u64::MAX, 1), None);
    }
}
