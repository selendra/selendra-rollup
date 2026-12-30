//! The native part of the end hook (Phase 7 S9, M1 and M3): the block's records, written into
//! accessory state from what the shared code already read.
//!
//! **It reads no User or Kernel state and puts nothing in the cache** (a read only the native
//! build makes would change the witness, which the zk guest would not replay). Its inputs are
//! the block's header and what `pending_leaves` returned, and its only state access is an
//! Accessory writer, so it cannot read state at all. Nothing here runs in the zk guest.

use alloy_primitives::Address;
use selendra_modules_api::ChainInfo;
use selendra_modules_api::Spec;
use selendra_modules_api::transaction::UniquenessData;
use selendra_primitives::EthereumAddress;
use selendra_state::{Accessory, StateWriter};

use crate::authenticate::rlp_facts;
use crate::pending;
use crate::read::decode_receipt;
use crate::types::OwnedSelendraTransaction;
use crate::{
    BlockRange, ChunkPosition, Evm, EvmBlockRecord, EvmHash, EvmHeader, EvmTxRecord,
    SELENDRA_TX_TYPE, TxPosition, effective_gas_price,
};

/// What a transaction leaf says that its record needs.
struct TxFacts {
    from: EthereumAddress,
    contract_address: Option<EthereumAddress>,
    effective_gas_price: u128,
}

/// `from.create(nonce)`: the address a creation by `from` with this nonce makes.
fn created_by(from: EthereumAddress, nonce: u64) -> EthereumAddress {
    Address::from(from).create(nonce).into()
}

/// The sender, the contract address and the effective gas price of the transaction leaf
/// `tx_leaf` (M4, M5, M6): decoded by its first byte, as the authenticator does. A leaf that
/// does not decode or recover (unreachable: the authenticator accepted it) has `from` zero, no
/// contract address and the base fee as its price. `gas_price` is what the call saw: an
/// `Execute`'s record takes it, as its leaf holds only the base fee (P8-64).
fn tx_facts(tx_leaf: &[u8], base_fee: u64, gas_price: u128) -> TxFacts {
    let unknown = TxFacts {
        from: EthereumAddress::new([0; 20]),
        contract_address: None,
        effective_gas_price: u128::from(base_fee),
    };
    match tx_leaf.first() {
        Some(&SELENDRA_TX_TYPE) => match OwnedSelendraTransaction::decode(tx_leaf) {
            Ok(tx) => TxFacts {
                from: tx.from,
                // A creation needs a nonce (S4a): any other uniqueness has no address.
                contract_address: match (tx.to, tx.uniqueness) {
                    (None, UniquenessData::Nonce(nonce)) => Some(created_by(tx.from, nonce)),
                    _ => None,
                },
                effective_gas_price: gas_price,
            },
            Err(_) => unknown,
        },
        Some(0xc0..=0xff | 0x01 | 0x02) => match rlp_facts(tx_leaf) {
            Ok(facts) => TxFacts {
                from: facts.from,
                contract_address: facts
                    .to
                    .is_none()
                    .then(|| created_by(facts.from, facts.nonce)),
                effective_gas_price: effective_gas_price(
                    base_fee,
                    facts.max_fee_per_gas,
                    facts.max_priority_fee_per_gas,
                )
                .unwrap_or_else(|| u128::from(base_fee)),
            },
            Err(_) => unknown,
        },
        _ => unknown,
    }
}

/// The record of one transaction: its leaves' derived fields. `previous_cumulative` is the
/// previous receipt's cumulative gas and `logs_before` the logs the block's earlier receipts
/// hold; the next values are returned with the record.
fn tx_record(
    tx_leaf: &[u8],
    receipt_leaf: &[u8],
    base_fee: u64,
    gas_price: u128,
    previous_cumulative: u64,
    logs_before: u64,
) -> (EvmTxRecord, u64, u64) {
    let facts = tx_facts(tx_leaf, base_fee, gas_price);
    // An unreadable receipt (unreachable) used no gas and has no logs.
    let (cumulative, log_count) =
        decode_receipt(receipt_leaf).map_or((previous_cumulative, 0), |r| {
            (
                r.cumulative_gas_used,
                u64::try_from(r.logs.len()).unwrap_or(u64::MAX),
            )
        });
    let record = EvmTxRecord {
        hash: EvmHash::keccak256(tx_leaf),
        from: facts.from,
        contract_address: facts.contract_address,
        gas_used: cumulative.saturating_sub(previous_cumulative),
        effective_gas_price: facts.effective_gas_price,
        log_index_start: logs_before,
        tx_len: u64::try_from(tx_leaf.len()).unwrap_or(u64::MAX),
        receipt_len: u64::try_from(receipt_leaf.len()).unwrap_or(u64::MAX),
    };
    (record, cumulative, logs_before.saturating_add(log_count))
}

impl<S: Spec, C: ChainInfo<S>> Evm<S, C> {
    /// Writes block 0's record (M12) from its sealed header: the block record (no transactions),
    /// its hash's index entry and the range `{0, 0}`. Called by the begin hook of block 1 when it
    /// seals `head`; it takes only the values in hand and an Accessory writer, like
    /// [`record_block`](Self::record_block) (M3). Genesis does not write it: a native-only write
    /// through the metered genesis accessor would charge gas the guest does not.
    ///
    /// # Errors
    /// A write failed (never, on the begin hook's infallible state).
    pub(crate) fn record_genesis_block<W: StateWriter<Accessory>>(
        &mut self,
        sealed: &EvmHeader,
        state: &mut W,
    ) -> Result<(), W::Error> {
        self.blocks.set(
            &0,
            &EvmBlockRecord {
                header: *sealed,
                tx_count: 0,
            },
            state,
        )?;
        self.block_numbers.set(&sealed.hash(), &0, state)?;
        self.block_range
            .set(&BlockRange { first: 0, last: 0 }, state)
    }

    /// Writes block `header.number`'s records (M1): each transaction's record, its chunks and its
    /// hash index entry, then the unsealed block (the header with a zero state root, and the
    /// transaction count). The finalize hook seals it.
    ///
    /// `tx_leaves` and `receipt_leaves` are the vectors the header's roots were computed from, in
    /// order, so positions, log indexes and the roots agree; `gas_prices` are the calls', in the
    /// same order. The writes are bounded by them.
    ///
    /// # Errors
    /// A write failed (never, on the end hook's infallible state).
    pub(crate) fn record_block<W: StateWriter<Accessory>>(
        &mut self,
        header: &EvmHeader,
        tx_leaves: &[Vec<u8>],
        receipt_leaves: &[Vec<u8>],
        gas_prices: &[u128],
        state: &mut W,
    ) -> Result<(), W::Error> {
        let block = header.number;
        let mut cumulative = 0u64;
        let mut logs = 0u64;
        for (index, ((tx_leaf, receipt_leaf), &gas_price)) in
            (0u64..).zip(tx_leaves.iter().zip(receipt_leaves).zip(gas_prices))
        {
            let (record, next_cumulative, next_logs) = tx_record(
                tx_leaf,
                receipt_leaf,
                header.base_fee,
                gas_price,
                cumulative,
                logs,
            );
            cumulative = next_cumulative;
            logs = next_logs;
            let position = TxPosition { block, index };
            self.transactions.set(&position, &record, state)?;
            for (chunk, bytes) in (0u32..).zip(pending::chunks(tx_leaf, receipt_leaf)) {
                let at = ChunkPosition {
                    block,
                    index,
                    chunk,
                };
                self.tx_chunks.set(&at, &bytes, state)?;
            }
            self.tx_positions.set(&record.hash, &position, state)?;
        }
        let tx_count = u64::try_from(tx_leaves.len().min(receipt_leaves.len())).unwrap_or(u64::MAX);
        self.unsealed_block.set(
            &EvmBlockRecord {
                header: *header,
                tx_count,
            },
            state,
        )
    }
}
