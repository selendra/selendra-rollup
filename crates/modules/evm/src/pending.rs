//! The block's pending transactions and receipts (Phase 7 S4b, D8): what each `Execute` puts in
//! the per-block cache, and what the end hook reads back to build the header.
//!
//! The entries are plain data (no interior mutability) and are never state: they are not hashed,
//! proven or part of the witness. Each transaction's puts are journaled with it, so a call that
//! fails later, or a transaction the sequencer drops, leaves no entry.
//!
//! Keys are `Prefix::new(15, 255)` (the module's id and an item index no state item uses) and:
//! - `[0]`: the [`PendingBlock`] (3 bytes of key);
//! - `[1] ++ index (u64 BE)`: a [`PendingTxEntry`] (11 bytes);
//! - `[2] ++ index (u64 BE) ++ chunk (u32 BE)`: a `Vec<u8>` (15 bytes).
//!
//! A transaction's two leaves (the encoded transaction and the encoded receipt) are stored as
//! `tx_leaf ++ receipt_leaf`, cut in order into chunks of at most [`CHUNK_BYTES`]: one receipt
//! can hold more than 1 MiB of log data, above the size one cache put accepts.

use selendra_state::{CacheSize, Prefix, SlotKey};

/// The item index of the cache entries: no state item uses it (the module's state items are
/// `0..=16`).
pub const PENDING_CACHE_ITEM: u8 = 255;

/// The most bytes of one stored chunk: 2^19, so that every chunk, with its 8 bytes of length,
/// fits `MAX_STATE_VALUE_SIZE` (1 MiB) twice over.
pub const CHUNK_BYTES: u64 = 1 << 19;

/// The size a [`PendingBlock`] is charged for: `4 × 8 + 256`.
pub(crate) const PENDING_BLOCK_SIZE: u64 = 288;
/// The size a [`PendingTxEntry`] is charged for: `2 × 8`.
pub(crate) const PENDING_ENTRY_SIZE: u64 = 16;
/// The length of the key of the [`PendingBlock`]: the prefix (2) and `[0]`.
pub(crate) const BLOCK_KEY_BYTES: u64 = 3;
/// The length of the key of a [`PendingTxEntry`]: the prefix, a tag and the index.
pub(crate) const ENTRY_KEY_BYTES: u64 = 11;
/// The length of the key of a chunk: the prefix, a tag, the index and the chunk number.
pub(crate) const CHUNK_KEY_BYTES: u64 = 15;

const PREFIX: Prefix = Prefix::new(15, PENDING_CACHE_ITEM);

/// The key of the [`PendingBlock`]: `[15, 255, 0]`.
pub(crate) fn block_key() -> SlotKey {
    SlotKey::from_parts(&PREFIX, &[0])
}

/// The key of transaction `index`'s [`PendingTxEntry`]: `[15, 255, 1] ++ index (u64 BE)`.
pub(crate) fn entry_key(index: u64) -> SlotKey {
    let mut bytes = [0u8; 9];
    bytes[0] = 1;
    bytes[1..].copy_from_slice(&index.to_be_bytes());
    SlotKey::from_parts(&PREFIX, &bytes)
}

/// The key of chunk `chunk` of transaction `index`: `[15, 255, 2] ++ index (u64 BE) ++ chunk
/// (u32 BE)`.
pub(crate) fn chunk_key(index: u64, chunk: u32) -> SlotKey {
    let mut bytes = [0u8; 13];
    bytes[0] = 2;
    bytes[1..9].copy_from_slice(&index.to_be_bytes());
    bytes[9..].copy_from_slice(&chunk.to_be_bytes());
    SlotKey::from_parts(&PREFIX, &bytes)
}

/// The block's running totals, put after every transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PendingBlock {
    /// The block it belongs to: one of another number is treated as empty.
    pub(crate) number: u64,
    /// How many transactions are in the block.
    pub(crate) count: u64,
    /// The cumulative EVM gas the transactions used.
    pub(crate) gas_used: u64,
    /// The total log count (S9's log indexes).
    pub(crate) logs: u64,
    /// The OR of the receipts' blooms.
    pub(crate) bloom: [u8; 256],
}

impl PendingBlock {
    /// The empty block `number`.
    pub(crate) const fn empty(number: u64) -> Self {
        Self {
            number,
            count: 0,
            gas_used: 0,
            logs: 0,
            bloom: [0; 256],
        }
    }

    /// The pending block at height `height` out of what the cache held: what is not for this
    /// height reads as empty (this keeps the EVM block right if one checkpoint spans blocks).
    pub(crate) fn at_height(cached: Option<&Self>, height: u64) -> Self {
        match cached {
            Some(pending) if pending.number == height => pending.clone(),
            _ => Self::empty(height),
        }
    }
}

/// `288` bytes.
impl CacheSize for PendingBlock {
    fn cache_size(&self) -> u64 {
        PENDING_BLOCK_SIZE
    }
}

/// The lengths of one transaction's two leaves, and the gas price its call saw.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PendingTxEntry {
    /// The length of the encoded transaction.
    pub(crate) tx_len: u64,
    /// The length of the encoded receipt.
    pub(crate) receipt_len: u64,
    /// The call's `GASPRICE`, for the record (an `Execute`'s leaf holds only the base fee). Not
    /// part of the charged size (see [`CacheSize`] below).
    pub(crate) gas_price: u128,
}

/// `16` bytes: the two lengths. `gas_price` is left out on purpose: it serves only the native
/// record, so it does not change what a transaction is charged (or what the reserve for the
/// pending entries holds), and the memory it adds is 16 bytes per transaction of a bounded block.
impl CacheSize for PendingTxEntry {
    fn cache_size(&self) -> u64 {
        PENDING_ENTRY_SIZE
    }
}

/// The chunks `tx_leaf ++ receipt_leaf` is stored as: `⌈L / CHUNK_BYTES⌉` pieces of exactly
/// [`CHUNK_BYTES`] bytes but the last, each shrunk to its length (the charge is on `len`).
pub(crate) fn chunks(tx_leaf: &[u8], receipt_leaf: &[u8]) -> Vec<Vec<u8>> {
    let mut all = Vec::with_capacity(tx_leaf.len().saturating_add(receipt_leaf.len()));
    all.extend_from_slice(tx_leaf);
    all.extend_from_slice(receipt_leaf);
    let size = usize::try_from(CHUNK_BYTES).unwrap_or(usize::MAX);
    all.chunks(size)
        .map(|piece| {
            let mut chunk = piece.to_vec();
            chunk.shrink_to_fit();
            chunk
        })
        .collect()
}
