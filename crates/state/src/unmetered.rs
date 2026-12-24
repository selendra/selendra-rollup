//! The record of refused unmetered writes.
//!
//! Metered writes above [`MAX_STATE_VALUE_SIZE`](crate::metered::MAX_STATE_VALUE_SIZE) fail
//! with `ValueTooLarge`. Unmetered writes (the kernel's, block hooks', a settlement's) cannot
//! fail, and a panic would halt the chain, so an oversized one is **refused and recorded**, in
//! every build, natively and in the zk guest alike: it is not applied (state, journal and
//! per-block cache stay as they were), the writer still returns `Ok(())`, and the
//! [`StateCheckpoint`](crate::StateCheckpoint) keeps the first refused write and a count
//! ([`RefusedWrites`]) for the state transition function to act on.
//!
//! The record says what was attempted: no discard, revert or refresh clears it, and it is dropped
//! with the checkpoint. It is an in-memory diagnostic, never state, so it has no codec.
//!
//! A [`TxScratchpad`](crate::TxScratchpad) keeps the refusals of the writes made through it in
//! its own record ([`TxScratchpad::refused_writes`](crate::TxScratchpad::refused_writes)), which
//! its commit or revert adds to the checkpoint's. Only that record may decide something provable
//! (a settlement): a scratchpad has no unmetered `Accessory` writer. The checkpoint's also holds
//! `Accessory` refusals, which can come from native-only writes (e.g. the EVM's native-only
//! accessory records, written through a `BlockState`), so it may differ natively and in the zk
//! guest: it is for reports (native receipts, the node log) and must never drive a provable
//! decision.

use crate::{Namespace, SlotKey};

/// What a refused unmetered write was aimed at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnmeteredTarget {
    /// A state value of this namespace.
    State(Namespace),
    /// An entry of the per-block cache.
    PerBlockCache,
}

/// An unmetered write that was not applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusedWrite {
    /// What the write was aimed at.
    pub target: UnmeteredTarget,
    /// The key it was for.
    pub key: SlotKey,
    /// The size of the refused value: its length in bytes, or for the per-block cache its
    /// [`CacheSize::cache_size`](crate::CacheSize::cache_size).
    pub size: u64,
}

/// The unmetered writes a checkpoint refused: the first one and how many there were.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusedWrites {
    first: RefusedWrite,
    count: u64,
}

impl RefusedWrites {
    /// The first refused write.
    pub fn first(&self) -> &RefusedWrite {
        &self.first
    }

    /// The number of refused writes: at least 1, saturating.
    pub fn count(&self) -> u64 {
        self.count
    }

    /// Adds the later record `other` to `record`: `record`'s first write stays, the counts add.
    pub(crate) fn merge(record: &mut Option<Self>, other: Option<Self>) {
        match (record.as_mut(), other) {
            (Some(refused), Some(other)) => {
                refused.count = refused.count.saturating_add(other.count);
            }
            (None, other) => *record = other,
            (Some(_), None) => {}
        }
    }

    /// Adds `write` to the record.
    pub(crate) fn record(record: &mut Option<Self>, write: RefusedWrite) {
        match record {
            Some(refused) => refused.count = refused.count.saturating_add(1),
            None => {
                *record = Some(Self {
                    first: write,
                    count: 1,
                });
            }
        }
    }
}

#[cfg(test)]
mod tests;
