//! The per-block cache: in-memory values that live as long as a rollup block and are never part
//! of state ([`PerBlockCache`], held by the [`StateCheckpoint`](crate::StateCheckpoint)),
//! and the size a put is charged for ([`CacheSize`]).
//!
//! It exists for values that are expensive to rebuild and cheap to keep, and that only the
//! block's own transactions produce: the EVM's analyzed bytecode by code hash, the block's
//! pending transactions and receipts that the end hook reads (Phase 7, S4 and D8).
//!
//! # Keys
//! An entry is keyed by the value's [`TypeId`] and a [`SlotKey`]: two types under one slot key
//! are two entries, and a lookup of type `T` can only ever find a `T`. A module builds the
//! [`SlotKey`] from its own [`Prefix`](crate::Prefix) like a state item key, so two modules
//! never share keys. A cache entry is not a state item: it is never written to storage, hashed,
//! proven or put in the witness.
//!
//! # Lifetime and revert
//! One cache per rollup block. The cache is a field of the
//! [`StateCheckpoint`](crate::StateCheckpoint), so it is dropped with it (`freeze`,
//! `materialize_update`); the state transition function, whose checkpoint runs every rollup
//! block of a DA slot, clears it at the start of each
//! ([`StateCheckpoint::clear_per_block_cache`](crate::StateCheckpoint::clear_per_block_cache)).
//! It has no eviction and no delete.
//!
//! A transaction's puts are journaled in its [`TxScratchpad`](crate::TxScratchpad) next to its
//! state writes and share its scopes: a reverted scope, phase or transaction drops them, a
//! committed transaction moves them into the checkpoint's cache, where the block's later
//! transactions and hooks see them.
//!
//! The checkpoint's cache has two parts, like its storage caches: a *revertable* part and a
//! *committed* one. A scratchpad's commit puts the transaction's entries (and the unmetered
//! [`StateCheckpoint::cache_put`](crate::StateCheckpoint::cache_put) of a hook, like any other
//! write on the checkpoint) in the revertable part;
//! [`commit_revertable_storage_cache`](crate::StateCheckpoint::commit_revertable_storage_cache)
//! (and `refresh_versions`) moves it into the committed part;
//! [`discard_revertable_storage_cache`](crate::StateCheckpoint::discard_revertable_storage_cache)
//! drops it. A lookup checks the revertable part, then the committed one. So whatever a discard
//! reverts of the state, it reverts of the cache: a transaction the sequencer drops (Phase 11)
//! leaves no entry. `freeze` and `materialize_update` drop both parts.
//!
//! # Gas
//! A metered get is charged `cache_get`, a put `cache_put + cache_put_per_byte·(key_len +
//! size)` where `size` is [`CacheSize::cache_size`], before the value is stored (P5-49:
//! upstream charged nothing, so a transaction could fill memory for free). A size above
//! [`MAX_STATE_VALUE_SIZE`](crate::metered::MAX_STATE_VALUE_SIZE) is refused: a metered put
//! fails (`ValueTooLarge`), an unmetered one is not applied and is recorded
//! ([`RefusedWrites`](crate::RefusedWrites)).
//!
//! # Determinism
//! A cache hit can change a later transaction's gas, because it skips work, and under D8 the
//! cache's contents reach consensus data: the end hook builds the block's header and hashes
//! from the pending receipts held in it. That is deterministic only because the cache depends
//! on the committed transactions of the block before it, in order, natively and in the zk guest
//! alike. So:
//! - revert it on every path that reverts state (a reverted scope, phase or transaction, a
//!   discard of the checkpoint's revertable part): a stale entry would change a later
//!   transaction's gas and the header;
//! - never put a value derived from native-only data (the node's database, the clock,
//!   configuration): the guest could not rebuild it, and the transactions after it would
//!   diverge;
//! - never let a cache entry change anything but the work saved, and the data the block's own
//!   transactions put there on purpose: the result of a transaction must be the same with a
//!   hit and with a miss, except for the gas of the work skipped;
//! - never put a value with interior mutability (see [`CacheSize`]).
//!
//! # Keys
//! A key of more than [`MAX_CACHE_KEY_LEN`](crate::metered::MAX_CACHE_KEY_LEN) bytes is refused
//! (`CacheKeyTooLong`, poisons), so the flat `cache_get` charge covers a bounded key compare.
//! Unmetered gets and puts only `debug_assert!` it: keys are the modules' own.

use std::any::{Any, TypeId};
use std::collections::BTreeMap;

use crate::SlotKey;

/// A value the per-block cache stores, in boxed form.
pub(crate) type CacheValue = Box<dyn Any + Send + Sync>;

/// A cache entry's key: the value's type and the slot key.
pub(crate) type CacheKey = (TypeId, SlotKey);

/// The `(TypeId, SlotKey)` key of a `T` under `key`.
pub(crate) fn cache_key<T: Any>(key: &SlotKey) -> CacheKey {
    (TypeId::of::<T>(), key.clone())
}

/// A `T` out of a stored value. The key holds the value's `TypeId`, so the downcast cannot fail;
/// if it ever did, the entry reads as absent: never a panic, which would halt the chain.
pub(crate) fn downcast<T: Any>(value: &CacheValue) -> Option<&T> {
    value.downcast_ref::<T>()
}

/// The per-block cache (see the module docs): the in-memory values of a block, keyed by
/// type and [`SlotKey`]. A field of [`StateCheckpoint`](crate::StateCheckpoint) with no public
/// operation: modules reach it through the metered accessors (`MeteredRef::cache_get`,
/// `MeteredRef::cache_put`) and `BlockState`.
#[derive(Default)]
pub struct PerBlockCache {
    /// Entries a commit point has made final (`commit_revertable_storage_cache`).
    committed: BTreeMap<CacheKey, CacheValue>,
    /// Entries since the last commit or discard, which a discard drops: like the storage
    /// caches' revertable part.
    revertable: BTreeMap<CacheKey, CacheValue>,
}

impl std::fmt::Debug for PerBlockCache {
    /// Prints the number of entries, not the values.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PerBlockCache")
            .field("committed", &self.committed.len())
            .field("revertable", &self.revertable.len())
            .finish()
    }
}

impl PerBlockCache {
    /// The entry under `key`, if any: the revertable part first, then the committed one.
    pub(crate) fn entry(&self, key: &CacheKey) -> Option<&CacheValue> {
        self.revertable.get(key).or_else(|| self.committed.get(key))
    }

    /// The `T` under `key`, if any.
    pub(crate) fn get<T: Any>(&self, key: &SlotKey) -> Option<&T> {
        self.entry(&cache_key::<T>(key)).and_then(downcast)
    }

    /// Stores `value` under `key` in the revertable part, shadowing the entry there.
    pub(crate) fn insert_revertable(&mut self, key: CacheKey, value: CacheValue) {
        self.revertable.insert(key, value);
    }

    /// Moves the revertable part into the committed one (a revertable entry replaces a
    /// committed one under the same key).
    pub(crate) fn commit_revertable(&mut self) {
        self.committed.append(&mut self.revertable);
    }

    /// Drops the revertable part.
    pub(crate) fn discard_revertable(&mut self) {
        self.revertable.clear();
    }

    /// The number of entries (a key in both parts counts once).
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.committed.len()
            + self
                .revertable
                .keys()
                .filter(|key| !self.committed.contains_key(*key))
                .count()
    }

    /// The number of revertable entries.
    #[cfg(test)]
    pub(crate) fn revertable_len(&self) -> usize {
        self.revertable.len()
    }
}

/// The size a cache put is charged for: an estimate of the memory the value holds, in bytes. It
/// is not an encoding (upstream's `BorshSerializedSize`, renamed).
///
/// Rules, so that every node and the zk guest compute the same charge:
/// - platform independent: never `size_of`, never a `usize` length used as is;
/// - `usize` and `isize` count 8 bytes;
/// - sums saturate (`saturating_add`), never wrap or panic;
/// - no float impls;
/// - computed in time proportional to the memory the value holds.
///
/// There is no generic `Vec<T>` impl: summing the sizes of the elements before the charge could
/// walk any number of elements of zero size, which cost no memory and so are never charged for.
/// A composite type implements the trait by hand (the EVM's bytecode and receipts), from the
/// lengths of its buffers.
///
/// # No interior mutability
/// `cache_get` hands out `&T` for any `Send + Sync` type, and rust has no stable `Freeze`
/// bound. A value with interior mutability (`Cell`, `RefCell`, `OnceLock`, `Mutex`, atomics)
/// could be mutated by a later transaction through that reference with no journal entry, no
/// revert and no charge. Cached values must have none: implement the trait only for plain data.
///
/// # Length, not capacity
/// A `Vec<u8>` or `String` is charged on `len`, not capacity: shrink it (`shrink_to_fit`)
/// before a put, or the memory held exceeds the charge.
pub trait CacheSize {
    /// The size of `self` in bytes, for gas.
    fn cache_size(&self) -> u64;
}

/// `len` as a `u64`, saturating (a length never exceeds it on a supported target).
fn len_u64(len: usize) -> u64 {
    u64::try_from(len).unwrap_or(u64::MAX)
}

macro_rules! impl_cache_size {
    ($($size:literal: $($ty:ty),+;)+) => {
        $($(
            /// A fixed-size integer or flag: its width in bytes.
            impl CacheSize for $ty {
                fn cache_size(&self) -> u64 {
                    $size
                }
            }
        )+)+
    };
}

impl_cache_size! {
    1: bool, u8, i8;
    2: u16, i16;
    4: u32, i32;
    8: u64, i64, usize, isize;
    16: u128, i128;
}

/// `N` bytes.
impl<const N: usize> CacheSize for [u8; N] {
    fn cache_size(&self) -> u64 {
        len_u64(N)
    }
}

/// `8 + len`: the buffer and its length.
impl CacheSize for Vec<u8> {
    fn cache_size(&self) -> u64 {
        8u64.saturating_add(len_u64(self.len()))
    }
}

/// `8 + len`: the buffer and its length.
impl CacheSize for String {
    fn cache_size(&self) -> u64 {
        8u64.saturating_add(len_u64(self.len()))
    }
}

/// As the boxed value.
impl<T: CacheSize + ?Sized> CacheSize for Box<T> {
    fn cache_size(&self) -> u64 {
        (**self).cache_size()
    }
}

/// `1 +` the value's size if present.
impl<T: CacheSize> CacheSize for Option<T> {
    fn cache_size(&self) -> u64 {
        1u64.saturating_add(self.as_ref().map_or(0, CacheSize::cache_size))
    }
}
