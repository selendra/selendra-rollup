//! [`BlockState`]: the state block hooks run on.

use std::any::Any;
use std::convert::Infallible;
use std::fmt;

use selendra_interface::common::{RollupHeight, SlotNumber, VisibleSlotNumber};
use selendra_state::{
    Accessory, CacheSize, Kernel, SlotKey, SlotValue, StateReader, StateWriter, User, VersionReader,
};

use super::SpecCheckpoint;
use crate::Spec;

/// The state the begin- and end-of-block hooks run on
/// ([`Module::begin_rollup_block_hook`](crate::Module::begin_rollup_block_hook),
/// [`Module::end_rollup_block_hook`](crate::Module::end_rollup_block_hook)): the block's
/// checkpoint, unmetered and infallible. User and Kernel state read and write, Accessory state
/// write only, and the versions ([`VersionReader`]).
///
/// The state transition function lends it over the checkpoint it owns ([`new`](Self::new));
/// modules never hold the checkpoint itself. So module code cannot reach the storage (to build
/// a second, unrecorded checkpoint over it: a native/zk divergence), start a transaction
/// (`TxScratchpad::new` takes the checkpoint by value), or refresh the versions. There is no
/// `storage()` (E0599):
///
/// ```compile_fail,E0599
/// use selendra_modules_api::*;
/// use selendra_modules_api::test_utils::TestSpec;
///
/// fn storage(state: &mut BlockState<'_, TestSpec>) {
///     let _ = state.storage();
/// }
/// ```
///
/// ```
/// use selendra_modules_api::*;
/// use selendra_modules_api::test_utils::TestSpec;
/// use selendra_state::{BorshCodec, KernelStateValue, Prefix};
///
/// fn read(state: &mut BlockState<'_, TestSpec>) -> Option<u64> {
///     let height = KernelStateValue::<u64>::with_codec(Prefix::new(1, 0), BorshCodec);
///     let Ok(height) = height.get(state);
///     height
/// }
/// ```
///
/// # Per-block cache
/// [`cache_get`](Self::cache_get) and [`cache_put`](Self::cache_put) reach the block's
/// in-memory cache (`selendra-state`'s `PerBlockCache`), unmetered and infallible like the rest
/// of this accessor. An end hook reads what the block's committed transactions put there (the
/// EVM's pending transactions and receipts, D8); a transaction's puts that were reverted are
/// not there. Never put a value derived from native-only data: the cache must be the same
/// natively and in the zk guest (see `selendra-state`'s `PerBlockCache` docs).
///
/// A write or cache put of more than `MAX_STATE_VALUE_SIZE` bytes is not applied, and the
/// checkpoint records it (`StateCheckpoint::refused_writes`): this accessor cannot fail. Cache
/// keys above `MAX_CACHE_KEY_LEN` are only `debug_assert!`ed, on gets and puts: keys are the
/// modules' own. A cache put goes into the checkpoint's revertable part, like a
/// hook's state writes. Cached values must have no interior mutability (see `CacheSize`).
pub struct BlockState<'a, S: Spec> {
    checkpoint: &'a mut SpecCheckpoint<S>,
}

impl<S: Spec> fmt::Debug for BlockState<'_, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlockState")
            .field(
                "visible_slot_number",
                &self.checkpoint.current_visible_slot_number(),
            )
            .field("rollup_height", &self.checkpoint.rollup_height_to_access())
            .finish_non_exhaustive()
    }
}

impl<'a, S: Spec> BlockState<'a, S> {
    /// The block state over `checkpoint` (the state transition function's).
    pub fn new(checkpoint: &'a mut SpecCheckpoint<S>) -> Self {
        Self { checkpoint }
    }
}

impl<S: Spec> BlockState<'_, S> {
    /// The `T` the block's committed transactions and hooks put under `key` in the per-block
    /// cache. Module code builds `key` from its own prefix, like a state item key.
    pub fn cache_get<T: Any + Send + Sync>(&self, key: &SlotKey) -> Option<&T> {
        self.checkpoint.cache_get::<T>(key)
    }

    /// Puts `value` under `key` in the per-block cache, replacing a `T` there. Unmetered; a
    /// size above `MAX_STATE_VALUE_SIZE` is refused and recorded, like this accessor's other
    /// writes.
    pub fn cache_put<T: CacheSize + Any + Send + Sync>(&mut self, key: &SlotKey, value: T) {
        self.checkpoint.cache_put(key, value);
    }
}

macro_rules! impl_block_read {
    ($namespace:ty) => {
        impl<S: Spec> StateReader<$namespace> for BlockState<'_, S> {
            type Error = Infallible;

            fn get(&mut self, key: &SlotKey) -> Result<Option<SlotValue>, Infallible> {
                StateReader::<$namespace>::get(self.checkpoint, key)
            }
        }
    };
}

impl_block_read!(User);
impl_block_read!(Kernel);

macro_rules! impl_block_write {
    ($namespace:ty) => {
        impl<S: Spec> StateWriter<$namespace> for BlockState<'_, S> {
            type Error = Infallible;

            fn set(&mut self, key: &SlotKey, value: SlotValue) -> Result<(), Infallible> {
                StateWriter::<$namespace>::set(self.checkpoint, key, value)
            }

            fn delete(&mut self, key: &SlotKey) -> Result<(), Infallible> {
                StateWriter::<$namespace>::delete(self.checkpoint, key)
            }
        }
    };
}

impl_block_write!(User);
impl_block_write!(Kernel);
impl_block_write!(Accessory);

/// The checkpoint's versions.
impl<S: Spec> VersionReader for BlockState<'_, S> {
    fn max_allowed_slot_number_to_access(&self) -> SlotNumber {
        self.checkpoint.max_allowed_slot_number_to_access()
    }

    fn current_visible_slot_number(&self) -> VisibleSlotNumber {
        self.checkpoint.current_visible_slot_number()
    }

    fn rollup_height_to_access(&self) -> RollupHeight {
        self.checkpoint.rollup_height_to_access()
    }
}
