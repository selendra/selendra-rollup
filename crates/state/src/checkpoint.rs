//! [`StateCheckpoint`]: the read/write set of a block over a [`Storage`], and the accessor
//! the state transition function runs on.

use std::any::Any;
use std::collections::BTreeMap;
use std::convert::Infallible;
use std::marker::PhantomData;

use selendra_interface::common::{RollupHeight, SlotNumber, VisibleSlotNumber};

use crate::cache::{AccessSize, IsValueCached, ProvableStorageCache, StateAccesses};
use crate::metered::MAX_STATE_VALUE_SIZE;
use crate::namespaces::{Accessory, Kernel, Namespace, ProvableNamespace, User};
use crate::per_block::{CacheSize, PerBlockCache, cache_key};
use crate::storage::{NodeLeafAndMaybeValue, Storage};
use crate::version::{BootstrapReader, CheckpointVersions, VersionReader};
use crate::{
    RefusedWrite, RefusedWrites, SlotKey, SlotValue, StateReader, StateWriter, UnmeteredTarget,
};

/// The read/write set of a block on top of a [`Storage`]: a cache per provable namespace, the
/// accessory writes and the witness.
///
/// When a value is read, the checkpoint first checks its own cache. On a miss it queries the
/// storage, which adds a hint to the witness, and records the read, which the state update
/// later verifies. Writes stay in the checkpoint until it is frozen
/// ([`freeze`](Self::freeze), [`materialize_update`](Self::materialize_update)).
///
/// # Versions
/// A checkpoint executes at a visible slot number and a rollup height ([`VersionReader`]), and
/// knows the true slot number for the kernel ([`CheckpointVersions`]), all of which it reads
/// from its own state when it is created ([`new_with`](Self::new_with)) and again when the
/// kernel moves them on ([`refresh_versions`](Self::refresh_versions)). They are never passed
/// in: in the zk guest a value from outside the checkpoint is unverified.
///
/// # Access rights
/// [`StateReader`] and [`StateWriter`] (both infallible) for [`User`] and [`Kernel`], and
/// [`StateWriter`] for [`Accessory`]. The accessory state is not provable, so the state
/// transition function may write it but never read it (the guest could not answer): there is
/// no `StateReader<Accessory>`, and native code reads it through
/// `accessory_state` (native only) instead.
///
/// ```
/// use selendra_state::{AccessoryStateValue, BorshCodec, Prefix, StateCheckpoint, Storage};
///
/// fn write<St: Storage>(state: &mut StateCheckpoint<St>) {
///     let mut value = AccessoryStateValue::<u8>::with_codec(Prefix::new(1, 1), BorshCodec);
///     let Ok(()) = value.set(&1, state);
///     let Ok(()) = value.delete(state);
/// }
/// ```
///
/// ```compile_fail,E0277
/// use selendra_state::{AccessoryStateValue, BorshCodec, Prefix, StateCheckpoint, Storage};
///
/// fn read<St: Storage>(state: &mut StateCheckpoint<St>) {
///     let value = AccessoryStateValue::<u8>::with_codec(Prefix::new(1, 1), BorshCodec);
///     let _ = value.get(state);
/// }
/// ```
///
/// ```compile_fail,E0277
/// use selendra_state::{AccessoryStateMap, BorshCodec, Prefix, StateCheckpoint, Storage};
///
/// fn remove<St: Storage>(state: &mut StateCheckpoint<St>) {
///     let mut map = AccessoryStateMap::<u8, u8>::with_codec(Prefix::new(1, 2), BorshCodec);
///     let _ = map.remove(&1, state);
/// }
/// ```
///
/// ```compile_fail,E0277
/// use selendra_state::{AccessoryStateVec, BorshCodec, Prefix, StateCheckpoint, Storage};
///
/// fn push<St: Storage>(state: &mut StateCheckpoint<St>) {
///     let mut vec = AccessoryStateVec::<u8>::with_codec(Prefix::new(1, 3), BorshCodec);
///     let _ = vec.push(&1, state);
/// }
/// ```
///
/// # Refused writes
/// No write is metered here, so a value of more than
/// [`MAX_STATE_VALUE_SIZE`](crate::metered::MAX_STATE_VALUE_SIZE) bytes is not applied: the
/// writer returns `Ok` and the write is recorded ([`refused_writes`](Self::refused_writes)),
/// in every build.
///
/// # Per-block cache
/// The checkpoint also holds the block's [`PerBlockCache`]: in-memory values that are not state
/// (see [`PerBlockCache`]), read and written without gas by the
/// state transition function and block hooks ([`cache_get`](Self::cache_get),
/// [`cache_put`](Self::cache_put)); a transaction's puts are journaled in its
/// [`TxScratchpad`](crate::TxScratchpad) and land here only if it commits. It is dropped with
/// the checkpoint, and the state transition function clears it at the start of each rollup block
/// ([`clear_per_block_cache`](Self::clear_per_block_cache)).
///
/// # Not here
/// Upstream's checkpoint also carries metrics (dropped) and the sequencer's
/// uncommitted-changes overlay (Phase 11). Gas metering is not the checkpoint's: the metered
/// transaction accessors are built on top of it.
pub struct StateCheckpoint<St: Storage> {
    storage: St,
    witness: St::Witness,
    user_cache: ProvableStorageCache<User>,
    kernel_cache: ProvableStorageCache<Kernel>,
    /// `None` is a delete.
    accessory_writes: BTreeMap<SlotKey, Option<SlotValue>>,
    versions: CheckpointVersions,
    /// The unmetered writes refused so far. Nothing clears it but
    /// [`take_refused_writes`](Self::take_refused_writes).
    refused: Option<RefusedWrites>,
    /// In-memory values of the block that are not state.
    pub(crate) per_block: PerBlockCache,
}

impl<St: Storage> std::fmt::Debug for StateCheckpoint<St> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StateCheckpoint").finish_non_exhaustive()
    }
}

/// The first reads of a checkpoint that can still be reverted (see
/// [`StateCheckpoint::first_reads`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FirstTimeReads {
    /// User space reads, in the order they happened.
    pub user: Vec<(SlotKey, Option<NodeLeafAndMaybeValue>)>,
    /// Kernel space reads, in the order they happened.
    pub kernel: Vec<(SlotKey, Option<NodeLeafAndMaybeValue>)>,
}

impl<St: Storage> StateCheckpoint<St> {
    /// Creates a checkpoint with no changes over `storage` and `witness` (empty for native
    /// execution, which fills it; the zk guest replays the witness the native execution
    /// recorded), then reads its versions with `read_versions`.
    ///
    /// The closure's reads are the checkpoint's first reads: recorded, put in the witness and
    /// verified against the state root like any other, in the same order natively and in the
    /// guest. They are committed right after the closure returns, so a later
    /// [`discard_revertable_storage_cache`](Self::discard_revertable_storage_cache) cannot drop
    /// them from verification (upstream's bootstrap reads stayed revertable).
    ///
    /// The closure is the kernel's. E.g., reading the versions from two kernel values
    /// (absent before the first block):
    ///
    /// ```
    /// use selendra_interface::common::{RollupHeight, SlotNumber, VisibleSlotNumber};
    /// use selendra_state::{
    ///     BorshCodec, CheckpointVersions, KernelStateValue, Prefix, StateCheckpoint, Storage,
    /// };
    ///
    /// fn open<St: Storage>(storage: St, witness: St::Witness) -> StateCheckpoint<St> {
    ///     let visible = KernelStateValue::<u64>::with_codec(Prefix::new(1, 0), BorshCodec);
    ///     let height = KernelStateValue::<u64>::with_codec(Prefix::new(1, 1), BorshCodec);
    ///     StateCheckpoint::new_with(storage, witness, |reader| {
    ///         let Ok(visible) = visible.get(reader);
    ///         let Ok(height) = height.get(reader);
    ///         CheckpointVersions {
    ///             true_slot_number: SlotNumber::new(visible.unwrap_or(0)),
    ///             visible_slot_number: VisibleSlotNumber::new_dangerous(visible.unwrap_or(0)),
    ///             rollup_height: RollupHeight::new(height.unwrap_or(0)),
    ///         }
    ///     })
    /// }
    /// ```
    pub fn new_with(
        storage: St,
        witness: St::Witness,
        read_versions: impl FnOnce(&mut BootstrapReader<'_, St>) -> CheckpointVersions,
    ) -> Self {
        let mut checkpoint = Self::empty(storage, witness);
        checkpoint.refresh_versions(read_versions);
        checkpoint
    }

    /// Creates a checkpoint with no changes over `storage`, with an empty witness (native
    /// execution, which fills it) and [`CheckpointVersions::GENESIS`]. Tests only
    /// (`test-utils`): real checkpoints read their versions
    /// ([`new_with`](Self::new_with)).
    #[cfg(any(test, feature = "test-utils"))]
    pub fn new(storage: St) -> Self {
        Self::with_witness(storage, Default::default())
    }

    /// Creates a checkpoint with no changes over `storage` and `witness` (the zk guest replays
    /// the witness the native execution recorded), with [`CheckpointVersions::GENESIS`]. Tests
    /// only (`test-utils`), like [`new`](Self::new).
    #[cfg(any(test, feature = "test-utils"))]
    pub fn with_witness(storage: St, witness: St::Witness) -> Self {
        Self::empty(storage, witness)
    }

    fn empty(storage: St, witness: St::Witness) -> Self {
        Self {
            storage,
            witness,
            user_cache: Default::default(),
            kernel_cache: Default::default(),
            accessory_writes: BTreeMap::new(),
            versions: CheckpointVersions::GENESIS,
            refused: None,
            per_block: PerBlockCache::default(),
        }
    }

    /// Reads the versions again with `read_versions`, after the kernel has written new ones
    /// (Phase 8: the next rollup height and visible slot number at the start of a block;
    /// Phase 11: the sequencer advancing the visible slot number), and executes at them from
    /// now on. The values come from the checkpoint's own state, written or verified, never
    /// from outside.
    ///
    /// Then commits the revertable part of the caches: every read and write since the last
    /// commit or discard, and the closure's reads. So a later
    /// [`discard_revertable_storage_cache`](Self::discard_revertable_storage_cache) can drop
    /// neither the reads nor the writes the versions were read from.
    ///
    /// Public because the state transition function calls it; modules never hold a
    /// `&mut StateCheckpoint`.
    ///
    /// # Never while a transaction is in flight (compile-time)
    /// A transaction runs on a [`TxScratchpad`](crate::TxScratchpad), which takes the
    /// checkpoint by value and gives it back only when the transaction ends
    /// ([`commit`](crate::TxScratchpad::commit), [`revert`](crate::TxScratchpad::revert)); its
    /// metered phases ([`MeteredTx`](crate::MeteredTx)) own the scratchpad until
    /// [`finalize`](crate::MeteredTx::finalize) returns it, and neither lends the checkpoint
    /// out. So while a scratchpad or a metered phase over a checkpoint is alive, the checkpoint
    /// cannot be refreshed: its variable was moved (E0382)...
    ///
    /// ```compile_fail,E0382
    /// use selendra_state::{CheckpointVersions, StateCheckpoint, Storage, TxScratchpad};
    ///
    /// fn refresh_mid_transaction<St: Storage>(mut checkpoint: StateCheckpoint<St>) {
    ///     let scratchpad = TxScratchpad::new(checkpoint);
    ///     checkpoint.refresh_versions(|_| CheckpointVersions::GENESIS);
    ///     let _ = scratchpad.commit();
    /// }
    /// ```
    ///
    /// ```compile_fail,E0382
    /// use selendra_state::metered::{StateAccessCosts, StateGasMeter, TxRights};
    /// use selendra_state::{CheckpointVersions, MeteredTx, StateCheckpoint, Storage, TxScratchpad};
    ///
    /// fn refresh_mid_phase<St: Storage, M: StateGasMeter>(
    ///     mut checkpoint: StateCheckpoint<St>,
    ///     meter: M,
    ///     costs: StateAccessCosts<M::Gas>,
    /// ) {
    ///     let scratchpad = TxScratchpad::new(checkpoint);
    ///     let phase = MeteredTx::<St, M, TxRights>::new(scratchpad, meter, costs);
    ///     checkpoint.refresh_versions(|_| CheckpointVersions::GENESIS);
    ///     let _ = phase.finalize(Ok::<(), ()>(()));
    /// }
    /// ```
    ///
    /// ...and it cannot be reached through them (private fields, E0616):
    ///
    /// ```compile_fail,E0616
    /// use selendra_state::{CheckpointVersions, Storage, TxScratchpad};
    ///
    /// fn refresh_through<St: Storage>(scratchpad: &mut TxScratchpad<St>) {
    ///     scratchpad.checkpoint.refresh_versions(|_| CheckpointVersions::GENESIS);
    /// }
    /// ```
    ///
    /// Between transactions it compiles:
    ///
    /// ```
    /// use selendra_state::metered::{StateAccessCosts, StateGasMeter, TxRights};
    /// use selendra_state::{CheckpointVersions, MeteredTx, StateCheckpoint, Storage, TxScratchpad};
    ///
    /// fn refresh_between<St: Storage, M: StateGasMeter>(
    ///     checkpoint: StateCheckpoint<St>,
    ///     meter: M,
    ///     costs: StateAccessCosts<M::Gas>,
    /// ) -> StateCheckpoint<St> {
    ///     let scratchpad = TxScratchpad::new(checkpoint);
    ///     let phase = MeteredTx::<St, M, TxRights>::new(scratchpad, meter, costs);
    ///     let mut checkpoint = phase.finalize(Ok::<(), ()>(())).scratchpad.commit();
    ///     checkpoint.refresh_versions(|_| CheckpointVersions::GENESIS);
    ///     let mut checkpoint = TxScratchpad::new(checkpoint).revert();
    ///     checkpoint.refresh_versions(|_| CheckpointVersions::GENESIS);
    ///     checkpoint
    /// }
    /// ```
    ///
    /// What this does **not** cover: writes made on the checkpoint itself, outside a
    /// scratchpad (its own [`StateWriter`] impls: the kernel, block hooks), and the writes of a
    /// committed scratchpad (a transaction's, or genesis's), are in the revertable part this commits. A caller that
    /// may still drop them with
    /// [`discard_revertable_storage_cache`](Self::discard_revertable_storage_cache) (upstream's
    /// sequencer, for a transaction it drops from a batch) must not refresh before deciding:
    /// after the refresh they can no longer be discarded. The compiler does not check that.
    pub fn refresh_versions(
        &mut self,
        read_versions: impl FnOnce(&mut BootstrapReader<'_, St>) -> CheckpointVersions,
    ) {
        let versions = read_versions(&mut BootstrapReader::new(self));
        self.commit_revertable_storage_cache();
        self.versions = versions;
    }

    /// The versions the checkpoint executes at (see [`VersionReader`]).
    pub fn versions(&self) -> CheckpointVersions {
        self.versions
    }

    /// Checks if a key is in the checkpoint's cache (i.e. a read would not go to storage).
    pub fn is_value_cached(&self, namespace: Namespace, key: &SlotKey) -> IsValueCached {
        match namespace {
            Namespace::User => self.user_cache.is_value_cached(key),
            Namespace::Kernel => self.kernel_cache.is_value_cached(key),
            Namespace::Accessory => match self.accessory_writes.get(key) {
                Some(value) => {
                    IsValueCached::Yes(AccessSize::Write(value.as_ref().map_or(0, SlotValue::size)))
                }
                None => IsValueCached::No,
            },
        }
    }

    /// Gets the size of a value without reading it in full (in the zk guest only its leaf is
    /// taken from the witness). Metered reads charge for the value by this size before fetching
    /// it ([`metered`](crate::metered)).
    pub fn get_size(&mut self, namespace: ProvableNamespace, key: &SlotKey) -> Option<u32> {
        match namespace {
            ProvableNamespace::User => {
                self.user_cache
                    .get_size_or_fetch(key, &self.storage, &self.witness)
            }
            ProvableNamespace::Kernel => {
                self.kernel_cache
                    .get_size_or_fetch(key, &self.storage, &self.witness)
            }
        }
    }

    pub(crate) fn get_value(
        &mut self,
        namespace: ProvableNamespace,
        key: &SlotKey,
    ) -> Option<SlotValue> {
        match namespace {
            ProvableNamespace::User => {
                self.user_cache
                    .get_or_fetch(key, &self.storage, &self.witness)
            }
            ProvableNamespace::Kernel => {
                self.kernel_cache
                    .get_or_fetch(key, &self.storage, &self.witness)
            }
        }
    }

    fn set_value(&mut self, namespace: ProvableNamespace, key: &SlotKey, value: SlotValue) {
        match namespace {
            ProvableNamespace::User => {
                if admit_value(&mut self.refused, Namespace::User, key, &value) {
                    self.user_cache.set(key, value);
                }
            }
            ProvableNamespace::Kernel => {
                if admit_value(&mut self.refused, Namespace::Kernel, key, &value) {
                    self.kernel_cache.set(key, value);
                }
            }
        }
    }

    /// The unmetered writes refused so far (values of more than
    /// [`MAX_STATE_VALUE_SIZE`](crate::metered::MAX_STATE_VALUE_SIZE) bytes), if any,
    /// including those of the scratchpads committed or reverted back into this checkpoint.
    ///
    /// For reports only (native receipts, the node log), never for a provable decision: the
    /// record also holds `Accessory` refusals, which can come from native-only writes, so it
    /// may differ natively and in the zk guest. A settlement is decided on its scratchpad's own
    /// record ([`TxScratchpad::refused_writes`](crate::TxScratchpad::refused_writes)).
    pub fn refused_writes(&self) -> Option<&RefusedWrites> {
        self.refused.as_ref()
    }

    /// Takes the record of refused writes, leaving none. For reports only, like
    /// [`refused_writes`](Self::refused_writes): it may differ natively and in the zk guest.
    pub fn take_refused_writes(&mut self) -> Option<RefusedWrites> {
        self.refused.take()
    }

    /// Adds a scratchpad's refused writes to the record.
    pub(crate) fn merge_refused_writes(&mut self, refused: Option<RefusedWrites>) {
        RefusedWrites::merge(&mut self.refused, refused);
    }

    fn delete_value(&mut self, namespace: ProvableNamespace, key: &SlotKey) {
        match namespace {
            ProvableNamespace::User => self.user_cache.delete(key),
            ProvableNamespace::Kernel => self.kernel_cache.delete(key),
        }
    }

    /// The `T` the block's committed transactions and hooks put under `key` in the per-block
    /// cache. Unmetered (the state transition function's and the block hooks'): a transaction
    /// goes through `MeteredRef::cache_get`, which charges.
    pub fn cache_get<T: Any + Send + Sync>(&self, key: &SlotKey) -> Option<&T> {
        debug_assert_unmetered_cache_key(key);
        self.per_block.get::<T>(key)
    }

    /// Puts `value` under `key` in the per-block cache, replacing a `T` there. Unmetered and
    /// infallible, for the state transition function and block hooks. Like the checkpoint's
    /// other writes (a hook's state writes), it goes into the *revertable* part: a
    /// [`discard_revertable_storage_cache`](Self::discard_revertable_storage_cache) drops it
    /// and a [`commit_revertable_storage_cache`](Self::commit_revertable_storage_cache) (or a
    /// [`refresh_versions`](Self::refresh_versions)) keeps it. Like other unmetered
    /// writes, a put of a [`CacheSize::cache_size`] above
    /// [`MAX_STATE_VALUE_SIZE`](crate::metered::MAX_STATE_VALUE_SIZE) is refused (the entry
    /// there stays) and recorded ([`refused_writes`](Self::refused_writes)). A key above
    /// [`MAX_CACHE_KEY_LEN`](crate::metered::MAX_CACHE_KEY_LEN) is only `debug_assert!`ed, here
    /// and in [`cache_get`](Self::cache_get): keys are the modules' own, built from a prefix.
    pub fn cache_put<T: CacheSize + Any + Send + Sync>(&mut self, key: &SlotKey, value: T) {
        debug_assert_unmetered_cache_key(key);
        let size = value.cache_size();
        if !usize::try_from(size).is_ok_and(|len| len <= MAX_STATE_VALUE_SIZE) {
            let write = RefusedWrite {
                target: UnmeteredTarget::PerBlockCache,
                key: key.clone(),
                size,
            };
            RefusedWrites::record(&mut self.refused, write);
            return;
        }
        self.per_block
            .insert_revertable(cache_key::<T>(key), Box::new(value));
    }

    /// Drops every entry of the per-block cache, the committed and the revertable ones. The
    /// state transition function calls it at the start of each rollup block, so no block finds
    /// what an earlier one put there.
    ///
    /// Public because the state transition function calls it, like
    /// [`refresh_versions`](Self::refresh_versions). It never runs while a transaction is in
    /// flight: it takes `&mut self`, so the argument given there holds.
    pub fn clear_per_block_cache(&mut self) {
        self.per_block = PerBlockCache::default();
    }

    /// The first reads that can still be reverted (since the last commit or discard), for the
    /// sequencer's cache warm-up.
    pub fn first_reads(&self) -> FirstTimeReads {
        FirstTimeReads {
            user: self.user_cache.revertable_ordered_reads().to_vec(),
            kernel: self.kernel_cache.revertable_ordered_reads().to_vec(),
        }
    }

    /// Warms up the cache with reads whose keys are not already present (sequencer). They add
    /// no witness hints and are verified by the state update like any other read.
    pub fn add_read_if_not_present(&mut self, reads: FirstTimeReads) {
        self.user_cache.add_read_if_not_present_in_cache(reads.user);
        self.kernel_cache
            .add_read_if_not_present_in_cache(reads.kernel);
    }

    /// Commits the revertable part of the checkpoint's caches, the per-block cache's included.
    pub fn commit_revertable_storage_cache(&mut self) {
        self.user_cache.commit_revertable_storage_cache();
        self.kernel_cache.commit_revertable_storage_cache();
        self.per_block.commit_revertable();
    }

    /// Discards the revertable part of the checkpoint's caches, the per-block cache's included:
    /// the cache puts of a committed transaction (moved here by
    /// [`TxScratchpad::commit`](crate::TxScratchpad::commit)) and the unmetered
    /// [`cache_put`](Self::cache_put)s since the last commit or discard are dropped, like the
    /// writes. A dropped transaction must leave no cache entry: a later transaction's gas, and
    /// the pending receipts the end hook reads (D8), would differ otherwise.
    ///
    /// ⚠️ The discarded reads are then never verified against the state root, while their
    /// hints stay in the witness: never discard on a path the zk guest executes (see
    /// [`ProvableStorageCache`]). Upstream discards only in the sequencer, for transactions it
    /// drops from the batch. Accessory writes are not revertable here.
    pub fn discard_revertable_storage_cache(&mut self) {
        self.user_cache.discard_revertable_storage_cache();
        self.kernel_cache.discard_revertable_storage_cache();
        self.per_block.discard_revertable();
    }

    /// Extracts the ordered reads and writes, the accessory writes and the witness.
    ///
    /// The revertable part of the caches is committed first.
    pub fn freeze(self) -> (StateAccesses, AccessoryDelta<St>, St::Witness) {
        let (accesses, accessory, witness, _storage) = self.freeze_with_storage();
        (accesses, accessory, witness)
    }

    fn freeze_with_storage(self) -> (StateAccesses, AccessoryDelta<St>, St::Witness, St) {
        let Self {
            storage,
            witness,
            user_cache,
            kernel_cache,
            accessory_writes,
            versions: _,
            refused: _,
            per_block: _,
        } = self;
        let accesses = StateAccesses {
            user: user_cache.to_ordered_writes_and_reads(),
            kernel: kernel_cache.to_ordered_writes_and_reads(),
        };
        let accessory = AccessoryDelta {
            writes: accessory_writes,
            #[cfg(feature = "native")]
            storage: storage.clone(),
            _storage: PhantomData,
        };
        (accesses, accessory, witness, storage)
    }

    /// Freezes the checkpoint and computes the state update it makes on top of
    /// `prev_state_root`, returning the new root, the update, the accessory writes, the witness
    /// and the storage.
    ///
    /// # Panics
    /// If [`Storage::compute_state_update`] fails. In the zk guest that means the witness is
    /// invalid (a read does not match the previous state, or a hint is missing): no proof is
    /// the intended result, and it must not become a recoverable error that execution continues
    /// past. Natively it means the storage is stale, corrupt or buggy, and the node must not
    /// commit a root it could not compute.
    #[allow(clippy::type_complexity)]
    pub fn materialize_update(
        self,
        prev_state_root: St::Root,
    ) -> (
        St::Root,
        St::StateUpdate,
        AccessoryDelta<St>,
        St::Witness,
        St,
    ) {
        let (accesses, accessory, witness, storage) = self.freeze_with_storage();
        let (root, update) = match storage.compute_state_update(accesses, &witness, prev_state_root)
        {
            Ok(computed) => computed,
            Err(err) => panic!("state update computation failed: {err:#}"),
        };
        (root, update, accessory, witness, storage)
    }
}

/// The checkpoint's versions; the largest slot number it may access is the visible one.
impl<St: Storage> VersionReader for StateCheckpoint<St> {
    fn max_allowed_slot_number_to_access(&self) -> SlotNumber {
        self.versions.visible_slot_number.as_true()
    }

    fn current_visible_slot_number(&self) -> VisibleSlotNumber {
        self.versions.visible_slot_number
    }

    fn rollup_height_to_access(&self) -> RollupHeight {
        self.versions.rollup_height
    }
}

/// Whether an unmetered write of `value` is applied: the bound on unmetered writes (the
/// checkpoint's, a scratchpad's). A value of more than [`MAX_STATE_VALUE_SIZE`] bytes is
/// recorded and must not be applied. The same in every build, natively and in the zk guest
/// (the buffer length is compared, which a 32-bit `usize` holds); never a panic, which
/// would halt the chain.
///
/// `record` is the writer's: the checkpoint's, or a scratchpad's own.
pub(crate) fn admit_value(
    record: &mut Option<RefusedWrites>,
    namespace: Namespace,
    key: &SlotKey,
    value: &SlotValue,
) -> bool {
    if value.len() <= MAX_STATE_VALUE_SIZE {
        return true;
    }
    let write = RefusedWrite {
        target: UnmeteredTarget::State(namespace),
        key: key.clone(),
        size: u64::try_from(value.len()).unwrap_or(u64::MAX),
    };
    RefusedWrites::record(record, write);
    false
}

/// The key bound of unmetered cache gets and puts is checked in debug builds only:
/// `MAX_CACHE_KEY_LEN` (the keys are the module's own, built from a prefix).
pub(crate) fn debug_assert_unmetered_cache_key(key: &SlotKey) {
    debug_assert!(
        key.len() <= crate::metered::MAX_CACHE_KEY_LEN,
        "unmetered cache access with a key of {} bytes",
        key.len()
    );
}

/// `StateCheckpoint` reads and writes its own caches without metering.
///
/// The metered accessors get their `StateReader`/`StateWriter` impls from the blanket impls over
/// [`Metered`](crate::metered::Metered) (`metered/blanket.rs`). `StateCheckpoint` does not
/// implement `Metered` (gas belongs to the transaction accessors built on top of a checkpoint),
/// so rustc proves these concrete impls disjoint from the blankets; implementing `Metered` for
/// it would fail with E0119.
macro_rules! impl_provable_access {
    ($namespace:ty, $provable:expr) => {
        impl<St: Storage> StateReader<$namespace> for StateCheckpoint<St> {
            type Error = Infallible;

            fn get(&mut self, key: &SlotKey) -> Result<Option<SlotValue>, Self::Error> {
                Ok(self.get_value($provable, key))
            }
        }

        impl<St: Storage> StateWriter<$namespace> for StateCheckpoint<St> {
            type Error = Infallible;

            fn set(&mut self, key: &SlotKey, value: SlotValue) -> Result<(), Self::Error> {
                self.set_value($provable, key, value);
                Ok(())
            }

            fn delete(&mut self, key: &SlotKey) -> Result<(), Self::Error> {
                self.delete_value($provable, key);
                Ok(())
            }
        }
    };
}

impl_provable_access!(User, ProvableNamespace::User);
impl_provable_access!(Kernel, ProvableNamespace::Kernel);

impl<St: Storage> StateWriter<Accessory> for StateCheckpoint<St> {
    type Error = Infallible;

    fn set(&mut self, key: &SlotKey, value: SlotValue) -> Result<(), Self::Error> {
        if admit_value(&mut self.refused, Namespace::Accessory, key, &value) {
            self.accessory_writes.insert(key.clone(), Some(value));
        }
        Ok(())
    }

    /// Records the delete. Upstream removed the pending write instead, so deleting a value
    /// already in storage did nothing.
    fn delete(&mut self, key: &SlotKey) -> Result<(), Self::Error> {
        self.accessory_writes.insert(key.clone(), None);
        Ok(())
    }
}

/// The accessory writes of a frozen checkpoint, still writable after the state root is known,
/// and natively readable.
///
/// Its writer has no size bound and records nothing: it runs natively, after the root (e.g.
/// `TestRunner`'s finalize hooks; the state transition function runs them on the checkpoint,
/// before the root).
pub struct AccessoryDelta<St: Storage> {
    /// `None` is a delete.
    writes: BTreeMap<SlotKey, Option<SlotValue>>,
    #[cfg(feature = "native")]
    storage: St,
    _storage: PhantomData<fn() -> St>,
}

impl<St: Storage> std::fmt::Debug for AccessoryDelta<St> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccessoryDelta")
            .field("writes", &self.writes)
            .finish_non_exhaustive()
    }
}

impl<St: Storage> AccessoryDelta<St> {
    /// Returns the writes in ascending key order (`None` is a delete), e.g. for
    /// [`StateUpdate::add_accessory_items`](crate::StateUpdate::add_accessory_items).
    pub fn freeze(self) -> Vec<(SlotKey, Option<SlotValue>)> {
        self.writes.into_iter().collect()
    }
}

impl<St: Storage> StateWriter<Accessory> for AccessoryDelta<St> {
    type Error = Infallible;

    fn set(&mut self, key: &SlotKey, value: SlotValue) -> Result<(), Self::Error> {
        self.writes.insert(key.clone(), Some(value));
        Ok(())
    }

    fn delete(&mut self, key: &SlotKey) -> Result<(), Self::Error> {
        self.writes.insert(key.clone(), None);
        Ok(())
    }
}

#[cfg(feature = "native")]
pub use native::AccessoryStateCheckpoint;

#[cfg(feature = "native")]
mod native {
    use std::collections::BTreeMap;
    use std::convert::Infallible;

    use super::{AccessoryDelta, StateCheckpoint};
    use crate::namespaces::Accessory;
    use crate::{NativeStorage, SlotKey, SlotValue, StateReader, StateWriter};

    /// Reads the pending write of `key`, or the committed value.
    fn read_accessory<St: NativeStorage>(
        writes: &BTreeMap<SlotKey, Option<SlotValue>>,
        storage: &St,
        key: &SlotKey,
    ) -> Option<SlotValue> {
        match writes.get(key) {
            Some(pending) => pending.clone(),
            None => storage.get_accessory(key),
        }
    }

    impl<St: NativeStorage> StateCheckpoint<St> {
        /// Returns a handle to the accessory state (native only), for reading and writing
        /// accessory containers such as `AccessoryStateMap`.
        pub fn accessory_state(&mut self) -> AccessoryStateCheckpoint<'_, St> {
            AccessoryStateCheckpoint { checkpoint: self }
        }

        /// Takes the accessory writes out of the checkpoint (e.g. to run finalize hooks on
        /// them), leaving none.
        pub fn take_accessory_delta(&mut self) -> AccessoryDelta<St> {
            AccessoryDelta {
                writes: std::mem::take(&mut self.accessory_writes),
                storage: self.storage.clone(),
                _storage: std::marker::PhantomData,
            }
        }

        /// Puts accessory writes taken with
        /// [`take_accessory_delta`](Self::take_accessory_delta) back, replacing any made
        /// since.
        pub fn set_accessory_delta(&mut self, accessory_delta: AccessoryDelta<St>) {
            self.accessory_writes = accessory_delta.writes;
        }
    }

    /// A wrapper over a [`StateCheckpoint`] that only allows access to the accessory state,
    /// including reads (native only). Reads see the checkpoint's pending accessory writes, then
    /// the committed accessory state.
    pub struct AccessoryStateCheckpoint<'a, St: NativeStorage> {
        checkpoint: &'a mut StateCheckpoint<St>,
    }

    impl<St: NativeStorage> StateReader<Accessory> for AccessoryStateCheckpoint<'_, St> {
        type Error = Infallible;

        fn get(&mut self, key: &SlotKey) -> Result<Option<SlotValue>, Self::Error> {
            Ok(read_accessory(
                &self.checkpoint.accessory_writes,
                &self.checkpoint.storage,
                key,
            ))
        }
    }

    impl<St: NativeStorage> StateWriter<Accessory> for AccessoryStateCheckpoint<'_, St> {
        type Error = Infallible;

        fn set(&mut self, key: &SlotKey, value: SlotValue) -> Result<(), Self::Error> {
            StateWriter::<Accessory>::set(self.checkpoint, key, value)
        }

        fn delete(&mut self, key: &SlotKey) -> Result<(), Self::Error> {
            StateWriter::<Accessory>::delete(self.checkpoint, key)
        }
    }

    impl<St: NativeStorage> StateReader<Accessory> for AccessoryDelta<St> {
        type Error = Infallible;

        fn get(&mut self, key: &SlotKey) -> Result<Option<SlotValue>, Self::Error> {
            Ok(read_accessory(&self.writes, &self.storage, key))
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;
