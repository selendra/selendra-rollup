//! [`KernelStateAccessor`]: the state the kernel runs on.

use std::convert::Infallible;
use std::fmt;

use selendra_interface::common::{RollupHeight, SlotNumber, VisibleSlotNumber};
use selendra_state::{
    Accessory, BootstrapReader, CheckpointVersions, Kernel, SlotKey, SlotValue, StateReader,
    StateWriter, User, VersionReader,
};

use super::{BlockState, PrivilegedKernelAccessor, SpecCheckpoint};
use crate::Spec;

/// The state the kernel runs on: the block's checkpoint, with the true slot number. Unmetered
/// and infallible: User state read only, Kernel state read and write, Accessory state write
/// only, the versions ([`VersionReader`], whose largest accessible slot is the **true** one)
/// and the true slot number ([`PrivilegedKernelAccessor`]). No per-block cache and no events.
///
/// Only the state transition function holds a checkpoint, so only it builds one
/// ([`new`](Self::new)). A write of more than `MAX_STATE_VALUE_SIZE` bytes is not applied, and
/// the checkpoint records it (`StateCheckpoint::refused_writes`).
///
/// It writes kernel state:
///
/// ```
/// use selendra_modules_api::*;
/// use selendra_modules_api::test_utils::TestSpec;
/// use selendra_state::{BorshCodec, KernelStateValue, Prefix};
///
/// fn write(state: &mut KernelStateAccessor<'_, TestSpec>) {
///     let mut value = KernelStateValue::<u64>::with_codec(Prefix::new(1, 0), BorshCodec);
///     let Ok(()) = value.set(&1, state);
/// }
/// ```
///
/// It never writes user state itself: nothing the kernel does at blob selection may change user
/// state the preferred sequencer cannot predict (burns and escrow returns run on
/// [`BlockState`](crate::BlockState); upstream's accessor wrote user state). The one user write of
/// blob selection, the escrow of the blobs that run in the slot (and the refund of a deferred blob
/// it drops), asks for it by name
/// ([`user_state_for_blob_escrow`](Self::user_state_for_blob_escrow)). E0277:
///
/// ```compile_fail,E0277
/// use selendra_modules_api::*;
/// use selendra_modules_api::test_utils::TestSpec;
/// use selendra_state::{BorshCodec, Prefix, StateValue};
///
/// fn write(state: &mut KernelStateAccessor<'_, TestSpec>) {
///     let mut value = StateValue::<u64>::with_codec(Prefix::new(1, 0), BorshCodec);
///     let _ = value.set(&1, state);
/// }
/// ```
pub struct KernelStateAccessor<'a, S: Spec> {
    checkpoint: &'a mut SpecCheckpoint<S>,
}

impl<S: Spec> fmt::Debug for KernelStateAccessor<'_, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let versions = self.checkpoint.versions();
        f.debug_struct("KernelStateAccessor")
            .field("true_slot_number", &versions.true_slot_number)
            .field("visible_slot_number", &versions.visible_slot_number)
            .field("rollup_height", &versions.rollup_height)
            .finish_non_exhaustive()
    }
}

impl<'a, S: Spec> KernelStateAccessor<'a, S> {
    /// The kernel's accessor over `checkpoint` (the state transition function's).
    pub fn new(checkpoint: &'a mut SpecCheckpoint<S>) -> Self {
        Self { checkpoint }
    }

    /// The same checkpoint as a [`BlockState`], which writes user state, for one purpose: moving a
    /// selected blob's pre-execution escrow from its sender's stake (or its reservation) to the
    /// bank's module account, or refunding the reservation of a deferred blob that is dropped.
    /// The registry's functions that reserve ask for this state too, though they write kernel
    /// records only.
    ///
    /// Selection writes no other user state (D6, V23): penalties and everything else it writes
    /// are kernel state. The only caller is `selendra-blob-storage` (`selection.rs`,
    /// `deferred.rs`); review any other use as a break of that rule.
    pub fn user_state_for_blob_escrow(&mut self) -> BlockState<'_, S> {
        BlockState::new(self.checkpoint)
    }

    /// Reads the versions again with `read_versions`, after the kernel (chain-state) has
    /// written new ones: `StateCheckpoint::refresh_versions`.
    ///
    /// ⚠️ A refresh commits the revertable part of the checkpoint: nothing read or written
    /// before it can be discarded afterwards.
    pub fn refresh_versions(
        &mut self,
        read_versions: impl FnOnce(&mut BootstrapReader<'_, S::Storage>) -> CheckpointVersions,
    ) {
        self.checkpoint.refresh_versions(read_versions);
    }
}

macro_rules! impl_kernel_read {
    ($namespace:ty) => {
        impl<S: Spec> StateReader<$namespace> for KernelStateAccessor<'_, S> {
            type Error = Infallible;

            fn get(&mut self, key: &SlotKey) -> Result<Option<SlotValue>, Infallible> {
                StateReader::<$namespace>::get(self.checkpoint, key)
            }
        }
    };
}

impl_kernel_read!(User);
impl_kernel_read!(Kernel);

macro_rules! impl_kernel_write {
    ($namespace:ty) => {
        impl<S: Spec> StateWriter<$namespace> for KernelStateAccessor<'_, S> {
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

impl_kernel_write!(Kernel);
impl_kernel_write!(Accessory);

/// The checkpoint's versions; the largest slot number it may access is the true one.
impl<S: Spec> VersionReader for KernelStateAccessor<'_, S> {
    fn max_allowed_slot_number_to_access(&self) -> SlotNumber {
        self.checkpoint.versions().true_slot_number
    }

    fn current_visible_slot_number(&self) -> VisibleSlotNumber {
        self.checkpoint.current_visible_slot_number()
    }

    fn rollup_height_to_access(&self) -> RollupHeight {
        self.checkpoint.rollup_height_to_access()
    }
}

impl<S: Spec> PrivilegedKernelAccessor for KernelStateAccessor<'_, S> {
    fn true_slot_number(&self) -> SlotNumber {
        self.checkpoint.versions().true_slot_number
    }
}
