//! [`VersionedStateValue`]: a kernel value kept per slot number.

use selendra_interface::common::SlotNumber;
use selendra_state::{
    BorshCodec, Kernel, KernelStateMap, Prefix, StateCodec, StateItemCodec, StateReader,
    VersionReader,
};

use crate::PrivilegedKernelAccessor;

/// A kernel value kept per slot number, gated by the accessor's slot: a
/// [`KernelStateMap<SlotNumber, V, Codec>`](KernelStateMap) under one prefix.
///
/// User space (a `TxState`, a `BlockState`) sees the value only up to the visible slot; the
/// kernel ([`KernelStateAccessor`](crate::KernelStateAccessor)) sees it up to the true slot. It
/// is written at the true slot only.
///
/// Old versions are never deleted (an upstream TODO): one entry per value per DA slot.
/// Chain-state decides retention. A module could still read the raw map under the same prefix
/// through its `TxState`: which modules touch Kernel state in a transaction is reviewed in
/// `docs/kernel-access.md` (P5-51), and a guard test pins the modules that keep Kernel state.
///
/// A transaction can neither write nor read at the true slot, since both take a
/// [`PrivilegedKernelAccessor`], which a `TxState` never is:
///
/// ```compile_fail,E0277
/// use selendra_modules_api::{Spec, TxState, VersionedStateValue};
///
/// fn write<S: Spec>(value: &mut VersionedStateValue<u64>, state: &mut impl TxState<S>) {
///     let _ = value.set_true_current(&1, state);
/// }
/// ```
///
/// ```compile_fail,E0277
/// use selendra_modules_api::{Spec, TxState, VersionedStateValue};
///
/// fn read<S: Spec>(value: &VersionedStateValue<u64>, state: &mut impl TxState<S>) {
///     let _ = value.get_true_current(state);
/// }
/// ```
///
/// It reads up to the visible slot:
///
/// ```
/// use selendra_modules_api::{Spec, TxState, VersionedStateValue};
///
/// fn read<S: Spec>(value: &VersionedStateValue<u64>, state: &mut impl TxState<S>) {
///     let _ = value.get_current(state);
/// }
/// ```
///
/// It is built like any `#[state]` field:
///
/// ```
/// use selendra_modules_api::*;
///
/// #[derive(ModuleInfo)]
/// #[module_info(discriminant = 200, name = "example")]
/// struct Example<S: Spec> {
///     #[id]
///     id: ModuleId,
///     #[state(item = 0)]
///     time: VersionedStateValue<u64>,
///     #[phantom]
///     spec: core::marker::PhantomData<S>,
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionedStateValue<V, Codec = BorshCodec>
where
    Codec: StateCodec,
    Codec::KeyCodec: StateItemCodec<SlotNumber>,
    Codec::ValueCodec: StateItemCodec<V>,
{
    values: KernelStateMap<SlotNumber, V, Codec>,
}

impl<V, Codec> VersionedStateValue<V, Codec>
where
    Codec: StateCodec,
    Codec::KeyCodec: StateItemCodec<SlotNumber>,
    Codec::ValueCodec: StateItemCodec<V>,
{
    /// Creates the value with the given prefix and codec.
    pub fn with_codec(prefix: Prefix, codec: Codec) -> Self {
        Self {
            values: KernelStateMap::with_codec(prefix, codec),
        }
    }

    /// Returns the prefix used when this value was created.
    pub fn prefix(&self) -> &Prefix {
        self.values.prefix()
    }

    /// Returns the codec used when this value was created.
    pub fn codec(&self) -> &Codec {
        self.values.codec()
    }

    /// The value at `slot`, or `None` if it has none or if `slot` is above
    /// [`max_allowed_slot_number_to_access`](VersionReader::max_allowed_slot_number_to_access):
    /// then nothing is read (no access, no gas, no witness hint).
    ///
    /// # Errors
    /// What the accessor's read returns.
    pub fn get<Reader>(
        &self,
        slot: &SlotNumber,
        state: &mut Reader,
    ) -> Result<Option<V>, Reader::Error>
    where
        Reader: VersionReader + StateReader<Kernel>,
    {
        if *slot > state.max_allowed_slot_number_to_access() {
            return Ok(None);
        }
        self.values.get(slot, state)
    }

    /// The value at the visible slot.
    ///
    /// # Errors
    /// What the accessor's read returns.
    pub fn get_current<Reader>(&self, state: &mut Reader) -> Result<Option<V>, Reader::Error>
    where
        Reader: VersionReader + StateReader<Kernel>,
    {
        let slot = state.current_visible_slot_number().as_true();
        self.get(&slot, state)
    }

    /// The value at the true slot, for the kernel.
    ///
    /// # Errors
    /// What the accessor's read returns.
    pub fn get_true_current<Reader>(
        &self,
        state: &mut Reader,
    ) -> Result<Option<V>, <Reader as StateReader<Kernel>>::Error>
    where
        Reader: PrivilegedKernelAccessor + StateReader<Kernel>,
    {
        let slot = state.true_slot_number();
        self.values.get(&slot, state)
    }

    /// Sets the value at the true slot.
    ///
    /// # Errors
    /// What the accessor's write returns.
    pub fn set_true_current<Writer>(
        &mut self,
        value: &V,
        state: &mut Writer,
    ) -> Result<(), Writer::Error>
    where
        Writer: PrivilegedKernelAccessor,
    {
        let slot = state.true_slot_number();
        self.values.set(&slot, value, state)
    }
}
