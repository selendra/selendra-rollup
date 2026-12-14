//! Uncharged state access ([`UnchargedRef`]): User state reads and writes that charge no state
//! gas, for the one caller whose accesses another meter prices (the EVM, D1-B).
//!
//! # What is skipped, and what is kept
//! Skipped: the state-gas charge of each read and write (`access`, `hash_*`, `read*`, `write*`,
//! `decode_per_byte`). Kept, exactly as for [`MeteredRef`]:
//! - the poison check: a poisoned phase returns [`StateAccessError::Poisoned`] before storage is
//!   touched, and any failure poisons it;
//! - the scope check: an accessor whose scope is no longer open is
//!   [`StateAccessError::ScopeMisuse`], and scopes left open deeper than it are reverted;
//! - the size bound: a write above [`MAX_STATE_VALUE_SIZE`] is
//!   [`StateAccessError::ValueTooLarge`], checked before anything else;
//! - the journal: writes go to the accessor's scope, so they are kept on `Ok` and reverted with
//!   the scope, the phase or the transaction;
//! - the record: a read of storage is recorded in the checkpoint, put in the witness and
//!   verified against the state root like any other. Uncharged does not mean unrecorded.
//!
//! No Kernel or Accessory access, no scopes, no events and no versions. But **User state is
//! every module's**: `UnchargedRef` implements `StateReader<User>` and `StateWriter<User>`, so
//! through the blanket `StateAccessor` impl it can be passed to any module function generic
//! over `StateAccessor` (bank transfers, uniqueness, fee sponsorship, capabilities), which then
//! runs with zero state gas, and the guard of `make guest` sees nothing in those crates. That
//! is intended (S4: the EVM reads bank balances, priced by EVM gas), but it must be deliberate:
//! each module function the EVM hands an `UnchargedRef` to must be priced by EVM gas, or it is
//! free. The guard keeps the type from leaving the EVM crate (it checks the names and
//! `#[macro_export]` there), not from reaching module functions inside it.
//!
//! # The opt-in
//! [`MeteredRef::uncharged`] takes a marker, a type that implements the sealed trait
//! [`UnchargedUse`]. Its only impls are the markers defined here, each documenting why its
//! accesses need no state gas ([`PricedByEvmGas`]). Rust has no visibility for "one other
//! crate", so any code that holds a transaction accessor can call
//! `metered().uncharged::<PricedByEvmGas>()`. Three things make the opt-in explicit and
//! reviewable:
//! - the marker is sealed: every use names a reason defined in `selendra-state`, and a new
//!   reason needs an edit here;
//! - `make guest` fails if one of the words `UnchargedRef`, `UnchargedUse` or `PricedByEvmGas`
//!   appears in a `.rs` file outside `crates/state/` and `crates/modules/evm/` (without a name
//!   of the marker, the type parameter of [`uncharged`](MeteredRef::uncharged) can be neither
//!   given nor inferred);
//! - review.
//!
//! Every uncharged access must be priced by something the caller charges.
//!
//! The cache is the exception: [`UnchargedRef::cache_put`] charges exactly as the metered put
//! does, because the per-block cache outlives the transaction, which EVM gas does not price
//! (P5-49). [`UnchargedRef::cache_get`] is uncharged, like the reads it saves.
//!
//! `UnchargedRef` does not implement [`Metered`](super::Metered): that would overlap the
//! concrete reader and writer impls below with the blanket impls (E0119 here, E0117 elsewhere).
//!
//! `uncharged` is for the transaction rights only. Pre-execution (E0599):
//!
//! ```compile_fail,E0599
//! use selendra_state::metered::{Metered, PreExecRights, PricedByEvmGas};
//!
//! fn pre_exec<T: Metered<Rights = PreExecRights>>(state: &mut T) {
//!     let _ = state.metered().uncharged::<PricedByEvmGas>();
//! }
//! ```
//!
//! ```
//! use selendra_state::metered::{Metered, PricedByEvmGas, TxRights};
//! use selendra_state::{BorshCodec, Prefix, StateValue};
//!
//! fn call<T: Metered<Rights = TxRights>>(state: &mut T) -> Option<u8> {
//!     let mut value = StateValue::<u8>::with_codec(Prefix::new(1, 0), BorshCodec);
//!     let mut free = state.metered().uncharged::<PricedByEvmGas>();
//!     value.set(&1, &mut free).ok()?;
//!     value.get(&mut free).ok().flatten()
//! }
//! ```
//!
//! It reads and writes User state only. Kernel reads (E0277):
//!
//! ```compile_fail,E0277
//! use selendra_state::metered::{Metered, PricedByEvmGas, TxRights};
//! use selendra_state::{BorshCodec, KernelStateValue, Prefix};
//!
//! fn read<T: Metered<Rights = TxRights>>(state: &mut T) {
//!     let value = KernelStateValue::<u8>::with_codec(Prefix::new(1, 0), BorshCodec);
//!     let mut free = state.metered().uncharged::<PricedByEvmGas>();
//!     let _ = value.get(&mut free);
//! }
//! ```
//!
//! The same read of a User value compiles:
//!
//! ```
//! use selendra_state::metered::{Metered, PricedByEvmGas, TxRights};
//! use selendra_state::{BorshCodec, Prefix, StateValue};
//!
//! fn read<T: Metered<Rights = TxRights>>(state: &mut T) {
//!     let value = StateValue::<u8>::with_codec(Prefix::new(1, 0), BorshCodec);
//!     let mut free = state.metered().uncharged::<PricedByEvmGas>();
//!     let _ = value.get(&mut free);
//! }
//! ```
//!
//! and Accessory writes (E0277):
//!
//! ```compile_fail,E0277
//! use selendra_state::metered::{Metered, PricedByEvmGas, TxRights};
//! use selendra_state::{AccessoryStateValue, BorshCodec, Prefix};
//!
//! fn write<T: Metered<Rights = TxRights>>(state: &mut T) {
//!     let mut value = AccessoryStateValue::<u8>::with_codec(Prefix::new(1, 0), BorshCodec);
//!     let mut free = state.metered().uncharged::<PricedByEvmGas>();
//!     let _ = value.set(&1, &mut free);
//! }
//! ```
//!
//! The same write of a User value compiles:
//!
//! ```
//! use selendra_state::metered::{Metered, PricedByEvmGas, TxRights};
//! use selendra_state::{BorshCodec, Prefix, StateValue};
//!
//! fn write<T: Metered<Rights = TxRights>>(state: &mut T) {
//!     let mut value = StateValue::<u8>::with_codec(Prefix::new(1, 0), BorshCodec);
//!     let mut free = state.metered().uncharged::<PricedByEvmGas>();
//!     let _ = value.set(&1, &mut free);
//! }
//! ```
//!
//! Its fields are private (E0451):
//!
//! ```compile_fail,E0451
//! use std::marker::PhantomData;
//!
//! use selendra_state::metered::{PricedByEvmGas, StateGasMeter, UnchargedRef};
//! use selendra_state::Storage;
//!
//! fn forge<'a, St: Storage, M: StateGasMeter>() -> UnchargedRef<'a, St, M, PricedByEvmGas> {
//!     UnchargedRef { tx: unimplemented!(), level: None, reason: PhantomData }
//! }
//! ```
//!
//! The same signature without the struct literal compiles:
//!
//! ```
//! use selendra_state::metered::{PricedByEvmGas, StateGasMeter, UnchargedRef};
//! use selendra_state::Storage;
//!
//! fn forge<'a, St: Storage, M: StateGasMeter>() -> UnchargedRef<'a, St, M, PricedByEvmGas> {
//!     unimplemented!()
//! }
//! ```
//!
//! and the marker trait is sealed: a type of another crate cannot be a reason (E0277, the
//! sealing supertrait is not implemented):
//!
//! ```compile_fail,E0277
//! use selendra_state::metered::UnchargedUse;
//!
//! enum MyReason {}
//! impl UnchargedUse for MyReason {}
//! ```
//!
//! ```
//! use selendra_state::metered::{PricedByEvmGas, UnchargedUse};
//!
//! fn reason<U: UnchargedUse>() {}
//! fn named() {
//!     reason::<PricedByEvmGas>();
//! }
//! ```
//!
//! The per-block cache takes values of known size only: a float, or a `Vec` of anything but
//! bytes, has no [`CacheSize`] (E0277):
//!
//! ```compile_fail,E0277
//! use selendra_state::metered::{Metered, PricedByEvmGas, TxRights};
//! use selendra_state::SlotKey;
//!
//! fn put<T: Metered<Rights = TxRights>>(state: &mut T, key: &SlotKey) {
//!     let mut free = state.metered().uncharged::<PricedByEvmGas>();
//!     let _ = free.cache_put(key, vec![1u64, 2]);
//! }
//! ```
//!
//! ```compile_fail,E0277
//! use selendra_state::metered::{Metered, TxRights};
//! use selendra_state::SlotKey;
//!
//! fn put<T: Metered<Rights = TxRights>>(state: &mut T, key: &SlotKey) {
//!     let _ = state.metered().cache_put(key, 1.5f64);
//! }
//! ```
//!
//! ```
//! use selendra_state::metered::{Metered, PricedByEvmGas, TxRights};
//! use selendra_state::SlotKey;
//!
//! fn put<T: Metered<Rights = TxRights>>(state: &mut T, key: &SlotKey) {
//!     let mut free = state.metered().uncharged::<PricedByEvmGas>();
//!     let _ = free.cache_put(key, vec![1u8, 2]);
//!     let _ = state.metered().cache_put(key, 7u64);
//! }
//! ```

use std::any::Any;
use std::marker::PhantomData;

use super::costs::{MAX_STATE_VALUE_SIZE, StateGasMeter};
use super::error::{StateAccessError, StateOp};
use super::journal::Level;
use super::rights::TxRights;
use super::tx::{Error, MeteredRef, TxInner};
use super::view::MeteredView;
use crate::namespaces::{Namespace, ProvableNamespace, User};
use crate::per_block::CacheSize;
use crate::{SlotKey, SlotValue, StateReader, StateWriter, Storage};

mod sealed {
    pub trait Sealed {}

    impl Sealed for super::PricedByEvmGas {}
}

/// The reason an access is not charged state gas (a type-level marker). Sealed: the only impls
/// are the markers defined in this module, each documenting why its accesses need no state gas.
pub trait UnchargedUse: sealed::Sealed + 'static {}

/// Accesses priced by EVM gas (D1-B): revm charges Ethereum gas for every account, storage and
/// code access, and Selendra charges `evm_gas_used × EVM_GAS_RATIO[d]`. Charging state gas as
/// well would charge twice and break Ethereum's gas totals.
#[derive(Debug)]
pub enum PricedByEvmGas {}

impl UnchargedUse for PricedByEvmGas {}

impl<'a, St: Storage, M: StateGasMeter> MeteredRef<'a, St, M, TxRights> {
    /// Narrows this accessor to uncharged User state access for `U` (see the
    /// [module docs](self)): the same scope, the same phase, the same poison, no state gas.
    /// Infallible; every access does the checks.
    ///
    /// Only for the transaction rights: pre-execution gets none. Any code holding a transaction
    /// accessor can call it, so every use must be priced by something the caller charges; `make
    /// guest` allows the names of the markers only in `selendra-state` and the EVM crate.
    pub fn uncharged<U: UnchargedUse>(self) -> UnchargedRef<'a, St, M, U> {
        UnchargedRef {
            tx: self.tx,
            level: self.level,
            reason: PhantomData,
        }
    }
}

/// Uncharged User state access to a metered phase, at a scope (see the [module docs](self)):
/// reads and writes charge no state gas but are journaled, poisoned, size-checked and recorded
/// like metered ones.
///
/// It is not [`Clone`] and not [`Metered`](super::Metered). Its fields are private and it has
/// no public constructor but [`MeteredRef::uncharged`].
pub struct UnchargedRef<'a, St: Storage, M: StateGasMeter, U> {
    tx: &'a mut TxInner<St, M>,
    /// `None`: narrowed to a scope that is not open (every access is `ScopeMisuse`).
    level: Option<Level>,
    reason: PhantomData<fn() -> U>,
}

impl<St: Storage, M: StateGasMeter, U> std::fmt::Debug for UnchargedRef<'_, St, M, U> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnchargedRef")
            .field("level", &self.level)
            .finish_non_exhaustive()
    }
}

impl<St: Storage, M: StateGasMeter, U: UnchargedUse> UnchargedRef<'_, St, M, U> {
    /// Charges `gas` (e.g. for computation the caller prices), as
    /// [`MeteredRef::charge`] does. A refused charge poisons the phase.
    pub fn charge(&mut self, gas: M::Gas) -> Result<(), Error<M>> {
        self.tx.charge_direct(self.level, gas)
    }

    /// Charges `base + per_unit·units`, as [`MeteredRef::charge_linear`] does (checked, one sum;
    /// more than `u32::MAX` units or an overflow is [`StateAccessError::GasOverflow`]). Any
    /// failure poisons the phase.
    pub fn charge_linear(
        &mut self,
        base: M::Gas,
        per_unit: M::Gas,
        units: u64,
    ) -> Result<(), Error<M>> {
        self.tx
            .charge_linear_direct(self.level, base, per_unit, units)
    }

    /// Reads the `T` put under `key` in the per-block cache. **Uncharged**: the caller's gas
    /// prices it, like its reads. Still refused on a poisoned phase, and a key above
    /// [`MAX_CACHE_KEY_LEN`](super::MAX_CACHE_KEY_LEN) bytes is `CacheKeyTooLong` (poisons).
    pub fn cache_get<T: Any + Send + Sync>(
        &mut self,
        key: &SlotKey,
    ) -> Result<Option<&T>, Error<M>> {
        self.tx.enter(self.level)?;
        self.tx.check_cache_key(key)?;
        Ok(self.tx.scratchpad.cache_get::<T>(key))
    }

    /// Puts `value` under `key` in the per-block cache. **Charged** exactly like
    /// [`MeteredRef::cache_put`] (`cache_put + cache_put_per_byte·(key_len + size)`, a size
    /// above [`MAX_STATE_VALUE_SIZE`] refused): the cache outlives the transaction, which EVM
    /// gas does not price (P5-49). A key above
    /// [`MAX_CACHE_KEY_LEN`](super::MAX_CACHE_KEY_LEN) bytes is `CacheKeyTooLong` (poisons).
    ///
    /// The value must have no interior mutability (`Cell`, `RefCell`, `OnceLock`, `Mutex`,
    /// atomics): `cache_get` lends `&T` to later transactions, which could mutate it without a
    /// journal entry, a revert or a charge. A `Vec<u8>` or `String` is charged on `len`, not
    /// capacity: shrink it before the put.
    pub fn cache_put<T: CacheSize + Any + Send + Sync>(
        &mut self,
        key: &SlotKey,
        value: T,
    ) -> Result<(), Error<M>> {
        self.tx.cache_put(self.level, key, value)
    }

    /// Read-only information on the phase.
    pub fn view(&self) -> MeteredView<'_, M> {
        MeteredView::new(self.tx)
    }
}

/// Uncharged User reads: the poison and scope checks, then the journal, then the checkpoint
/// (recorded and verified).
impl<St: Storage, M: StateGasMeter, U: UnchargedUse> StateReader<User>
    for UnchargedRef<'_, St, M, U>
{
    type Error = Error<M>;

    fn get(&mut self, key: &SlotKey) -> Result<Option<SlotValue>, Self::Error> {
        self.tx.enter(self.level)?;
        Ok(self.tx.scratchpad.get(ProvableNamespace::User, key))
    }
}

/// Uncharged User writes and deletes: the poison and scope checks, `ValueTooLarge` above
/// [`MAX_STATE_VALUE_SIZE`] (poisons), then the journal write at the accessor's scope.
impl<St: Storage, M: StateGasMeter, U: UnchargedUse> StateWriter<User>
    for UnchargedRef<'_, St, M, U>
{
    type Error = Error<M>;

    fn set(&mut self, key: &SlotKey, value: SlotValue) -> Result<(), Self::Error> {
        self.write(key, Some(value))
    }

    fn delete(&mut self, key: &SlotKey) -> Result<(), Self::Error> {
        self.write(key, None)
    }
}

impl<St: Storage, M: StateGasMeter, U: UnchargedUse> UnchargedRef<'_, St, M, U> {
    /// Writes `value` (`None`: a delete) to `key` in User state.
    fn write(&mut self, key: &SlotKey, value: Option<SlotValue>) -> Result<(), Error<M>> {
        self.tx.enter(self.level)?;
        let len = value.as_ref().map_or(0, SlotValue::len);
        if len > MAX_STATE_VALUE_SIZE {
            let op = match value {
                Some(_) => StateOp::Write {
                    namespace: Namespace::User,
                    key: key.clone(),
                },
                None => StateOp::Delete {
                    namespace: Namespace::User,
                    key: key.clone(),
                },
            };
            let len = u64::try_from(len).unwrap_or(u64::MAX);
            return Err(self.tx.fail(StateAccessError::ValueTooLarge { op, len }));
        }
        self.tx
            .scratchpad
            .journal_mut()
            .set(Namespace::User, key, value);
        Ok(())
    }
}
