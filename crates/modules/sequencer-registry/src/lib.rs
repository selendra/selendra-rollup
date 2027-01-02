//! Selendra's sequencer registry module (discriminant 6, `sequencer_registry`, holds `bank`):
//! who may sequence, and the stake behind them.
//!
//! - **Registering** ([`CallMessage::Register`]): a sequencer is known by its DA address and
//!   bonds at least the minimum in SEL (moved into the registry's bank account). The DA address
//!   must be the one of the blob that carries the call, so the DA layer's signature proves that
//!   its owner registers it (P6-17: upstream took any address, so anyone could register someone
//!   else's DA address with their own rollup address and bond, and collect the rewards for the
//!   owner's batches). A new sequencer therefore registers by posting its own blob (the forced
//!   path, Phase 8) or at genesis ([`SequencerRegistryConfig`]).
//! - **Staking** ([`CallMessage::Deposit`]): more SEL on the stake; it also cancels a pending
//!   withdrawal (upstream's).
//! - **Leaving** ([`CallMessage::InitiateWithdrawal`], then [`CallMessage::Withdraw`]): the
//!   sequencer stops being active at once and may withdraw [`WITHDRAWAL_DELAY_SLOTS`] visible
//!   slots later, when every blob it posted has been selected or dropped (a blob is deferred for
//!   at most [`DEFERRED_SLOTS_COUNT`] slots). Not during its own batch: the batch's charges fall
//!   on its DA address, so that one may not withdraw during the batch; the same owner's other DA
//!   registrations may (their blobs' charges are escrowed at selection, Phase 8).
//! - **For other modules** ([`SequencerRegistry::is_sender_allowed`], the stake and escrow
//!   functions in `capabilities`, [`SequencerRegistry::slash_sequencer`]): Phase 8's blob
//!   storage, authorization and remuneration capabilities call them. The stake is kernel state.
//! - **Slashing** ([`SequencerRegistry::slash_sequencer`]): the sequencer is removed, its stake
//!   becomes `owed_burn`, and its DA address is banned (`slashed`): it never registers again.
//!   Kernel state only, as is the charge for a blob's decoding
//!   ([`SequencerRegistry::charge_stake_to_owed_burn`]): a preferred sequencer that has not seen
//!   the blob computes the same user state.
//!
//! All stake and escrowed tokens are SEL held in the registry's own bank account
//! (`TokenHolder::Module(<the registry's id>)`); the `escrow` map records how much of it is
//! escrowed for each [`DerivedHolder`] (a deferred blob), a sequencer's [`KnownSequencer`]
//! entry how much is its stake (6d0894e), and `owed_burn` how much is waiting to be burned
//! (slashed stakes, decoding charges, and the escrow of a batch whose sequencer was slashed
//! meanwhile). The account holds exactly the stakes, the escrow entries and `owed_burn`.
//!
//! **The burn (D6).** Each charge to `owed_burn` is queued with the true slot that made it
//! ([`SequencerRegistry::queue_owed_burn`]), and burned at the first rollup block whose visible
//! slot has reached that slot ([`SequencerRegistry::burn_owed`]): the preferred sequencer, which
//! chose the visible slot, knows the burn. One block pops at most [`MAX_BURN_ENTRIES_PER_BLOCK`]
//! entries; the rest burn in the next blocks.
//!
//! **One key, one registration (plan D7).** The registry is keyed by DA address alone: it relies
//! on no rollup-address or credential uniqueness (one rollup address may own several DA
//! registrations, as upstream). With the DA-address binding above, a DA address is registered
//! only by the holder of its DA key, so no prime-order check of an ed25519 key is needed (the
//! mixed-order note on `Ed25519PublicKey`: one private key gives several valid keys). Phase 9:
//! the DA layer's address type must be the canonical form the layer reports as a blob's sender.
//!
//! Every operation checks everything before its first write, the functions other modules call
//! included. No operation panics (upstream `expect`ed transfers and `assert!`ed, P6-11).
//!
//! Ported from upstream `sov-sequencer-registry` (42d8e5c, not c7046e2): `docs/provenance.md`
//! lists what changed.

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

mod burn;
mod call;
mod capabilities;
mod error;
mod event;
mod genesis;
#[cfg(test)]
mod tests;

use borsh::{BorshDeserialize, BorshSerialize};
pub use burn::MAX_BURN_ENTRIES_PER_BLOCK;
pub use call::CallMessage;
pub use capabilities::RegistryState;
pub use error::{AddToStakeError, NotAllowed, SequencerRegistryError};
pub use event::Event;
pub use genesis::SequencerRegistryConfig;
use selendra_bank::{Bank, Coins, DerivedHolder, GAS_TOKEN_ID, TokenHolder};
use selendra_interface::common::{SlotNumber, VisibleSlotNumber};
use selendra_interface::da::DaSpec;
use selendra_modules_api::{
    Amount, ConsensusType, Context, GenesisState, Module, ModuleId, ModuleInfo, Spec, TxState,
};
use selendra_state::{Kernel, KernelStateMap, KernelStateValue, StateReader, StateValue, User};
use serde::{Deserialize, Serialize};

/// How many slots a blob is deferred at most. Selendra's genesis value (upstream's was 120), above
/// `max_age_secs / avail_slot_secs` = 180. Phase 8's blob storage uses this same constant: a
/// sequencer's withdrawal waits for it ([`WITHDRAWAL_DELAY_SLOTS`]).
pub const DEFERRED_SLOTS_COUNT: u64 = 240;

/// How many visible slots after [`InitiateWithdrawal`](CallMessage::InitiateWithdrawal) a
/// sequencer may withdraw: the slot after the longest deferral ([`DEFERRED_SLOTS_COUNT`]), by
/// which every blob it posted was selected or dropped.
pub const WITHDRAWAL_DELAY_SLOTS: u64 = DEFERRED_SLOTS_COUNT + 1;

/// The address type of the spec's DA layer.
pub type DaAddress<S> = <<S as Spec>::Da as DaSpec>::Address;

/// A sequencer's DA address and rollup address.
pub type SequencerAddresses<S> = (DaAddress<S>, <S as Spec>::Address);

/// Whether a sequencer's stake may be used, and when it may be withdrawn.
///
/// borsh: a tag (`0` `Active`, `1` `PendingWithdrawal`), then for the latter `ready_at` (`u64`
/// LE). JSON: `"active"`, or `{"pending_withdrawal": {"ready_at": …}}`.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    BorshSerialize,
    BorshDeserialize,
    Serialize,
    Deserialize,
    ConsensusType,
)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum BalanceState {
    /// The stake backs the sequencer's blobs.
    Active = 0,
    /// The sequencer left: its stake is not used, and it may withdraw it from `ready_at` on.
    PendingWithdrawal {
        /// The visible slot number from which the sequencer may withdraw.
        ready_at: VisibleSlotNumber,
    } = 1,
}

impl BalanceState {
    /// Whether the sequencer is active.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        matches!(self, Self::Active)
    }

    /// Whether a withdrawal is pending.
    #[must_use]
    pub const fn is_pending_withdrawal(&self) -> bool {
        matches!(self, Self::PendingWithdrawal { .. })
    }
}

/// A registered sequencer.
///
/// borsh: `address`, `balance` (`u128` LE), `balance_state`. JSON: an object with exactly these
/// fields.
#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    BorshSerialize,
    BorshDeserialize,
    Serialize,
    Deserialize,
    ConsensusType,
)]
#[cfg_attr(
    feature = "arbitrary",
    derive(arbitrary::Arbitrary),
    arbitrary(bound = "S: Spec")
)]
#[serde(bound = "", deny_unknown_fields)]
pub struct KnownSequencer<S: Spec> {
    /// The rollup address of the sequencer: it pays the bond, and signs the registry's calls.
    pub address: S::Address,
    /// The stake: SEL held for it in the registry's bank account.
    pub balance: Amount,
    /// Whether the stake may be used.
    pub balance_state: BalanceState,
}

/// The registry module: the known sequencers, the preferred one, the minimum bond and the escrow.
#[derive(Clone, ModuleInfo)]
#[module_info(discriminant = 6, name = "sequencer_registry")]
pub struct SequencerRegistry<S: Spec> {
    #[id]
    id: ModuleId,
    /// Holds the bonds and the escrow (SEL).
    #[module]
    bank: Bank<S>,
    /// The sequencers that may sequence, by DA address (the sequencer interacts with the rollup
    /// through the DA layer). Kernel state: Phase 8's kernel and blob selection read it.
    #[state(item = 0)]
    known_sequencers: KernelStateMap<DaAddress<S>, KnownSequencer<S>>,
    /// The preferred sequencer, if any: its batches are processed first in a block. Kernel state
    /// (a slash at blob selection clears it): genesis sets it and no call does.
    #[state(item = 1)]
    preferred_sequencer: KernelStateValue<DaAddress<S>>,
    /// The least a sequencer bonds when it registers.
    #[state(item = 2)]
    minimum_bond: StateValue<Amount>,
    /// How much of the registry's SEL is escrowed for each holder (a deferred blob's reserved
    /// stake). Kernel state.
    #[state(item = 3)]
    escrow: KernelStateMap<DerivedHolder, Amount>,
    /// The SEL in the registry's account that is owed to a burn: slashed stakes
    /// ([`slash_sequencer`](SequencerRegistry::slash_sequencer)), decoding charges
    /// ([`charge_stake_to_owed_burn`](SequencerRegistry::charge_stake_to_owed_burn)) and the
    /// escrow of batches whose sequencer was no longer registered when they ended
    /// ([`absorb_unregistered_escrow`](SequencerRegistry::absorb_unregistered_escrow)). Missing
    /// is zero. Kernel state; [`burn_owed`](SequencerRegistry::burn_owed) burns it.
    #[state(item = 4)]
    owed_burn: KernelStateValue<Amount>,
    /// The DA addresses that were slashed: none registers again. Kernel state.
    #[state(item = 5)]
    slashed: KernelStateMap<DaAddress<S>, ()>,
    /// The queue of what is to burn, oldest first: the true slot of each charge and its sum for
    /// that slot, at the indices from `burn_queue_head` up to `burn_queue_tail`. Kernel state.
    #[state(item = 6)]
    burn_queue: KernelStateMap<u64, (SlotNumber, Amount)>,
    /// The index of the oldest entry of `burn_queue`. Missing is zero.
    #[state(item = 7)]
    burn_queue_head: KernelStateValue<u64>,
    /// The index one past the newest entry of `burn_queue`. Missing is zero.
    #[state(item = 8)]
    burn_queue_tail: KernelStateValue<u64>,
    /// The sum of the entries of `burn_queue`: the part of `owed_burn` that is queued. Missing is
    /// zero.
    #[state(item = 9)]
    queued_burn: KernelStateValue<Amount>,
}

impl<S: Spec> Module for SequencerRegistry<S> {
    type Config = SequencerRegistryConfig<S>;
    type CallMessage = CallMessage<S>;
    type Event = Event<S>;
    type Error = SequencerRegistryError;

    fn forced_registration_da_address(message: &CallMessage<S>) -> Option<DaAddress<S>> {
        match message {
            CallMessage::Register { da_address, .. } => Some(*da_address),
            _ => None,
        }
    }

    fn genesis(
        &mut self,
        _genesis_rollup_header: &<S::Da as DaSpec>::BlockHeader,
        config: &SequencerRegistryConfig<S>,
        state: &mut impl GenesisState<S>,
    ) -> anyhow::Result<()> {
        self.init_module(config, state)
    }

    fn call(
        &mut self,
        message: CallMessage<S>,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), SequencerRegistryError> {
        match message {
            CallMessage::Register { da_address, amount } => {
                self.register(&da_address, amount, context, state)
            }
            CallMessage::Deposit { da_address, amount } => {
                self.deposit(&da_address, amount, context, state)
            }
            CallMessage::InitiateWithdrawal { da_address } => {
                self.initiate_withdrawal(&da_address, context, state)
            }
            CallMessage::Withdraw { da_address } => self.withdraw(&da_address, context, state),
        }
    }
}

/// SEL `amount`.
pub(crate) const fn sel(amount: Amount) -> Coins {
    Coins {
        amount,
        token_id: GAS_TOKEN_ID,
    }
}

/// The reads. They fail only on a failed state access, or a value genesis must have set that is
/// missing (corrupt state); none panics.
impl<S: Spec> SequencerRegistry<S> {
    /// The registry's own bank account, where the stake and the escrow are held.
    #[must_use]
    pub fn account(&self) -> TokenHolder<S> {
        TokenHolder::Module(*self.id())
    }

    /// The sequencer registered with `da_address`, if any (any state).
    ///
    /// # Errors
    /// The read failed.
    pub fn known_sequencer<A: StateReader<Kernel>>(
        &self,
        da_address: &DaAddress<S>,
        state: &mut A,
    ) -> Result<Option<KnownSequencer<S>>, SequencerRegistryError> {
        self.known_sequencers
            .get(da_address, state)
            .map_err(SequencerRegistryError::state)
    }

    /// The preferred sequencer's DA and rollup addresses, if one is set, still registered and
    /// active: one that started its withdrawal, withdrew or was slashed counts as none (upstream:
    /// "not currently authorized, act like there is no preferred sequencer", but its code only
    /// checked that the entry exists).
    ///
    /// The `preferred_sequencer` item is cleared by a slash only, not by [`CallMessage::Withdraw`]
    /// (upstream's): a preferred sequencer that withdrew and registers the same DA address again
    /// is preferred again, as upstream; a slashed one cannot register again.
    ///
    /// # Errors
    /// A read failed.
    pub fn preferred_sequencer<A: StateReader<Kernel>>(
        &self,
        state: &mut A,
    ) -> Result<Option<SequencerAddresses<S>>, SequencerRegistryError> {
        let Some(da_address) = self
            .preferred_sequencer
            .get(state)
            .map_err(SequencerRegistryError::state)?
        else {
            return Ok(None);
        };
        Ok(self
            .known_sequencer(&da_address, state)?
            .filter(|sequencer| sequencer.balance_state.is_active())
            .map(|sequencer| (da_address, sequencer.address)))
    }

    /// Whether `da_address` may sequence: it is registered and active.
    ///
    /// It checks active only, not the minimum bond: penalties can leave an active sequencer
    /// below it (Phase 8's selector checks that the stake covers a blob's cost).
    ///
    /// For Phase 8's sequencer authorization (the blob selector, before a blob is processed).
    ///
    /// # Errors
    /// [`NotAllowed::NotRegistered`], [`NotAllowed::NotActive`], or the read failed.
    pub fn is_sender_allowed<A: StateReader<Kernel>>(
        &self,
        da_address: &DaAddress<S>,
        state: &mut A,
    ) -> Result<(), NotAllowed> {
        match self
            .known_sequencer(da_address, state)
            .map_err(|error| NotAllowed::State {
                message: error.to_string(),
            })? {
            None => Err(NotAllowed::NotRegistered),
            Some(sequencer) if !sequencer.balance_state.is_active() => Err(NotAllowed::NotActive),
            Some(_) => Ok(()),
        }
    }

    /// Whether `da_address` is registered (active or not).
    ///
    /// # Errors
    /// The read failed.
    pub fn is_sender_known<A: StateReader<Kernel>>(
        &self,
        da_address: &DaAddress<S>,
        state: &mut A,
    ) -> Result<bool, SequencerRegistryError> {
        Ok(self.known_sequencer(da_address, state)?.is_some())
    }

    /// The stake of the sequencer registered with `da_address`, if any.
    ///
    /// # Errors
    /// The read failed.
    pub fn sender_balance<A: StateReader<Kernel>>(
        &self,
        da_address: &DaAddress<S>,
        state: &mut A,
    ) -> Result<Option<Amount>, SequencerRegistryError> {
        Ok(self
            .known_sequencer(da_address, state)?
            .map(|sequencer| sequencer.balance))
    }

    /// The rollup address of the sequencer registered with `da_address`, if any.
    ///
    /// # Errors
    /// The read failed.
    pub fn sequencer_address<A: StateReader<Kernel>>(
        &self,
        da_address: &DaAddress<S>,
        state: &mut A,
    ) -> Result<Option<S::Address>, SequencerRegistryError> {
        Ok(self
            .known_sequencer(da_address, state)?
            .map(|sequencer| sequencer.address))
    }

    /// The amount escrowed for `holder`, if any: it is there while the blob is deferred.
    ///
    /// # Errors
    /// The read failed.
    pub fn escrowed<A: StateReader<Kernel>>(
        &self,
        holder: &DerivedHolder,
        state: &mut A,
    ) -> Result<Option<Amount>, SequencerRegistryError> {
        self.escrow
            .get(holder, state)
            .map_err(SequencerRegistryError::state)
    }

    /// The least a sequencer bonds when it registers.
    ///
    /// # Errors
    /// It is not set ([`SequencerRegistryError::MinimumBondUnset`]: genesis sets it, so the state
    /// is corrupt), or the read failed.
    pub fn minimum_bond<A: StateReader<User>>(
        &self,
        state: &mut A,
    ) -> Result<Amount, SequencerRegistryError> {
        self.minimum_bond
            .get(state)
            .map_err(SequencerRegistryError::state)?
            .ok_or(SequencerRegistryError::MinimumBondUnset)
    }

    /// The SEL in the registry's account that waits to be burned: slashed stakes, decoding
    /// charges and what [`absorb_unregistered_escrow`](Self::absorb_unregistered_escrow) took in.
    /// Zero if none.
    ///
    /// # Errors
    /// The read failed.
    pub fn owed_burn<A: StateReader<Kernel>>(
        &self,
        state: &mut A,
    ) -> Result<Amount, SequencerRegistryError> {
        Ok(self
            .owed_burn
            .get(state)
            .map_err(SequencerRegistryError::state)?
            .unwrap_or(Amount::ZERO))
    }
}
