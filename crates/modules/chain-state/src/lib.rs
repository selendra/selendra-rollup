//! Selendra's chain-state module (discriminant 13, `chain_state`): the chain's bookkeeping, and
//! what a runtime's kernel delegates to for [`Kernel`](selendra_modules_api::Kernel),
//! [`ChainState`](selendra_modules_api::ChainState) and
//! [`ChainInfo`].
//!
//! All of it is kernel state (borsh). It has no calls, no events and no runtime hooks: its work
//! per DA slot and per rollup block is the kernel's
//! [`synchronize_chain`](selendra_modules_api::ChainState::synchronize_chain),
//! [`begin_rollup_block`](selendra_modules_api::ChainState::begin_rollup_block) and
//! [`end_rollup_block`](selendra_modules_api::ChainState::end_rollup_block).
//!
//! - **Versions**: the true slot number goes up by one per DA slot; the visible slot number and
//!   the rollup height move per rollup block, and the visible one never passes the true one.
//! - **Visible state root**: one root per DA slot is kept, never pruned. A block sees the root at
//!   the start of its visible slot.
//! - **Slot hashes**: the DA hash of every slot is kept, never pruned.
//!   [`visible_slot_hash`](ChainStateModule::visible_slot_hash) and
//!   [`visible_slot_root`](ChainStateModule::visible_slot_root) read them up to the visible
//!   slot, for the proof output checks.
//! - **Block time**, in seconds: never decreases, and is at least the DA time of the block's
//!   visible slot, which a sequencer claiming an old time cannot go below. It passes the
//!   current DA slot's time only where the parent's or the visible slot's does. At genesis it
//!   is the genesis DA header's. The DA time of every slot is kept, never pruned.
//! - **Block gas**: only the current block's [`BlockGasInfo`] is kept. Its base fee is
//!   [`next_base_fee`](selendra_fee_params::next_base_fee) from the parent's usage, with the
//!   [`FeeParams`](selendra_fee_params::FeeParams) at the new height. Nothing decays it for DA
//!   slots, seconds or visible slots without blocks.
//!   [`next_base_fee_per_gas`](ChainStateModule::next_base_fee_per_gas) reads the next block's
//!   before it begins.
//! - **Chain ID and code commitments**: set by genesis, never changed.
//!
//! Ported from upstream `sov-chain-state` (c7046e2). Changed: the per-height gas history and the
//! slot data are replaced by the current block's values and a map of per-slot roots; the delayed
//! user-space state root by the visible slot's root; the oracle time by the block time; the base
//! fee by `selendra-fee-params`' exact functions, with no decay over empty slots. Not ported:
//! setup mode and its admin (governance is the admin), the operating mode (the `operating_mode`
//! module), the slot and height histories, REST
//! and WebSocket queries (archival and APIs), the attester parts, the genesis DA height and the state version (the node's config and the version
//! table).

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

mod error;
mod genesis;
mod kernel;

pub use error::ChainStateError;
pub use genesis::{ChainStateConfig, MAX_CHAIN_ID};
use selendra_fee_params::FeeParamsModule;
use selendra_interface::common::{RollupHeight, SlotNumber, VisibleSlotNumber};
use selendra_interface::da::DaSpec;
use selendra_interface::zk::aggregated_proof::CodeCommitmentHash;
use selendra_interface::zk::{CodeCommitmentFor, CodeCommitmentTrait};
use selendra_modules_api::{
    BlockGasInfo, ChainInfo, Context, Gas, GenesisState, KernelStateAccessor, Module, ModuleId,
    ModuleInfo, NotInstantiable, Spec, TxState,
};
use selendra_state::{
    Kernel, KernelStateMap, KernelStateValue, StateReader, Storage, VersionReader,
};

/// The chain-state module.
#[derive(Clone, ModuleInfo)]
#[module_info(discriminant = 13, name = "chain_state")]
pub struct ChainStateModule<S: Spec> {
    #[id]
    id: ModuleId,
    /// The fee parameters and the initial base fee, which a block's base fee and limit come from.
    #[module]
    fee_params: FeeParamsModule<S>,
    /// The slot number of the DA slot being processed.
    #[state(item = 0)]
    true_slot_number: KernelStateValue<SlotNumber>,
    /// The slot number user space sees.
    #[state(item = 1)]
    visible_slot_number: KernelStateValue<VisibleSlotNumber>,
    /// The current rollup block's height.
    #[state(item = 2)]
    rollup_height: KernelStateValue<RollupHeight>,
    /// Per true slot number, the state root before it (after the previous slot).
    #[state(item = 3)]
    slot_roots: KernelStateMap<SlotNumber, <S::Storage as Storage>::Root>,
    /// Per true slot number, the DA time of the slot in seconds (slot 0: the genesis header's).
    /// For the kernel only.
    #[state(item = 4)]
    slot_da_times: KernelStateMap<SlotNumber, u64>,
    /// The current rollup block's time, in seconds (the genesis header's before the first).
    #[state(item = 5)]
    block_time: KernelStateValue<u64>,
    /// The current rollup block's gas limit, base fee and (once it ends) used gas.
    #[state(item = 6)]
    block_gas: KernelStateValue<BlockGasInfo<S::Gas>>,
    /// The chain ID.
    #[state(item = 7)]
    chain_id: KernelStateValue<u64>,
    /// The inner zkVM program's commitment.
    #[state(item = 8)]
    inner_code_commitment: KernelStateValue<CodeCommitmentHash>,
    /// The outer zkVM program's commitment.
    #[state(item = 9)]
    outer_code_commitment: KernelStateValue<CodeCommitmentHash>,
    /// Per true slot number (from 1), the DA hash of the slot's header: what a proof's slot
    /// hashes are checked against. Never pruned.
    #[state(item = 10)]
    slot_hashes: KernelStateMap<SlotNumber, <S::Da as DaSpec>::SlotHash>,
}

impl<S: Spec> Module for ChainStateModule<S> {
    type Config = ChainStateConfig<S>;
    type CallMessage = NotInstantiable;
    type Event = NotInstantiable;
    type Error = ChainStateError;

    fn genesis(
        &mut self,
        genesis_rollup_header: &<S::Da as DaSpec>::BlockHeader,
        config: &ChainStateConfig<S>,
        state: &mut impl GenesisState<S>,
    ) -> anyhow::Result<()> {
        self.init_module(genesis_rollup_header, config, state)
    }

    fn call(
        &mut self,
        message: NotInstantiable,
        _context: &Context<S>,
        _state: &mut impl TxState<S>,
    ) -> Result<(), ChainStateError> {
        match message {}
    }
}

impl<S: Spec> ChainStateModule<S> {
    /// The slot number of the DA slot being processed ([`SlotNumber::GENESIS`] before the first).
    /// For the kernel only: user space must not learn it.
    pub fn true_slot_number(&self, state: &mut KernelStateAccessor<'_, S>) -> SlotNumber {
        let Ok(slot) = self.true_slot_number.get(state);
        slot.unwrap_or(SlotNumber::GENESIS)
    }

    /// The current rollup block's height; `None` before the first block, or if the read failed.
    pub fn rollup_height<A: StateReader<Kernel>>(&self, state: &mut A) -> Option<RollupHeight> {
        self.rollup_height.get(state).ok().flatten()
    }

    /// The visible slot number; `None` before the first block, or if the read failed.
    pub fn visible_slot_number<A: StateReader<Kernel>>(
        &self,
        state: &mut A,
    ) -> Option<VisibleSlotNumber> {
        self.visible_slot_number.get(state).ok().flatten()
    }

    /// The chain ID; `None` if genesis has not set it, or the read failed.
    pub fn chain_id<A: StateReader<Kernel>>(&self, state: &mut A) -> Option<u64> {
        self.chain_id.get(state).ok().flatten()
    }

    /// The state root after genesis (the root before slot 1); `None` before the first DA slot, or
    /// if the read failed.
    pub fn genesis_root<A: StateReader<Kernel>>(
        &self,
        state: &mut A,
    ) -> Option<<S::Storage as Storage>::Root> {
        self.slot_roots.get(&SlotNumber::ONE, state).ok().flatten()
    }

    /// The state root before slot `slot`, if `slot` is at or below the accessor's visible slot
    /// number: `None` past it (user space must not read ahead of its visible slot), or if no
    /// root was recorded.
    ///
    /// # Errors
    /// The read failed. It is not `None`: a caller that punishes a wrong root must tell a
    /// failed read from a missing one.
    pub fn visible_slot_root<A: StateReader<Kernel> + VersionReader>(
        &self,
        slot: SlotNumber,
        state: &mut A,
    ) -> Result<Option<<S::Storage as Storage>::Root>, A::Error> {
        if slot > state.current_visible_slot_number().as_true() {
            return Ok(None);
        }
        self.slot_roots.get(&slot, state)
    }

    /// The DA hash of slot `slot`, if `slot` is at or below the accessor's visible slot number:
    /// `None` past it, or if none was recorded (slot 0 has none).
    ///
    /// # Errors
    /// The read failed.
    pub fn visible_slot_hash<A: StateReader<Kernel> + VersionReader>(
        &self,
        slot: SlotNumber,
        state: &mut A,
    ) -> Result<Option<<S::Da as DaSpec>::SlotHash>, A::Error> {
        if slot > state.current_visible_slot_number().as_true() {
            return Ok(None);
        }
        self.slot_hashes.get(&slot, state)
    }

    /// The inner zkVM program's commitment; `None` if genesis has not set it, or the read failed.
    pub fn inner_code_commitment<A: StateReader<Kernel>>(
        &self,
        state: &mut A,
    ) -> Option<CodeCommitmentFor<S::InnerZkvm>> {
        let hash = self.inner_code_commitment.get(state).ok().flatten()?;
        Some(CodeCommitmentTrait::from_hash(hash))
    }

    /// The outer zkVM program's commitment; `None` if genesis has not set it, or the read failed.
    pub fn outer_code_commitment<A: StateReader<Kernel>>(
        &self,
        state: &mut A,
    ) -> Option<CodeCommitmentFor<S::OuterZkvm>> {
        let hash = self.outer_code_commitment.get(state).ok().flatten()?;
        Some(CodeCommitmentTrait::from_hash(hash))
    }
}

impl<S: Spec> ChainInfo<S> for ChainStateModule<S> {
    fn chain_id<A: StateReader<Kernel>>(&self, state: &mut A) -> Option<u64> {
        self.chain_id.get(state).ok().flatten()
    }

    /// The current rollup block's base fee; before the first block (a module's genesis, for
    /// one), `fee_params`' initial base fee. `None` if neither is set, or a read failed.
    fn base_fee_per_gas<A: StateReader<Kernel>>(
        &self,
        state: &mut A,
    ) -> Option<<S::Gas as Gas>::Price> {
        match self.block_gas.get(state).ok()? {
            Some(info) => Some(*info.base_fee_per_gas()),
            // Before the first block: what its base fee will be, which genesis readers need.
            None => self.fee_params.initial_base_fee_per_gas(state).ok(),
        }
    }

    fn block_timestamp<A: StateReader<Kernel>>(&self, state: &mut A) -> Option<u64> {
        self.block_time.get(state).ok().flatten()
    }
}
