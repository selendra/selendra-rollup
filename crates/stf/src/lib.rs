//! Selendra's state transition function (upstream `sov-modules-stf-blueprint`):
//! [`StfBlueprint`] runs a runtime's genesis ([`init_chain`]) and each DA slot
//! ([`apply_slot`]), natively and in the zk guest.
//!
//! **A DA slot**, in this order:
//! 1. the checkpoint reads the versions; the kernel records the slot
//!    (`ChainState::synchronize_chain`), the versions are read again, and only then the kernel
//!    selects the slot's rollup blocks and their blobs;
//! 2. for each rollup block: the kernel begins it, the versions are read again, the per-block
//!    cache is cleared, then (natively, unless replaying) the runtime's finalize hook runs for
//!    the *parent* block, what is owed to a burn at slots the visible slot has reached is burned
//!    (D6), the begin hooks run, the operating mode is read, the block's blobs run, the end hooks
//!    run, and the kernel ends the block. A slot with no block runs no hook;
//! 3. the slot's state update is computed (one state root per DA slot) and, in a replay of a
//!    witness (the zk guest), the witness is checked to be used up.
//!
//! **The finalize hook** runs natively only, and never in a replay of a witness (P8-54: it writes
//! Accessory state only, outside the state root). It runs for a block just before the next
//! block's begin hooks, with the visible hash those hooks get: the EVM's native record gets the
//! same root as the header the begin hook seals. So the newest block is not finalized until the
//! next begins.
//!
//! **Batches** (Phase 8 S10): each registered sequencer's transaction is authenticated, charged,
//! run and settled, and its batch's escrow is returned. The block's gas, which its batches'
//! transactions used, sets the next block's base fee.
//!
//! **Forced registrations** (S11a): a sender that is not a registered sequencer registers by
//! posting its own blob; the transaction pays for itself.
//!
//! **Burns** (D6, S11a): what blob selection and the escrow returns charge to the registry's
//! `owed_burn` is queued with its true slot and burned at the first block whose visible slot has
//! reached it.
//!
//! **Proofs** (S11b): a registered sequencer's proof blob is paid for from its SEL balance and
//! processed by the prover incentives ([`ProofProcessor`], Zk mode only), with a proof receipt
//! each. At the end of every slot the reward pool's income is recorded, which the rewards are
//! computed from.
//!
//! [`ProofProcessor`]: selendra_modules_api::capabilities::ProofProcessor
//!
//! [`init_chain`]: selendra_interface::stf::StateTransitionFunction::init_chain
//! [`apply_slot`]: selendra_interface::stf::StateTransitionFunction::apply_slot

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

mod batch;
mod forced;
mod genesis;
mod proof;
mod slot;
mod storage;

use std::fmt;
use std::marker::PhantomData;

pub use genesis::{GenesisError, GenesisParams};
use selendra_interface::da::{DaSpec, RelevantBlobIters};
use selendra_interface::stf::{ApplySlotOutput, ExecutionContext, StateTransitionFunction};
use selendra_modules_api::{BatchSequencerReceipt, Gas, Runtime, Spec, TxReceiptContents};
use selendra_state::Storage;
pub use storage::StfStorage;

/// The state transition function of the runtime `R` over the spec `S`. It holds nothing: it
/// builds a runtime per call.
pub struct StfBlueprint<S, R>(PhantomData<fn() -> (S, R)>);

impl<S, R> StfBlueprint<S, R> {
    /// The state transition function.
    pub fn new() -> Self {
        Self(PhantomData)
    }
}

impl<S, R> Default for StfBlueprint<S, R> {
    fn default() -> Self {
        Self::new()
    }
}

impl<S, R> Clone for StfBlueprint<S, R> {
    fn clone(&self) -> Self {
        Self::new()
    }
}

impl<S, R> fmt::Debug for StfBlueprint<S, R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StfBlueprint")
    }
}

impl<S, R> StateTransitionFunction<S::Da> for StfBlueprint<S, R>
where
    S: Spec,
    S::Storage: StfStorage,
    R: Runtime<S>,
{
    type StateRoot = <S::Storage as Storage>::Root;
    type Address = S::Address;
    type GenesisParams = GenesisParams<R::Config>;
    type GenesisError = GenesisError;
    type PreState = S::Storage;
    type ChangeSet = <S::Storage as Storage>::ChangeSet;
    type Gas = S::Gas;
    type GasPrice = <S::Gas as Gas>::Price;
    type TxReceiptContents = TxReceiptContents<S>;
    type BatchReceiptContents = BatchSequencerReceipt<S>;
    type Witness = <S::Storage as Storage>::Witness;

    fn init_chain(
        &self,
        genesis_rollup_header: &<S::Da as DaSpec>::BlockHeader,
        genesis_state: Self::PreState,
        params: Self::GenesisParams,
    ) -> Result<(Self::StateRoot, Self::ChangeSet), Self::GenesisError> {
        genesis::init_chain::<S, R>(genesis_rollup_header, genesis_state, &params)
    }

    fn apply_slot(
        &self,
        pre_state_root: &Self::StateRoot,
        pre_state: Self::PreState,
        witness: Self::Witness,
        slot_header: &<S::Da as DaSpec>::BlockHeader,
        relevant_blobs: RelevantBlobIters<&mut [<S::Da as DaSpec>::BlobTransaction]>,
        execution_context: ExecutionContext,
    ) -> ApplySlotOutput<S::Da, Self> {
        slot::apply_slot::<S, R>(
            pre_state_root,
            pre_state,
            witness,
            slot_header,
            relevant_blobs,
            execution_context,
        )
    }
}
