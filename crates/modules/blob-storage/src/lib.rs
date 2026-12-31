//! Selendra's blob-storage module (discriminant 14, `blob_storage`, holds `sequencer_registry`,
//! `chain_state` and `bank`): which DA blobs of a slot run, in which rollup blocks, and what their
//! senders pay before they do. It has no calls and no events: its work is the kernel's blob
//! selection, and its state (kernel only) holds the blobs that wait.
//!
//! Two selections share the rules below:
//! - [`BlobStorage::select_blobs_in_da_order`], based sequencing (`BasicKernel`): every blob runs
//!   in the slot it is posted in, or is discarded;
//! - [`BlobStorage::select_blobs_for_soft_confirmations`] (`SoftConfirmationsKernel`): the
//!   preferred sequencer's blobs run in the order of their sequence numbers, one rollup block per
//!   batch; everyone else's are deferred until their slot is visible, which is at most
//!   [`DEFERRED_SLOTS_COUNT`](selendra_sequencer_registry::DEFERRED_SLOTS_COUNT) slots. With no
//!   preferred sequencer the chain recovers, two visible slots per DA slot, then is based.
//!
//! The rules:
//! - **Order**: the batch namespace's blobs, then the proof namespace's, each in DA order.
//! - **Size**: 48 MiB of arriving blobs a slot, 9/10 the preferred sequencer's and the rest
//!   everyone else's. Deferred releases and saved preferred blobs come on top. 5,000 of the
//!   others' bytes are kept for unregistered senders.
//! - **Limit of forced registration**: nothing is charged for an emergency registration, so junk
//!   blobs from fresh DA addresses can take a slot's 5 places for free (as upstream).
//! - **Senders**: a batch or a proof of an active, registered sequencer; a batch from anyone else
//!   may be one forced (emergency) registration.
//! - **Paid for first**: a registered sender's blob is charged its decoding, then decoded. A blob
//!   that runs escrows the pre-execution checks of its transactions, at the base fee of the next
//!   block (chain-state's `next_base_fee_per_gas`; selection runs before the block begins),
//!   raised to the most it can be after the slot's earlier blocks
//!   (`max_base_fee_per_gas_after`); a deferred one reserves twice the next block's cost in the
//!   registry's escrow, and moves all of it when it is released, topped up from the stake of a
//!   still active sender if it no longer covers one check. An undecodable blob of a registered sender is slashed (and its DA address banned).
//! - **Forced inclusion's limit**: a blob above [`MAX_STORED_BLOB_BYTES`] can't be deferred, so a
//!   transaction of about that size or more (below `MAX_FULLY_BAKED_TX_SIZE`) can be forced only
//!   if it runs in the slot it arrives in.
//! - **User state**: selection writes only the escrow transfers (to the bank's module account) of
//!   the blobs that run in this slot, and the refund of a deferred blob it drops. The penalties
//!   and the reservations are kernel records
//!   ([`SequencerRegistry::charge_stake_to_owed_burn`],
//!   [`SequencerRegistry::slash_sequencer`], `reserve_part_of_the_stake`), which a preferred
//!   sequencer need not have seen to compute the same user state.
//!
//! Ported from upstream `sov-blob-storage` (d9bd0556a). Changed: the whole blob is always decoded
//! (no lazy reader, no truncation classifier); the decoding charge and the slash move stake to
//! `owed_burn` instead of transferring or burning SEL; a blob takes its DA length from the size
//! budget (upstream took the decoded size plus an overhead, so a blob could be refused after its
//! escrow was taken), and a deferred blob only when it arrives, so it cannot be dropped for size
//! after it was paid for. A block per preferred batch (upstream: at most one per DA slot), with a
//! visible increase of 0 allowed. Not ported, coming with the sequencer (Phase 11): its view of
//! the blobs and several batches per blob.

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

// The guest reads only the bytes already verified; a node verifies the whole blob itself. A node
// build without `native` here would take the guest's path on unverified blobs.
#[cfg(not(feature = "native"))]
selendra_interface::__if_native! {
    compile_error!(
        "`selendra-interface/native` is enabled but `selendra-blob-storage/native` is not: enable both"
    );
}

mod deferred;
mod payload;
mod selection;
mod size;
mod soft_confirmations;
#[cfg(test)]
mod tests;

pub use payload::{
    DeferredBlob, DeferredKey, DeferredPayload, DeferredSequencer, ParseDeferredKeyError,
    PreferredBatchData, PreferredData, PreferredProofData, PreferredSequence, SavedPreferredBlob,
};
use selendra_bank::Bank;
use selendra_chain_state::ChainStateModule;
use selendra_interface::common::SlotNumber;
use selendra_interface::da::DaSpec;
use selendra_modules_api::{
    Context, GenesisState, KernelStateAccessor, MAX_ROLLUP_BLOCKS_PER_SLOT, Module, ModuleId,
    ModuleInfo, NotInstantiable, Spec, TxState,
};
use selendra_sequencer_registry::SequencerRegistry;
use selendra_state::metered::MAX_STATE_VALUE_SIZE;
use selendra_state::{KernelStateMap, KernelStateValue};

/// The most the visible slot number advances in one DA slot through preferred batches
/// (upstream's).
pub const MAX_VISIBLE_HEIGHT_INCREASE_PER_SLOT: u64 = 10;

/// The most preferred blobs, batches and proofs together, one DA slot runs, so also the most
/// preferred blocks. The rest wait. Proofs with no batch among that many are dropped, since no
/// slot could run the batch after them.
pub const MAX_PREFERRED_BLOBS_PER_SLOT: usize = 32;

/// The most preferred blobs kept for a later slot.
pub const MAX_SAVED_PREFERRED_BLOBS: usize = 64;

/// The most blobs of registered senders deferred under one DA slot. Emergency registrations have
/// their own places beside these.
pub const MAX_DEFERRED_BLOBS_PER_SLOT: u32 = 128;

// A slot's blocks: one per preferred batch, one of releases after each, and the forced one. The
// fee parameters' activation lead relies on it.
const _: () = assert!(2 * (MAX_PREFERRED_BLOBS_PER_SLOT as u64) < MAX_ROLLUP_BLOCKS_PER_SLOT);

/// The most blobs of one DA sender deferred under one DA slot.
pub const MAX_DEFERRED_BLOBS_PER_SENDER_PER_SLOT: u32 = 16;

/// The most bytes a DA blob may have to be stored: what it decodes to, with the little stored
/// beside it, fits one state value.
pub const MAX_STORED_BLOB_BYTES: usize = MAX_STATE_VALUE_SIZE.saturating_sub(4096);

/// What a deferred blob reserves, in multiples of its checks' cost at arrival (upstream's
/// worst-case gas price increase).
pub const DEFERRAL_PRICE_FACTOR: u128 = 2;

/// The blob-storage module.
#[derive(Clone, ModuleInfo)]
#[module_info(discriminant = 14, name = "blob_storage")]
pub struct BlobStorage<S: Spec> {
    #[id]
    id: ModuleId,
    /// The senders, their stake, the charges and the slashing.
    #[module]
    sequencer_registry: SequencerRegistry<S>,
    /// The next block's base fee.
    #[module]
    chain_state: ChainStateModule<S>,
    /// Its module account holds the pre-execution escrow.
    #[module]
    bank: Bank<S>,
    /// How many blobs are deferred under each true slot.
    #[state(item = 0)]
    deferred_count: KernelStateMap<SlotNumber, u32>,
    /// The deferred blobs.
    #[state(item = 1)]
    deferred_blobs: KernelStateMap<DeferredKey, DeferredBlob<S>>,
    /// The preferred sequencer's next sequence number and the numbers of its saved blobs.
    #[state(item = 2)]
    preferred_sequence: KernelStateValue<PreferredSequence>,
    /// The preferred sequencer's blobs that arrived early, by sequence number.
    #[state(item = 3)]
    saved_preferred_blobs: KernelStateMap<u64, SavedPreferredBlob>,
}

impl<S: Spec> BlobStorage<S> {
    /// Where the preferred sequencer's blobs stand: `None` until one is saved or has run.
    pub fn preferred_sequence(
        &self,
        state: &mut KernelStateAccessor<'_, S>,
    ) -> Option<PreferredSequence> {
        let Ok(sequence) = self.preferred_sequence.get(state);
        sequence
    }

    /// The count and the entries stored under the true slot `slot`, at any index.
    #[cfg(feature = "test-utils")]
    pub fn stored_deferred(
        &self,
        slot: SlotNumber,
        state: &mut KernelStateAccessor<'_, S>,
    ) -> (Option<u32>, usize) {
        let Ok(count) = self.deferred_count.get(&slot, state);
        let entries = (0..256)
            .filter(|&index| {
                let key = DeferredKey { slot, index };
                matches!(self.deferred_blobs.get(&key, state), Ok(Some(_)))
            })
            .count();
        (count, entries)
    }

    /// The saved preferred blob with the sequence number `number`.
    #[cfg(feature = "test-utils")]
    pub fn saved_preferred_blob(
        &self,
        number: u64,
        state: &mut KernelStateAccessor<'_, S>,
    ) -> Option<SavedPreferredBlob> {
        let Ok(blob) = self.saved_preferred_blobs.get(&number, state);
        blob
    }
}

impl<S: Spec> Module for BlobStorage<S> {
    type Config = ();
    type CallMessage = NotInstantiable;
    type Event = NotInstantiable;
    type Error = anyhow::Error;

    fn genesis(
        &mut self,
        _genesis_rollup_header: &<S::Da as DaSpec>::BlockHeader,
        _config: &(),
        _state: &mut impl GenesisState<S>,
    ) -> anyhow::Result<()> {
        Ok(())
    }

    fn call(
        &mut self,
        message: NotInstantiable,
        _context: &Context<S>,
        _state: &mut impl TxState<S>,
    ) -> anyhow::Result<()> {
        match message {}
    }
}
