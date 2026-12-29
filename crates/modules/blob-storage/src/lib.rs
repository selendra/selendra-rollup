//! Selendra's blob-storage module (discriminant 14, `blob_storage`, holds `sequencer_registry`,
//! `chain_state` and `bank`): which DA blobs of a slot run, and what their senders pay before
//! they do. It has no calls, no events and, so far, no state: its work is the kernel's blob
//! selection ([`BlobStorage::select_blobs_in_da_order`], based sequencing).
//!
//! - **Order**: the batch namespace's blobs, then the proof namespace's, each in DA order.
//! - **Size**: the slot's non-preferred share of 48 MiB.
//! - **Senders**: a batch or a proof of an active, registered sequencer; a batch from anyone else
//!   may be one forced (emergency) registration.
//! - **Paid for first**: a registered sender's blob is charged its decoding, then decoded, then
//!   the pre-execution checks of its transactions are escrowed, at the base fee of the next
//!   block (chain-state's `next_base_fee_per_gas`; selection runs before the block begins). An undecodable blob of a registered sender is slashed (and its DA address banned).
//! - **User state**: selection writes only the escrow transfer (to the bank's module account) of
//!   the blobs that run in this slot. The penalties are kernel records
//!   ([`SequencerRegistry::charge_stake_to_owed_burn`] and
//!   [`SequencerRegistry::slash_sequencer`]), which a preferred sequencer need not have seen to
//!   compute the same user state.
//!
//! Ported from upstream `sov-blob-storage` (d9bd0556a), the based path. Changed: the whole blob is
//! always decoded (no lazy reader, no truncation classifier); the decoding charge and the slash
//! move stake to `owed_burn` instead of transferring or burning SEL; a blob takes its DA length
//! from the size budget (upstream took the decoded size plus an overhead, so a blob could be
//! refused after its escrow was taken); the price is the next block's base fee, as upstream's. Not ported, coming with
//! `SoftConfirmationsKernel` (Phase 8 S7): deferred blobs and their escrow, the preferred
//! sequencer's selection and sequence numbers, recovery mode and the visible-increase cap.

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

mod selection;
mod size;
#[cfg(test)]
mod tests;

use selendra_bank::Bank;
use selendra_chain_state::ChainStateModule;
use selendra_interface::da::DaSpec;
use selendra_modules_api::{
    Context, GenesisState, Module, ModuleId, ModuleInfo, NotInstantiable, Spec, TxState,
};
use selendra_sequencer_registry::SequencerRegistry;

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
