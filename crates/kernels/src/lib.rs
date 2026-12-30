//! Selendra's kernels (upstream `sov-kernels`): the types a runtime hands out through
//! [`HasKernel`](selendra_modules_api::HasKernel). A kernel is not a module: it has no
//! discriminant, no state, no genesis and no calls. It borrows the modules it ties together.
//!
//! - [`BasicKernel`], based sequencing: blobs run in DA order, in the slot they are posted in.
//! - [`SoftConfirmationsKernel`], a preferred sequencer: its batches run in the order of their
//!   sequence numbers, one rollup block each; everyone else's blobs run once their slot is
//!   visible.
//!
//! **The based flow**, per DA slot: chain-state records the slot, then the kernel makes exactly
//! one rollup block, even with no blobs. The block advances the visible slot number all the way
//! to the true one and carries every blob that blob-storage's selection lets run, in its order.
//!
//! So on a based chain, after every slot, `visible slot number == true slot number` and
//! `rollup height == true slot number` (at genesis all are zero). The increase is 1 in steady
//! state. It is 0 only if the true slot number saturated at `u64::MAX`, which is unreachable;
//! the slot still makes its one block, which chain-state applies safely.
//!
//! **The soft-confirmations flow**, per DA slot: chain-state records the slot, then
//! blob-storage's
//! [`select_blobs_for_soft_confirmations`](selendra_blob_storage::BlobStorage::select_blobs_for_soft_confirmations)
//! makes the slot's blocks, none to many:
//! - a block per preferred batch, with the batch's time and visible increase (0 allowed, at most
//!   `MAX_VISIBLE_HEIGHT_INCREASE_PER_SLOT` over the slot), holding the proofs before it;
//! - after a block that advances the visible slot, a block with the blobs deferred at the slots
//!   it made visible;
//! - with no progress and the visible slot the deferral window behind, one block that advances
//!   it by 1 (the forced catch-up);
//! - with no preferred sequencer, one block a slot: two visible slots per DA slot while behind,
//!   then based.
//!
//! So the visible slot number is at most the true one, and behind it by at most
//! `DEFERRED_SLOTS_COUNT` slots.

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

mod basic;
mod soft_confirmations;

pub use basic::BasicKernel;
pub use soft_confirmations::SoftConfirmationsKernel;
