//! Selendra's kernels (upstream `sov-kernels`): the types a runtime hands out through
//! [`HasKernel`](selendra_modules_api::HasKernel). A kernel is not a module: it has no
//! discriminant, no state, no genesis and no calls. It borrows the modules it ties together.
//!
//! So far [`BasicKernel`], based sequencing: blobs run in DA order, in the slot they are posted
//! in. `SoftConfirmationsKernel` (a preferred sequencer) is Phase 8 S7's.
//!
//! **The based flow**, per DA slot: chain-state records the slot, then the kernel makes exactly
//! one rollup block, even with no blobs. The block advances the visible slot number all the way
//! to the true one and carries every blob that blob-storage's selection lets run, in its order.
//!
//! So on a based chain, after every slot, `visible slot number == true slot number` and
//! `rollup height == true slot number` (at genesis all are zero). The increase is 1 in steady
//! state. It is 0 only if the true slot number saturated at `u64::MAX`, which is unreachable;
//! the slot still makes its one block, which chain-state applies safely.

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

mod basic;

pub use basic::BasicKernel;
