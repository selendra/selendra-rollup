//! The kernel: what runs before and around user space in each DA slot. It keeps the versions
//! ([`Kernel`]), the chain's bookkeeping ([`ChainState`]) and decides which blobs run in which
//! rollup block ([`BlobSelector`]), and reads the operating mode ([`KernelOperatingMode`]). A
//! runtime hands out one type implementing all four through [`HasKernel`].
//!
//! For each DA slot the state transition function:
//! 1. calls [`ChainState::synchronize_chain`], then refreshes the versions with
//!    [`Kernel::read_versions`];
//! 2. calls [`BlobSelector::get_blobs_for_this_slot`];
//! 3. for each selected rollup block, in order: calls [`ChainState::begin_rollup_block`],
//!    refreshes the versions, runs the begin hooks (with [`ChainState::visible_hash`]), reads
//!    the block's mode ([`KernelOperatingMode::operating_mode`]), runs the block's blobs and the
//!    end hooks, then calls [`ChainState::end_rollup_block`].
//!
//! None of these methods returns an error or may panic: they run on every slot, natively and in
//! the zk guest, and a failure there would halt the chain.
//!
//! Not ported: `KernelWithSlotMapping` (archival APIs, Phase 13) and the blob selector's methods
//! for the sequencer (Phase 11).

use selendra_interface::da::{DaSpec, RelevantBlobIters};
use selendra_interface::stf::DiscardedBlob;
use selendra_state::{BootstrapReader, CheckpointVersions, Storage};

use crate::batch::SelectedBlob;
use crate::{BlockGasInfo, KernelStateAccessor, OperatingMode, Spec};

/// Where the versions (true slot number, visible slot number, rollup height) are kept.
pub trait Kernel<S: Spec> {
    /// Reads the versions from kernel state: the closure the state transition function passes to
    /// `StateCheckpoint::new_with`, `StateCheckpoint::refresh_versions` and
    /// [`KernelStateAccessor::refresh_versions`].
    ///
    /// It reads only through `reader`, in a fixed order (the reads are part of the witness), in
    /// O(1). A value that is absent is the genesis one
    /// ([`CheckpointVersions::GENESIS`]). It does not panic.
    fn read_versions(&self, reader: &mut BootstrapReader<'_, S::Storage>) -> CheckpointVersions;
}

/// How the current rollup block is secured, as the operating-mode module says. A trait apart
/// from [`Kernel`]: chain-state implements that one and holds no operating-mode module.
pub trait KernelOperatingMode<S: Spec> {
    /// The mode of the current rollup block.
    ///
    /// The state transition function calls it **after the block's begin hooks**: the
    /// operating-mode module's hook applies a due switch, so a block never sees two modes.
    /// It is O(1), one read, and does not panic. On corrupt state (no mode, which genesis
    /// sets) it is [`OperatingMode::Operator`], the genesis value.
    fn operating_mode(&self, state: &mut KernelStateAccessor<'_, S>) -> OperatingMode;
}

/// The chain's bookkeeping, per DA slot and per rollup block.
///
/// Every method is infallible and must not panic: they run on every slot, in the node and in the
/// zk guest. Each does bounded work, independent of the gap between the visible and the true slot
/// number and of the length of the chain's history.
pub trait ChainState {
    /// The spec.
    type Spec: Spec;

    /// Starts a DA slot: moves the true slot number on by one and records the slot (the DA
    /// header's time, and `pre_state_root`, the state root after the previous slot).
    ///
    /// Called once per DA slot, first, before blob selection. The caller then refreshes the
    /// versions.
    fn synchronize_chain(
        &mut self,
        header: &<<Self::Spec as Spec>::Da as DaSpec>::BlockHeader,
        pre_state_root: &<<Self::Spec as Spec>::Storage as Storage>::Root,
        state: &mut KernelStateAccessor<'_, Self::Spec>,
    );

    /// Starts a rollup block and returns its gas info: the gas limit, and the base fee from the
    /// previous block's usage under the fee parameters, bounded with no loop over a slot gap.
    ///
    /// Called once per rollup block, before the begin hooks:
    /// - the rollup height goes up by one;
    /// - the visible slot number becomes
    ///   `min(true, visible.saturating_add(block.visible_slot_number_increase))`: every `u64`
    ///   increase is valid input, with no overflow and no panic (release builds check
    ///   overflow), and it never passes the true slot number (the checkpoint does not check
    ///   this);
    /// - the block's time, in seconds, is
    ///   `max(parent, visible_da_s, min(block.timestamp.unwrap_or(da_s), da_s))`, where `parent`
    ///   is the parent block's time, `da_s` is the current (true) slot's DA time and
    ///   `visible_da_s` that of the block's visible slot, after this block's increase (slot 0:
    ///   the genesis header's). A DA time in seconds is `max(da_millis, 0) / 1000` (rounded
    ///   down), and an absent value counts as 0.
    ///   The `visible_da_s` floor keeps a sequencer that claims an old time from freezing the
    ///   block time, and it can predict the floor: it has seen the visible slot.
    ///   Monotonicity wins: the time never decreases, even past the DA block's (a genesis time
    ///   after the first DA header's, or a DA time that goes backwards or is negative). Do not
    ///   use `clamp`, which panics when `min > max`, nor cast a negative `da_millis` with `as`.
    ///
    /// The caller then refreshes the versions.
    fn begin_rollup_block(
        &mut self,
        block: &RollupBlockInfo,
        state: &mut KernelStateAccessor<'_, Self::Spec>,
    ) -> BlockGasInfo<<Self::Spec as Spec>::Gas>;

    /// Ends a rollup block: records the gas it used, the input of the next block's base fee.
    ///
    /// Called once per rollup block, after the end hooks.
    fn end_rollup_block(
        &mut self,
        gas_used: &<Self::Spec as Spec>::Gas,
        state: &mut KernelStateAccessor<'_, Self::Spec>,
    );

    /// The chain ID, which authentication is bound to (D9: the one in chain-state's genesis).
    ///
    /// O(1) and never panics. `None` only on corrupt state: genesis sets it. The state
    /// transition function never substitutes a default (no batch runs then).
    fn chain_id(&self, state: &mut KernelStateAccessor<'_, Self::Spec>) -> Option<u64>;

    /// The time of the current rollup block, in seconds since the Unix epoch
    /// ([`begin_rollup_block`](Self::begin_rollup_block) sets it): what
    /// [`Context::block_timestamp`](crate::Context::block_timestamp) gets.
    ///
    /// O(1) and never panics. `None` only on corrupt state. The state transition function never
    /// substitutes a default (no batch runs then): a time of 0 would make every price look fresh.
    fn block_timestamp(&self, state: &mut KernelStateAccessor<'_, Self::Spec>) -> Option<u64>;

    /// The gas a forced registration may use in the current rollup block (the fee parameters'
    /// `max_forced_tx_gas` at its height).
    ///
    /// O(1) and never panics. `None` only on corrupt state: genesis sets the parameters. The
    /// state transition function never substitutes a default (no forced registration runs then).
    fn max_forced_tx_gas(
        &self,
        state: &mut KernelStateAccessor<'_, Self::Spec>,
    ) -> Option<<Self::Spec as Spec>::Gas>;

    /// The state root user space sees in the current rollup block, which the begin hooks get:
    /// the root at the start of the block's visible slot (the root after slot `visible − 1`,
    /// both namespace halves), which [`synchronize_chain`](Self::synchronize_chain) recorded.
    /// The STF computes one root per DA slot, and a preferred sequencer can predict this one:
    /// the visible slot never passes the DA it has seen.
    ///
    /// It is never absent: chain-state falls back to the genesis root, kept under a fixed key
    /// (never found by a scan). The root history covers every slot from the visible slot to the
    /// true slot, a range the blob selector's forced catch-up bounds
    /// ([`BlobSelector::get_blobs_for_this_slot`]).
    fn visible_hash(
        &self,
        state: &mut KernelStateAccessor<'_, Self::Spec>,
    ) -> <<Self::Spec as Spec>::Storage as Storage>::Root;
}

/// The most rollup blocks one DA slot makes: 32 preferred batches' blocks, a release block after
/// each and the forced catch-up's. A change of the fee parameters is scheduled further ahead than
/// this, so that blob selection knows the parameters of every block of its slot.
pub const MAX_ROLLUP_BLOCKS_PER_SLOT: u64 = 2 * 32 + 1;

/// What the blob selector decides about a rollup block, which [`ChainState::begin_rollup_block`]
/// applies. It stays in the process: it has no encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RollupBlockInfo {
    /// By how much the block advances the visible slot number (`0` allowed).
    pub visible_slot_number_increase: u64,
    /// The block's time in seconds since the Unix epoch, as the preferred batch claims it.
    /// `None` for a based or forced block.
    pub timestamp: Option<u64>,
}

/// Decides which blobs run in a DA slot, and in which rollup blocks.
pub trait BlobSelector {
    /// The spec.
    type Spec: Spec;

    /// The slot's rollup blocks with their blobs, and the blobs discarded.
    ///
    /// Called once per DA slot, after [`ChainState::synchronize_chain`]. It is infallible: a
    /// blob that cannot be used is discarded with a reason. The selector:
    /// - bounds the number of blocks and of blobs per slot, and the blobs it keeps stored;
    /// - never reads or deserializes a blob nobody paid for, except a capped number of
    ///   emergency registrations;
    /// - does not let the preferred sequencer censor others, by consuming all the rollup block
    ///   space or otherwise: their blobs are deferred for at most the deferral window
    ///   (`DEFERRED_SLOTS_COUNT` slots), then included;
    /// - when the visible slot number lags the true one by the deferral window, returns a block
    ///   that advances it (the forced catch-up), so an empty block list cannot postpone forced
    ///   inclusion, or the burns that wait on the visible slot, forever;
    /// - changes no user state except to move the escrow of the blobs that run in this slot (and
    ///   to refund that of a deferred blob it drops); penalties are kernel records only;
    /// - never sets a visible slot increase that would take the visible slot number past the
    ///   true one (chain-state clamps it anyway).
    fn get_blobs_for_this_slot(
        &mut self,
        blobs: RelevantBlobIters<&mut [<<Self::Spec as Spec>::Da as DaSpec>::BlobTransaction]>,
        state: &mut KernelStateAccessor<'_, Self::Spec>,
    ) -> (
        BlobSelectorOutput<SelectedBlob<Self::Spec>>,
        Vec<DiscardedBlob>,
    );
}

/// The rollup blocks of a DA slot, in the order they run. An empty list means no rollup block in
/// this slot. It stays in the process: it has no encoding.
///
/// A slot can make several rollup blocks:
/// - each preferred batch (one sequence number) is a block of its own;
/// - forced and non-preferred blobs run in a block of their own;
/// - a based kernel makes at most one block per slot, with every blob;
/// - a block with no blobs is allowed when it only advances the visible slot number.
#[derive(Debug, Clone, PartialEq)]
pub struct BlobSelectorOutput<B> {
    /// The rollup blocks.
    pub blocks: Vec<SelectedRollupBlock<B>>,
}

/// One rollup block the blob selector decided on.
#[derive(Debug, Clone, PartialEq)]
pub struct SelectedRollupBlock<B> {
    /// The block's visible slot increase and claimed time.
    pub info: RollupBlockInfo,
    /// The blobs the block runs, in order.
    pub blobs: Vec<B>,
}

impl<B> BlobSelectorOutput<B> {
    /// Whether the slot makes any rollup block.
    pub fn creates_rollup_blocks(&self) -> bool {
        !self.blocks.is_empty()
    }

    /// Applies `f` to every blob, block by block, in order.
    pub fn map_blobs<T>(self, mut f: impl FnMut(B) -> T) -> BlobSelectorOutput<T> {
        BlobSelectorOutput {
            blocks: self
                .blocks
                .into_iter()
                .map(|block| SelectedRollupBlock {
                    info: block.info,
                    blobs: block.blobs.into_iter().map(&mut f).collect(),
                })
                .collect(),
        }
    }
}

/// A runtime's kernel: one type implementing [`Kernel`], [`KernelOperatingMode`],
/// [`ChainState`] and [`BlobSelector`].
pub trait HasKernel<S: Spec> {
    /// The kernel. It borrows the runtime's chain-state, blob-storage and operating-mode modules.
    type Kernel<'a>: Kernel<S>
        + KernelOperatingMode<S>
        + ChainState<Spec = S>
        + BlobSelector<Spec = S>
    where
        Self: 'a;

    /// The kernel.
    fn kernel(&mut self) -> Self::Kernel<'_>;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block<B>(increase: u64, timestamp: Option<u64>, blobs: Vec<B>) -> SelectedRollupBlock<B> {
        SelectedRollupBlock {
            info: RollupBlockInfo {
                visible_slot_number_increase: increase,
                timestamp,
            },
            blobs,
        }
    }

    #[test]
    fn creates_rollup_blocks_iff_a_block_is_selected() {
        let empty = BlobSelectorOutput::<u8> { blocks: Vec::new() };
        assert!(!empty.creates_rollup_blocks());
        // A block with no blobs is a block.
        let advance_only = BlobSelectorOutput {
            blocks: vec![block::<u8>(1, None, Vec::new())],
        };
        assert!(advance_only.creates_rollup_blocks());
    }

    #[test]
    fn map_blobs_keeps_the_order_and_each_blocks_info() {
        let output = BlobSelectorOutput {
            blocks: vec![
                block(0, Some(7), vec![1u8, 2]),
                block(3, None, Vec::new()),
                block(1, Some(9), vec![3]),
            ],
        };
        let mut seen = Vec::new();
        let mapped = output.map_blobs(|blob| {
            seen.push(blob);
            u16::from(blob) * 10
        });
        assert_eq!(seen, [1, 2, 3]);
        assert_eq!(
            mapped,
            BlobSelectorOutput {
                blocks: vec![
                    block(0, Some(7), vec![10u16, 20]),
                    block(3, None, Vec::new()),
                    block(1, Some(9), vec![30]),
                ],
            }
        );
    }
}
