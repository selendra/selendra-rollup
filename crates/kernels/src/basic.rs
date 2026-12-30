//! [`BasicKernel`]: the based kernel. Ported from upstream `sov-kernels` `basic.rs` (d9bd0556a).

use selendra_blob_storage::BlobStorage;
use selendra_chain_state::ChainStateModule;
use selendra_interface::common::VisibleSlotNumber;
use selendra_interface::da::{DaSpec, RelevantBlobIters};
use selendra_interface::stf::DiscardedBlob;
use selendra_modules_api::{
    BlobSelector, BlobSelectorOutput, BlockGasInfo, ChainState, Kernel, KernelOperatingMode,
    KernelStateAccessor, OperatingMode, RollupBlockInfo, SelectedBlob, SelectedRollupBlock, Spec,
};
use selendra_operating_mode::OperatingModeModule;
use selendra_state::{BootstrapReader, CheckpointVersions, Storage};

/// The based kernel: every DA slot makes one rollup block with every selected blob, in DA order
/// (see the [crate docs](crate)). Its versions and bookkeeping are chain-state's.
pub struct BasicKernel<'a, S: Spec> {
    chain_state: &'a mut ChainStateModule<S>,
    pub(crate) blob_storage: &'a mut BlobStorage<S>,
    operating_mode: &'a OperatingModeModule<S>,
}

impl<'a, S: Spec> BasicKernel<'a, S> {
    /// The kernel over a runtime's chain-state, blob-storage and operating-mode modules.
    pub fn new(
        chain_state: &'a mut ChainStateModule<S>,
        blob_storage: &'a mut BlobStorage<S>,
        operating_mode: &'a OperatingModeModule<S>,
    ) -> Self {
        Self {
            chain_state,
            blob_storage,
            operating_mode,
        }
    }
}

impl<S: Spec> Kernel<S> for BasicKernel<'_, S> {
    fn read_versions(&self, reader: &mut BootstrapReader<'_, S::Storage>) -> CheckpointVersions {
        self.chain_state.read_versions(reader)
    }
}

impl<S: Spec> KernelOperatingMode<S> for BasicKernel<'_, S> {
    /// The operating-mode module's mode. A missing one (genesis sets it, so only corrupt state)
    /// reads as [`OperatingMode::Operator`], the genesis value.
    fn operating_mode(&self, state: &mut KernelStateAccessor<'_, S>) -> OperatingMode {
        self.operating_mode
            .mode(state)
            .unwrap_or(OperatingMode::Operator)
    }
}

impl<S: Spec> ChainState for BasicKernel<'_, S> {
    type Spec = S;

    fn synchronize_chain(
        &mut self,
        header: &<S::Da as DaSpec>::BlockHeader,
        pre_state_root: &<S::Storage as Storage>::Root,
        state: &mut KernelStateAccessor<'_, S>,
    ) {
        self.chain_state
            .synchronize_chain(header, pre_state_root, state);
    }

    fn begin_rollup_block(
        &mut self,
        block: &RollupBlockInfo,
        state: &mut KernelStateAccessor<'_, S>,
    ) -> BlockGasInfo<S::Gas> {
        self.chain_state.begin_rollup_block(block, state)
    }

    fn end_rollup_block(&mut self, gas_used: &S::Gas, state: &mut KernelStateAccessor<'_, S>) {
        self.chain_state.end_rollup_block(gas_used, state);
    }

    fn chain_id(&self, state: &mut KernelStateAccessor<'_, S>) -> Option<u64> {
        ChainState::chain_id(self.chain_state, state)
    }

    fn block_timestamp(&self, state: &mut KernelStateAccessor<'_, S>) -> Option<u64> {
        ChainState::block_timestamp(self.chain_state, state)
    }

    fn max_forced_tx_gas(&self, state: &mut KernelStateAccessor<'_, S>) -> Option<S::Gas> {
        self.chain_state.max_forced_tx_gas(state)
    }

    fn visible_hash(
        &self,
        state: &mut KernelStateAccessor<'_, S>,
    ) -> <S::Storage as Storage>::Root {
        self.chain_state.visible_hash(state)
    }
}

impl<S: Spec> BlobSelector for BasicKernel<'_, S> {
    type Spec = S;

    /// Exactly one block, whether or not any blob runs: it advances the visible slot number to
    /// the true one and carries every selected blob, in
    /// [`select_blobs_in_da_order`](BlobStorage::select_blobs_in_da_order)'s order.
    fn get_blobs_for_this_slot(
        &mut self,
        blobs: RelevantBlobIters<&mut [<S::Da as DaSpec>::BlobTransaction]>,
        state: &mut KernelStateAccessor<'_, S>,
    ) -> (BlobSelectorOutput<SelectedBlob<S>>, Vec<DiscardedBlob>) {
        let true_slot = self.chain_state.true_slot_number(state);
        let visible = self
            .chain_state
            .visible_slot_number(state)
            .unwrap_or(VisibleSlotNumber::GENESIS);
        let (blobs, discarded) = self.blob_storage.select_blobs_in_da_order(blobs, state);
        let block = SelectedRollupBlock {
            info: RollupBlockInfo {
                // 0 only at a saturated true slot: still one block per slot.
                visible_slot_number_increase: true_slot.get().saturating_sub(visible.get()),
                timestamp: None,
            },
            blobs,
        };
        let output = BlobSelectorOutput {
            blocks: vec![block],
        };
        (output, discarded)
    }
}
