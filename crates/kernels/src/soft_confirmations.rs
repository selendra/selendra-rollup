//! [`SoftConfirmationsKernel`]: the kernel with a preferred sequencer. Ported from upstream
//! `sov-kernels` `soft_confirmations.rs` (d9bd0556a).

use selendra_blob_storage::BlobStorage;
use selendra_chain_state::ChainStateModule;
use selendra_interface::da::{DaSpec, RelevantBlobIters};
use selendra_interface::stf::DiscardedBlob;
use selendra_modules_api::{
    BlobSelector, BlobSelectorOutput, BlockGasInfo, ChainState, Kernel, KernelOperatingMode,
    KernelStateAccessor, OperatingMode, RollupBlockInfo, SelectedBlob, Spec,
};
use selendra_operating_mode::OperatingModeModule;
use selendra_state::{BootstrapReader, CheckpointVersions, Storage};

use crate::BasicKernel;

/// The soft-confirmations kernel: the preferred sequencer's batches make a rollup block each, and
/// everyone else's blobs run once their slot is visible (see the [crate docs](crate)). All but
/// the blob selection is [`BasicKernel`]'s.
pub struct SoftConfirmationsKernel<'a, S: Spec>(BasicKernel<'a, S>);

impl<'a, S: Spec> SoftConfirmationsKernel<'a, S> {
    /// The kernel over a runtime's chain-state, blob-storage and operating-mode modules.
    pub fn new(
        chain_state: &'a mut ChainStateModule<S>,
        blob_storage: &'a mut BlobStorage<S>,
        operating_mode: &'a OperatingModeModule<S>,
    ) -> Self {
        Self(BasicKernel::new(chain_state, blob_storage, operating_mode))
    }
}

impl<S: Spec> Kernel<S> for SoftConfirmationsKernel<'_, S> {
    fn read_versions(&self, reader: &mut BootstrapReader<'_, S::Storage>) -> CheckpointVersions {
        self.0.read_versions(reader)
    }
}

impl<S: Spec> KernelOperatingMode<S> for SoftConfirmationsKernel<'_, S> {
    fn operating_mode(&self, state: &mut KernelStateAccessor<'_, S>) -> OperatingMode {
        self.0.operating_mode(state)
    }
}

impl<S: Spec> ChainState for SoftConfirmationsKernel<'_, S> {
    type Spec = S;

    fn synchronize_chain(
        &mut self,
        header: &<S::Da as DaSpec>::BlockHeader,
        pre_state_root: &<S::Storage as Storage>::Root,
        state: &mut KernelStateAccessor<'_, S>,
    ) {
        self.0.synchronize_chain(header, pre_state_root, state);
    }

    fn begin_rollup_block(
        &mut self,
        block: &RollupBlockInfo,
        state: &mut KernelStateAccessor<'_, S>,
    ) -> BlockGasInfo<S::Gas> {
        self.0.begin_rollup_block(block, state)
    }

    fn end_rollup_block(&mut self, gas_used: &S::Gas, state: &mut KernelStateAccessor<'_, S>) {
        self.0.end_rollup_block(gas_used, state);
    }

    fn chain_id(&self, state: &mut KernelStateAccessor<'_, S>) -> Option<u64> {
        self.0.chain_id(state)
    }

    fn block_timestamp(&self, state: &mut KernelStateAccessor<'_, S>) -> Option<u64> {
        self.0.block_timestamp(state)
    }

    fn max_forced_tx_gas(&self, state: &mut KernelStateAccessor<'_, S>) -> Option<S::Gas> {
        self.0.max_forced_tx_gas(state)
    }

    fn visible_hash(
        &self,
        state: &mut KernelStateAccessor<'_, S>,
    ) -> <S::Storage as Storage>::Root {
        self.0.visible_hash(state)
    }
}

impl<S: Spec> BlobSelector for SoftConfirmationsKernel<'_, S> {
    type Spec = S;

    /// [`select_blobs_for_soft_confirmations`](BlobStorage::select_blobs_for_soft_confirmations).
    fn get_blobs_for_this_slot(
        &mut self,
        blobs: RelevantBlobIters<&mut [<S::Da as DaSpec>::BlobTransaction]>,
        state: &mut KernelStateAccessor<'_, S>,
    ) -> (BlobSelectorOutput<SelectedBlob<S>>, Vec<DiscardedBlob>) {
        self.0
            .blob_storage
            .select_blobs_for_soft_confirmations(blobs, state)
    }
}
