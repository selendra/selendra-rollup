//! The flow of a DA slot: the body of `apply_slot`.

use selendra_interface::da::{DaSpec, RelevantBlobIters};
use selendra_interface::stf::{ApplySlotOutputInner, BatchReceipt, ExecutionContext, ProofReceipt};
use selendra_modules_api::{
    BatchSequencerReceipt, BlobSelector, BlockGasInfo, BlockState, ChainState, Gas, GasArray,
    Kernel, KernelOperatingMode, KernelStateAccessor, OperatingMode, Runtime, SelectedBlob, Spec,
    TxReceiptContents,
};
#[cfg(feature = "native")]
use selendra_state::StateUpdate;
use selendra_state::{StateCheckpoint, Storage, Witness};

use crate::{StfBlueprint, StfStorage};

/// The receipts of a slot's batches.
type BatchReceipts<S> = Vec<BatchReceipt<BatchSequencerReceipt<S>, TxReceiptContents<S>>>;

/// The receipts of a slot's proofs.
type ProofReceipts<S> = Vec<
    ProofReceipt<
        <S as Spec>::Address,
        <S as Spec>::Da,
        <<S as Spec>::Storage as Storage>::Root,
        <S as Spec>::Gas,
        <<S as Spec>::Gas as Gas>::Price,
    >,
>;

/// What the blobs of a rollup block did.
struct BlockOutcome<S: Spec> {
    /// The gas the block used, the input of the next block's base fee.
    gas_used: S::Gas,
    batch_receipts: BatchReceipts<S>,
    proof_receipts: ProofReceipts<S>,
}

/// Runs a rollup block's blobs, between its begin and end hooks. Batches run here (S10: the
/// slot gas meter from `gas_info.gas_limit`, and the return of the escrow), as do proofs and
/// emergency registrations (S11).
///
/// Until then nothing runs: the blobs are dropped, no gas is used and there are no receipts.
/// The escrow blob selection took for them stays in the bank's module account until S10.
fn apply_block_blobs<S: Spec, R: Runtime<S>>(
    _runtime: &mut R,
    _blobs: Vec<SelectedBlob<S>>,
    _gas_info: &BlockGasInfo<S::Gas>,
    _mode: OperatingMode,
    _execution_context: ExecutionContext,
    _checkpoint: &mut StateCheckpoint<S::Storage>,
) -> BlockOutcome<S> {
    BlockOutcome {
        gas_used: S::Gas::ZEROED,
        batch_receipts: Vec::new(),
        proof_receipts: Vec::new(),
    }
}

/// Runs one DA slot (see the [crate docs](crate)). It returns no error: it panics only if the
/// state update cannot be computed (`StateCheckpoint::materialize_update`), or if a replayed
/// witness has hints left.
pub(crate) fn apply_slot<S, R>(
    pre_state_root: &<S::Storage as Storage>::Root,
    pre_state: S::Storage,
    witness: <S::Storage as Storage>::Witness,
    slot_header: &<S::Da as DaSpec>::BlockHeader,
    relevant_blobs: RelevantBlobIters<&mut [<S::Da as DaSpec>::BlobTransaction]>,
    execution_context: ExecutionContext,
) -> selendra_interface::stf::ApplySlotOutput<S::Da, StfBlueprint<S, R>>
where
    S: Spec,
    S::Storage: StfStorage,
    R: Runtime<S>,
{
    let mut runtime = R::default();
    // A witness given with hints is being replayed; native execution is given an empty one and
    // fills it.
    let replaying = !witness.is_empty();
    let mut checkpoint = StateCheckpoint::new_with(pre_state, witness, |reader| {
        runtime.kernel().read_versions(reader)
    });

    let (output, discarded_blobs) = {
        let mut kernel = runtime.kernel();
        let mut state = KernelStateAccessor::<S>::new(&mut checkpoint);
        kernel.synchronize_chain(slot_header, pre_state_root, &mut state);
        state.refresh_versions(|reader| kernel.read_versions(reader));
        // Selection after the sync: the kernel does not check that order.
        kernel.get_blobs_for_this_slot(relevant_blobs, &mut state)
    };

    let mut batch_receipts = Vec::new();
    let mut proof_receipts = Vec::new();
    for block in output.blocks {
        let (gas_info, visible_hash) = {
            let mut kernel = runtime.kernel();
            let mut state = KernelStateAccessor::<S>::new(&mut checkpoint);
            let gas_info = kernel.begin_rollup_block(&block.info, &mut state);
            state.refresh_versions(|reader| kernel.read_versions(reader));
            (gas_info, kernel.visible_hash(&mut state))
        };
        checkpoint.clear_per_block_cache();

        // The parent block's finalize hook, with the root this block's begin hooks get.
        #[cfg(feature = "native")]
        runtime.finalize_hook(&visible_hash, &mut checkpoint.accessory_state());

        runtime.begin_rollup_block_hook(&visible_hash, &mut BlockState::new(&mut checkpoint));
        // Once per block, after the begin hooks (the operating mode's applies a due switch):
        // everything the block settles uses this one value.
        let mode = runtime
            .kernel()
            .operating_mode(&mut KernelStateAccessor::new(&mut checkpoint));

        let outcome = apply_block_blobs(
            &mut runtime,
            block.blobs,
            &gas_info,
            mode,
            execution_context,
            &mut checkpoint,
        );

        runtime.end_rollup_block_hook(&mut BlockState::new(&mut checkpoint));
        runtime.kernel().end_rollup_block(
            &outcome.gas_used,
            &mut KernelStateAccessor::new(&mut checkpoint),
        );
        batch_receipts.extend(outcome.batch_receipts);
        proof_receipts.extend(outcome.proof_receipts);
    }

    // For reports only: the record may differ natively and in the zk guest.
    let refused = checkpoint.take_refused_writes();
    #[cfg(feature = "native")]
    if let Some(refused) = &refused {
        tracing::warn!(
            first = ?refused.first(),
            count = refused.count(),
            "oversized unmetered writes were refused"
        );
    }
    let versions = checkpoint.versions();

    #[cfg_attr(not(feature = "native"), allow(unused_mut, unused_variables))]
    let (state_root, mut update, accessory, witness, storage) =
        checkpoint.materialize_update(pre_state_root.clone());
    #[cfg(feature = "native")]
    update.add_accessory_items(accessory.freeze());
    let change_set = storage.materialize_changes(update);

    // Hints left after a replay would make the witness malleable: it must not prove.
    #[allow(clippy::panic)] // Fail closed: in the zk guest no proof is the intended result.
    if replaying && let Err(error) = witness.ensure_consumed() {
        panic!("{error}");
    }

    ApplySlotOutputInner {
        state_root,
        change_set,
        proof_receipts,
        batch_receipts,
        discarded_blobs,
        witness,
        rollup_height: versions.rollup_height,
        slot_number: versions.true_slot_number,
        refused_unmetered_writes: refused.map_or(0, |refused| refused.count()),
    }
}
