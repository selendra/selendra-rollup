//! The flow of a DA slot: the body of `apply_slot`.

use selendra_interface::common::SlotNumber;
use selendra_interface::da::{DaSpec, RelevantBlobIters};
use selendra_interface::stf::{ApplySlotOutputInner, BatchReceipt, ExecutionContext};
use selendra_modules_api::capabilities::{
    ProofProcessor, SequencerAuthorization, SequencerRemuneration,
};
use selendra_modules_api::{
    Amount, BatchSequencerReceipt, BlobDataWithId, BlobSelector, BlockGasInfo, BlockState,
    ChainState, Kernel, KernelOperatingMode, KernelStateAccessor, OperatingMode, Runtime,
    SelectedBlob, SequencerType, SlotGasMeter, Spec, TxReceiptContents,
};
#[cfg(feature = "native")]
use selendra_state::StateUpdate;
use selendra_state::{StateCheckpoint, Storage, Witness};

use crate::batch::{BlockEnv, ChainFacts, Sequencer, apply_batch};
use crate::forced::{ForcedTx, apply_forced_registration};
use crate::proof::{Proof, Receipt as ProofBlobReceipt, apply_proof};
use crate::{StfBlueprint, StfStorage};

/// The receipts of a slot's batches.
type BatchReceipts<S> = Vec<BatchReceipt<BatchSequencerReceipt<S>, TxReceiptContents<S>>>;

/// The receipts of a slot's proofs.
type ProofReceipts<S> = Vec<ProofBlobReceipt<S>>;

/// What the blobs of a rollup block did.
struct BlockOutcome<S: Spec> {
    /// The gas the block used, the input of the next block's base fee.
    gas_used: S::Gas,
    batch_receipts: BatchReceipts<S>,
    proof_receipts: ProofReceipts<S>,
}

/// Runs a rollup block's blobs, between its begin and end hooks, in their order: the batches (the
/// [`batch`](crate::batch) module), the forced registrations (the
/// [`forced`](crate::forced) module) and the proofs (the [`proof`](crate::proof) module).
fn apply_block_blobs<S: Spec, R: Runtime<S>>(
    runtime: &mut R,
    blobs: Vec<SelectedBlob<S>>,
    gas_info: &BlockGasInfo<S::Gas>,
    mode: OperatingMode,
    execution_context: ExecutionContext,
    mut checkpoint: StateCheckpoint<S::Storage>,
) -> (BlockOutcome<S>, StateCheckpoint<S::Storage>) {
    // Read once per block, after the begin hooks.
    let (chain_id, block_timestamp) = {
        let kernel = runtime.kernel();
        let mut state = KernelStateAccessor::<S>::new(&mut checkpoint);
        (
            kernel.chain_id(&mut state),
            kernel.block_timestamp(&mut state),
        )
    };
    let env = BlockEnv {
        chain: chain_id
            .zip(block_timestamp)
            .map(|(chain_id, block_timestamp)| ChainFacts {
                chain_id,
                block_timestamp,
            }),
        price: *gas_info.base_fee_per_gas(),
        mode,
        execution_context,
    };
    let preferred = runtime
        .sequencer_remuneration()
        .preferred_sequencer(&mut KernelStateAccessor::<S>::new(&mut checkpoint));
    // One per rollup block.
    let mut slot_gas = SlotGasMeter::<S>::new(*gas_info.gas_limit(), preferred);

    let mut batch_receipts = Vec::new();
    let mut proof_receipts = Vec::new();
    for blob in blobs {
        let batch = match blob.blob_data {
            BlobDataWithId::Batch(batch) => batch,
            BlobDataWithId::EmergencyRegistration { tx, id } => {
                let (receipt, next) = apply_forced_registration(
                    runtime,
                    &env,
                    ForcedTx {
                        tx,
                        id,
                        sender: blob.sender,
                    },
                    &mut slot_gas,
                    checkpoint,
                );
                checkpoint = next;
                batch_receipts.push(receipt);
                continue;
            }
            BlobDataWithId::Proof {
                proof,
                id,
                sequencer_address,
            } => {
                let proof = Proof {
                    bytes: &proof,
                    id,
                    da_address: blob.sender,
                    rollup_address: sequencer_address,
                    // A proof always has an escrow.
                    escrow: blob.reserved_gas_tokens.unwrap_or(Amount::ZERO),
                };
                let (receipt, next) = apply_proof(runtime, &env, proof, &mut slot_gas, checkpoint);
                checkpoint = next;
                proof_receipts.push(receipt);
                continue;
            }
        };
        let is_preferred = runtime.sequencer_authorization().is_preferred_sequencer(
            &blob.sender,
            &mut KernelStateAccessor::<S>::new(&mut checkpoint),
        );
        let sequencer = Sequencer {
            da_address: blob.sender,
            rollup_address: batch.sequencer_address,
            sequencer_type: if is_preferred {
                SequencerType::Preferred
            } else {
                SequencerType::NonPreferred
            },
        };
        // A batch always has an escrow.
        let escrow = blob.reserved_gas_tokens.unwrap_or(Amount::ZERO);
        let (receipt, next) = apply_batch(
            runtime,
            &env,
            &sequencer,
            batch,
            escrow,
            &mut slot_gas,
            checkpoint,
        );
        checkpoint = next;
        batch_receipts.push(receipt);
    }

    let outcome = BlockOutcome {
        gas_used: slot_gas.total_gas_used(),
        batch_receipts,
        proof_receipts,
    };
    (outcome, checkpoint)
}

/// Records what the prover reward pool has taken in by the end of `slot`, the true slot.
fn record_slot_income<S: Spec, R: Runtime<S>>(
    runtime: &mut R,
    slot: SlotNumber,
    checkpoint: &mut StateCheckpoint<S::Storage>,
) {
    let recorded = runtime
        .proof_processor()
        .record_slot_income(slot, &mut BlockState::<S>::new(checkpoint));
    // D8: a proof that needs the missing record is refused.
    if let Err(_error) = recorded {
        #[cfg(feature = "native")]
        tracing::warn!(%_error, "the reward pool's income of a slot was not recorded");
    }
}

/// Queues what was charged to a burn since the last call, at the true slot (D6). Before each
/// block's burn and at the end of the slot, so a charge is queued with the slot that made it.
fn queue_owed_burn<S: Spec, R: Runtime<S>>(
    runtime: &mut R,
    checkpoint: &mut StateCheckpoint<S::Storage>,
) {
    let queued = runtime
        .sequencer_remuneration()
        .queue_owed_burn(&mut KernelStateAccessor::<S>::new(checkpoint));
    // D8: what is owed stays, for a later call.
    if let Err(_error) = queued {
        #[cfg(feature = "native")]
        tracing::warn!(%_error, "what is owed to a burn was not queued");
    }
}

/// Burns, in user space, what was queued at slots the block's visible slot has reached (D6).
fn burn_owed<S: Spec, R: Runtime<S>>(
    runtime: &mut R,
    checkpoint: &mut StateCheckpoint<S::Storage>,
) {
    queue_owed_burn::<S, R>(runtime, checkpoint);
    let burned = runtime
        .sequencer_remuneration()
        .burn_owed(&mut BlockState::<S>::new(checkpoint));
    // D8: an error burns nothing and leaves the queue as it was.
    if let Err(_error) = burned {
        #[cfg(feature = "native")]
        tracing::warn!(%_error, "nothing was burned in this block");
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

        // The parent block's finalize hook, with the root this block's begin hooks get. A replay
        // skips it, as the zk guest does (P8-54): it writes Accessory state only, which is
        // outside the state root and which a verifier storage cannot read.
        #[cfg(feature = "native")]
        if !replaying {
            runtime.finalize_hook(&visible_hash, &mut checkpoint.accessory_state());
        }

        // Before the begin hooks: the block's modules see the burned supply.
        burn_owed::<S, R>(&mut runtime, &mut checkpoint);

        runtime.begin_rollup_block_hook(&visible_hash, &mut BlockState::new(&mut checkpoint));
        // Once per block, after the begin hooks (the operating mode's applies a due switch):
        // everything the block settles uses this one value.
        let mode = runtime
            .kernel()
            .operating_mode(&mut KernelStateAccessor::new(&mut checkpoint));

        let (outcome, next) = apply_block_blobs(
            &mut runtime,
            block.blobs,
            &gas_info,
            mode,
            execution_context,
            checkpoint,
        );
        checkpoint = next;

        runtime.end_rollup_block_hook(&mut BlockState::new(&mut checkpoint));
        runtime.kernel().end_rollup_block(
            &outcome.gas_used,
            &mut KernelStateAccessor::new(&mut checkpoint),
        );
        batch_receipts.extend(outcome.batch_receipts);
        proof_receipts.extend(outcome.proof_receipts);
    }

    queue_owed_burn::<S, R>(&mut runtime, &mut checkpoint);
    let true_slot = checkpoint.versions().true_slot_number;
    record_slot_income::<S, R>(&mut runtime, true_slot, &mut checkpoint);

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
