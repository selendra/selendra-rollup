//! Soft confirmations' selection: the preferred sequencer's blobs by sequence number, one rollup
//! block per batch; everyone else's deferred until their slot is visible; and the recovery path
//! when there is no preferred sequencer. Nothing here may panic on any blob or stored value.
//!
//! From upstream `sov-blob-storage` (d9bd0556a) `capabilities.rs`.

use std::collections::BTreeMap;
use std::sync::Arc;

use selendra_interface::common::{HexHash, SlotNumber, VisibleSlotNumber};
use selendra_interface::da::{BlobReaderTrait, DaSpec, RelevantBlobIters};
use selendra_interface::stf::{BlobDiscardReason, DiscardedBlob};
use selendra_modules_api::{
    BatchWithId, BlobDataWithId, BlobSelectorOutput, KernelStateAccessor, RollupBlockInfo,
    SelectedBlob, SelectedRollupBlock, Spec,
};
use selendra_sequencer_registry::{DEFERRED_SLOTS_COUNT, DaAddress};

use crate::selection::{Namespace, Price, da_order};
use crate::size::SizeBudget;
use crate::{
    BlobStorage, MAX_PREFERRED_BLOBS_PER_SLOT, MAX_SAVED_PREFERRED_BLOBS, MAX_STORED_BLOB_BYTES,
    MAX_VISIBLE_HEIGHT_INCREASE_PER_SLOT, PreferredBatchData, PreferredData, PreferredProofData,
    SavedPreferredBlob,
};

/// How far a recovering chain advances the visible slot number per DA slot.
const RECOVERY_INCREASE: u64 = 2;

type Output<S> = BlobSelectorOutput<SelectedBlob<S>>;

/// A preferred blob that arrived in this slot.
struct Arrival {
    blob: SavedPreferredBlob,
    /// The DA blob's length.
    len: usize,
}

/// A preferred batch that runs in this slot, with the proofs before it.
struct Run {
    proofs: Vec<([u8; 32], PreferredProofData)>,
    id: [u8; 32],
    batch: PreferredBatchData,
}

fn block<S: Spec>(
    increase: u64,
    timestamp: Option<u64>,
    blobs: Vec<SelectedBlob<S>>,
) -> SelectedRollupBlock<SelectedBlob<S>> {
    SelectedRollupBlock {
        info: RollupBlockInfo {
            visible_slot_number_increase: increase,
            timestamp,
        },
        blobs,
    }
}

impl<S: Spec> BlobStorage<S> {
    /// The rollup blocks of a DA slot under soft confirmations, and the blobs discarded. The
    /// `SoftConfirmationsKernel`'s blob selection
    /// ([`BlobSelector`](selendra_modules_api::BlobSelector)'s contract).
    ///
    /// With a preferred sequencer (read once, here): each of its batches that is next in sequence
    /// makes a block, at most [`MAX_PREFERRED_BLOBS_PER_SLOT`] batches and proofs a slot; the
    /// others' blobs run once their slot is visible. What runs is escrowed at the most its
    /// block's base fee can be. Without one: recovery, two slots per DA slot, then based
    /// sequencing.
    pub fn select_blobs_for_soft_confirmations(
        &mut self,
        blobs: RelevantBlobIters<&mut [<S::Da as DaSpec>::BlobTransaction]>,
        state: &mut KernelStateAccessor<'_, S>,
    ) -> (Output<S>, Vec<DiscardedBlob>) {
        let price = self.chain_state.next_base_fee_per_gas(state);
        let true_slot = self.chain_state.true_slot_number(state);
        let visible = self
            .chain_state
            .visible_slot_number(state)
            .unwrap_or(VisibleSlotNumber::GENESIS)
            .as_true();
        // A kernel accessor's reads do not fail.
        let preferred = self
            .sequencer_registry
            .preferred_sequencer(state)
            .ok()
            .flatten();
        let mut discarded = Vec::new();
        let blocks = match preferred {
            Some((da_address, address)) => {
                let (mut own, mut others) = (Vec::new(), Vec::new());
                for (namespace, blob) in da_order::<S>(blobs) {
                    if blob.sender() == da_address {
                        own.push((namespace, blob));
                    } else {
                        others.push((namespace, blob));
                    }
                }
                let run = self.preferred_run(own, price, state, &mut discarded);
                self.preferred_blocks(
                    (da_address, address),
                    run,
                    others,
                    (visible, true_slot),
                    price,
                    state,
                    &mut discarded,
                )
            }
            None => {
                vec![self.recovery_block(blobs, (visible, true_slot), price, state, &mut discarded)]
            }
        };
        (BlobSelectorOutput { blocks }, discarded)
    }

    /// Reads the preferred sequencer's blobs, takes the run of consecutive sequence numbers that
    /// ends with a batch, from them and the saved ones, and saves the rest.
    fn preferred_run(
        &mut self,
        blobs: Vec<(Namespace, &mut <S::Da as DaSpec>::BlobTransaction)>,
        price: Price<S>,
        state: &mut KernelStateAccessor<'_, S>,
        discarded: &mut Vec<DiscardedBlob>,
    ) -> Vec<Run> {
        let Ok(stored) = self.preferred_sequence.get(state);
        let stored = stored.unwrap_or_default();
        let mut sequence = stored.clone();
        let mut budget = SizeBudget::preferred();
        let mut arrived = BTreeMap::<u64, Arrival>::new();
        let mut discard = |id, reason| {
            discarded.push(DiscardedBlob {
                hash: HexHash::new(id),
                reason,
            });
        };

        for (namespace, blob) in blobs {
            let id: [u8; 32] = blob.hash().into();
            let len = blob.total_len();
            if !budget.fits(len, true) {
                discard(id, BlobDiscardReason::OutOfCapacity);
                continue;
            }
            let data = match namespace {
                Namespace::Batch => self
                    .charge_and_decode::<PreferredBatchData>(blob, price, state)
                    .map(PreferredData::Batch),
                Namespace::Proof => self
                    .charge_and_decode::<PreferredProofData>(blob, price, state)
                    .map(PreferredData::Proof),
            };
            let Some(data) = data else {
                discard(id, BlobDiscardReason::SenderInsufficientStake);
                continue;
            };
            let number = data.sequence_number();
            if number < sequence.next {
                discard(id, BlobDiscardReason::SequenceNumberTooLow);
            } else if sequence.saved.contains(&number) || arrived.contains_key(&number) {
                discard(id, BlobDiscardReason::DuplicateSequenceNumber);
            } else if budget.take(len, true) {
                // It was checked to fit.
                let blob = SavedPreferredBlob { id, data };
                arrived.insert(number, Arrival { blob, len });
            }
        }

        let mut run = Vec::new();
        // The proofs since the last batch: (number, blob, its arrival's length if it is new).
        let mut proofs = Vec::new();
        let mut number = sequence.next;
        let mut next = sequence.next;
        let mut taken = 0_usize;
        // Bounded: each turn takes an arrived or a saved blob, batches and proofs alike.
        while taken < MAX_PREFERRED_BLOBS_PER_SLOT {
            let (blob, len) = if let Some(arrival) = arrived.remove(&number) {
                (arrival.blob, Some(arrival.len))
            } else if sequence.saved.contains(&number) {
                let Ok(saved) = self.saved_preferred_blobs.get(&number, state);
                let Some(saved) = saved else {
                    // Corrupt state: forget the number, so that it can be posted again.
                    sequence.saved.remove(&number);
                    break;
                };
                (saved, None)
            } else {
                break;
            };
            taken = taken.saturating_add(1);
            match blob.data {
                PreferredData::Proof(proof) => proofs.push((number, blob.id, proof, len)),
                PreferredData::Batch(batch) => {
                    // Every number up to this batch's runs now.
                    for used in next..=number {
                        if sequence.saved.remove(&used) {
                            let Ok(()) = self.saved_preferred_blobs.delete(&used, state);
                        }
                    }
                    next = number.saturating_add(1);
                    run.push(Run {
                        proofs: proofs
                            .drain(..)
                            .map(|(_, id, proof, _)| (id, proof))
                            .collect(),
                        id: blob.id,
                        batch,
                    });
                }
            }
            let Some(following) = number.checked_add(1) else {
                break;
            };
            number = following;
        }
        // A whole slot's blobs and no batch: no slot could reach the batch after these proofs,
        // and the sequence would stop for good. They are dropped, and their numbers used up.
        if run.is_empty() && taken == MAX_PREFERRED_BLOBS_PER_SLOT {
            for (used, id, ..) in proofs.drain(..) {
                if sequence.saved.remove(&used) {
                    let Ok(()) = self.saved_preferred_blobs.delete(&used, state);
                }
                next = used.saturating_add(1);
                discard(id, BlobDiscardReason::TooManyDeferred);
            }
        }
        sequence.next = next;

        // New proofs with no batch after them wait for one, like the blobs beyond a gap.
        for (number, id, proof, len) in proofs {
            if let Some(len) = len {
                let data = PreferredData::Proof(proof);
                let blob = SavedPreferredBlob { id, data };
                arrived.insert(number, Arrival { blob, len });
            }
        }
        for (number, Arrival { blob, len }) in arrived {
            if sequence.saved.len() >= MAX_SAVED_PREFERRED_BLOBS {
                discard(blob.id, BlobDiscardReason::TooManyDeferred);
            } else if len > MAX_STORED_BLOB_BYTES {
                discard(blob.id, BlobDiscardReason::TooLargeToDefer);
            } else {
                let Ok(()) = self.saved_preferred_blobs.set(&number, &blob, state);
                sequence.saved.insert(number);
            }
        }
        if sequence != stored {
            let Ok(()) = self.preferred_sequence.set(&sequence, state);
        }
        run
    }

    /// The blocks of a slot with a preferred sequencer: a block per batch of `run`, each followed
    /// by one with what its increase made visible; then the forced catch-up's, if due. `others`
    /// run in this slot only if its visible slot reaches it, else they are deferred.
    #[allow(clippy::too_many_arguments)]
    fn preferred_blocks(
        &mut self,
        (da_address, address): (DaAddress<S>, S::Address),
        run: Vec<Run>,
        others: Vec<(Namespace, &mut <S::Da as DaSpec>::BlobTransaction)>,
        (visible, true_slot): (SlotNumber, SlotNumber),
        price: Price<S>,
        state: &mut KernelStateAccessor<'_, S>,
        discarded: &mut Vec<DiscardedBlob>,
    ) -> Vec<SelectedRollupBlock<SelectedBlob<S>>> {
        // Each block's increase is bounded by the request, by the true slot and by what is left of
        // the slot's cap.
        let mut reached = visible;
        let mut total = 0_u64;
        let increases: Vec<u64> = run
            .iter()
            .map(|run| {
                let increase = u64::from(run.batch.visible_slots_to_advance)
                    .min(true_slot.get().saturating_sub(reached.get()))
                    .min(MAX_VISIBLE_HEIGHT_INCREASE_PER_SLOT.saturating_sub(total));
                reached = reached.saturating_add(increase);
                total = total.saturating_add(increase);
                increase
            })
            .collect();
        let forced = total == 0 && visible.saturating_add(DEFERRED_SLOTS_COUNT) <= true_slot;
        if forced {
            reached = visible.saturating_add(1);
        }

        let run_now = reached > visible && reached == true_slot;
        // Selected once their block's place, so its price, is known.
        let mut current = if run_now {
            Some(others)
        } else {
            self.defer_blobs(others.into_iter(), price, true_slot, state, discarded);
            None
        };

        let mut blocks = Vec::new();
        let mut visible = visible;
        for (run, increase) in run.into_iter().zip(increases) {
            let mut blobs = Vec::new();
            let timestamp = run.batch.timestamp;
            let escrow_price = self
                .chain_state
                .max_base_fee_per_gas_after(blocks.len(), state);
            for (id, proof) in run.proofs {
                match self.escrow(&da_address, 1, escrow_price, state) {
                    Some(funds) => blobs.push(SelectedBlob {
                        blob_data: BlobDataWithId::Proof {
                            proof: proof.proof.into(),
                            id,
                            sequencer_address: address,
                        },
                        sender: da_address,
                        reserved_gas_tokens: Some(funds),
                    }),
                    None => discarded.push(short_of_stake(id)),
                }
            }
            let funds = u32::try_from(run.batch.txs.len())
                .ok()
                .and_then(|checks| self.escrow(&da_address, checks, escrow_price, state));
            match funds {
                Some(funds) => blobs.push(SelectedBlob {
                    blob_data: BlobDataWithId::Batch(BatchWithId {
                        batch: Arc::new(run.batch.txs),
                        id: run.id,
                        sequencer_address: address,
                    }),
                    sender: da_address,
                    reserved_gas_tokens: Some(funds),
                }),
                // The block is made all the same: the increase was decided with it.
                None => discarded.push(short_of_stake(run.id)),
            }
            blocks.push(block(increase, Some(timestamp), blobs));

            let escrow_price = self
                .chain_state
                .max_base_fee_per_gas_after(blocks.len(), state);
            let mut released = Vec::new();
            for _ in 0..increase {
                visible = visible.saturating_add(1);
                self.release_deferred(visible, escrow_price, state, &mut released, discarded);
            }
            if increase > 0
                && visible == true_slot
                && let Some(others) = current.take()
            {
                released.append(&mut self.select_in_da_order(
                    others.into_iter(),
                    price,
                    escrow_price,
                    state,
                    discarded,
                ));
            }
            if !released.is_empty() {
                // The batch's time: the DA time would pin every later block of the slot to it.
                blocks.push(block(0, Some(timestamp), released));
            }
        }
        if forced {
            let slot = visible.saturating_add(1);
            let escrow_price = self
                .chain_state
                .max_base_fee_per_gas_after(blocks.len(), state);
            let mut released = Vec::new();
            self.release_deferred(slot, escrow_price, state, &mut released, discarded);
            if let Some(others) = current.take() {
                released.append(&mut self.select_in_da_order(
                    others.into_iter(),
                    price,
                    escrow_price,
                    state,
                    discarded,
                ));
            }
            blocks.push(block(1, None, released));
        }
        blocks
    }

    /// The one block of a slot with no preferred sequencer. Behind by two slots or more, it
    /// defers the slot's blobs and runs two visible slots' deferred ones; else it is based.
    fn recovery_block(
        &mut self,
        blobs: RelevantBlobIters<&mut [<S::Da as DaSpec>::BlobTransaction]>,
        (visible, true_slot): (SlotNumber, SlotNumber),
        price: Price<S>,
        state: &mut KernelStateAccessor<'_, S>,
        discarded: &mut Vec<DiscardedBlob>,
    ) -> SelectedRollupBlock<SelectedBlob<S>> {
        self.drop_saved_preferred_blobs(state);
        let lag = true_slot.get().saturating_sub(visible.get());
        let mut released = Vec::new();
        if lag <= 1 {
            // Left over only if the lag was 2 a moment ago.
            let previous = SlotNumber::new(true_slot.get().saturating_sub(1));
            self.release_deferred(previous, price, state, &mut released, discarded);
            let blobs = da_order::<S>(blobs);
            let mut current = self.select_in_da_order(blobs, price, price, state, discarded);
            released.append(&mut current);
            return block(lag, None, released);
        }
        self.defer_blobs(da_order::<S>(blobs), price, true_slot, state, discarded);
        for offset in 1..=RECOVERY_INCREASE {
            let slot = visible.saturating_add(offset);
            self.release_deferred(slot, price, state, &mut released, discarded);
        }
        block(RECOVERY_INCREASE, None, released)
    }

    /// Deletes the saved preferred blobs: with no preferred sequencer their run never comes.
    /// They hold no escrow.
    fn drop_saved_preferred_blobs(&mut self, state: &mut KernelStateAccessor<'_, S>) {
        let Ok(sequence) = self.preferred_sequence.get(state);
        let Some(mut sequence) = sequence else {
            return;
        };
        if sequence.saved.is_empty() {
            return;
        }
        for number in std::mem::take(&mut sequence.saved) {
            let Ok(()) = self.saved_preferred_blobs.delete(&number, state);
        }
        let Ok(()) = self.preferred_sequence.set(&sequence, state);
    }
}

fn short_of_stake(id: [u8; 32]) -> DiscardedBlob {
    DiscardedBlob {
        hash: HexHash::new(id),
        reason: BlobDiscardReason::SenderInsufficientStake,
    }
}
