//! Deferral: a blob that may not run yet is paid for and stored under its true slot, and released
//! when that slot becomes visible. Nothing here may panic on any blob or stored value.

use std::collections::BTreeMap;
use std::sync::Arc;

use selendra_bank::{DerivedHolder, TokenHolder};
use selendra_interface::common::{HexHash, SlotNumber};
use selendra_interface::da::{BlobReaderTrait, DaSpec};
use selendra_interface::stf::{BlobDiscardReason, DiscardedBlob, FullyBakedTx};
use selendra_interface::zk::CryptoSpec;
use selendra_modules_api::{
    Amount, BatchWithId, BlobDataWithId, KernelStateAccessor, SelectedBlob, Spec,
};
use selendra_sequencer_registry::DaAddress;
use sha2::Digest;

use crate::selection::{Namespace, Price, UNREGISTERED_BLOBS_PER_SLOT, check_cost};
use crate::size::SizeBudget;
use crate::{
    BlobStorage, DEFERRAL_PRICE_FACTOR, DeferredBlob, DeferredKey, DeferredPayload,
    DeferredSequencer, MAX_DEFERRED_BLOBS_PER_SENDER_PER_SLOT, MAX_DEFERRED_BLOBS_PER_SLOT,
    MAX_STORED_BLOB_BYTES,
};

impl<S: Spec> BlobStorage<S> {
    /// Defers the current slot's `blobs` under `slot`, the true slot, within the non-preferred
    /// bytes. It writes kernel state only.
    pub(crate) fn defer_blobs<'a>(
        &mut self,
        blobs: impl Iterator<Item = (Namespace, &'a mut <S::Da as DaSpec>::BlobTransaction)>,
        price: Price<S>,
        slot: SlotNumber,
        state: &mut KernelStateAccessor<'_, S>,
        discarded: &mut Vec<DiscardedBlob>,
    ) {
        let mut budget = SizeBudget::new();
        let mut unregistered = 0;
        let Ok(stored) = self.deferred_count.get(&slot, state);
        let stored = stored.unwrap_or(0);
        let mut count = stored;
        // The places registered senders have taken: emergency registrations take none of them.
        let mut registered = stored;
        let mut by_sender = BTreeMap::<_, u32>::new();
        for (namespace, blob) in blobs {
            let id: [u8; 32] = blob.hash().into();
            let len = blob.total_len();
            let sender = blob.sender();
            let address = self.allowed_address(&sender, state);
            let places_taken = address.is_some()
                && (registered >= MAX_DEFERRED_BLOBS_PER_SLOT
                    || by_sender
                        .get(&sender)
                        .is_some_and(|taken| *taken >= MAX_DEFERRED_BLOBS_PER_SENDER_PER_SLOT));
            // Every refusal that needs no decoding comes before any charge.
            let outcome = if !budget.fits(len, address.is_some()) {
                Err(BlobDiscardReason::OutOfCapacity)
            } else if len > MAX_STORED_BLOB_BYTES {
                Err(BlobDiscardReason::TooLargeToDefer)
            } else if places_taken {
                Err(BlobDiscardReason::TooManyDeferred)
            } else {
                let key = DeferredKey { slot, index: count };
                let sender = (sender, address);
                self.deferred_blob(
                    namespace,
                    blob,
                    sender,
                    key,
                    price,
                    &mut unregistered,
                    state,
                )
                .map(|deferred| {
                    let Ok(()) = self.deferred_blobs.set(&key, &deferred, state);
                })
            };
            match outcome {
                // It was checked to fit.
                Ok(()) if budget.take(len, address.is_some()) => {
                    count = count.saturating_add(1);
                    if address.is_some() {
                        registered = registered.saturating_add(1);
                        let taken = by_sender.entry(sender).or_default();
                        *taken = taken.saturating_add(1);
                    }
                }
                Ok(()) => {}
                Err(reason) => discarded.push(DiscardedBlob {
                    hash: HexHash::new(id),
                    reason,
                }),
            }
        }
        if count != stored {
            let Ok(()) = self.deferred_count.set(&slot, &count, state);
        }
    }

    /// Decodes a blob to store under `key`; a registered sender (one with an `address`) pays the
    /// decoding and reserves its checks' cost. Its empty batch is not stored.
    #[allow(clippy::too_many_arguments)]
    fn deferred_blob(
        &mut self,
        namespace: Namespace,
        blob: &mut <S::Da as DaSpec>::BlobTransaction,
        (sender, address): (DaAddress<S>, Option<S::Address>),
        key: DeferredKey,
        price: Price<S>,
        unregistered: &mut u32,
        state: &mut KernelStateAccessor<'_, S>,
    ) -> Result<DeferredBlob<S>, BlobDiscardReason> {
        let id: [u8; 32] = blob.hash().into();
        let refused = || BlobDiscardReason::SenderInsufficientStake;
        let Some(address) = address else {
            return match namespace {
                Namespace::Batch => Ok(DeferredBlob {
                    id,
                    sender,
                    sequencer: None,
                    payload: DeferredPayload::EmergencyRegistration(
                        self.emergency_registration(blob, unregistered)?,
                    ),
                }),
                Namespace::Proof => Err(refused()),
            };
        };
        let (payload, checks) = match namespace {
            Namespace::Batch => {
                let txs = self
                    .charge_and_decode::<Vec<FullyBakedTx>>(blob, price, state)
                    .ok_or_else(refused)?;
                if txs.is_empty() {
                    return Err(BlobDiscardReason::EmptyBatch);
                }
                let checks = u32::try_from(txs.len()).map_err(|_| refused())?;
                (DeferredPayload::Batch(txs), checks)
            }
            Namespace::Proof => {
                let proof = self
                    .charge_and_decode::<Vec<u8>>(blob, price, state)
                    .ok_or_else(refused)?;
                (DeferredPayload::Proof(proof), 1)
            }
        };
        let amount = check_cost::<S>(checks, price)
            .and_then(|cost| cost.checked_mul(Amount::new(DEFERRAL_PRICE_FACTOR)))
            .ok_or_else(refused)?;
        let escrow = deferred_holder::<S>(id, key);
        // Kernel records only: the SEL stays in the registry's account.
        self.sequencer_registry
            .reserve_part_of_the_stake(
                &sender,
                amount,
                escrow,
                &mut state.user_state_for_blob_escrow(),
            )
            .map_err(|_| refused())?;
        Ok(DeferredBlob {
            id,
            sender,
            sequencer: Some(DeferredSequencer { address, escrow }),
            payload,
        })
    }

    /// Takes the blobs deferred at `slot` out of state, in the order they were stored, and
    /// appends those that run to `selected`, their escrow moved to the bank's module account.
    /// `price` is the most the base fee of their block can be.
    pub(crate) fn release_deferred(
        &mut self,
        slot: SlotNumber,
        price: Price<S>,
        state: &mut KernelStateAccessor<'_, S>,
        selected: &mut Vec<SelectedBlob<S>>,
        discarded: &mut Vec<DiscardedBlob>,
    ) {
        let Ok(count) = self.deferred_count.get(&slot, state);
        let Some(count) = count else {
            return;
        };
        let most = MAX_DEFERRED_BLOBS_PER_SLOT.saturating_add(UNREGISTERED_BLOBS_PER_SLOT);
        for index in 0..count.min(most) {
            let key = DeferredKey { slot, index };
            let Ok(blob) = self.deferred_blobs.remove(&key, state);
            // Missing only on corrupt state.
            let Some(blob) = blob else {
                continue;
            };
            match self.release_escrow(&blob, price, state) {
                Ok(reserved) => selected.extend(selected_blob(blob, reserved)),
                Err(reason) => discarded.push(DiscardedBlob {
                    hash: HexHash::new(blob.id),
                    reason,
                }),
            }
        }
        let Ok(()) = self.deferred_count.delete(&slot, state);
    }

    /// Moves all that was reserved for a registered sender's deferred blob to the bank's module
    /// account and returns it; the state transition function returns what it does not use. If it
    /// no longer covers one check at `price`, the rest comes from the stake of the sender, if it
    /// is still active; else all is refunded to the sender's rollup address and the blob is
    /// dropped.
    fn release_escrow(
        &mut self,
        blob: &DeferredBlob<S>,
        price: Price<S>,
        state: &mut KernelStateAccessor<'_, S>,
    ) -> Result<Option<Amount>, BlobDiscardReason> {
        let Some(sequencer) = &blob.sequencer else {
            return Ok(None);
        };
        // A kernel accessor's reads do not fail.
        let reserved = self
            .sequencer_registry
            .escrowed(&sequencer.escrow, state)
            .ok()
            .flatten();
        let needed = check_cost::<S>(1, price);
        let recipient = TokenHolder::User(sequencer.address);
        let bank_account = self.bank.module_account();
        let mut user_state = state.user_state_for_blob_escrow();
        if let Some((needed, reserved)) = needed.zip(reserved) {
            let shortfall = needed.checked_sub(reserved).unwrap_or(Amount::ZERO);
            // The registry refuses a sender that is no longer active, or short of the rest.
            let covered = shortfall == Amount::ZERO
                || self
                    .sequencer_registry
                    .remove_part_of_the_stake(
                        &blob.sender,
                        shortfall,
                        bank_account,
                        &mut user_state,
                    )
                    .is_ok();
            // A failure below (corrupt state, D8) would leave the shortfall in the bank's account.
            let moved = covered.then(|| {
                self.sequencer_registry.retrieve_funds_from_escrow(
                    &sequencer.escrow,
                    reserved,
                    recipient,
                    bank_account,
                    &mut user_state,
                )
            });
            if matches!(moved, Some(Ok(()))) {
                return Ok(Some(reserved.max(needed)));
            }
        }
        // A failure (corrupt state, D8) leaves the entry and its SEL in the registry's account.
        let _ = self.sequencer_registry.refund_all_reserved_gas(
            &sequencer.escrow,
            recipient,
            &mut user_state,
        );
        Err(BlobDiscardReason::InsufficientReservedGas)
    }
}

/// The holder of a deferred blob's escrow: the hash of the blob's id, its index and its true
/// slot, so that no two stored blobs share one.
fn deferred_holder<S: Spec>(id: [u8; 32], key: DeferredKey) -> DerivedHolder {
    let mut hasher = <S::CryptoSpec as CryptoSpec>::Hasher::new();
    hasher.update(id);
    hasher.update(key.index.to_le_bytes());
    hasher.update(key.slot.get().to_le_bytes());
    let hash: [u8; 32] = hasher.finalize().into();
    DerivedHolder::from(hash)
}

/// The released blob as the state transition function runs it; `None` for a batch or a proof with
/// no sequencer, which is never stored.
fn selected_blob<S: Spec>(
    blob: DeferredBlob<S>,
    reserved_gas_tokens: Option<Amount>,
) -> Option<SelectedBlob<S>> {
    let id = blob.id;
    let address = blob.sequencer.map(|sequencer| sequencer.address);
    let blob_data = match blob.payload {
        DeferredPayload::Batch(txs) => BlobDataWithId::Batch(BatchWithId {
            batch: Arc::new(txs),
            id,
            sequencer_address: address?,
        }),
        DeferredPayload::Proof(proof) => BlobDataWithId::Proof {
            proof: proof.into(),
            id,
            sequencer_address: address?,
        },
        DeferredPayload::EmergencyRegistration(tx) => {
            BlobDataWithId::EmergencyRegistration { tx, id }
        }
    };
    Some(SelectedBlob {
        blob_data,
        sender: blob.sender,
        reserved_gas_tokens,
    })
}
