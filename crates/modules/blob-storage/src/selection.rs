//! Blob selection in DA order (based sequencing): the size budget, the sender, the decoding
//! charge, decoding and the pre-execution escrow. Soft confirmations run the current slot's blobs
//! through it too. Nothing here may panic on any blob.

use std::sync::Arc;

use borsh::BorshDeserialize;
use selendra_interface::common::HexHash;
use selendra_interface::da::{BlobReaderTrait, DaSpec, RelevantBlobIters};
use selendra_interface::stf::{BlobDiscardReason, DiscardedBlob, FullyBakedTx};
use selendra_modules_api::{
    Amount, BatchWithId, BlobDataWithId, Gas, GasArray, KernelStateAccessor,
    MAX_SEQUENCER_EXEC_GAS_PER_TX, SelectedBlob, Spec,
};
use selendra_sequencer_registry::DaAddress;

use crate::BlobStorage;
use crate::size::SizeBudget;

/// The most bytes an emergency registration blob may have (upstream's): a larger one is not
/// decoded.
pub(crate) const MAX_EMERGENCY_REGISTRATION_BLOB_SIZE: u32 = 1000;

/// How many emergency registrations are decoded per DA slot (upstream's). Nobody pays for their
/// decoding, and their sender has no stake to slash.
pub(crate) const UNREGISTERED_BLOBS_PER_SLOT: u32 = 5;

/// The namespace a blob came from.
#[derive(Clone, Copy)]
pub(crate) enum Namespace {
    Batch,
    Proof,
}

/// The price of the next block's gas, which selection charges and escrows at.
pub(crate) type Price<S> = <<S as Spec>::Gas as Gas>::Price;

/// The slot's blobs in DA order: the batch namespace's, then the proof namespace's.
pub(crate) fn da_order<S: Spec>(
    blobs: RelevantBlobIters<&mut [<S::Da as DaSpec>::BlobTransaction]>,
) -> impl Iterator<Item = (Namespace, &mut <S::Da as DaSpec>::BlobTransaction)> {
    let batches = blobs.batch_blobs.iter_mut();
    let proofs = blobs.proof_blobs.iter_mut();
    batches
        .map(|blob| (Namespace::Batch, blob))
        .chain(proofs.map(|blob| (Namespace::Proof, blob)))
}

/// What `checks` worst-case pre-execution checks cost at `price`; `None` if it overflows.
pub(crate) fn check_cost<S: Spec>(checks: u32, price: Price<S>) -> Option<Amount> {
    S::Gas::from(MAX_SEQUENCER_EXEC_GAS_PER_TX)
        .checked_scalar_product(u64::from(checks))?
        .checked_value(price)
}

/// A blob that runs, with the tokens escrowed for it; or why it is discarded.
type Outcome<S> = Result<(BlobDataWithId<S>, Option<Amount>), BlobDiscardReason>;

impl<S: Spec> BlobStorage<S> {
    /// The blobs of a DA slot that run, in DA order (the batch namespace's, then the proof
    /// namespace's), and those discarded. The kernel's based blob selection.
    ///
    /// It is infallible, and reads each blob at most once. The only user state it writes is the
    /// escrow of each selected blob of a registered sender.
    pub fn select_blobs_in_da_order(
        &mut self,
        blobs: RelevantBlobIters<&mut [<S::Da as DaSpec>::BlobTransaction]>,
        state: &mut KernelStateAccessor<'_, S>,
    ) -> (Vec<SelectedBlob<S>>, Vec<DiscardedBlob>) {
        let price = self.chain_state.next_base_fee_per_gas(state);
        let mut discarded = Vec::new();
        let blobs = da_order::<S>(blobs);
        let selected = self.select_in_da_order(blobs, price, price, state, &mut discarded);
        (selected, discarded)
    }

    /// Selects `blobs`, in their order, within the non-preferred bytes; charges their decoding at
    /// `price` and escrows at `escrow_price`.
    pub(crate) fn select_in_da_order<'a>(
        &mut self,
        blobs: impl Iterator<Item = (Namespace, &'a mut <S::Da as DaSpec>::BlobTransaction)>,
        price: Price<S>,
        escrow_price: Price<S>,
        state: &mut KernelStateAccessor<'_, S>,
        discarded: &mut Vec<DiscardedBlob>,
    ) -> Vec<SelectedBlob<S>> {
        let mut budget = SizeBudget::new();
        let mut unregistered = 0;
        let mut selected = Vec::new();

        for (namespace, blob) in blobs {
            let id: [u8; 32] = blob.hash().into();
            let sender = blob.sender();
            let len = blob.total_len();
            // The size comes first: a blob that does not fit is neither read nor charged.
            let registered = self.allowed_address(&sender, state).is_some();
            let outcome = if !budget.fits(len, registered) {
                Err(BlobDiscardReason::OutOfCapacity)
            } else {
                match namespace {
                    Namespace::Batch => {
                        let prices = (price, escrow_price);
                        self.select_batch(blob, id, prices, &mut unregistered, state)
                    }
                    Namespace::Proof => self.select_proof(blob, id, (price, escrow_price), state),
                }
            };
            // Only a blob that runs takes from the budget. It takes what was checked above, so it
            // cannot be refused here after its escrow was taken.
            let outcome = outcome.and_then(|blob| {
                budget
                    .take(len, registered)
                    .then_some(blob)
                    .ok_or(BlobDiscardReason::OutOfCapacity)
            });
            match outcome {
                Ok((blob_data, reserved_gas_tokens)) => selected.push(SelectedBlob {
                    blob_data,
                    sender,
                    reserved_gas_tokens,
                }),
                Err(reason) => discarded.push(DiscardedBlob {
                    hash: HexHash::new(id),
                    reason,
                }),
            }
        }
        selected
    }

    /// A blob of the batch namespace: a registered sender's batch, or anyone's emergency
    /// registration.
    fn select_batch(
        &mut self,
        blob: &mut <S::Da as DaSpec>::BlobTransaction,
        id: [u8; 32],
        (price, escrow_price): (Price<S>, Price<S>),
        unregistered: &mut u32,
        state: &mut KernelStateAccessor<'_, S>,
    ) -> Outcome<S> {
        let sender = blob.sender();
        let Some(sequencer_address) = self.allowed_address(&sender, state) else {
            let tx = self.emergency_registration(blob, unregistered)?;
            return Ok((BlobDataWithId::EmergencyRegistration { tx, id }, None));
        };

        // Upstream's reason for every failure of a registered sender's blob, a slash included.
        let refused = || BlobDiscardReason::SenderInsufficientStake;
        let batch = self
            .charge_and_decode::<Vec<FullyBakedTx>>(blob, price, state)
            .ok_or_else(refused)?;
        let checks = u32::try_from(batch.len()).map_err(|_| refused())?;
        let funds = self
            .escrow(&sender, checks, escrow_price, state)
            .ok_or_else(refused)?;
        let batch = BatchWithId {
            batch: Arc::new(batch),
            id,
            sequencer_address,
        };
        Ok((BlobDataWithId::Batch(batch), Some(funds)))
    }

    /// The batch blob of a sender that is unknown or withdrawing: at most an emergency
    /// registration (upstream's).
    pub(crate) fn emergency_registration(
        &self,
        blob: &mut <S::Da as DaSpec>::BlobTransaction,
        unregistered: &mut u32,
    ) -> Result<FullyBakedTx, BlobDiscardReason> {
        if *unregistered >= UNREGISTERED_BLOBS_PER_SLOT {
            return Err(BlobDiscardReason::MaxAllowedUnregisteredBlobs);
        }
        if u32::try_from(blob.total_len())
            .map_or(true, |len| len > MAX_EMERGENCY_REGISTRATION_BLOB_SIZE)
        {
            return Err(BlobDiscardReason::EmergencyRegistrationTooLarge);
        }
        // Counted before decoding: an invalid one costs the node the same.
        *unregistered = unregistered.saturating_add(1);
        decode::<FullyBakedTx>(blob).ok_or(BlobDiscardReason::InvalidSerialization)
    }

    /// A blob of the proof namespace, from a registered sender only.
    fn select_proof(
        &mut self,
        blob: &mut <S::Da as DaSpec>::BlobTransaction,
        id: [u8; 32],
        (price, escrow_price): (Price<S>, Price<S>),
        state: &mut KernelStateAccessor<'_, S>,
    ) -> Outcome<S> {
        // Upstream's reason for every refused proof, a sender that is not allowed included.
        let refused = || BlobDiscardReason::SenderInsufficientStake;
        let sender = blob.sender();
        let sequencer_address = self.allowed_address(&sender, state).ok_or_else(refused)?;
        let proof = self
            .charge_and_decode::<Vec<u8>>(blob, price, state)
            .ok_or_else(refused)?;
        let funds = self
            .escrow(&sender, 1, escrow_price, state)
            .ok_or_else(refused)?;
        let proof = BlobDataWithId::Proof {
            proof: proof.into(),
            id,
            sequencer_address,
        };
        Ok((proof, Some(funds)))
    }

    /// The rollup address of the sequencer registered with `da_address`, if it may sequence
    /// ([`is_sender_allowed`](selendra_sequencer_registry::SequencerRegistry::is_sender_allowed)).
    pub(crate) fn allowed_address(
        &self,
        da_address: &DaAddress<S>,
        state: &mut KernelStateAccessor<'_, S>,
    ) -> Option<S::Address> {
        // A kernel accessor's reads do not fail.
        self.sequencer_registry
            .known_sequencer(da_address, state)
            .ok()
            .flatten()
            .filter(|sequencer| sequencer.balance_state.is_active())
            .map(|sequencer| sequencer.address)
    }

    /// Charges a registered sender the decoding of its blob, then decodes it. A stake below the
    /// charge refuses the blob; an undecodable one slashes the sender.
    pub(crate) fn charge_and_decode<T: BorshDeserialize>(
        &mut self,
        blob: &mut impl BlobReaderTrait<Address = DaAddress<S>>,
        price: <S::Gas as Gas>::Price,
        state: &mut KernelStateAccessor<'_, S>,
    ) -> Option<T> {
        let sender = blob.sender();
        let len = u64::try_from(blob.total_len()).ok()?;
        let charge = S::GAS_SCHEDULE
            .state
            .decode_per_byte
            .checked_scalar_product(len)?
            .checked_value(price)?;
        self.sequencer_registry
            .charge_stake_to_owed_burn(&sender, charge, state)
            .ok()?;
        let value = decode(blob);
        if value.is_none() {
            // It cannot fail for an active sender; if it did, it wrote nothing and the blob is
            // discarded all the same.
            let _ = self.sequencer_registry.slash_sequencer(&sender, state);
        }
        value
    }

    /// Moves the price of `checks` pre-execution checks from the sender's stake to the bank's
    /// module account, where the fee enforcer expects it, and returns the amount. `None`, with
    /// nothing written, if the stake does not cover it or the amount overflows.
    pub(crate) fn escrow(
        &mut self,
        sender: &DaAddress<S>,
        checks: u32,
        price: <S::Gas as Gas>::Price,
        state: &mut KernelStateAccessor<'_, S>,
    ) -> Option<Amount> {
        let funds = check_cost::<S>(checks, price)?;
        let account = self.bank.module_account();
        self.sequencer_registry
            .remove_part_of_the_stake(
                sender,
                funds,
                account,
                &mut state.user_state_for_blob_escrow(),
            )
            .ok()?;
        Some(funds)
    }
}

/// Decodes the whole of `blob` as a `T`, refusing trailing bytes; `None` if it is not one.
///
/// The whole blob is always read, so a decoding error is the sender's: a prefix of the bytes is
/// never mistaken for the blob, and a truncated blob is one the sender posted truncated. A node
/// verifies all of the blob here. The guest gets what the prover verified: less than the blob's
/// authenticated length is the prover's fault, and the guest fails (it must neither slash an
/// honest sender for it nor run a prefix).
#[cfg_attr(not(feature = "native"), allow(clippy::panic))]
fn decode<T: BorshDeserialize>(blob: &mut impl BlobReaderTrait) -> Option<T> {
    #[cfg(feature = "native")]
    blob.full_data();
    // Authenticated bytes that do not give the rollup payload they claim: the sender's fault,
    // and the reason the payload may be short.
    if blob.rollup_decode_failed() {
        return None;
    }
    #[cfg(not(feature = "native"))]
    if blob.verified_data().len() != blob.total_len() {
        panic!("a blob was not fully verified: the witness is malformed");
    }
    borsh::from_slice(blob.verified_data()).ok()
}
