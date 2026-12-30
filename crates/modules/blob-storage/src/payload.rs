//! The preferred sequencer's blob formats and the stored types (`docs/serialization.md`,
//! "Blob formats" and `blob_storage`). Every stored value is borsh.

use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;

use borsh::{BorshDeserialize, BorshSerialize};
use selendra_bank::DerivedHolder;
use selendra_interface::common::SlotNumber;
use selendra_interface::stf::FullyBakedTx;
use selendra_modules_api::{ConsensusType, Spec};
use selendra_sequencer_registry::DaAddress;

/// What the preferred sequencer posts in the batch namespace: one batch, which makes one rollup
/// block.
///
/// borsh: the fields in order, with no trailing bytes. The DA blob bounds `txs`; a stored one is
/// bounded by [`MAX_STORED_BLOB_BYTES`](crate::MAX_STORED_BLOB_BYTES).
#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize, ConsensusType)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct PreferredBatchData {
    /// Its place among the preferred sequencer's blobs, batches and proofs together.
    pub sequence_number: u64,
    /// By how much its block advances the visible slot number (`0` allowed).
    pub visible_slots_to_advance: u8,
    /// The block's time the sequencer claims, in seconds since the Unix epoch.
    pub timestamp: u64,
    /// The transactions.
    pub txs: Vec<FullyBakedTx>,
}

/// What the preferred sequencer posts in the proof namespace: a proof, which joins the block of
/// the batch that follows it.
///
/// borsh: the fields in order, with no trailing bytes.
#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize, ConsensusType)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct PreferredProofData {
    /// Its place among the preferred sequencer's blobs, batches and proofs together.
    pub sequence_number: u64,
    /// The borsh of a `ProofBlob`, decoded by the state transition function.
    pub proof: Vec<u8>,
}

/// A preferred blob's decoded contents.
#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize, ConsensusType)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum PreferredData {
    /// A batch.
    Batch(PreferredBatchData) = 0,
    /// A proof.
    Proof(PreferredProofData) = 1,
}

impl PreferredData {
    /// The blob's sequence number.
    #[must_use]
    pub const fn sequence_number(&self) -> u64 {
        match self {
            Self::Batch(batch) => batch.sequence_number,
            Self::Proof(proof) => proof.sequence_number,
        }
    }
}

/// A preferred blob that waits for the sequence numbers before it, or for a batch after it.
#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize, ConsensusType)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct SavedPreferredBlob {
    /// The DA blob's hash.
    pub id: [u8; 32],
    /// Its decoded contents.
    pub data: PreferredData,
}

/// Where the preferred sequencer's blobs stand.
#[derive(Debug, Clone, Default, PartialEq, Eq, BorshSerialize, BorshDeserialize, ConsensusType)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct PreferredSequence {
    /// The sequence number of the next blob to run.
    pub next: u64,
    /// The numbers of the saved blobs, at most
    /// [`MAX_SAVED_PREFERRED_BLOBS`](crate::MAX_SAVED_PREFERRED_BLOBS), none below `next`.
    pub saved: BTreeSet<u64>,
}

/// The decoded contents of a blob that does not run on arrival.
#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize, ConsensusType)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum DeferredPayload {
    /// A batch's transactions.
    Batch(Vec<FullyBakedTx>) = 0,
    /// A proof blob's bytes: the borsh of a `ProofBlob`.
    Proof(Vec<u8>) = 1,
    /// An emergency registration's transaction.
    EmergencyRegistration(FullyBakedTx) = 2,
}

/// The registered sender of a deferred blob.
#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize, ConsensusType)]
#[cfg_attr(
    feature = "arbitrary",
    derive(arbitrary::Arbitrary),
    arbitrary(bound = "S: Spec")
)]
pub struct DeferredSequencer<S: Spec> {
    /// Its rollup address, taken at arrival.
    pub address: S::Address,
    /// Whose entry in the registry's escrow holds what was reserved for the blob.
    pub escrow: DerivedHolder,
}

/// A blob deferred until its slot becomes visible.
#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize, ConsensusType)]
#[cfg_attr(
    feature = "arbitrary",
    derive(arbitrary::Arbitrary),
    arbitrary(bound = "S: Spec")
)]
pub struct DeferredBlob<S: Spec> {
    /// The DA blob's hash.
    pub id: [u8; 32],
    /// Its DA sender.
    pub sender: DaAddress<S>,
    /// The sender's registration; `None` for an emergency registration, which reserves nothing.
    pub sequencer: Option<DeferredSequencer<S>>,
    /// Its decoded contents.
    pub payload: DeferredPayload,
}

/// Where a deferred blob is stored: its true slot and its place among that slot's.
///
/// borsh: the slot (`u64` LE), then the index (`u32` LE). `Display`: `{slot}/{index}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, BorshSerialize, BorshDeserialize, ConsensusType)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct DeferredKey {
    /// The true slot the blob arrived in.
    pub slot: SlotNumber,
    /// Its place among the blobs deferred in that slot, from 0.
    pub index: u32,
}

impl fmt::Display for DeferredKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.slot.get(), self.index)
    }
}

/// A string that is not a deferred key's string form.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("not a deferred blob key (`slot/index`): {0}")]
pub struct ParseDeferredKeyError(String);

impl FromStr for DeferredKey {
    type Err = ParseDeferredKeyError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let error = || ParseDeferredKeyError(s.to_owned());
        let (slot, index) = s.split_once('/').ok_or_else(error)?;
        Ok(Self {
            slot: SlotNumber::new(slot.parse().map_err(|_| error())?),
            index: index.parse().map_err(|_| error())?,
        })
    }
}
