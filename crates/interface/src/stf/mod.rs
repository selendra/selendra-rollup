//! This module is the core of Selendra's interface. It defines the traits and types that
//! allow the chain's "business logic" to run generically over DA layers and zkVMs.
//!
//! The most important trait in this module is the [`StateTransitionFunction`], which defines the
//! main event loop of the rollup.

mod batch;
mod events;
#[cfg(feature = "native")]
mod proof_sender;
mod transaction;
mod verifier;

use borsh::BorshDeserialize;
use borsh::BorshSerialize;

use std::fmt::{Debug, Display};

pub use batch::*;
pub use events::*;
#[cfg(feature = "native")]
pub use proof_sender::*;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use thiserror::Error;
pub use transaction::*;
pub use verifier::StateTransitionVerifier;

use crate::common::{HexHash, RollupHeight, SlotNumber};
use crate::da::{DaSpec, RelevantBlobIters};
use crate::zk::StateTransitionPublicData;
use crate::zk::aggregated_proof::{AggregatedProofPublicData, SerializedAggregatedProof};

/// A receipt for a batch of transactions. These receipts are stored in the rollup's database
/// and may be queried via RPC. Batch receipts are generic over a type `BatchReceiptContents` which the rollup
/// can use to store arbitrary typed data, like the gas used by the batch. They are also generic over a type `TxReceiptContents`,
/// since they contain a vectors of [`TransactionReceipt`]s.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(bound = "T: TxReceiptContents, BatchReceiptContents: Serialize + DeserializeOwned + Clone")]
pub struct BatchReceipt<BatchReceiptContents, T: TxReceiptContents> {
    /// The canonical hash of this batch
    pub batch_hash: [u8; 32],
    /// The receipts of all executed transactions in this batch.
    pub tx_receipts: Vec<TransactionReceipt<T>>,
    /// The receipts of all ignored transactions in this batch.
    pub ignored_tx_receipts: Vec<IgnoredTransactionReceipt<T>>,
    /// Any additional structured data to be saved in the database and served over RPC
    pub inner: BatchReceiptContents,
}

/// A receipt for data posted under the proof app_id
#[derive(Debug, Clone)]
pub struct ProofReceipt<Address, Da: DaSpec, Root, Gas, GasPrice> {
    /// The hash of the blob which contained the proof
    pub blob_hash: [u8; 32],
    /// The outcome of the proof
    pub outcome: ProofOutcome<Address, Da, Root>,
    /// The gas the proof consumed, per dimension; excludes the priority fee.
    pub gas_used: Gas,
    /// The gas price the proof was charged at, per dimension.
    pub gas_price: GasPrice,
}

/// A receipt for data posted under the proof app_id
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(bound = "Address: Serialize + DeserializeOwned, Da: DaSpec, \
    Root: Serialize + DeserializeOwned, Gas: Serialize + DeserializeOwned, \
    GasPrice: Serialize + DeserializeOwned")]
pub struct PartialProofReceipt<Address, Da: DaSpec, Root, Gas, GasPrice> {
    /// The hash of the blob which contained the proof
    pub blob_hash: [u8; 32],
    /// The outcome of the proof
    pub outcome: PartialProofOutcome<Address, Da, Root>,
    /// The gas the proof consumed, per dimension; excludes the priority fee.
    pub gas_used: Gas,
    /// The gas price the proof was charged at, per dimension.
    pub gas_price: GasPrice,
}

impl<Address, Da: DaSpec, Root, Gas, GasPrice> From<ProofReceipt<Address, Da, Root, Gas, GasPrice>>
    for PartialProofReceipt<Address, Da, Root, Gas, GasPrice>
{
    fn from(value: ProofReceipt<Address, Da, Root, Gas, GasPrice>) -> Self {
        PartialProofReceipt {
            blob_hash: value.blob_hash,
            gas_used: value.gas_used,
            gas_price: value.gas_price,
            outcome: value.outcome.into(),
        }
    }
}

/// The contents of a proof receipt.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, Eq, PartialEq)]
pub enum ProofReceiptContents<Address, Da: DaSpec, Root> {
    /// A receipt for an aggregate proof contains the public data form the proof and the serialized proof.
    AggregateProof(
        AggregatedProofPublicData<Address, Da, Root>,
        SerializedAggregatedProof,
    ),
    /// A receipt for a block proof contains the public data from the state transition which was proven.
    BlockProof(StateTransitionPublicData<Address, Da, Root>),
}

#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(
    bound = "Address: Serialize + DeserializeOwned, Da: DaSpec, Root: Serialize + DeserializeOwned"
)]
/// The contents of a proof receipt with the actual proof data removed.
pub enum PartialProofReceiptContents<Address, Da: DaSpec, Root> {
    /// A receipt for an aggregate proof contains the public data form the proof and the serialized proof.
    AggregateProof(AggregatedProofPublicData<Address, Da, Root>),
    /// A receipt for a block proof contains the public data from the state transition which was proven.
    BlockProof(StateTransitionPublicData<Address, Da, Root>),
}

impl<Address, Da: DaSpec, Root> From<ProofReceiptContents<Address, Da, Root>>
    for PartialProofReceiptContents<Address, Da, Root>
{
    fn from(value: ProofReceiptContents<Address, Da, Root>) -> Self {
        match value {
            ProofReceiptContents::AggregateProof(data, _) => {
                PartialProofReceiptContents::AggregateProof(data)
            }
            ProofReceiptContents::BlockProof(data) => PartialProofReceiptContents::BlockProof(data),
        }
    }
}

/// The context in which the execution is happening.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExecutionContext {
    /// The transaction is being executed in order to warm up the main executor cache.
    SequencerWarmUp,
    /// The transaction is being executed by a sequencer before inclusion.
    Sequencer,
    /// The transaction is being executed by a node after inclusion.
    Node,
}

impl ExecutionContext {
    // This string representation is used inside tracing::spans. The macro that creates
    // spans only accepts const &'static str, and strum generates only &'static str.
    // Therefore, we had to define these constants manually.

    /// String representation of the SequencerWarmUp variant.
    pub const SEQUENCER_WARM_UP: &'static str = "SequencerWarmUp";
    /// String representation of the Sequencer variant.
    pub const SEQUENCER: &'static str = "Sequencer";
    /// String representation of the NODE variant.
    pub const NODE: &'static str = "Node";

    /// Returns true for execution on the sequencer before inclusion:
    /// [`ExecutionContext::Sequencer`] and [`ExecutionContext::SequencerWarmUp`] (cache warm-up
    /// runs). Returns false for [`ExecutionContext::Node`].
    pub fn is_sequencer(&self) -> bool {
        match self {
            Self::Sequencer | Self::SequencerWarmUp => true,
            Self::Node => false,
        }
    }

    /// Converts `ExecutionContext` to `&' static str`
    pub fn str(&self) -> &'static str {
        match self {
            ExecutionContext::SequencerWarmUp => ExecutionContext::SEQUENCER_WARM_UP,
            ExecutionContext::Sequencer => ExecutionContext::SEQUENCER,
            ExecutionContext::Node => ExecutionContext::NODE,
        }
    }
}

/// The error returned when the proof that was processed is invalid.
#[derive(Debug, Clone, Error, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvalidProofError {
    /// A precondition for processing the proof was not met.
    #[error("A precondition required to process the proof was not met: {0}")]
    PreconditionNotMet(String),
    /// The prover was slashed for invalid proof.
    #[error("Prover was slashed: {0}")]
    ProverSlashed(String),
    /// The prover was penalized.
    #[error("Prover was penalized: {0}")]
    ProverPenalized(String),
    /// Failed to reward the submitter of the proof.
    #[error(
        "Failed to reward submitter: {0}. Rewarding module might not have enough funds. This is a bug!"
    )]
    RewardFailure(String),
    /// An error occurred when accessing the state
    #[error("Error occurred when accessing the state, error: {0}")]
    StateAccess(String),
}

impl InvalidProofError {
    /// Returns true if the error cannot be reverted: the prover was slashed or penalized.
    pub fn is_not_revertable(&self) -> bool {
        matches!(
            self,
            InvalidProofError::ProverSlashed(_) | InvalidProofError::ProverPenalized(_)
        )
    }
}

/// The outcome of a proof, including the actual proof data
pub type ProofOutcome<Address, Da, Root> =
    ProofOutcomeEnum<ProofReceiptContents<Address, Da, Root>>;

/// The outcome of a proof, without the proof data of a valid proof (an invalid proof keeps
/// its data, for inspection)
pub type PartialProofOutcome<Address, Da, Root> =
    ProofOutcomeEnum<PartialProofReceiptContents<Address, Da, Root>>;

/// The outcome of a proof
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(bound = "Receipt: Serialize + DeserializeOwned")]
#[serde(rename_all = "snake_case")]
pub enum ProofOutcomeEnum<Receipt> {
    /// The blob was filtered out as irrelevant
    Ignored,
    /// The blob is some kind of valid proof
    Valid(Receipt),
    /// The blob is some kind of invalid proof
    Invalid(InvalidProofError, Option<SerializedAggregatedProof>),
}

impl<Address, Da: DaSpec, Root> From<ProofOutcome<Address, Da, Root>>
    for PartialProofOutcome<Address, Da, Root>
{
    fn from(value: ProofOutcome<Address, Da, Root>) -> Self {
        match value {
            ProofOutcomeEnum::Ignored => ProofOutcomeEnum::Ignored,
            ProofOutcomeEnum::Valid(receipt) => ProofOutcomeEnum::Valid(receipt.into()),
            ProofOutcomeEnum::Invalid(error, proof) => ProofOutcomeEnum::Invalid(error, proof),
        }
    }
}

type ProofReceipts<Address, Da, StateRoot, Gas, GasPrice> =
    Vec<ProofReceipt<Address, Da, StateRoot, Gas, GasPrice>>;

/// The reason that a blob was discarded
#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    BorshDeserialize,
    BorshSerialize,
    serde::Serialize,
    serde::Deserialize,
)]
pub enum BlobDiscardReason {
    /// The sequencer sent a blob with an old sequencer number that we've already processed.
    SequenceNumberTooLow,
    /// Sender doesn't have enough staked sequencer funds
    SenderInsufficientStake,
    /// The max amount of unregistered blobs allowed to be processed per slot
    MaxAllowedUnregisteredBlobs,
    /// The blob is too large to be processed with the remaining capacity to accept blobs this slot
    OutOfCapacity,
    /// The blob has insufficient reserved gas to cover the pre-execution checks. This happens when the gas price more
    /// than doubles while a blob is in storage, and its sender's stake can't cover the rest.
    InsufficientReservedGas,
    /// The blob was not serialized correctly
    InvalidSerialization,
    /// The blob is too large to be processed to be a valid emergency registration.
    EmergencyRegistrationTooLarge,
    /// The preferred sequencer posted another blob with this sequence number.
    DuplicateSequenceNumber,
    /// The blob would have to be stored, and is too large to be.
    TooLargeToDefer,
    /// The blob would have to be stored, and as many as may be are already.
    TooManyDeferred,
    /// The batch would have to be stored, and holds no transaction.
    EmptyBatch,
}

/// The discarded blob.
#[derive(Debug, Clone, Eq, PartialEq, BorshDeserialize, BorshSerialize)]
pub struct DiscardedBlob {
    /// The blob's hash
    pub hash: HexHash,
    /// Discard reason
    pub reason: BlobDiscardReason,
}

crate::impl_consensus_type!(BlobDiscardReason, DiscardedBlob);

/// The result of applying a slot to current state. We define a helpful alias [`ApplySlotOutput`]
/// to make the type signature of [`StateTransitionFunction::apply_slot`] more readable. Unfortunately,
/// since this type both depends on and appears in the definition of the [`StateTransitionFunction`] trait,
/// we have to use a type alias to avoid introducing an unneeded [`Sized`] bound.
pub struct ApplySlotOutputInner<Root, ChangeSet, BR, PR, Witness> {
    /// Final state root after all blobs were applied
    pub state_root: Root,
    /// Container for all state alterations that happened during slot execution
    pub change_set: ChangeSet,
    /// Receipt for each applied proof transaction
    pub proof_receipts: PR,
    /// Receipt for each applied batch
    pub batch_receipts: Vec<BR>,
    /// Hash for each discarded blob.
    pub discarded_blobs: Vec<DiscardedBlob>,
    /// Witness after applying the whole block
    pub witness: Witness,
    /// The rollup height after the slot (its last block's; unchanged if the slot made no
    /// block).
    pub rollup_height: RollupHeight,
    /// The canonical slot number of the transition within the rollup's DA fork.
    pub slot_number: SlotNumber,
    /// The number of oversized unmetered writes refused during the slot, `0` if none. For
    /// reports only: it may differ natively and in the zk guest.
    pub refused_unmetered_writes: u64,
}

/// The result of applying a slot to current state.
#[allow(type_alias_bounds)]
pub type ApplySlotOutput<Da: DaSpec, Stf: StateTransitionFunction<Da>> = ApplySlotOutputInner<
    Stf::StateRoot,
    Stf::ChangeSet,
    BatchReceipt<Stf::BatchReceiptContents, Stf::TxReceiptContents>,
    ProofReceipts<Stf::Address, Da, Stf::StateRoot, Stf::Gas, Stf::GasPrice>,
    Stf::Witness,
>;

/// State transition function defines business logic that responsible for changing state.
/// Terminology:
///  - state root: root hash of state merkle tree
///  - block: DA layer block
///  - batch: Set of transactions grouped together, or block on L2
///  - blob: Non serialised batch or anything else that can be posted on DA layer, like a proof.
///
/// The STF is generic over a DA layer specification.
pub trait StateTransitionFunction<Da: DaSpec> {
    /// Root hash of state merkle tree. Borsh is required because it is part of the
    /// proof's public output.
    type StateRoot: Serialize
        + DeserializeOwned
        + BorshSerialize
        + BorshDeserialize
        + Clone
        + AsRef<[u8]>
        + Debug
        + Display
        + Send
        + Sync
        + 'static;

    /// The address of the prover. Borsh is required because it is part of the proof's
    /// public output.
    type Address: Serialize + DeserializeOwned + BorshSerialize + BorshDeserialize + Clone + Debug;

    /// The initial params of the rollup.
    type GenesisParams: GenesisParams;

    /// Why [`init_chain`](Self::init_chain) failed.
    type GenesisError: Debug + Display + Send + Sync + 'static;

    /// State of the rollup before transition.
    type PreState;

    /// State of the rollup after transition.
    type ChangeSet;

    /// The gas unit: the gas used, per dimension.
    type Gas: Debug + Clone + Serialize + DeserializeOwned + Send + Sync + 'static;

    /// Gas price type.
    type GasPrice: Debug + Clone + Serialize + DeserializeOwned + Send + Sync + 'static;

    /// The contents of a transaction for a successful transaction.
    type TxReceiptContents: TxReceiptContents;

    /// The contents of a batch receipt. This is the data that is persisted in the database
    type BatchReceiptContents: Serialize + DeserializeOwned + Clone + Send + Sync + Debug;

    /// Witness is a data that is produced during actual batch execution
    /// or validated together with proof during verification
    type Witness: Default + Serialize + DeserializeOwned + Send + Sync + 'static;

    /// Perform one-time initialization for the genesis block and
    /// returns the resulting root hash and changeset.
    ///
    /// # Errors
    /// Genesis failed (a bad configuration, say): nothing is to be committed, and the node
    /// reports the error.
    fn init_chain(
        &self,
        genesis_rollup_header: &Da::BlockHeader,
        genesis_state: Self::PreState,
        params: Self::GenesisParams,
    ) -> Result<(Self::StateRoot, Self::ChangeSet), Self::GenesisError>;

    /// Called at each **DA-layer block** - whether or not that block contains any
    /// data relevant to the rollup.
    /// If slot is started in Full Node mode, default witness should be provided.
    /// If slot is started in Zero Knowledge mode, witness from execution should be provided.
    ///
    /// Applies batches of transactions to the rollup,
    /// slashing the sequencer who proposed the blob on failure.
    /// The blobs are contained into a slot whose data is contained within the `slot_data` parameter,
    /// this parameter is mainly used within the begin_slot hook.
    /// The concrete blob type is defined by the DA layer implementation,
    /// which is why we use a generic here instead of an associated type.
    ///
    /// Commits state changes to the database
    #[allow(clippy::type_complexity, clippy::too_many_arguments)]
    fn apply_slot(
        &self,
        pre_state_root: &Self::StateRoot,
        pre_state: Self::PreState,
        witness: Self::Witness,
        slot_header: &Da::BlockHeader,
        relevant_blobs: RelevantBlobIters<&mut [<Da as DaSpec>::BlobTransaction]>,
        execution_context: ExecutionContext,
    ) -> ApplySlotOutput<Da, Self>;
}

/// The parameters for the genesis block.
pub trait GenesisParams {
    /// Returns the slot number (aka DA block number) at which the genesis block should be applied.
    fn genesis_slot_number(&self) -> u64;
}
