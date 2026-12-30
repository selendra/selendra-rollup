//! Batches: what the blob selector hands the state transition function ([`SelectedBlob`], with
//! its [`BlobDataWithId`]; a batch is a [`BatchWithId`]) and what it records about each batch
//! ([`BatchReceipt`], [`BatchSequencerReceipt`]).
//!
//! Like [`tx_receipt`](crate::tx_receipt)'s, batch receipts are native records, not consensus
//! types.

use std::sync::Arc;

use borsh::{BorshDeserialize, BorshSerialize};
use selendra_interface::da::DaSpec;
use selendra_interface::stf::FullyBakedTx;
use selendra_interface::zk::aggregated_proof::SerializedAggregatedProof;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::capabilities::Rewards;
use crate::transaction::TxDetails;
use crate::{Amount, ConsensusType, Gas, Spec, TxReceiptContents};

/// The receipt of a batch.
pub type BatchReceipt<S> =
    selendra_interface::stf::BatchReceipt<BatchSequencerReceipt<S>, TxReceiptContents<S>>;

/// A batch of transactions with its ID. It stays in the process: it has no encoding.
#[derive(Debug, Clone, PartialEq)]
pub struct BatchWithId<S: Spec> {
    /// The transactions.
    pub batch: Arc<Vec<FullyBakedTx>>,
    /// The hash of the DA blob that carried the batch, not a hash of its contents, while a blob
    /// holds one batch (every format so far). A multi-batch blob format (Phase 11) gives batch
    /// `i` of a blob the id `SHA-256(blob_hash ‖ i as u32 LE)`; it is another format, so the two
    /// rules never meet. The id goes into receipts and the ledger, never into state.
    pub id: [u8; 32],
    /// The address of the sequencer that submitted the batch.
    pub sequencer_address: S::Address,
}

/// A blob the blob selector chose to run. It stays in the process: it has no encoding.
#[derive(Debug, Clone, PartialEq)]
pub struct SelectedBlob<S: Spec, B = BatchWithId<S>> {
    /// What the blob holds.
    pub blob_data: BlobDataWithId<S, B>,
    /// The DA address that submitted the blob.
    pub sender: <S::Da as DaSpec>::Address,
    /// The tokens reserved from the sender for pre-execution checks, if any.
    pub reserved_gas_tokens: Option<Amount>,
}

impl<S: Spec, B> SelectedBlob<S, B> {
    /// Applies `f` to the batch, if the blob is one ([`BlobDataWithId::map_batch`]).
    pub fn map_batch<B1>(self, f: impl FnOnce(B) -> B1) -> SelectedBlob<S, B1> {
        SelectedBlob {
            blob_data: self.blob_data.map_batch(f),
            sender: self.sender,
            reserved_gas_tokens: self.reserved_gas_tokens,
        }
    }
}

/// The kind of proof a [`ProofBlob`] carries.
///
/// borsh: the tag, then the proof. Only aggregated zk proofs: there is no optimistic mode, so
/// upstream's attestations and challenges are not ported.
#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize, ConsensusType)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum ProofType {
    /// An aggregated zk proof.
    ZkAggregatedProof(SerializedAggregatedProof) = 0,
}

/// What a proof blob's bytes are (upstream `SerializeProofWithDetails`): the proof, and the fee
/// details its sequencer pays for it with, from its own SEL balance.
///
/// borsh: `proof`, then `details`, with no trailing bytes. `details.fee_token` and
/// `details.fee_sponsorship` must be `None`. `details.runtime_version` is not checked: a proof is
/// not signed (upstream does not check its chain hash on proofs either).
#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct ProofBlob<S: Spec> {
    /// The proof.
    pub proof: ProofType,
    /// The fee details.
    pub details: TxDetails<S>,
}

/// Every field is a consensus type.
impl<S: Spec> ConsensusType for ProofBlob<S> {}

/// What a selected blob holds, with its id. It stays in the process: it has no encoding.
#[derive(Debug, Clone, PartialEq)]
pub enum BlobDataWithId<S: Spec, B = BatchWithId<S>> {
    /// A batch of transactions, which carries its own id.
    Batch(B),
    /// A proof.
    Proof {
        /// The blob's bytes: the borsh of a [`ProofBlob`], decoded by the state transition
        /// function.
        proof: Arc<[u8]>,
        /// The hash of the DA blob that carried the proof.
        id: [u8; 32],
        /// The address of the sequencer that submitted the proof.
        sequencer_address: S::Address,
    },
    /// The forced registration of a sequencer: one transaction.
    EmergencyRegistration {
        /// The transaction.
        tx: FullyBakedTx,
        /// The hash of the DA blob that carried it.
        id: [u8; 32],
    },
}

impl<S: Spec, B> BlobDataWithId<S, B> {
    /// Applies `f` to the batch; the other kinds are unchanged.
    pub fn map_batch<B1>(self, f: impl FnOnce(B) -> B1) -> BlobDataWithId<S, B1> {
        match self {
            Self::Batch(batch) => BlobDataWithId::Batch(f(batch)),
            Self::Proof {
                proof,
                id,
                sequencer_address,
            } => BlobDataWithId::Proof {
                proof,
                id,
                sequencer_address,
            },
            Self::EmergencyRegistration { tx, id } => {
                BlobDataWithId::EmergencyRegistration { tx, id }
            }
        }
    }
}

/// The outcome of a batch for its sequencer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BatchSequencerOutcome {
    /// What the sequencer accumulated over the batch.
    pub rewards: Rewards,
}

/// The contents of a batch receipt.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(bound = "S::Gas: Serialize + DeserializeOwned", deny_unknown_fields)]
pub struct BatchSequencerReceipt<S: Spec> {
    /// The DA address of the sequencer that submitted the batch.
    pub da_address: <S::Da as DaSpec>::Address,
    /// The gas price of the batch.
    pub gas_price: <S::Gas as Gas>::Price,
    /// The gas the batch used.
    pub gas_used: S::Gas,
    /// The outcome for the sequencer.
    pub outcome: BatchSequencerOutcome,
}

impl<S: Spec> PartialEq for BatchSequencerReceipt<S> {
    fn eq(&self, other: &Self) -> bool {
        self.da_address == other.da_address
            && self.gas_price == other.gas_price
            && self.gas_used == other.gas_used
            && self.outcome == other.outcome
    }
}

impl<S: Spec> Eq for BatchSequencerReceipt<S> {}

#[cfg(test)]
mod tests {
    use selendra_interface::stf::{
        PartialProofOutcome, PartialProofReceipt, ProofOutcome, ProofReceipt,
    };
    use serde_json::json;

    use super::*;
    use crate::test_utils::{MockAddress, MockDaSpec, TestSpec};
    use crate::{GasPrice, GasUnit, PriorityFeeBips};

    fn sequencer_receipt() -> BatchSequencerReceipt<TestSpec> {
        BatchSequencerReceipt {
            da_address: MockAddress::new([5; 32]),
            gas_price: GasPrice::from([Amount::new(1), Amount::MAX]),
            gas_used: GasUnit::from([7, u64::MAX]),
            outcome: BatchSequencerOutcome {
                rewards: Rewards::new(Amount::new(2), Amount::new(9)),
            },
        }
    }

    /// S11b: a proof blob is the proof's tag (0), its bytes, then the fee details; nothing
    /// follows.
    #[test]
    fn proof_blob_encoding_known_answer() {
        let details = TxDetails::<TestSpec> {
            max_priority_fee_bips: PriorityFeeBips(1),
            max_fee: Amount::new(2),
            gas_limit: None,
            fee_token: None,
            fee_sponsorship: None,
            runtime_version: 3,
        };
        let blob = ProofBlob {
            proof: ProofType::ZkAggregatedProof(SerializedAggregatedProof {
                raw_aggregated_proof: vec![0xaa, 0xbb],
            }),
            details: details.clone(),
        };
        let mut expected = vec![0, 2, 0, 0, 0, 0xaa, 0xbb];
        expected.extend(borsh::to_vec(&details).unwrap());
        assert_eq!(borsh::to_vec(&blob).unwrap(), expected);
        assert_eq!(
            borsh::from_slice::<ProofBlob<TestSpec>>(&expected).unwrap(),
            blob
        );
        let mut unknown = expected.clone();
        unknown[0] = 1;
        assert!(borsh::from_slice::<ProofBlob<TestSpec>>(&unknown).is_err());
        expected.push(0);
        assert!(borsh::from_slice::<ProofBlob<TestSpec>>(&expected).is_err());
    }

    #[test]
    fn map_batch_keeps_everything_but_the_batch() {
        let address = selendra_primitives::MultiAddressEvm::Standard(
            selendra_primitives::Address::new([1; 28]),
        );
        let blobs: [BlobDataWithId<TestSpec, u8>; 3] = [
            BlobDataWithId::Batch(3),
            BlobDataWithId::Proof {
                proof: Arc::from([1u8, 2, 3]),
                id: [4; 32],
                sequencer_address: address,
            },
            BlobDataWithId::EmergencyRegistration {
                tx: FullyBakedTx::new(vec![5].into()).unwrap(),
                id: [6; 32],
            },
        ];
        let expected: [BlobDataWithId<TestSpec, u16>; 3] = [
            BlobDataWithId::Batch(30),
            BlobDataWithId::Proof {
                proof: Arc::from([1u8, 2, 3]),
                id: [4; 32],
                sequencer_address: address,
            },
            BlobDataWithId::EmergencyRegistration {
                tx: FullyBakedTx::new(vec![5].into()).unwrap(),
                id: [6; 32],
            },
        ];
        for (blob_data, expected) in blobs.into_iter().zip(expected) {
            assert_eq!(
                blob_data.clone().map_batch(|batch| u16::from(batch) * 10),
                expected
            );
            let selected = SelectedBlob {
                blob_data,
                sender: MockAddress::new([5; 32]),
                reserved_gas_tokens: Some(Amount::new(8)),
            };
            assert_eq!(
                selected.map_batch(|batch| u16::from(batch) * 10),
                SelectedBlob {
                    blob_data: expected,
                    sender: MockAddress::new([5; 32]),
                    reserved_gas_tokens: Some(Amount::new(8)),
                }
            );
        }
    }

    #[test]
    fn batch_sequencer_receipt_json_roundtrip() {
        let receipt = sequencer_receipt();
        let json = serde_json::to_string(&receipt).unwrap();
        let decoded: BatchSequencerReceipt<TestSpec> = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, receipt);
    }

    #[test]
    fn batch_sequencer_receipt_refuses_unknown_fields() {
        let valid = serde_json::to_value(sequencer_receipt()).unwrap();
        for path in ["", "/outcome", "/outcome/rewards"] {
            let mut value = valid.clone();
            value.pointer_mut(path).unwrap()["extra"] = json!(1);
            assert!(
                serde_json::from_value::<BatchSequencerReceipt<TestSpec>>(value).is_err(),
                "{path}"
            );
        }
    }

    #[test]
    fn proof_receipt_gas_is_kept_in_the_partial_receipt() {
        type Root = [u8; 32];
        type Partial = PartialProofReceipt<u64, MockDaSpec, Root, GasUnit<2>, GasPrice<2>>;

        let gas_used = GasUnit::from([7, u64::MAX]);
        let gas_price = GasPrice::from([Amount::new(1), Amount::MAX]);
        let outcome: ProofOutcome<u64, MockDaSpec, Root> = ProofOutcome::Ignored;
        let receipt = ProofReceipt {
            blob_hash: [4; 32],
            outcome,
            gas_used,
            gas_price,
        };

        let partial = Partial::from(receipt);
        assert_eq!(partial.gas_used, gas_used);
        assert_eq!(partial.gas_price, gas_price);

        let json = serde_json::to_string(&partial).unwrap();
        let decoded: Partial = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.blob_hash, [4; 32]);
        assert_eq!(decoded.outcome, PartialProofOutcome::Ignored);
        assert_eq!(decoded.gas_used, gas_used);
        assert_eq!(decoded.gas_price, gas_price);
    }
}
