//! Batches: what the blob selector hands the state transition function ([`BatchWithId`]) and
//! what it records about each one ([`BatchReceipt`], [`BatchSequencerReceipt`]).
//!
//! Like [`tx_receipt`](crate::tx_receipt)'s, batch receipts are native records, not consensus
//! types.

use std::sync::Arc;

use selendra_interface::da::DaSpec;
use selendra_interface::stf::FullyBakedTx;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::capabilities::Rewards;
use crate::{Gas, Spec, TxReceiptContents};

/// The receipt of a batch.
pub type BatchReceipt<S> =
    selendra_interface::stf::BatchReceipt<BatchSequencerReceipt<S>, TxReceiptContents<S>>;

/// A batch of transactions with its ID. It stays in the process: it has no encoding.
#[derive(Debug, Clone, PartialEq)]
pub struct BatchWithId<S: Spec> {
    /// The transactions.
    pub batch: Arc<Vec<FullyBakedTx>>,
    /// The hash of the DA blob that carried the batch, not a hash of its contents.
    pub id: [u8; 32],
    /// The address of the sequencer that submitted the batch.
    pub sequencer_address: S::Address,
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
    use crate::{Amount, GasPrice, GasUnit};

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
