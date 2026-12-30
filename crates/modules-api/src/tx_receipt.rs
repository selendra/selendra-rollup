//! What the state transition function records about each transaction: the contents of its
//! receipt ([`TxReceiptContents`], [`TransactionReceipt`], [`TxEffect`]).
//!
//! Receipts are native records for the ledger and the API: they are not hashed, not part of a
//! proof's public data and not in state, so they are not consensus types (a revert reason is a
//! [`ModuleError`], arbitrary JSON that may hold floats).

use core::marker::PhantomData;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::{ModuleError, Spec};

/// The receipt of a transaction.
pub type TransactionReceipt<S> = selendra_interface::stf::TransactionReceipt<TxReceiptContents<S>>;

/// The effect of a transaction: what its receipt records of the outcome.
pub type TxEffect<S> = selendra_interface::stf::TxEffect<TxReceiptContents<S>>;

/// The marker of the receipt contents of a spec: the implementation of
/// [`selendra_interface::stf::TxReceiptContents`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TxReceiptContents<S>(PhantomData<S>);

impl<S: Spec> selendra_interface::stf::TxReceiptContents for TxReceiptContents<S> {
    type Skipped = SkippedTxContents<S>;
    type Reverted = RevertedTxContents<S>;
    type Successful = SuccessfulTxContents<S>;
    type Ignored = IgnoredTxContents<S>;
}

/// The contents of the receipt of a successful transaction.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(bound = "S::Gas: Serialize + DeserializeOwned", deny_unknown_fields)]
pub struct SuccessfulTxContents<S: Spec> {
    /// The gas the transaction consumed.
    pub gas_used: S::Gas,
}

impl<S: Spec> PartialEq for SuccessfulTxContents<S> {
    fn eq(&self, other: &Self) -> bool {
        self.gas_used == other.gas_used
    }
}

impl<S: Spec> Eq for SuccessfulTxContents<S> {}

/// The contents of the receipt of a reverted transaction.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(bound = "S::Gas: Serialize + DeserializeOwned", deny_unknown_fields)]
pub struct RevertedTxContents<S: Spec> {
    /// The gas the transaction consumed.
    pub gas_used: S::Gas,
    /// Why the transaction reverted.
    pub reason: ModuleError,
}

impl<S: Spec> PartialEq for RevertedTxContents<S> {
    fn eq(&self, other: &Self) -> bool {
        self.gas_used == other.gas_used && self.reason == other.reason
    }
}

impl<S: Spec> Eq for RevertedTxContents<S> {}

/// The contents of the receipt of a skipped transaction.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(bound = "S::Gas: Serialize + DeserializeOwned", deny_unknown_fields)]
pub struct SkippedTxContents<S: Spec> {
    /// The gas the transaction consumed.
    pub gas_used: S::Gas,
    /// Why the transaction was skipped.
    pub error: TxProcessingError,
}

impl<S: Spec> PartialEq for SkippedTxContents<S> {
    fn eq(&self, other: &Self) -> bool {
        self.gas_used == other.gas_used && self.error == other.error
    }
}

impl<S: Spec> Eq for SkippedTxContents<S> {}

/// The contents of the receipt of an ignored transaction: it consumed gas, but has no other
/// effect on the rollup's state.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(bound = "S::Gas: Serialize + DeserializeOwned", deny_unknown_fields)]
pub struct IgnoredTxContents<S: Spec> {
    /// The gas the transaction consumed.
    pub gas_used: S::Gas,
    /// The transaction's position in its batch.
    pub index: u32,
}

impl<S: Spec> PartialEq for IgnoredTxContents<S> {
    fn eq(&self, other: &Self) -> bool {
        self.gas_used == other.gas_used && self.index == other.index
    }
}

impl<S: Spec> Eq for IgnoredTxContents<S> {}

/// Why a transaction was skipped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[serde(rename_all = "snake_case")]
pub enum TxProcessingError {
    /// The transaction's authentication failed.
    #[error("Transaction authentication failed: {0}.")]
    AuthenticationFailed(String),
    /// The uniqueness check failed.
    #[error("The uniqueness check failed. Reason: {0}.")]
    CheckUniquenessFailed(String),
    /// The gas of the transaction could not be reserved.
    #[error("Impossible to reserve gas for the transaction to be executed, reason: {0}.")]
    CannotReserveGas(String),
    /// The context of the transaction could not be resolved.
    #[error("Impossible to resolve the context of the transaction, reason: {0}.")]
    CannotResolveContext(String),
    /// The transaction could not be marked as attempted.
    #[error("Failed to mark transaction, reason: {0}.")]
    MarkTxAttemptedFailed(String),
    /// The transaction ran out of gas.
    #[error("The transaction ran out of gas, reason: {0}.")]
    OutOfGas(String),
    /// `GasEnforcer::settle` or `reward_prover_from_sequencer_balance` returned an error, which
    /// means a bug or corrupt state. The transaction's writes were dropped and the sequencer is
    /// not penalized.
    #[error("The transaction could not be settled, reason: {0}.")]
    SettlementFailed(String),
    /// A forced transaction (from a DA address that is not a registered sequencer's) whose call
    /// is not a sequencer registration. Nothing was marked or paid.
    #[error("Only a sequencer registration may be forced, reason: {0}.")]
    NotForcedRegistration(String),
    /// A forced registration of a DA address other than the one that posted it (P8-71). Nothing
    /// was marked or paid.
    #[error("A forced registration must be posted by the DA address it registers, reason: {0}.")]
    ForcedRegistrationNotFromSender(String),
    /// A sequencer registration in a registered sequencer's batch, where it cannot succeed
    /// (P8-71). The sequencer is penalized; the user is neither marked nor charged.
    #[error("A sequencer registration cannot be sent in a batch, reason: {0}.")]
    RegistrationInBatch(String),
}

#[cfg(test)]
mod tests {
    use selendra_interface::stf::{StoredEvent, TransactionReceipt as Receipt};
    use serde_json::{Value, json};

    use super::*;
    use crate::test_utils::TestSpec;
    use crate::{Amount, GasUnit};

    fn gas() -> GasUnit<2> {
        GasUnit::from([7, u64::MAX])
    }

    /// An error as a module raises it.
    fn module_error() -> ModuleError {
        ModuleError::from(anyhow::anyhow!("insufficient balance for {}", Amount::MAX))
    }

    /// [`module_error`] as a reader of the receipt holds it. Errors compare by what they print,
    /// and a decoded one prints its JSON detail, so only a decoded one equals its round trip.
    fn reason() -> ModuleError {
        serde_json::from_value(serde_json::to_value(module_error()).unwrap()).unwrap()
    }

    fn effects() -> Vec<TxEffect<TestSpec>> {
        vec![
            TxEffect::<TestSpec>::Successful(SuccessfulTxContents { gas_used: gas() }),
            TxEffect::<TestSpec>::Reverted(RevertedTxContents {
                gas_used: gas(),
                reason: reason(),
            }),
            TxEffect::<TestSpec>::Skipped(SkippedTxContents {
                gas_used: gas(),
                error: TxProcessingError::SettlementFailed("bank".into()),
            }),
        ]
    }

    fn receipt(effect: TxEffect<TestSpec>) -> TransactionReceipt<TestSpec> {
        Receipt {
            tx_hash: [3; 32].into(),
            body_to_save: None,
            events: vec![StoredEvent::new(b"key", b"value", [3; 32])],
            receipt: effect,
        }
    }

    #[test]
    fn transaction_receipt_json_roundtrip() {
        for effect in effects() {
            let receipt = receipt(effect);
            let json = serde_json::to_string(&receipt).unwrap();
            let decoded: TransactionReceipt<TestSpec> = serde_json::from_str(&json).unwrap();
            assert_eq!(decoded.tx_hash, receipt.tx_hash);
            assert_eq!(decoded.body_to_save, None);
            assert_eq!(decoded.events, receipt.events);
            assert_eq!(decoded.receipt, receipt.receipt);
        }
    }

    #[test]
    fn transaction_receipt_refuses_unknown_contents_fields() {
        for effect in effects() {
            let mut value = serde_json::to_value(receipt(effect)).unwrap();
            let contents = value["receipt"]
                .as_object_mut()
                .unwrap()
                .values_mut()
                .next()
                .unwrap();
            contents["extra"] = json!(1);
            assert!(serde_json::from_value::<TransactionReceipt<TestSpec>>(value).is_err());
        }
    }

    /// P8-01: the documented wire names (`docs/serialization.md`, "Receipts (Phase 8 S1)").
    #[test]
    fn receipt_json_uses_the_documented_names() {
        use TxProcessingError as E;

        let r = || String::from("r");
        for (error, name) in [
            (E::AuthenticationFailed(r()), "authentication_failed"),
            (E::CheckUniquenessFailed(r()), "check_uniqueness_failed"),
            (E::CannotReserveGas(r()), "cannot_reserve_gas"),
            (E::CannotResolveContext(r()), "cannot_resolve_context"),
            (E::MarkTxAttemptedFailed(r()), "mark_tx_attempted_failed"),
            (E::OutOfGas(r()), "out_of_gas"),
            (E::SettlementFailed(r()), "settlement_failed"),
            (E::NotForcedRegistration(r()), "not_forced_registration"),
            (
                E::ForcedRegistrationNotFromSender(r()),
                "forced_registration_not_from_sender",
            ),
            (E::RegistrationInBatch(r()), "registration_in_batch"),
        ] {
            assert_eq!(serde_json::to_value(error).unwrap(), json!({ name: "r" }));
        }

        let gas_used = json!([7, u64::MAX]);
        let expected = [
            json!({ "successful": { "gas_used": gas_used } }),
            json!({ "reverted": {
                "gas_used": gas_used,
                "reason": serde_json::to_value(reason()).unwrap(),
            } }),
            json!({ "skipped": {
                "gas_used": gas_used,
                "error": { "settlement_failed": "bank" },
            } }),
        ];
        for (effect, expected) in effects().into_iter().zip(expected) {
            assert_eq!(serde_json::to_value(effect).unwrap(), expected);
        }

        let ignored = IgnoredTxContents::<TestSpec> {
            gas_used: gas(),
            index: 2,
        };
        assert_eq!(
            serde_json::to_value(ignored).unwrap(),
            json!({ "gas_used": gas_used, "index": 2 })
        );
    }

    #[test]
    fn ignored_tx_index_is_a_u32() {
        let contents = IgnoredTxContents::<TestSpec> {
            gas_used: gas(),
            index: u32::MAX,
        };
        let mut value = serde_json::to_value(&contents).unwrap();
        assert_eq!(value["index"], Value::from(u32::MAX));
        let decoded: IgnoredTxContents<TestSpec> = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(decoded, contents);

        value["index"] = json!(u64::from(u32::MAX) + 1);
        assert!(serde_json::from_value::<IgnoredTxContents<TestSpec>>(value.clone()).is_err());

        value["index"] = json!(0);
        value["extra"] = json!(1);
        assert!(serde_json::from_value::<IgnoredTxContents<TestSpec>>(value).is_err());
    }

    #[test]
    fn reverted_tx_contents_json_roundtrip() {
        let raised = RevertedTxContents::<TestSpec> {
            gas_used: gas(),
            reason: module_error(),
        };
        let json = serde_json::to_string(&raised).unwrap();
        let decoded: RevertedTxContents<TestSpec> = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.gas_used, raised.gas_used);
        assert_eq!(
            decoded.reason.error_detail().unwrap(),
            raised.reason.error_detail().unwrap()
        );
        assert_eq!(serde_json::to_string(&decoded).unwrap(), json);

        let again: RevertedTxContents<TestSpec> =
            serde_json::from_str(&serde_json::to_string(&decoded).unwrap()).unwrap();
        assert_eq!(again, decoded);
    }
}
