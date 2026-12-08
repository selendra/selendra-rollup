//! [`ProverIncentivesError`]: why a call, genesis, or a read failed.

use std::fmt::Display;

use selendra_bank::BankError;
use selendra_modules_api::{Amount, ErrorContext, ErrorDetail, to_json_object};
use serde::Serialize;

/// Why a prover incentives call, genesis, or a read failed. A failed one changes nothing: every
/// check comes before the first write.
///
/// Addresses are in their string form. JSON: `{"error_code": "<variant in snake_case>",
/// …fields}`; for [`Bank`](Self::Bank) the bank error's own JSON is in `error`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize)]
#[serde(tag = "error_code", rename_all = "snake_case")]
pub enum ProverIncentivesError {
    /// The prover is registered already.
    #[error("{prover} is registered already")]
    AlreadyRegistered {
        /// The prover's address.
        prover: String,
    },
    /// The prover is not registered.
    #[error("{prover} is not registered")]
    NotRegistered {
        /// The prover's address.
        prover: String,
    },
    /// The bond is below the minimum (at registration, or at genesis).
    #[error("the bond {amount} is below the minimum {minimum_bond}")]
    BondTooSmall {
        /// The bond offered.
        amount: Amount,
        /// The minimum.
        minimum_bond: Amount,
    },
    /// The deposit would bring the bond above `Amount::MAX`.
    #[error("depositing {amount} to the bond {bond} of {prover} would overflow")]
    BondOverflow {
        /// The prover's address.
        prover: String,
        /// The bond.
        bond: Amount,
        /// The amount to add.
        amount: Amount,
    },
    /// One more prover would not fit the count (a `u32`).
    #[error("one more prover would overflow the count")]
    ProverCountOverflow,
    /// A prover exits but the count is zero: the state is corrupt (a bond without a count).
    #[error("the prover count is zero but a prover is bonded: the state is corrupt")]
    ProverCountUnderflow,
    /// The prover count is not set: genesis sets it and nothing removes it, so the state is
    /// corrupt.
    #[error("the prover count is not set (genesis sets it): the state is corrupt")]
    ProverCountUnset,
    /// The minimum bond is not set: genesis sets it and nothing removes it, so the state is
    /// corrupt.
    #[error("the minimum bond is not set (genesis sets it): the state is corrupt")]
    MinimumBondUnset,
    /// The minimum bond in the genesis configuration is zero: `Register { amount: 0 }` would
    /// then make a prover with no bond.
    #[error("the minimum bond must be at least 1")]
    MinimumBondZero,
    /// Genesis names a prover twice (upstream failed on the second registration).
    #[error("{prover} is an initial prover twice")]
    DuplicateProver {
        /// The prover's address.
        prover: String,
    },
    /// The bank refused a transfer (not a failed state access, which is [`State`](Self::State)).
    #[error("bank: {error}")]
    Bank {
        /// The bank's error.
        error: BankError,
    },
    /// A state access failed (e.g. out of gas). The call is reverted whatever it returns.
    #[error("state access failed: {message}")]
    State {
        /// The access error.
        message: String,
    },
}

impl ProverIncentivesError {
    pub(crate) fn state(error: impl Display) -> Self {
        Self::State {
            message: error.to_string(),
        }
    }

    /// A bank error met while moving SEL: a failed state access stays one (so the transaction
    /// runs out of gas, instead of failing with a prover error, P5-58), the others keep their
    /// cause.
    pub(crate) fn from_bank(error: BankError) -> Self {
        match error {
            BankError::State { message } => Self::State { message },
            other => Self::Bank { error: other },
        }
    }
}

/// `{"error_code": "bond_too_small", "amount": …, …}` and so on.
impl ErrorDetail for ProverIncentivesError {
    fn error_detail(&self) -> Result<ErrorContext, Box<dyn std::error::Error + Send + Sync>> {
        Ok(to_json_object(self)?)
    }
}
