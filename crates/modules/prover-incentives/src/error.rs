//! [`ProverIncentivesError`]: why a call, genesis, or a read failed.

use std::fmt::Display;

use selendra_bank::BankError;
use selendra_interface::common::SlotNumber;
use selendra_interface::stf::InvalidProofError;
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
    /// A proof arrived while the rollup is not in Zk mode.
    #[error("proofs are only processed in Zk mode")]
    NotZkMode,
    /// The proof's slots cannot be checked yet: the initial slot is 0, or the state after the
    /// final slot is past the visible slot.
    #[error("slots {initial} to {end} cannot be checked at the visible slot {visible}")]
    SlotsNotVisible {
        /// The proof's initial slot.
        initial: SlotNumber,
        /// The proof's final slot.
        end: SlotNumber,
        /// The visible slot.
        visible: SlotNumber,
    },
    /// The proof is wrong: the prover's bond was burned. The state changes are kept.
    #[error("the prover was slashed: {reason}")]
    Slashed {
        /// What was wrong.
        reason: String,
    },
    /// The proof covers no slot that has not been rewarded: the proving penalty was burned from
    /// the prover's bond. The state changes are kept.
    #[error("every slot up to {end} was rewarded already: the prover was penalized")]
    Penalized {
        /// The proof's final slot.
        end: SlotNumber,
    },
    /// The reward could not be computed or paid (a bug or corrupt state).
    #[error("the reward could not be paid: {message}")]
    Reward {
        /// Why.
        message: String,
    },
    /// Genesis, or a kernel record the proof is checked against, has no value (corrupt state).
    #[error("{item} is not set: the state is corrupt")]
    Unset {
        /// The missing value.
        item: String,
    },
    /// The proving penalty in the genesis configuration is above the minimum bond: a bond at
    /// the minimum could not pay it.
    #[error("the proving penalty {proving_penalty} is above the minimum bond {minimum_bond}")]
    ProvingPenaltyAboveMinimumBond {
        /// The penalty.
        proving_penalty: Amount,
        /// The minimum.
        minimum_bond: Amount,
    },
    /// The total paid into the reward pool would pass `Amount::MAX`.
    #[error("the reward pool's income would overflow")]
    RewardPoolIncomeOverflow,
    /// The proof's meter does not cover its verification and the worst outcome, so it was not
    /// verified.
    #[error("the gas does not cover the proof's verification and outcome")]
    OutcomeNotCovered,
    /// The proof does not list the prover in its `rewarded_addresses`.
    #[error("the proof does not reward {prover}")]
    ProverNotRewarded {
        /// The prover's address.
        prover: String,
    },
    /// The proof starts after the first slot that has not been rewarded.
    #[error("the proof starts at slot {initial}, skipping unrewarded slots from {next}")]
    SlotsSkipped {
        /// The proof's initial slot.
        initial: SlotNumber,
        /// The first slot not rewarded.
        next: SlotNumber,
    },
}

/// What the state transition function records for a refused, slashing or penalizing proof.
impl From<ProverIncentivesError> for InvalidProofError {
    fn from(error: ProverIncentivesError) -> Self {
        let message = error.to_string();
        match error {
            ProverIncentivesError::Slashed { .. } => Self::ProverSlashed(message),
            ProverIncentivesError::Penalized { .. } => Self::ProverPenalized(message),
            ProverIncentivesError::Reward { .. } => Self::RewardFailure(message),
            ProverIncentivesError::State { .. }
            | ProverIncentivesError::Unset { .. }
            | ProverIncentivesError::Bank { .. }
            | ProverIncentivesError::ProverCountUnderflow
            | ProverIncentivesError::ProverCountUnset
            | ProverIncentivesError::MinimumBondUnset => Self::StateAccess(message),
            _ => Self::PreconditionNotMet(message),
        }
    }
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
