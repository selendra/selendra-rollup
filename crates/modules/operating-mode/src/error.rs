//! [`OperatingModeError`]: why a call, or a read of the mode, failed.

use std::fmt::Display;

use selendra_governance::{GovernanceError, ScheduleError};
use selendra_modules_api::{ErrorContext, ErrorDetail, to_json_object};
use selendra_prover_incentives::ProverIncentivesError;
use serde::Serialize;

/// Why an operating mode call, a read of the mode, or genesis failed. A failed call changes
/// nothing: every check comes before the write.
///
/// JSON: `{"error_code": "<variant in snake_case>", …fields}`; for [`Schedule`](Self::Schedule)
/// the schedule error's own (`too_early` or `no_height_left`, with its fields).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize)]
#[serde(tag = "error_code", rename_all = "snake_case")]
pub enum OperatingModeError {
    /// Only the governance admin may schedule or cancel a switch.
    #[error("`{sender}` is not the admin")]
    NotAdmin {
        /// Who asked.
        sender: String,
    },
    /// The governance module failed (reading the admin; not "not the admin", which is
    /// [`OperatingModeError::NotAdmin`]).
    #[error("governance: {message}")]
    Governance {
        /// The governance error.
        message: String,
    },
    /// The rollup is not in Operator mode. The only switch is to Zk, so this is also the answer
    /// to a switch back to Operator (which needs a runtime upgrade).
    #[error("the rollup is not in Operator mode")]
    NotInOperatorMode,
    /// No prover is bonded: a switch to Zk mode needs one.
    #[error("no prover is bonded")]
    NoBondedProver,
    /// There is no pending switch to cancel.
    #[error("there is no pending switch")]
    NoPendingSwitch,
    /// The mode is not set: genesis sets it and nothing removes it, so the state is corrupt.
    #[error("the operating mode is not set (genesis sets it): the state is corrupt")]
    ModeUnset,
    /// Reading the prover incentives module's count failed (not a failed state access, which is
    /// [`State`](Self::State)).
    #[error("prover incentives: {message}")]
    ProverIncentives {
        /// The prover incentives error.
        message: String,
    },
    /// A state access failed (e.g. out of gas). The call is reverted whatever it returns.
    #[error("state access failed: {message}")]
    State {
        /// The access error.
        message: String,
    },
    /// (Last: an untagged variant goes at the end.) The activation height is not far enough
    /// ahead.
    #[error(transparent)]
    #[serde(untagged)]
    Schedule(ScheduleError),
}

impl OperatingModeError {
    pub(crate) fn state(error: impl Display) -> Self {
        Self::State {
            message: error.to_string(),
        }
    }

    /// A governance error met while checking the admin.
    pub(crate) fn from_governance(error: GovernanceError) -> Self {
        match error {
            GovernanceError::NotAdmin { sender } => Self::NotAdmin { sender },
            GovernanceError::State { message } => Self::State { message },
            other => Self::Governance {
                message: other.to_string(),
            },
        }
    }

    /// A prover incentives error met while reading the count.
    pub(crate) fn from_provers(error: ProverIncentivesError) -> Self {
        match error {
            ProverIncentivesError::State { message } => Self::State { message },
            other => Self::ProverIncentives {
                message: other.to_string(),
            },
        }
    }
}

/// `{"error_code": "not_admin", "sender": …}` and so on: the variant's name in `snake_case`,
/// then its fields.
impl ErrorDetail for OperatingModeError {
    fn error_detail(&self) -> Result<ErrorContext, Box<dyn std::error::Error + Send + Sync>> {
        Ok(to_json_object(self)?)
    }
}
