//! [`FeeParamsError`]: why a fee-parameter call, or a read of them, failed.

use std::fmt::Display;

use selendra_governance::{GovernanceError, ScheduleError};
use selendra_modules_api::{Amount, ErrorContext, ErrorDetail, to_json_object};
use serde::Serialize;

/// Why a fee-parameter call, a read of the parameters, or genesis failed. A failed call changes
/// nothing: every check comes before the write.
///
/// JSON: `{"error_code": "<variant in snake_case>", …fields}`; for [`Schedule`](Self::Schedule)
/// the schedule error's own (`too_early` or `no_height_left`, with its fields).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize)]
#[serde(tag = "error_code", rename_all = "snake_case")]
pub enum FeeParamsError {
    /// Only the governance admin may set the fee parameters.
    #[error("`{sender}` is not the admin")]
    NotAdmin {
        /// Who asked.
        sender: String,
    },
    /// The governance module failed (reading the admin; not "not the admin", which is
    /// [`FeeParamsError::NotAdmin`]).
    #[error("governance: {message}")]
    Governance {
        /// The governance error.
        message: String,
    },
    /// The parameters are not set: genesis sets them and nothing removes them, so the state is
    /// corrupt.
    #[error("the fee parameters are not set (genesis sets them): the state is corrupt")]
    ParamsUnset,
    /// The initial base fee is not set: genesis sets it, so the state is corrupt.
    #[error("the initial base fee is not set (genesis sets it): the state is corrupt")]
    InitialBaseFeeUnset,
    /// Genesis: a dimension's initial base fee is below its floor.
    #[error(
        "dimension {dimension}: the initial base fee {initial_base_fee_per_gas} is below the \
         minimum {min_base_fee_per_gas}"
    )]
    InitialBaseFeeBelowFloor {
        /// The gas dimension.
        dimension: u8,
        /// The initial base fee.
        initial_base_fee_per_gas: Amount,
        /// The floor.
        min_base_fee_per_gas: Amount,
    },
    /// A state access failed (e.g. out of gas). The call is reverted whatever it returns.
    #[error("state access failed: {message}")]
    State {
        /// The access error.
        message: String,
    },
    /// (Last: an untagged variant goes at the end.) The activation height is not far enough ahead.
    #[error(transparent)]
    #[serde(untagged)]
    Schedule(ScheduleError),
}

impl FeeParamsError {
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
}

/// `{"error_code": "not_admin", "sender": …}` and so on: the variant's name in `snake_case`,
/// then its fields.
impl ErrorDetail for FeeParamsError {
    fn error_detail(&self) -> Result<ErrorContext, Box<dyn std::error::Error + Send + Sync>> {
        Ok(to_json_object(self)?)
    }
}
