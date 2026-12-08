//! [`OperatorIncentivesError`]: why a call, or a read of the reward address, failed.

use std::fmt::Display;

use selendra_governance::GovernanceError;
use selendra_modules_api::{ErrorContext, ErrorDetail, to_json_object};
use serde::Serialize;

/// Why an operator incentives call, a read of the reward address, or genesis failed. A failed
/// call changes nothing: every check comes before the write.
///
/// JSON: `{"error_code": "<variant in snake_case>", …fields}`; addresses are in their string
/// form.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize)]
#[serde(tag = "error_code", rename_all = "snake_case")]
pub enum OperatorIncentivesError {
    /// Only the current reward address may change it.
    #[error("`{sender}` is not the reward address")]
    NotRewardAddress {
        /// Who asked.
        sender: String,
    },
    /// Only the governance admin may override the reward address.
    #[error("`{sender}` is not the admin")]
    NotAdmin {
        /// Who asked.
        sender: String,
    },
    /// The governance module failed (reading the admin; not "not the admin", which is
    /// [`OperatorIncentivesError::NotAdmin`]).
    #[error("governance: {message}")]
    Governance {
        /// The governance error.
        message: String,
    },
    /// The reward address is not set: genesis sets it and nothing removes it, so the state is
    /// corrupt (upstream `unwrap`ped it, P6-09).
    #[error("the reward address is not set (genesis sets it): the state is corrupt")]
    RewardAddressUnset,
    /// A state access failed (e.g. out of gas). The call is reverted whatever it returns.
    #[error("state access failed: {message}")]
    State {
        /// The access error.
        message: String,
    },
}

impl OperatorIncentivesError {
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

/// `{"error_code": "not_reward_address", "sender": …}` and so on.
impl ErrorDetail for OperatorIncentivesError {
    fn error_detail(&self) -> Result<ErrorContext, Box<dyn std::error::Error + Send + Sync>> {
        Ok(to_json_object(self)?)
    }
}
