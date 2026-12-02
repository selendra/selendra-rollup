//! [`GovernanceError`]: why a governance call, or an admin check, failed.

use std::fmt::Display;

use selendra_modules_api::{ErrorContext, ErrorDetail, to_json_object};
use serde::Serialize;

/// Why a governance call, or an admin check ([`Governance::ensure_admin`](crate::Governance::ensure_admin)),
/// failed. Addresses are in their string form (`sel1…` or `0x…`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize)]
#[serde(tag = "error_code", rename_all = "snake_case")]
pub enum GovernanceError {
    /// Only the admin may do this.
    #[error("`{sender}` is not the admin")]
    NotAdmin {
        /// Who asked.
        sender: String,
    },
    /// Only the proposed admin may accept the proposal.
    #[error("`{sender}` is not the proposed admin")]
    NotProposedAdmin {
        /// Who asked.
        sender: String,
    },
    /// There is no admin proposal to accept or cancel.
    #[error("there is no admin proposal")]
    NoProposal,
    /// The proposed admin is the admin already.
    #[error("`{address}` is the admin already")]
    AlreadyAdmin {
        /// The address proposed.
        address: String,
    },
    /// The admin is not set: genesis sets it and nothing removes it, so the state is corrupt.
    #[error("the admin is not set (genesis sets it): the state is corrupt")]
    MissingAdmin,
    /// A state access failed (e.g. out of gas). The call is reverted whatever it returns.
    #[error("state access failed: {message}")]
    State {
        /// The access error.
        message: String,
    },
}

impl GovernanceError {
    pub(crate) fn not_admin(sender: &impl Display) -> Self {
        Self::NotAdmin {
            sender: sender.to_string(),
        }
    }

    pub(crate) fn state(error: impl Display) -> Self {
        Self::State {
            message: error.to_string(),
        }
    }
}

/// `{"error_code": "not_admin", "sender": …}` and so on: the variant's name in `snake_case`, then
/// its fields.
impl ErrorDetail for GovernanceError {
    fn error_detail(&self) -> Result<ErrorContext, Box<dyn std::error::Error + Send + Sync>> {
        Ok(to_json_object(self)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_details() {
        let detail = GovernanceError::NotAdmin {
            sender: "sel1x".to_owned(),
        }
        .error_detail()
        .unwrap();
        assert_eq!(detail["error_code"], "not_admin");
        assert_eq!(detail["sender"], "sel1x");
        assert_eq!(
            GovernanceError::NoProposal.error_detail().unwrap()["error_code"],
            "no_proposal"
        );
        assert_eq!(
            GovernanceError::MissingAdmin.to_string(),
            "the admin is not set (genesis sets it): the state is corrupt"
        );
    }
}
