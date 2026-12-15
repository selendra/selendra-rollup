//! [`EvmError`]: why an EVM call, or a read of the EVM's state, failed.

use std::fmt::Display;

use selendra_governance::{GovernanceError, ScheduleError};
use selendra_modules_api::{ErrorContext, ErrorDetail, to_json_object};
use selendra_primitives::EthereumAddress;
use serde::Serialize;

use crate::EvmFork;

/// Why an EVM call, a read of the EVM's state, or a hook's read failed. A failed call changes
/// nothing: every check comes before the first write.
///
/// JSON: `{"error_code": "<variant in snake_case>", …fields}`; for [`Schedule`](Self::Schedule)
/// the schedule error's own (`too_early` or `no_height_left`, with its fields).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize)]
#[serde(tag = "error_code", rename_all = "snake_case")]
pub enum EvmError {
    /// Only the governance admin may configure the EVM.
    #[error("`{sender}` is not the admin")]
    NotAdmin {
        /// Who asked.
        sender: String,
    },
    /// The governance module failed (reading the admin; not "not the admin", which is
    /// [`EvmError::NotAdmin`]).
    #[error("governance: {message}")]
    Governance {
        /// The governance error.
        message: String,
    },
    /// The fork asked for is not newer than the one in effect.
    #[error("the fork {requested:?} is not newer than the fork in effect, {current:?}")]
    ForkNotNewer {
        /// The fork in effect at the current height.
        current: EvmFork,
        /// The fork asked for.
        requested: EvmFork,
    },
    /// There is no pending fork to cancel.
    #[error("there is no pending fork")]
    NoPendingFork,
    /// The code size limit is outside the allowed range.
    #[error("the code size limit {bytes} is outside {min}..={max}")]
    MaxCodeSizeOutOfRange {
        /// The limit asked for.
        bytes: u32,
        /// The smallest allowed (EIP-170).
        min: u32,
        /// The largest allowed.
        max: u32,
    },
    /// An address is in both the list to add and the list to remove.
    #[error("{address} is in both the list to add and the list to remove")]
    CreatorInBothLists {
        /// The address.
        address: EthereumAddress,
    },
    /// The chain ID is not set: genesis sets it, so the state is corrupt.
    #[error("the chain ID is not set (genesis sets it): the state is corrupt")]
    ChainIdUnset,
    /// The fork schedule is not set: genesis sets it, so the state is corrupt.
    #[error("the fork schedule is not set (genesis sets it): the state is corrupt")]
    ForksUnset,
    /// The configuration is not set: genesis sets it, so the state is corrupt.
    #[error("the EVM configuration is not set (genesis sets it): the state is corrupt")]
    ConfigUnset,
    /// The head header is not set: genesis sets it, so the state is corrupt.
    #[error("the head header is not set (genesis sets it): the state is corrupt")]
    HeadUnset,
    /// The block environment is not set: the begin-block hook sets it, so the state is corrupt
    /// (or no block has begun).
    #[error("the block environment is not set (the begin-block hook sets it)")]
    BlockEnvUnset,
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

impl EvmError {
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
impl ErrorDetail for EvmError {
    fn error_detail(&self) -> Result<ErrorContext, Box<dyn std::error::Error + Send + Sync>> {
        Ok(to_json_object(self)?)
    }
}
