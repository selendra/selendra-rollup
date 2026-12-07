//! [`AccountsError`]: why an accounts call, or an admission, failed.

use std::fmt::Display;

use selendra_modules_api::{ErrorContext, ErrorDetail, to_json_object};
use serde::Serialize;

/// Why an accounts call, or an admission ([`Accounts::resolve_sender`](crate::Accounts::resolve_sender)),
/// failed. A failed call changes nothing: every check comes before the first write.
///
/// Addresses and credential ids are in their string form. JSON: `{"error_code": "<variant in
/// snake_case>", …fields}`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize)]
#[serde(tag = "error_code", rename_all = "snake_case")]
pub enum AccountsError {
    /// The lifecycle calls are disabled (`enable_custom_account_mappings` is `false`).
    #[error("custom account mappings are disabled")]
    CustomMappingsDisabled,
    /// The flag is not set: genesis sets it and nothing removes it, so the state is corrupt
    /// (upstream panicked).
    #[error("`enable_custom_account_mappings` is not set (genesis sets it): the state is corrupt")]
    MappingsFlagUnset,
    /// The sender is not the address whose credentials the call changes.
    #[error("{sender} may not change the credentials of {address}")]
    NotOwner {
        /// Who asked.
        sender: String,
        /// The address the call names.
        address: String,
    },
    /// The credential may act as the address already.
    #[error("the credential {credential_id} may act as {address} already")]
    AlreadyAuthorized {
        /// The address.
        address: String,
        /// The credential.
        credential_id: String,
    },
    /// The credential was revoked from the address already.
    #[error("the credential {credential_id} was revoked from {address} already")]
    AlreadyRevoked {
        /// The address.
        address: String,
        /// The credential.
        credential_id: String,
    },
    /// A rotation names the same credential twice.
    #[error("the old and the new credential are the same: {credential_id}")]
    SameCredential {
        /// The credential.
        credential_id: String,
    },
    /// A transaction asked to run as an address the credential has no explicit entry for.
    #[error("the credential {credential_id} is not authorized to act as {address}")]
    OverrideNotAuthorized {
        /// The address asked for.
        address: String,
        /// The credential that signed.
        credential_id: String,
    },
    /// The credential was revoked from its default address.
    #[error("the credential {credential_id} was revoked from its default address {address}")]
    DefaultAddressRevoked {
        /// The default address.
        address: String,
        /// The credential that signed.
        credential_id: String,
    },
    /// Genesis lists entries while the lifecycle calls are disabled.
    #[error("genesis lists entries while custom account mappings are disabled")]
    GenesisEntriesWhileDisabled,
    /// Genesis lists the same pair twice.
    #[error("genesis lists the pair ({address}, {credential_id}) twice")]
    GenesisDuplicateEntry {
        /// The address.
        address: String,
        /// The credential.
        credential_id: String,
    },
    /// A state access failed (e.g. out of gas). The call is reverted whatever it returns.
    #[error("state access failed: {message}")]
    State {
        /// The access error.
        message: String,
    },
}

impl AccountsError {
    pub(crate) fn state(error: impl Display) -> Self {
        Self::State {
            message: error.to_string(),
        }
    }

    pub(crate) fn not_owner(sender: &impl Display, address: &impl Display) -> Self {
        Self::NotOwner {
            sender: sender.to_string(),
            address: address.to_string(),
        }
    }

    pub(crate) fn already_authorized(address: &impl Display, credential_id: &impl Display) -> Self {
        Self::AlreadyAuthorized {
            address: address.to_string(),
            credential_id: credential_id.to_string(),
        }
    }

    pub(crate) fn already_revoked(address: &impl Display, credential_id: &impl Display) -> Self {
        Self::AlreadyRevoked {
            address: address.to_string(),
            credential_id: credential_id.to_string(),
        }
    }

    pub(crate) fn override_not_authorized(
        address: &impl Display,
        credential_id: &impl Display,
    ) -> Self {
        Self::OverrideNotAuthorized {
            address: address.to_string(),
            credential_id: credential_id.to_string(),
        }
    }

    pub(crate) fn default_address_revoked(
        address: &impl Display,
        credential_id: &impl Display,
    ) -> Self {
        Self::DefaultAddressRevoked {
            address: address.to_string(),
            credential_id: credential_id.to_string(),
        }
    }
}

/// `{"error_code": "not_owner", "sender": …, "address": …}` and so on.
impl ErrorDetail for AccountsError {
    fn error_detail(&self) -> Result<ErrorContext, Box<dyn std::error::Error + Send + Sync>> {
        Ok(to_json_object(self)?)
    }
}
