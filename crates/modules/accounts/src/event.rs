//! [`Event`]: what the accounts calls did.

use borsh::{BorshDeserialize, BorshSerialize};
use selendra_interface::crypto::CredentialId;
use selendra_modules_api::{ConsensusType, ModuleEvent, Spec};
use serde::{Deserialize, Serialize};

/// The accounts module's events (keys `accounts/CredentialAdded` and so on). Upstream's
/// `authorizer_address` is dropped: the owner check makes it always equal to `address`, and
/// event bytes are charged. Upstream's `SyntheticAddressCreated` is not ported (Later).
#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    BorshSerialize,
    BorshDeserialize,
    Serialize,
    Deserialize,
    schemars::JsonSchema,
    ConsensusType,
    ModuleEvent,
)]
#[cfg_attr(
    feature = "arbitrary",
    derive(arbitrary::Arbitrary),
    arbitrary(bound = "S: Spec")
)]
#[serde(bound = "", rename_all = "snake_case", deny_unknown_fields)]
#[schemars(bound = "S: Spec", rename = "AccountsEvent")]
pub enum Event<S: Spec> {
    /// A credential may act as an address now ([`CallMessage::InsertCredentialId`](crate::CallMessage::InsertCredentialId)
    /// and [`CallMessage::AddCredentialToAddress`](crate::CallMessage::AddCredentialToAddress)).
    CredentialAdded {
        /// The address.
        address: S::Address,
        /// The credential.
        credential_id: CredentialId,
    },
    /// A credential was revoked from an address.
    CredentialRemoved {
        /// The address.
        address: S::Address,
        /// The credential.
        credential_id: CredentialId,
    },
    /// A credential was replaced by another on an address.
    CredentialRotated {
        /// The address.
        address: S::Address,
        /// The credential revoked.
        old_credential_id: CredentialId,
        /// The credential authorized.
        new_credential_id: CredentialId,
    },
}
