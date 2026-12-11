//! Selendra's accounts module (discriminant 3, `accounts`): which credentials may act as which
//! addresses.
//!
//! - **Entries.** An explicit entry `(address, credential id) → bool` says that the credential
//!   may act as the address (`true`) or may not (`false`, a revocation). A pair with no entry
//!   is governed by the admission rule below.
//! - **Admission** ([`Accounts::resolve_sender`]): the address a transaction runs as. Without an
//!   address override the credential's default address
//!   ([`AccountAddress::default_for`](selendra_modules_api::AccountAddress::default_for)) is the
//!   sender, unless an explicit `false` entry revoked it. With an override the sender is the
//!   override, and only an explicit `true` entry admits it. The rule does not depend on
//!   [`Accounts::mappings_enabled`]: the flag only gates the calls below.
//! - **Credential lifecycle** ([`CallMessage`]): the sender adds a credential to its address,
//!   removes one, or rotates one for another. A call never derives an address from a credential
//!   id (an id does not say which kind of key made it, P5-60): the only canonical pair the
//!   module knows is the caller's own, from its typed credential. Removing the last credential
//!   leaves the address unusable (no orphan guard, as upstream).
//! - **The flag.** Genesis sets `enable_custom_account_mappings`; when it is `false` every call
//!   fails and genesis lists no entries.
//!
//! Ported from upstream `sov-accounts` (c7046e2): `docs/provenance.md` lists what changed. Not
//! ported (Later): `CreateSyntheticAddress` (it needs chain-state's visible slot hash; it takes
//! call tag 4), the legacy `credential_id → address` index and its migrations.

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

mod call;
mod error;
mod event;
mod genesis;

use std::fmt;
use std::str::FromStr;

use borsh::{BorshDeserialize, BorshSerialize};
pub use call::CallMessage;
pub use error::AccountsError;
pub use event::Event;
pub use genesis::{AccountEntry, AccountsConfig};
use selendra_interface::crypto::CredentialId;
use selendra_interface::da::DaSpec;
use selendra_modules_api::transaction::AuthorizationData;
use selendra_modules_api::{
    ConsensusType, Context, GenesisState, Module, ModuleId, ModuleInfo, Spec, StateReader, TxState,
};
use selendra_state::{StateMap, StateValue, User};

/// The key of an entry: the address, then the credential id (borsh: the address's, then the 32
/// bytes).
#[derive(Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize, ConsensusType)]
#[cfg_attr(
    feature = "arbitrary",
    derive(arbitrary::Arbitrary),
    arbitrary(bound = "S: Spec")
)]
pub struct AccountOwnerKey<S: Spec> {
    /// The address the credential may act as.
    pub address: S::Address,
    /// The credential.
    pub credential_id: CredentialId,
}

impl<S: Spec> Clone for AccountOwnerKey<S> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<S: Spec> Copy for AccountOwnerKey<S> {}

impl<S: Spec> AccountOwnerKey<S> {
    /// The key of the pair `(address, credential_id)`.
    pub const fn new(address: S::Address, credential_id: CredentialId) -> Self {
        Self {
            address,
            credential_id,
        }
    }
}

/// `{address}/{credential_id}` (upstream's form).
impl<S: Spec> fmt::Display for AccountOwnerKey<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.address, self.credential_id)
    }
}

/// A string that is not an entry key's string form.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("not an account owner key (`address/credential_id`): {0}")]
pub struct ParseAccountOwnerKeyError(String);

/// Parses `{address}/{credential_id}`, split at the last `/` (neither part has one).
impl<S: Spec> FromStr for AccountOwnerKey<S> {
    type Err = ParseAccountOwnerKeyError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (address, credential_id) = s
            .rsplit_once('/')
            .ok_or_else(|| ParseAccountOwnerKeyError("no `/`".to_owned()))?;
        Ok(Self {
            address: address
                .parse()
                .map_err(|error| ParseAccountOwnerKeyError(format!("{error}")))?,
            credential_id: credential_id
                .parse()
                .map_err(|error| ParseAccountOwnerKeyError(format!("{error}")))?,
        })
    }
}

/// The accounts module. It holds no other module.
#[derive(Clone, ModuleInfo)]
#[module_info(discriminant = 3, name = "accounts")]
pub struct Accounts<S: Spec> {
    #[id]
    id: ModuleId,
    /// The explicit entries: `true` (the credential may act as the address) or `false` (it was
    /// revoked: the default path is closed too). Written only by the lifecycle calls and by
    /// genesis, so a missing entry means that nothing ever touched the pair.
    #[state(item = 0)]
    account_owners: StateMap<AccountOwnerKey<S>, bool>,
    /// Whether the lifecycle calls are enabled. Set at genesis, never changed.
    #[state(item = 1)]
    enable_custom_account_mappings: StateValue<bool>,
}

impl<S: Spec> Module for Accounts<S> {
    type Config = AccountsConfig<S>;
    type CallMessage = CallMessage<S>;
    type Event = Event<S>;
    type Error = AccountsError;

    fn genesis(
        &mut self,
        _genesis_rollup_header: &<S::Da as DaSpec>::BlockHeader,
        config: &AccountsConfig<S>,
        state: &mut impl GenesisState<S>,
    ) -> anyhow::Result<()> {
        self.init_module(config, state)
    }

    fn call(
        &mut self,
        message: CallMessage<S>,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), AccountsError> {
        match message {
            CallMessage::InsertCredentialId(credential_id) => {
                self.insert_credential_id(credential_id, context, state)
            }
            CallMessage::AddCredentialToAddress {
                address,
                credential_id,
            } => self.add_credential_to_address(address, credential_id, context, state),
            CallMessage::RemoveCredentialFromAddress {
                address,
                credential_id,
            } => self.remove_credential_from_address(address, credential_id, context, state),
            CallMessage::RotateCredentialOnAddress {
                address,
                old_credential_id,
                new_credential_id,
            } => self.rotate_credential_on_address(
                address,
                old_credential_id,
                new_credential_id,
                context,
                state,
            ),
        }
    }
}

impl<S: Spec> Accounts<S> {
    /// The raw entry for `(address, credential_id)`: `Some(true)` (may act as), `Some(false)`
    /// (revoked) or `None` (never touched).
    ///
    /// # Errors
    /// The read failed.
    pub fn entry<A: StateReader<User>>(
        &self,
        address: &S::Address,
        credential_id: &CredentialId,
        state: &mut A,
    ) -> Result<Option<bool>, AccountsError> {
        self.account_owners
            .get(&AccountOwnerKey::new(*address, *credential_id), state)
            .map_err(AccountsError::state)
    }

    /// Whether the lifecycle calls are enabled (`enable_custom_account_mappings`).
    ///
    /// # Errors
    /// The flag is not set ([`AccountsError::MappingsFlagUnset`]: genesis sets it, so the state
    /// is corrupt), or the read failed.
    pub fn mappings_enabled<A: StateReader<User>>(
        &self,
        state: &mut A,
    ) -> Result<bool, AccountsError> {
        self.enable_custom_account_mappings
            .get(state)
            .map_err(AccountsError::state)?
            .ok_or(AccountsError::MappingsFlagUnset)
    }

    /// The address a transaction runs as, by the admission rule (upstream's
    /// `resolve_authorized_sender`). `E` is the entry for `(address, credential id)`, where the
    /// credential is the transaction's:
    ///
    /// | address override | `E` | result |
    /// |---|---|---|
    /// | `Some(x)` | `Some(true)` | `Ok(x)` |
    /// | `Some(x)` | `Some(false)` or none | [`AccountsError::OverrideNotAuthorized`] |
    /// | none | `Some(true)` or none | `Ok` of the default address |
    /// | none | `Some(false)` | [`AccountsError::DefaultAddressRevoked`] |
    ///
    /// `Some(default address)` is not the same as none: it needs an explicit entry. The flag
    /// does not gate admission (upstream).
    ///
    /// # Errors
    /// The credential may not act as the address (above), or the read failed.
    pub fn resolve_sender<A: StateReader<User>>(
        &self,
        auth_data: &AuthorizationData<S>,
        state: &mut A,
    ) -> Result<S::Address, AccountsError> {
        let credential_id = auth_data.credential_id();
        match auth_data.address_override() {
            Some(address) => match self.entry(address, credential_id, state)? {
                Some(true) => Ok(*address),
                Some(false) | None => Err(AccountsError::override_not_authorized(
                    address,
                    credential_id,
                )),
            },
            None => {
                let address = auth_data.default_address();
                match self.entry(address, credential_id, state)? {
                    Some(false) => Err(AccountsError::default_address_revoked(
                        address,
                        credential_id,
                    )),
                    Some(true) | None => Ok(*address),
                }
            }
        }
    }
}
