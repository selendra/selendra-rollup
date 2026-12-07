//! The accounts module's genesis: the flag and the entries ([`AccountsConfig`]).

use std::collections::BTreeSet;

use borsh::{BorshDeserialize, BorshSerialize};
use selendra_interface::crypto::CredentialId;
use selendra_modules_api::{ConsensusType, GenesisState, Spec};
use serde::{Deserialize, Serialize};

use crate::{AccountOwnerKey, Accounts, AccountsError};

/// An entry at genesis: `credential_id` may act as `address` (strict JSON).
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
)]
#[cfg_attr(
    feature = "arbitrary",
    derive(arbitrary::Arbitrary),
    arbitrary(bound = "S: Spec")
)]
#[serde(bound = "", deny_unknown_fields)]
#[schemars(bound = "S: Spec", rename = "AccountEntry")]
pub struct AccountEntry<S: Spec> {
    /// The address the credential may act as.
    pub address: S::Address,
    /// The credential.
    pub credential_id: CredentialId,
}

/// The accounts module's genesis configuration (strict JSON: unknown fields are rejected).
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
)]
#[cfg_attr(
    feature = "arbitrary",
    derive(arbitrary::Arbitrary),
    arbitrary(bound = "S: Spec")
)]
#[serde(bound = "", deny_unknown_fields)]
#[schemars(bound = "S: Spec", rename = "AccountsConfig")]
pub struct AccountsConfig<S: Spec> {
    /// The entries that exist from the start (each pair once; none if the flag is `false`).
    pub accounts: Vec<AccountEntry<S>>,
    /// Whether the lifecycle calls are enabled. Required (upstream defaulted it to `true`).
    pub enable_custom_account_mappings: bool,
}

impl<S: Spec> Accounts<S> {
    pub(crate) fn init_module(
        &mut self,
        config: &AccountsConfig<S>,
        state: &mut impl GenesisState<S>,
    ) -> anyhow::Result<()> {
        if !config.enable_custom_account_mappings && !config.accounts.is_empty() {
            Err(AccountsError::GenesisEntriesWhileDisabled)?;
        }
        let mut seen = BTreeSet::new();
        for entry in &config.accounts {
            if !seen.insert((entry.address, entry.credential_id)) {
                Err(AccountsError::GenesisDuplicateEntry {
                    address: entry.address.to_string(),
                    credential_id: entry.credential_id.to_string(),
                })?;
            }
        }
        self.enable_custom_account_mappings
            .set(&config.enable_custom_account_mappings, state)?;
        for entry in &config.accounts {
            self.account_owners.set(
                &AccountOwnerKey::new(entry.address, entry.credential_id),
                &true,
                state,
            )?;
        }
        Ok(())
    }
}
