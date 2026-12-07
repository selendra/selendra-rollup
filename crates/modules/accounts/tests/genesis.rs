//! The accounts module's genesis: the flag, the entries, the JSON.

mod common;

use common::*;
use selendra_accounts::{AccountEntry, AccountsConfig, AccountsError as E};
use selendra_interface::crypto::CredentialId;
use selendra_modules_api::test_utils::TestRunner;

fn config(entries: &[(Address, CredentialId)], enabled: bool) -> RtGenesisConfig<S> {
    RtGenesisConfig {
        accounts: AccountsConfig {
            accounts: entries
                .iter()
                .map(|(address, credential_id)| AccountEntry {
                    address: *address,
                    credential_id: *credential_id,
                })
                .collect(),
            enable_custom_account_mappings: enabled,
        },
    }
}

/// Genesis writes the flag and each entry as `true`, and nothing else.
#[test]
fn genesis_writes_entries_and_flag() {
    let user = User::ed25519(1);
    let mut runner = runner_with(
        &[
            (addr(1), cred(1)),
            (addr(1), cred(2)),
            (addr(2), cred(1)),
            (user.address, user.id),
        ],
        true,
    );
    assert!(enabled(&mut runner));
    for (address, id) in [
        (addr(1), cred(1)),
        (addr(1), cred(2)),
        (addr(2), cred(1)),
        (user.address, user.id),
    ] {
        assert_eq!(entry(&mut runner, &address, &id), Some(true));
    }
    assert_eq!(entry(&mut runner, &addr(2), &cred(2)), None);
    assert_eq!(entry(&mut runner, &addr(3), &cred(1)), None);
    // No entries, flag off: the flag is stored all the same.
    let mut runner = runner_with(&[], false);
    assert!(!enabled(&mut runner));
}

/// Entries need the flag: with it off, genesis fails (upstream bailed too).
#[test]
fn genesis_rejects_entries_while_disabled() {
    let error = TestRunner::<S, Rt<S>>::new(Rt::default(), &config(&[(addr(1), cred(1))], false))
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        E::GenesisEntriesWhileDisabled.to_string()
    );
}

/// A pair listed twice is an error (upstream: "Authorization already exists"); the same address
/// with two credentials, or a credential with two addresses, is fine.
#[test]
fn genesis_rejects_duplicate_entry() {
    let error = TestRunner::<S, Rt<S>>::new(
        Rt::default(),
        &config(
            &[(addr(1), cred(1)), (addr(2), cred(1)), (addr(1), cred(1))],
            true,
        ),
    )
    .unwrap_err();
    assert_eq!(
        error.to_string(),
        E::GenesisDuplicateEntry {
            address: addr(1).to_string(),
            credential_id: cred(1).to_string()
        }
        .to_string()
    );
}

/// The JSON: the flag is required (upstream defaulted it to `true`), unknown fields are rejected,
/// and it round-trips.
#[test]
fn genesis_config_json() {
    let address = addr(1).to_string();
    let id = cred(2).to_string();
    let json = format!(
        r#"{{"accounts": [{{"address": "{address}", "credential_id": "{id}"}}], "enable_custom_account_mappings": false}}"#
    );
    let parsed: AccountsConfig<S> = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed.accounts.len(), 1);
    assert_eq!(parsed.accounts[0].address, addr(1));
    assert_eq!(parsed.accounts[0].credential_id, cred(2));
    assert!(!parsed.enable_custom_account_mappings);
    let again: AccountsConfig<S> =
        serde_json::from_str(&serde_json::to_string(&parsed).unwrap()).unwrap();
    assert_eq!(again, parsed);

    // The flag is required, also for an empty list (fails without the change: upstream's
    // `serde(default)` accepted it).
    assert!(serde_json::from_str::<AccountsConfig<S>>(r#"{"accounts": []}"#).is_err());
    assert!(
        serde_json::from_str::<AccountsConfig<S>>(r#"{"enable_custom_account_mappings": true}"#)
            .is_err()
    );
    assert!(
        serde_json::from_str::<AccountsConfig<S>>(
            r#"{"accounts": [], "enable_custom_account_mappings": true}"#
        )
        .is_ok()
    );
    // Unknown fields, in the config and in an entry.
    assert!(
        serde_json::from_str::<AccountsConfig<S>>(
            r#"{"accounts": [], "enable_custom_account_mappings": true, "extra": 1}"#
        )
        .is_err()
    );
    let json = format!(
        r#"{{"accounts": [{{"address": "{address}", "credential_id": "{id}", "extra": 1}}], "enable_custom_account_mappings": true}}"#
    );
    assert!(serde_json::from_str::<AccountsConfig<S>>(&json).is_err());
    // A credential id and an address must be well-formed.
    let json = format!(
        r#"{{"accounts": [{{"address": "{address}", "credential_id": "0x12"}}], "enable_custom_account_mappings": true}}"#
    );
    assert!(serde_json::from_str::<AccountsConfig<S>>(&json).is_err());
}
