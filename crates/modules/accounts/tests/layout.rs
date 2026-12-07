//! The module's identity, its state layout, the call tags and the encodings.

mod common;

use common::*;
#[cfg(feature = "arbitrary")]
use selendra_accounts::{AccountEntry, AccountsConfig};
use selendra_accounts::{AccountOwnerKey, Accounts, AccountsError, CallMessage, Event};
use selendra_modules_api::StateItem;
use selendra_modules_api::test_utils::{
    assert_call_tags, assert_consensus_roundtrip, assert_module_layout,
};

/// Discriminant 3, name `accounts`, two state items, no dependencies: no tombstone item and no
/// chain-state (upstream's first item was a dead tombstone).
#[test]
fn module_layout_known_answer() {
    assert_module_layout::<Accounts<S>>(
        3,
        "accounts",
        &[
            StateItem::new(0, "account_owners"),
            StateItem::new(1, "enable_custom_account_mappings"),
        ],
        &[],
    );
}

/// The tags, in upstream's order; tag 4 stays free for `CreateSyntheticAddress`.
#[test]
fn call_tags_known_answer() {
    assert_call_tags(&[
        (0, CallMessage::<S>::InsertCredentialId(cred(1))),
        (
            1,
            CallMessage::AddCredentialToAddress {
                address: addr(1),
                credential_id: cred(1),
            },
        ),
        (
            2,
            CallMessage::RemoveCredentialFromAddress {
                address: addr(1),
                credential_id: cred(1),
            },
        ),
        (
            3,
            CallMessage::RotateCredentialOnAddress {
                address: addr(1),
                old_credential_id: cred(1),
                new_credential_id: cred(2),
            },
        ),
    ]);
    // 4 is no call: the decoder rejects it.
    let mut bytes = vec![4];
    bytes.extend([1; 32]);
    assert!(borsh::from_slice::<CallMessage<S>>(&bytes).is_err());
}

/// The encodings: a call's bytes (tag, then the fields), the entry key (the address's borsh, then
/// the 32 bytes of the id: a `Standard` address is tag 0 and 28 bytes) and the JSON.
#[test]
fn encodings_known_answer() {
    let rotate = CallMessage::<S>::RotateCredentialOnAddress {
        address: addr(0xaa),
        old_credential_id: cred(1),
        new_credential_id: cred(2),
    };
    let mut expected = vec![3, 0];
    expected.extend([0xaa; 28]);
    expected.extend([1; 32]);
    expected.extend([2; 32]);
    assert_eq!(borsh::to_vec(&rotate).unwrap(), expected);

    let key = AccountOwnerKey::<S>::new(addr(0xaa), cred(1));
    let mut expected = vec![0];
    expected.extend([0xaa; 28]);
    expected.extend([1; 32]);
    assert_eq!(borsh::to_vec(&key).unwrap(), expected);
    assert_eq!(key.to_string(), format!("{}/{}", addr(0xaa), cred(1)));
    assert_eq!(key.to_string().parse::<AccountOwnerKey<S>>().unwrap(), key);
    assert!("nonsense".parse::<AccountOwnerKey<S>>().is_err());

    assert_eq!(
        serde_json::to_value(&rotate).unwrap(),
        serde_json::json!({"rotate_credential_on_address": {
            "address": addr(0xaa).to_string(),
            "old_credential_id": cred(1).to_string(),
            "new_credential_id": cred(2).to_string(),
        }})
    );
    assert_eq!(
        serde_json::to_value(CallMessage::<S>::InsertCredentialId(cred(1))).unwrap(),
        serde_json::json!({"insert_credential_id": cred(1).to_string()})
    );
    // The upstream field names are gone: `credential` is `credential_id`.
    let json = serde_json::json!({"add_credential_to_address": {
        "address": addr(1).to_string(), "credential": cred(1).to_string()}});
    assert!(serde_json::from_value::<CallMessage<S>>(json).is_err());
}

/// The events' fields in the order of the design; each round-trips.
#[test]
fn events_round_trip() {
    for event in [
        Event::<S>::CredentialAdded {
            address: addr(1),
            credential_id: cred(1),
        },
        Event::CredentialRemoved {
            address: addr(1),
            credential_id: cred(1),
        },
        Event::CredentialRotated {
            address: addr(1),
            old_credential_id: cred(1),
            new_credential_id: cred(2),
        },
    ] {
        assert_consensus_roundtrip(&event);
    }
    assert_eq!(
        borsh::to_vec(&Event::<S>::CredentialRemoved {
            address: addr(1),
            credential_id: cred(1)
        })
        .unwrap()[0],
        1
    );
}

/// The error JSON: `error_code` in snake case, then the fields.
#[test]
fn error_details() {
    use selendra_modules_api::ErrorDetail;
    let detail = AccountsError::NotOwner {
        sender: "sel1a".to_owned(),
        address: "sel1b".to_owned(),
    }
    .error_detail()
    .unwrap();
    assert_eq!(detail["error_code"], "not_owner");
    assert_eq!(detail["sender"], "sel1a");
    assert_eq!(detail["address"], "sel1b");
    assert_eq!(
        AccountsError::MappingsFlagUnset.error_detail().unwrap()["error_code"],
        "mappings_flag_unset"
    );
    assert_eq!(
        AccountsError::DefaultAddressRevoked {
            address: String::new(),
            credential_id: String::new()
        }
        .error_detail()
        .unwrap()["error_code"],
        "default_address_revoked"
    );
}

#[cfg(feature = "arbitrary")]
selendra_modules_api::consensus_roundtrip_tests! {
    call_message_round_trips: CallMessage<S>,
    event_round_trips: Event<S>,
    config_round_trips: AccountsConfig<S>,
    entry_round_trips: AccountEntry<S>,
    key_round_trips: AccountOwnerKey<S>,
}
