//! The events of the calls (kept only with `native`).
#![cfg(feature = "native")]

mod common;

use common::*;
use selendra_accounts::{CallMessage, Event};

/// Each call emits its one event, with the address and the credential ids; a failed call emits
/// none.
#[test]
fn each_call_emits_its_event() {
    let mut runner = runner();
    let user = User::ed25519(1);

    let result = call(
        &mut runner,
        &user,
        CallMessage::InsertCredentialId(cred(10)),
    )
    .expect_committed();
    assert_eq!(
        result.events_of::<Event<S>>(),
        [&Event::CredentialAdded {
            address: user.address,
            credential_id: cred(10)
        }]
    );
    assert_eq!(result.events.len(), 1);

    let result = call(
        &mut runner,
        &user,
        CallMessage::AddCredentialToAddress {
            address: user.address,
            credential_id: cred(11),
        },
    )
    .expect_committed();
    assert_eq!(
        result.events_of::<Event<S>>(),
        [&Event::CredentialAdded {
            address: user.address,
            credential_id: cred(11)
        }]
    );

    let result = call(
        &mut runner,
        &user,
        CallMessage::RemoveCredentialFromAddress {
            address: user.address,
            credential_id: cred(10),
        },
    )
    .expect_committed();
    assert_eq!(
        result.events_of::<Event<S>>(),
        [&Event::CredentialRemoved {
            address: user.address,
            credential_id: cred(10)
        }]
    );

    let result = call(
        &mut runner,
        &user,
        CallMessage::RotateCredentialOnAddress {
            address: user.address,
            old_credential_id: cred(11),
            new_credential_id: cred(12),
        },
    )
    .expect_committed();
    assert_eq!(
        result.events_of::<Event<S>>(),
        [&Event::CredentialRotated {
            address: user.address,
            old_credential_id: cred(11),
            new_credential_id: cred(12)
        }]
    );
    assert_eq!(result.events.len(), 1);

    // Failures: the same insert again.
    let result = call(
        &mut runner,
        &user,
        CallMessage::InsertCredentialId(cred(12)),
    );
    assert!(!result.is_committed());
    assert!(result.events.is_empty());
}
