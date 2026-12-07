//! The credential lifecycle calls: insert, add, remove, rotate, and the flag that gates them.

mod common;

use common::*;
use selendra_accounts::{AccountsError as E, CallMessage};
use selendra_interface::crypto::CredentialId;

type Msg = CallMessage<S>;

fn insert(id: CredentialId) -> Msg {
    CallMessage::InsertCredentialId(id)
}

fn add(address: Address, id: CredentialId) -> Msg {
    CallMessage::AddCredentialToAddress {
        address,
        credential_id: id,
    }
}

fn remove(address: Address, id: CredentialId) -> Msg {
    CallMessage::RemoveCredentialFromAddress {
        address,
        credential_id: id,
    }
}

fn rotate(address: Address, old: CredentialId, new: CredentialId) -> Msg {
    CallMessage::RotateCredentialOnAddress {
        address,
        old_credential_id: old,
        new_credential_id: new,
    }
}

fn already_authorized(address: &Address, id: &CredentialId) -> E {
    E::AlreadyAuthorized {
        address: address.to_string(),
        credential_id: id.to_string(),
    }
}

fn already_revoked(address: &Address, id: &CredentialId) -> E {
    E::AlreadyRevoked {
        address: address.to_string(),
        credential_id: id.to_string(),
    }
}

fn not_owner(sender: &Address, address: &Address) -> E {
    E::NotOwner {
        sender: sender.to_string(),
        address: address.to_string(),
    }
}

// -------------------------------------------------------------------------------------------
// Insert

/// The sender authorizes a credential for its own address (upstream's `test_register_new_account`).
#[test]
fn insert_credential_id() {
    let mut runner = runner();
    let user = User::ed25519(1);
    call(&mut runner, &user, insert(cred(10))).expect_committed();
    assert_eq!(entry(&mut runner, &user.address, &cred(10)), Some(true));
    // Nothing else changed: neither the user's own pair nor another address.
    assert_eq!(entry(&mut runner, &user.address, &user.id), None);
    assert_eq!(entry(&mut runner, &addr(9), &cred(10)), None);
}

/// A credential that may act already is `AlreadyAuthorized` (upstream's
/// `test_insert_existing_credential_fails`).
#[test]
fn insert_existing_is_already_authorized() {
    let mut runner = runner();
    let user = User::ed25519(1);
    call(&mut runner, &user, insert(cred(10))).expect_committed();
    let result = call(&mut runner, &user, insert(cred(10)));
    assert_rejected(&result, already_authorized(&user.address, &cred(10)));
    // Also an entry that genesis wrote.
    let mut runner = runner_with(&[(user.address, cred(11))], true);
    let result = call(&mut runner, &user, insert(cred(11)));
    assert_rejected(&result, already_authorized(&user.address, &cred(11)));
}

/// The caller's own canonical pair (its default address, its credential's id) is authorized
/// without an entry: inserting it is `AlreadyAuthorized` (upstream's
/// `test_insert_canonical_credential_rejected`), and writes nothing.
#[test]
fn insert_callers_own_canonical_pair_is_already_authorized() {
    let mut runner = runner();
    for user in [User::ed25519(1), User::secp256k1(1), User::multisig(3)] {
        let result = call(&mut runner, &user, insert(user.id));
        assert_rejected(&result, already_authorized(&user.address, &user.id));
        assert_eq!(entry(&mut runner, &user.address, &user.id), None);
    }
}

/// The canonical pair is the caller's own: another user's id is not known without an entry, and
/// the caller's id on another address neither.
#[test]
fn only_the_callers_own_pair_is_canonical() {
    let mut runner = runner();
    let (a, b) = (User::ed25519(1), User::ed25519(2));
    call(&mut runner, &a, insert(b.id)).expect_committed();
    assert_eq!(entry(&mut runner, &a.address, &b.id), Some(true));
    // `a` acting as `b`'s address (a context that says so): `a`'s id is not `b`'s canonical pair.
    call_as(&mut runner, b.address, &a.credential, insert(a.id)).expect_committed();
    assert_eq!(entry(&mut runner, &b.address, &a.id), Some(true));
}

// -------------------------------------------------------------------------------------------
// Add

/// The owner adds a credential to its address (upstream's `test_add_credential_to_address_by_owner`).
#[test]
fn add_credential_by_owner() {
    let mut runner = runner();
    let user = User::ed25519(1);
    call(&mut runner, &user, add(user.address, cred(10))).expect_committed();
    assert_eq!(entry(&mut runner, &user.address, &cred(10)), Some(true));
    // Signing with another credential that acts as the address works too: the sender is what
    // counts.
    let other = User::multisig(7);
    call_as(
        &mut runner,
        user.address,
        &other.credential,
        add(user.address, cred(11)),
    )
    .expect_committed();
    assert_eq!(entry(&mut runner, &user.address, &cred(11)), Some(true));
}

/// Only the sender's own address (upstream's `test_add_credential_to_address_non_owner_rejected`).
#[test]
fn add_credential_non_owner_rejected() {
    let mut runner = runner();
    let (a, b) = (User::ed25519(1), User::ed25519(2));
    let result = call(&mut runner, &b, add(a.address, cred(10)));
    assert_rejected(&result, not_owner(&b.address, &a.address));
    assert_eq!(entry(&mut runner, &a.address, &cred(10)), None);
}

/// A credential that may act is `AlreadyAuthorized` (upstream's `test_add_credential_duplicate_rejected`).
#[test]
fn add_credential_duplicate_rejected() {
    let mut runner = runner();
    let user = User::ed25519(1);
    call(&mut runner, &user, add(user.address, cred(10))).expect_committed();
    let result = call(&mut runner, &user, add(user.address, cred(10)));
    assert_rejected(&result, already_authorized(&user.address, &cred(10)));
}

/// The caller's own canonical pair (upstream's `test_add_credential_canonical_duplicate_rejected`).
#[test]
fn add_callers_canonical_pair_rejected() {
    let mut runner = runner();
    let user = User::secp256k1(2);
    let result = call(&mut runner, &user, add(user.address, user.id));
    assert_rejected(&result, already_authorized(&user.address, &user.id));
}

// -------------------------------------------------------------------------------------------
// Remove

/// The owner revokes a credential: an explicit `false` (upstream's
/// `test_remove_credential_from_address_by_owner`).
#[test]
fn remove_credential_by_owner_writes_false() {
    let mut runner = runner();
    let user = User::ed25519(1);
    call(&mut runner, &user, insert(cred(10))).expect_committed();
    call(&mut runner, &user, remove(user.address, cred(10))).expect_committed();
    assert_eq!(entry(&mut runner, &user.address, &cred(10)), Some(false));
}

/// Removing the canonical credential closes the default path (upstream's
/// `test_remove_canonical_credential_blocks_fallback_authorization`).
#[test]
fn remove_canonical_credential_blocks_the_default_path() {
    let mut runner = runner();
    let user = User::ed25519(1);
    assert_eq!(
        resolve(&mut runner, &user.credential, None),
        Ok(user.address)
    );
    call(&mut runner, &user, remove(user.address, user.id)).expect_committed();
    assert_eq!(entry(&mut runner, &user.address, &user.id), Some(false));
    assert_eq!(
        resolve(&mut runner, &user.credential, None),
        Err(E::DefaultAddressRevoked {
            address: user.address.to_string(),
            credential_id: user.id.to_string()
        })
    );
}

/// Only the sender's own address (upstream's `test_remove_credential_non_owner_rejected`).
#[test]
fn remove_credential_non_owner_rejected() {
    let mut runner = runner();
    let (a, b) = (User::ed25519(1), User::ed25519(2));
    let result = call(&mut runner, &b, remove(a.address, a.id));
    assert_rejected(&result, not_owner(&b.address, &a.address));
    assert_eq!(entry(&mut runner, &a.address, &a.id), None);
}

/// A revoked credential cannot be revoked again (upstream rejected an unauthorized one: its
/// `test_remove_credential_not_authorized_rejected`; a missing entry is revoked too, below).
#[test]
fn remove_already_revoked_rejected() {
    let mut runner = runner();
    let user = User::ed25519(1);
    call(&mut runner, &user, remove(user.address, cred(10))).expect_committed();
    let result = call(&mut runner, &user, remove(user.address, cred(10)));
    assert_rejected(&result, already_revoked(&user.address, &cred(10)));
}

/// A pair with no entry is revoked by writing `false`: revocation needs no canonical address, so
/// an owner revokes its original key while signing with another credential (upstream's multisig
/// rotation). Upstream failed it ("CredentialId is not authorized") for a pair that was not the
/// canonical one.
#[test]
fn remove_never_registered_pair_writes_false() {
    let mut runner = runner();
    let user = User::ed25519(1);
    let signer = User::multisig(7);
    assert_eq!(entry(&mut runner, &user.address, &cred(77)), None);
    call_as(
        &mut runner,
        user.address,
        &signer.credential,
        remove(user.address, cred(77)),
    )
    .expect_committed();
    assert_eq!(entry(&mut runner, &user.address, &cred(77)), Some(false));
}

/// Removing the last credential leaves the address unusable, as upstream (no orphan guard,
/// documented on the variant): neither its default path nor an override is admitted.
#[test]
fn remove_last_credential_orphans_the_address() {
    let mut runner = runner();
    let user = User::ed25519(1);
    call(&mut runner, &user, remove(user.address, user.id)).expect_committed();
    assert_eq!(
        resolve(&mut runner, &user.credential, None),
        Err(E::DefaultAddressRevoked {
            address: user.address.to_string(),
            credential_id: user.id.to_string()
        })
    );
    assert_eq!(
        resolve(&mut runner, &user.credential, Some(user.address)),
        Err(E::OverrideNotAuthorized {
            address: user.address.to_string(),
            credential_id: user.id.to_string()
        })
    );
}

/// Revoking and then adding the credential again restores it.
#[test]
fn revoke_then_re_add_restores() {
    let mut runner = runner();
    let user = User::ed25519(1);
    let signer = User::multisig(7);
    call(&mut runner, &user, remove(user.address, user.id)).expect_committed();
    // The credential's own call would still run as the address (the module trusts the sender):
    // adding it back, signed by another credential of the address.
    call_as(
        &mut runner,
        user.address,
        &signer.credential,
        add(user.address, user.id),
    )
    .expect_committed();
    assert_eq!(entry(&mut runner, &user.address, &user.id), Some(true));
    assert_eq!(
        resolve(&mut runner, &user.credential, None),
        Ok(user.address)
    );
    assert_eq!(
        resolve(&mut runner, &user.credential, Some(user.address)),
        Ok(user.address)
    );
}

// -------------------------------------------------------------------------------------------
// Rotate

/// The owner swaps a credential for another (upstream's `test_rotate_credential_by_owner`).
#[test]
fn rotate_credential_by_owner() {
    let mut runner = runner();
    let user = User::ed25519(1);
    call(&mut runner, &user, insert(cred(10))).expect_committed();
    call(&mut runner, &user, rotate(user.address, cred(10), cred(11))).expect_committed();
    assert_eq!(entry(&mut runner, &user.address, &cred(10)), Some(false));
    assert_eq!(entry(&mut runner, &user.address, &cred(11)), Some(true));
}

/// After an error at the last check (the new credential may act already) the old credential is
/// untouched, as seen after the call (the runner reverts a failed call's writes, so this does
/// not pin the order of checks and writes: the unit test `failed_calls_write_nothing_before_failing`
/// in `src/call.rs` does); a success writes both and emits one event (upstream's
/// `test_multisig_key_rotation_atomic`).
#[test]
fn rotate_is_atomic() {
    let mut runner = runner_with(&[(addr(1), cred(10)), (addr(1), cred(11))], true);
    let signer = User::multisig(7);
    let result = call_as(
        &mut runner,
        addr(1),
        &signer.credential,
        rotate(addr(1), cred(10), cred(11)),
    );
    assert_rejected(&result, already_authorized(&addr(1), &cred(11)));
    assert_eq!(entry(&mut runner, &addr(1), &cred(10)), Some(true));
    assert_eq!(entry(&mut runner, &addr(1), &cred(11)), Some(true));

    let result = call_as(
        &mut runner,
        addr(1),
        &signer.credential,
        rotate(addr(1), cred(10), cred(12)),
    )
    .expect_committed();
    assert_eq!(entry(&mut runner, &addr(1), &cred(10)), Some(false));
    assert_eq!(entry(&mut runner, &addr(1), &cred(12)), Some(true));
    #[cfg(feature = "native")]
    assert_eq!(
        result.events_of::<selendra_accounts::Event<S>>(),
        [&selendra_accounts::Event::CredentialRotated {
            address: addr(1),
            old_credential_id: cred(10),
            new_credential_id: cred(12),
        }]
    );
    #[cfg(not(feature = "native"))]
    assert!(result.events.is_empty());
}

/// A revoked old credential (upstream's `test_rotate_credential_old_not_authorized_rejected`).
#[test]
fn rotate_old_revoked_rejected() {
    let mut runner = runner();
    let user = User::ed25519(1);
    call(&mut runner, &user, remove(user.address, cred(10))).expect_committed();
    let result = call(&mut runner, &user, rotate(user.address, cred(10), cred(11)));
    assert_rejected(&result, already_revoked(&user.address, &cred(10)));
    assert_eq!(entry(&mut runner, &user.address, &cred(11)), None);
}

/// A new credential that may act already (upstream's
/// `test_rotate_credential_new_already_authorized_rejected`).
#[test]
fn rotate_new_already_authorized_rejected() {
    let mut runner = runner();
    let user = User::ed25519(1);
    call(&mut runner, &user, insert(cred(11))).expect_committed();
    let result = call(&mut runner, &user, rotate(user.address, cred(10), cred(11)));
    assert_rejected(&result, already_authorized(&user.address, &cred(11)));
    assert_eq!(entry(&mut runner, &user.address, &cred(10)), None);
}

/// The new credential is the caller's own canonical one (upstream's
/// `test_rotate_credential_new_canonical_already_authorized_rejected`).
#[test]
fn rotate_new_is_the_callers_canonical_rejected() {
    let mut runner = runner();
    let user = User::ed25519(1);
    let result = call(&mut runner, &user, rotate(user.address, cred(10), user.id));
    assert_rejected(&result, already_authorized(&user.address, &user.id));
    assert_eq!(entry(&mut runner, &user.address, &cred(10)), None);
}

/// Swapping a credential for itself.
#[test]
fn rotate_same_credential_rejected() {
    let mut runner = runner();
    let user = User::ed25519(1);
    let result = call(&mut runner, &user, rotate(user.address, cred(10), cred(10)));
    assert_rejected(
        &result,
        E::SameCredential {
            credential_id: cred(10).to_string(),
        },
    );
}

/// Only the sender's own address (upstream's `test_rotate_credential_non_owner_rejected`).
#[test]
fn rotate_non_owner_rejected() {
    let mut runner = runner();
    let (a, b) = (User::ed25519(1), User::ed25519(2));
    let result = call(&mut runner, &b, rotate(a.address, cred(10), cred(11)));
    assert_rejected(&result, not_owner(&b.address, &a.address));
}

/// A multisig address rotates its own key (upstream's `test_multisig_key_rotation`): the address
/// is the credential's default one, the new credential takes over by override, the old one is
/// closed on both paths.
#[test]
fn multisig_key_rotation() {
    let mut runner = runner();
    let old = User::multisig(5);
    let new = User::multisig(6);
    call(&mut runner, &old, rotate(old.address, old.id, new.id)).expect_committed();
    assert_eq!(
        resolve(&mut runner, &new.credential, Some(old.address)),
        Ok(old.address)
    );
    assert_eq!(
        resolve(&mut runner, &old.credential, None),
        Err(E::DefaultAddressRevoked {
            address: old.address.to_string(),
            credential_id: old.id.to_string()
        })
    );
    assert_eq!(
        resolve(&mut runner, &old.credential, Some(old.address)),
        Err(E::OverrideNotAuthorized {
            address: old.address.to_string(),
            credential_id: old.id.to_string()
        })
    );
    // The new credential's own default account is untouched.
    assert_eq!(resolve(&mut runner, &new.credential, None), Ok(new.address));
}

// -------------------------------------------------------------------------------------------
// The flag

/// With the flag off, every call fails with `CustomMappingsDisabled` and the state is unchanged
/// after it (the write order is pinned by the unit test `failed_calls_write_nothing_before_failing`)
/// (upstream's `test_disable_custom_account_mappings`, `test_feature_flag_gates_new_variants`).
#[test]
fn mappings_disabled_rejects_every_call() {
    let mut runner = runner_with(&[], false);
    let user = User::ed25519(1);
    assert!(!enabled(&mut runner));
    for message in [
        insert(cred(10)),
        // Checked before the owner and the other checks.
        add(addr(9), cred(10)),
        remove(addr(9), cred(10)),
        rotate(addr(9), cred(10), cred(10)),
        insert(user.id),
        add(user.address, cred(10)),
        remove(user.address, user.id),
        rotate(user.address, cred(10), cred(11)),
    ] {
        let result = call(&mut runner, &user, message);
        assert_rejected(&result, E::CustomMappingsDisabled);
    }
    for id in [cred(10), cred(11), user.id] {
        assert_eq!(entry(&mut runner, &user.address, &id), None);
        assert_eq!(entry(&mut runner, &addr(9), &id), None);
    }
    // Admission does not depend on the flag.
    assert_eq!(
        resolve(&mut runner, &user.credential, None),
        Ok(user.address)
    );
}
