//! Admission: which address a transaction runs as ([`Accounts::resolve_sender`]).

mod common;

use common::*;
use selendra_accounts::{AccountsError as E, CallMessage};
use selendra_interface::crypto::CredentialId;
use selendra_primitives::{Address as Standard28, EthereumAddress, MultiAddressEvm};

fn not_authorized(address: &Address, id: &CredentialId) -> E {
    E::OverrideNotAuthorized {
        address: address.to_string(),
        credential_id: id.to_string(),
    }
}

fn revoked(address: &Address, id: &CredentialId) -> E {
    E::DefaultAddressRevoked {
        address: address.to_string(),
        credential_id: id.to_string(),
    }
}

/// The entry `state` of the pair, seeded: `Some(true)` by genesis, `Some(false)` by a removal.
fn runner_with_entry(address: Address, id: CredentialId, state: Option<bool>) -> Runner {
    let mut runner = runner_with(
        &if state == Some(true) {
            vec![(address, id)]
        } else {
            vec![]
        },
        true,
    );
    if state == Some(false) {
        let signer = User::multisig(0xEE);
        call_as(
            &mut runner,
            address,
            &signer.credential,
            CallMessage::RemoveCredentialFromAddress {
                address,
                credential_id: id,
            },
        )
        .expect_committed();
    }
    assert_eq!(entry(&mut runner, &address, &id), state);
    runner
}

/// The table of the design, row by row: the override against the entry for `(address, the
/// transaction's credential id)`.
#[test]
fn admission_table() {
    let user = User::ed25519(1);
    let other = addr(0x42);
    type Case = (Option<Address>, Option<bool>, Result<Address, E>);
    let cases: [Case; 6] = [
        // override, entry of (the address in play, id), result
        (Some(other), Some(true), Ok(other)),
        (
            Some(other),
            Some(false),
            Err(not_authorized(&other, &user.id)),
        ),
        (Some(other), None, Err(not_authorized(&other, &user.id))),
        (None, Some(true), Ok(user.address)),
        (None, None, Ok(user.address)),
        (None, Some(false), Err(revoked(&user.address, &user.id))),
    ];
    for (address_override, state, expected) in cases {
        // The address the entry is about: the override's, or the default one.
        let about = address_override.unwrap_or(user.address);
        let mut runner = runner_with_entry(about, user.id, state);
        assert_eq!(
            resolve(&mut runner, &user.credential, address_override),
            expected,
            "override {address_override:?}, entry {state:?}"
        );
    }
}

/// `Some(default address)` is not `None`: with no entry it is rejected, with an explicit one it
/// is admitted (the canonical pair has no implicit authorization on the override path).
#[test]
fn override_with_the_default_address_needs_an_entry() {
    let user = User::ed25519(1);
    let mut runner = runner();
    assert_eq!(
        resolve(&mut runner, &user.credential, None),
        Ok(user.address)
    );
    assert_eq!(
        resolve(&mut runner, &user.credential, Some(user.address)),
        Err(not_authorized(&user.address, &user.id))
    );
    let mut runner = runner_with(&[(user.address, user.id)], true);
    assert_eq!(
        resolve(&mut runner, &user.credential, Some(user.address)),
        Ok(user.address)
    );
}

/// An entry for another address does not change a default-path transaction: `None` runs as the
/// default address even though the credential may act as another (upstream's
/// `test_v1_address_override_none_ignores_existing_mapping`).
#[test]
fn none_override_ignores_other_mappings() {
    let user = User::ed25519(1);
    let other = addr(0x42);
    let mut runner = runner_with(&[(other, user.id)], true);
    assert_eq!(
        resolve(&mut runner, &user.credential, None),
        Ok(user.address)
    );
    assert_eq!(
        resolve(&mut runner, &user.credential, Some(other)),
        Ok(other)
    );
}

/// An entry is for one credential: another credential of the same kind and address is not
/// admitted by it (upstream's `test_v1_address_override_some_unauthorized_skipped`).
#[test]
fn an_entry_is_for_its_credential_only() {
    let (a, b) = (User::ed25519(1), User::ed25519(2));
    let mut runner = runner_with(&[(a.address, b.id)], true);
    assert_eq!(
        resolve(&mut runner, &b.credential, Some(a.address)),
        Ok(a.address)
    );
    assert_eq!(
        resolve(&mut runner, &a.credential, Some(a.address)),
        Err(not_authorized(&a.address, &a.id))
    );
}

/// A revocation denies the default path and the override path both (upstream's
/// `test_explicit_revoke_denies_all_three_authorization_predicates`, at admission).
#[test]
fn revocation_denies_both_paths() {
    let user = User::ed25519(1);
    let mut runner = runner_with_entry(user.address, user.id, Some(false));
    assert_eq!(
        resolve(&mut runner, &user.credential, None),
        Err(revoked(&user.address, &user.id))
    );
    assert_eq!(
        resolve(&mut runner, &user.credential, Some(user.address)),
        Err(not_authorized(&user.address, &user.id))
    );
}

/// The flag gates the calls, not admission (upstream): with it off, genesis lists no entries, so
/// the override path admits nothing, and the default path runs as the default address.
#[test]
fn the_flag_does_not_gate_admission() {
    let user = User::ed25519(1);
    let mut runner = runner_with(&[], false);
    assert_eq!(
        resolve(&mut runner, &user.credential, None),
        Ok(user.address)
    );
    assert_eq!(
        resolve(&mut runner, &user.credential, Some(addr(0x42))),
        Err(not_authorized(&addr(0x42), &user.id))
    );
}

/// An EVM key's account is its `0x…` address (`Vm`) on every path (P5-60 and L121; upstream's
/// `cred.into()` made the canonical address of its padded id a `Standard` one).
#[test]
fn evm_key_account_is_vm_on_every_path() {
    let evm = User::secp256k1(1);
    let eth: EthereumAddress = "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf"
        .parse()
        .unwrap();
    let vm: Address = MultiAddressEvm::Vm(eth);
    // The secp256k1 key of private key 1: `Vm(0x7E5F…5Bdf)`.
    assert_eq!(evm.address, vm);
    assert_eq!(
        evm.address.to_string(),
        "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf"
    );

    // The default path.
    let mut runner = runner();
    assert_eq!(resolve(&mut runner, &evm.credential, None), Ok(vm));

    // The explicit path: the `Vm` account inserts a multisig credential, which then overrides to
    // `Vm` (and is not admitted without the override: its own account is another one).
    let multisig = User::multisig(9);
    call(
        &mut runner,
        &evm,
        CallMessage::InsertCredentialId(multisig.id),
    )
    .expect_committed();
    assert_eq!(entry(&mut runner, &vm, &multisig.id), Some(true));
    assert_eq!(resolve(&mut runner, &multisig.credential, Some(vm)), Ok(vm));
    assert_eq!(
        resolve(&mut runner, &multisig.credential, None),
        Ok(multisig.address)
    );

    // Canonical uses, acting as `Vm`: its own credential is authorized already. Upstream
    // compared the pair with the `Standard` address of the id's first 28 bytes, so this
    // succeeded and wrote an entry.
    let mut runner = self::runner();
    let result = call(&mut runner, &evm, CallMessage::InsertCredentialId(evm.id));
    assert_rejected(
        &result,
        E::AlreadyAuthorized {
            address: vm.to_string(),
            credential_id: evm.id.to_string(),
        },
    );
    assert_eq!(entry(&mut runner, &vm, &evm.id), None);

    // Removing its own credential on `Vm` closes the default path.
    call(
        &mut runner,
        &evm,
        CallMessage::RemoveCredentialFromAddress {
            address: vm,
            credential_id: evm.id,
        },
    )
    .expect_committed();
    assert_eq!(entry(&mut runner, &vm, &evm.id), Some(false));
    assert_eq!(
        resolve(&mut runner, &evm.credential, None),
        Err(revoked(&vm, &evm.id))
    );
}

/// The `Standard` address of the first 28 bytes of an EVM key's id (what upstream took for its
/// account) is never admitted for it: not by default, not as an override.
#[test]
fn the_standard_address_of_an_evm_id_is_never_admitted() {
    let evm = User::secp256k1(1);
    let standard: Address =
        MultiAddressEvm::Standard(Standard28::from_hash_prefix(evm.id.as_bytes()));
    assert_ne!(standard, evm.address);
    let mut runner = runner();
    assert_eq!(resolve(&mut runner, &evm.credential, None), Ok(evm.address));
    assert_eq!(
        resolve(&mut runner, &evm.credential, Some(standard)),
        Err(not_authorized(&standard, &evm.id))
    );
    // Nor does the module treat that pair as the caller's canonical one: acting as it, the
    // key's own id is not "authorized already".
    call_as(
        &mut runner,
        standard,
        &evm.credential,
        CallMessage::InsertCredentialId(evm.id),
    )
    .expect_committed();
    assert_eq!(entry(&mut runner, &standard, &evm.id), Some(true));
}
