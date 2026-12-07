//! The gas of the canonical-pair derivation: a secp256k1 caller pays `pubkey_decode.secp256k1`
//! when the check has to derive its own canonical pair. (That ed25519 and multisig callers pay
//! nothing is pinned by the in-crate unit test `canonical_derivation_charge_by_credential_kind`,
//! on a spec whose costs are all distinct.)

mod common;

use common::*;
use selendra_accounts::CallMessage;
use selendra_modules_api::test_utils::CallResult;
use selendra_modules_api::{Amount, GasArray, GasUnit, Spec};
use selendra_state::StateAccessError;
use selendra_state::metered::{PhaseOutcome, RevertReason};

/// The same insert of a fresh credential on the `Vm` account of the secp256k1 user of key 1, at
/// gas limit `limit` per dimension, signed by `credential`. The pair has no entry, so the check
/// derives the caller's canonical pair; it is not the inserted one, so the call succeeds. With
/// the same address and the same inserted id, the state accesses and the event are identical
/// whatever the caller's credential: only the derivation's charge can differ.
fn insert_as(runner: &mut Runner, credential: &Credential, limit: GasUnit<2>) -> CallResult<S> {
    runner.set_gas(limit, [Amount::new(1); 2].into());
    let address = User::secp256k1(1).address;
    call_as(
        runner,
        address,
        credential,
        CallMessage::InsertCredentialId(cred(9)),
    )
}

const BIG: u64 = 1_000_000_000;

/// An insert by a secp256k1 caller whose canonical check runs costs exactly
/// `pubkey_decode.secp256k1` (50 per dimension on `TestSpec`) more than the same insert by a
/// multisig caller (no derivation work), and fails out of gas, writing nothing, at the
/// multisig call's gas (which covers everything but the charge), where the multisig call
/// succeeds. Fails without the charge: the two calls then use the same gas and the secp256k1
/// one succeeds at that limit.
#[test]
fn secp256k1_canonical_check_is_charged() {
    let secp = User::secp256k1(1);
    let multisig = Credential::Multisig(cred(5));
    let charge = <S as Spec>::GAS_SCHEDULE.pubkey_decode.secp256k1;

    let secp_used = insert_as(&mut runner(), &secp.credential, GasUnit::from([BIG; 2])).gas_used;
    let multisig_used = insert_as(&mut runner(), &multisig, GasUnit::from([BIG; 2])).gas_used;
    assert_eq!(secp_used.checked_sub(multisig_used), Some(charge));

    let mut fresh = runner();
    let result = insert_as(&mut fresh, &secp.credential, multisig_used);
    assert!(
        matches!(
            result.outcome,
            PhaseOutcome::Reverted(RevertReason::Poisoned(StateAccessError::OutOfGas { .. }))
        ),
        "{:?}",
        result.outcome
    );
    assert!(result.events.is_empty());
    assert_eq!(entry(&mut fresh, &secp.address, &cred(9)), None);

    // At its own gas the secp256k1 call succeeds, and so does the multisig one at its own.
    insert_as(&mut fresh, &secp.credential, secp_used).expect_committed();
    assert_eq!(entry(&mut fresh, &secp.address, &cred(9)), Some(true));
    insert_as(&mut runner(), &multisig, multisig_used).expect_committed();
}
