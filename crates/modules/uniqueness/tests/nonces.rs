//! Nonce uniqueness through the runner: check, then mark.

mod common;

use common::*;
use selendra_interface::common::HexHash;
use selendra_modules_api::ExecutionContext;
use selendra_modules_api::transaction::UniquenessData::Nonce;
use selendra_uniqueness::UniquenessError;

fn h() -> HexHash {
    hash(0)
}

/// A new credential's nonce is 0; each included transaction advances it by one (upstream's
/// `send_tx_works_nonce`).
#[test]
fn nonce_starts_at_zero_and_advances() {
    let mut runner = runner();
    let c = cred(1);
    assert_eq!(next_nonce(&mut runner, &c), 0);
    for n in 0..5 {
        submit(&mut runner, &c, Nonce(n), &h()).unwrap();
        assert_eq!(next_nonce(&mut runner, &c), n + 1);
    }
}

/// A gap and a replay are `BadNonce` with the stored nonce as `expected`, and a failed check
/// writes nothing.
#[test]
fn nonce_gap_and_replay_rejected() {
    let mut runner = runner();
    let c = cred(1);
    submit(&mut runner, &c, Nonce(0), &h()).unwrap();
    submit(&mut runner, &c, Nonce(1), &h()).unwrap();
    for found in [0, 1, 3, u64::MAX] {
        assert_eq!(
            check(&mut runner, &c, Nonce(found), &h()),
            Err(UniquenessError::BadNonce {
                credential_id: id(&c),
                expected: 2,
                found
            })
        );
    }
    assert_eq!(next_nonce(&mut runner, &c), 2);
    check(&mut runner, &c, Nonce(2), &h()).unwrap();
}

/// Credentials have separate nonces.
#[test]
fn nonces_are_per_credential() {
    let mut runner = runner();
    submit(&mut runner, &cred(1), Nonce(0), &h()).unwrap();
    submit(&mut runner, &cred(1), Nonce(1), &h()).unwrap();
    assert_eq!(next_nonce(&mut runner, &cred(2)), 0);
    submit(&mut runner, &cred(2), Nonce(0), &h()).unwrap();
}

/// Warming up the sequencer's cache accepts a nonce ahead of the stored one (not behind); the
/// sequencer and a node do not (upstream's `check_nonce_uniqueness_allow_nonconsecutive`).
#[test]
fn warm_up_accepts_ahead() {
    let mut runner = runner();
    let c = cred(1);
    submit(&mut runner, &c, Nonce(0), &h()).unwrap();
    submit(&mut runner, &c, Nonce(1), &h()).unwrap();
    let warm = |runner: &mut Runner, n| {
        check_in(
            runner,
            &c,
            Nonce(n),
            &h(),
            ExecutionContext::SequencerWarmUp,
        )
    };
    assert_eq!(warm(&mut runner, 2), Ok(()));
    assert_eq!(warm(&mut runner, 7), Ok(()));
    assert_eq!(warm(&mut runner, u64::MAX), Ok(()));
    assert_eq!(
        warm(&mut runner, 1),
        Err(UniquenessError::BadNonce {
            credential_id: id(&c),
            expected: 2,
            found: 1
        })
    );
    for context in [ExecutionContext::Sequencer, ExecutionContext::Node] {
        assert_eq!(
            check_in(&mut runner, &c, Nonce(7), &h(), context),
            Err(UniquenessError::BadNonce {
                credential_id: id(&c),
                expected: 2,
                found: 7
            })
        );
        assert_eq!(check_in(&mut runner, &c, Nonce(2), &h(), context), Ok(()));
    }
}

/// `next_nonce` is the stored nonce, which the next `Nonce` transaction carries (upstream's doc
/// said "latest + 1"; its code returned the stored value).
#[test]
fn next_nonce_is_the_stored_nonce() {
    let mut runner = runner();
    let c = cred(1);
    assert_eq!(next_nonce(&mut runner, &c), 0);
    submit(&mut runner, &c, Nonce(0), &h()).unwrap();
    assert_eq!(next_nonce(&mut runner, &c), 1);
    // Marking advances by one whatever the nonce was (the check compared it).
    mark(&mut runner, &c, Nonce(99), &h()).unwrap();
    assert_eq!(next_nonce(&mut runner, &c), 2);
}
