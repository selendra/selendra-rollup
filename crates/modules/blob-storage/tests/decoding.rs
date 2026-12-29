//! The decoding gate: an undecodable blob of a registered sender slashes it, and nothing panics.
//!
//! Upstream's `deserialization_tests` (d9bd0556a) and `deser_gate_*` cases, as far as they apply
//! without the lazy reader: truncated and trailing-garbage blobs of each payload type, the empty
//! blob, a length claiming more than the blob holds. In-crate (`src/tests.rs`):
//! `rollup_decode_failed`, and the guest's blob that was not fully verified.

mod common;

use common::*;
use selendra_interface::stf::BlobDiscardReason as Reason;
use selendra_modules_api::{Amount, ErrorDetail};
use selendra_sequencer_registry::{CallMessage, SequencerRegistry, SequencerRegistryError};
use selendra_state::metered::{PhaseOutcome, RevertReason};

/// Selects `data` as `da(0)`'s batch or proof and checks that it slashed the sender: removed, its
/// remaining stake owed to a burn, the preferred sequencer cleared, the DA address banned, and no
/// SEL moved.
#[track_caller]
fn slashes(data: &[u8], is_proof: bool) {
    let mut runner = runner();
    let before = funds(&mut runner);
    let blobs = vec![blob(1, 0, data.to_vec())];
    let (selected, discarded) = if is_proof {
        select(&mut runner, vec![], blobs)
    } else {
        select(&mut runner, blobs, vec![])
    };
    assert!(selected.is_empty(), "{data:?}");
    assert_eq!(
        reasons(&discarded),
        [(1, Reason::SenderInsufficientStake)],
        "{data:?}"
    );
    let after = funds(&mut runner);
    assert_eq!(after.seq, None, "{data:?}");
    // The decoding charge and the rest of the stake: all of it.
    assert_eq!(after.owed_burn, BOND);
    assert_eq!(
        (after.registry, after.bank_account, after.supply),
        (before.registry, before.bank_account, before.supply)
    );
    runner.query(|rt, state| {
        let registry = &rt.sequencer_registry;
        assert_eq!(registry.preferred_sequencer(state).unwrap(), None);
    });
    // Banned: it cannot register again.
    let message = CallMessage::Register {
        da_address: da(0),
        amount: Amount::new(MINIMUM_BOND),
    };
    // The runner's plain context posts from the DA address `da(0)`.
    let context = selendra_modules_api::test_utils::context::<S>(addr(SEQ));
    let result = runner.call_module::<SequencerRegistry<S>>(message, &context);
    let PhaseOutcome::Reverted(RevertReason::Module(error)) = &result.outcome else {
        panic!("not reverted by the module: {:?}", result.outcome)
    };
    let expected = SequencerRegistryError::Slashed {
        da_address: da(0).to_string(),
    };
    assert_eq!(
        error.error_detail().unwrap(),
        expected.error_detail().unwrap()
    );
    assert_eq!(funds(&mut runner), after);
}

/// Every proper prefix (the empty blob included), one and two trailing bytes.
#[test]
fn truncated_and_padded_blobs_slash() {
    for (data, is_proof) in [(batch(2), false), (proof(3), true)] {
        for len in 0..data.len() {
            slashes(&data[..len], is_proof);
        }
        for extra in [1, 2] {
            let mut padded = data.clone();
            padded.resize(data.len() + extra, 0xaa);
            slashes(&padded, is_proof);
        }
    }
}

#[test]
fn garbage_and_overlong_claims_slash() {
    // A count of `u32::MAX` elements, and one transaction longer than the largest.
    slashes(&u32::MAX.to_le_bytes(), false);
    slashes(&u32::MAX.to_le_bytes(), true);
    slashes(&[1, 0, 0, 0, 0xff, 0xff, 0xff, 0xff], false);
    slashes(&[0xff; 64], false);
}

/// Nobody is slashed without a registration: the blob is only discarded, in either form.
#[test]
fn an_unregistered_sender_is_never_slashed() {
    let mut runner = runner();
    let before = funds(&mut runner);
    let valid = borsh::to_vec(&tx(3)).unwrap();
    let mut padded = valid.clone();
    padded.extend([0xaa, 0xbb]);
    let data = [
        vec![],
        valid[..valid.len() - 1].to_vec(),
        padded,
        vec![0xff; 64],
    ];
    let blobs = data
        .into_iter()
        .zip(1..)
        .map(|(d, id)| blob(id, 9, d))
        .collect();
    let (selected, discarded) = select(&mut runner, blobs, vec![]);
    assert!(selected.is_empty());
    assert!(
        discarded
            .iter()
            .all(|b| b.reason == Reason::InvalidSerialization)
    );
    assert_eq!(discarded.len(), 4);
    assert_eq!(funds(&mut runner), before);
}

/// After a slash, the sender's later blobs of the slot are those of an unregistered sender.
#[test]
fn a_slashed_senders_later_blobs_are_unregistered() {
    let mut runner = runner();
    let (selected, discarded) = select(
        &mut runner,
        vec![blob(1, 0, vec![]), blob(2, 0, batch(1))],
        vec![blob(3, 0, proof(1))],
    );
    assert!(selected.is_empty());
    assert_eq!(
        reasons(&discarded),
        [
            (1, Reason::SenderInsufficientStake),
            (2, Reason::InvalidSerialization),
            (3, Reason::SenderInsufficientStake)
        ]
    );
}
