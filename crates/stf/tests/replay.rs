//! A slot replayed from its witness on a verifier storage, as the zk guest runs it.

mod common;

use common::probe::ProbeCall;
use common::*;
use selendra_state::test_storage::TestStorage;
use selendra_state::{ArrayWitness, Witness};

/// Runs slot 2 natively: what a replay of it needs, and the root it computed.
fn native_slot() -> (Root, ArrayWitness, Root) {
    let mut chain = Chain::genesis();
    chain.next(Blobs::default());
    let pre_state_root = chain.root;
    let output = chain.next(slot_blobs());
    (pre_state_root, output.witness, output.state_root)
}

/// A batch with a successful, a failing and a junk transaction, and a slot's second block.
fn slot_blobs() -> Blobs {
    let mut list = vec![
        user(A).tx(transfer(addr(T), 5), 0, details()),
        user(B).tx(probe_call(ProbeCall::Fail), 0, details()),
    ];
    list.extend(borsh::from_slice::<Vec<_>>(&batch(1)).unwrap());
    Blobs::batches(vec![blob(1, 0, txs(list)), blob(2, SECOND_BLOCK, batch(1))])
}

fn replay(pre_state_root: Root, witness: ArrayWitness) -> Output {
    apply(
        2,
        pre_state_root,
        TestStorage::Verifier,
        witness,
        slot_blobs(),
    )
}

/// The witness's hints, encoded.
fn hints(witness: &ArrayWitness) -> Vec<Vec<u8>> {
    borsh::from_slice(&borsh::to_vec(witness).unwrap()).unwrap()
}

#[test]
fn a_replay_computes_the_same_root_and_consumes_the_witness() {
    let (pre_state_root, witness, root) = native_slot();
    assert!(!witness.is_empty());
    let output = replay(pre_state_root, witness);
    assert_eq!(output.batch_receipts[0].tx_receipts.len(), 3);
    assert_eq!(output.state_root, root);
    assert!(output.witness.is_empty());
}

#[test]
#[should_panic(expected = "invalid witness: unconsumed hints left")]
fn a_replay_with_a_hint_left_over_panics() {
    let (pre_state_root, witness, _) = native_slot();
    witness.add_hint(&0u8);
    replay(pre_state_root, witness);
}

/// The witness runs out mid-way (here in the version reads).
#[test]
#[should_panic(expected = "invalid witness: no hint left")]
fn a_replay_with_a_missing_hint_panics() {
    let (pre_state_root, witness, _) = native_slot();
    let mut hints = hints(&witness);
    hints.truncate(1);
    replay(pre_state_root, ArrayWitness::from_hints(hints));
}

/// Slot 2 of [`a_slot_with_a_forced_registration_and_a_burn_replays`]: a forced registration,
/// and the preferred sequencer's batch, whose decoding charge the slot's block burns.
fn forced_blobs() -> Blobs {
    let tx = user(B).tx(register_call(7, 1_000), 0, details());
    Blobs::batches(vec![
        forced_blob(1, 7, &tx),
        blob(
            2,
            0,
            txs(vec![user(A).tx(transfer(addr(T), 5), 0, details())]),
        ),
    ])
}

#[test]
fn a_slot_with_a_forced_registration_and_a_burn_replays() {
    let mut chain = Chain::genesis();
    chain.next(Blobs::default());
    let pre_state_root = chain.root;
    let registry_before = holding(&chain.storage, registry_account());
    let native = chain.next(forced_blobs());
    assert_eq!(sequencer_stake(&chain.storage, 7), Some(1_000));
    assert_eq!(owed_burn(&chain.storage), 0);
    // The bond came in, and the decoding charge, out of the preferred sequencer's stake, was
    // burned from the registry's account (P8-75): the base fee's burn does not touch it.
    let charged = BOND - sequencer_stake(&chain.storage, 0).unwrap();
    assert!(charged > 0);
    assert_eq!(
        holding(&chain.storage, registry_account()),
        registry_before + 1_000 - charged
    );

    let replayed = apply(
        2,
        pre_state_root,
        TestStorage::Verifier,
        native.witness,
        forced_blobs(),
    );
    assert_eq!(
        format!("{:?}", replayed.batch_receipts),
        format!("{:?}", native.batch_receipts)
    );
    assert_eq!(replayed.state_root, native.state_root);
    assert!(replayed.witness.is_empty());
}
