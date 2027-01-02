//! A slot replayed from its witness on a verifier storage, as the zk guest runs it.

mod common;

use common::probe::ProbeCall;
use common::proofs::*;
use common::soft::*;
use common::*;
use selendra_interface::stf::{InvalidProofError, ProofOutcome};
use selendra_sequencer_registry::DEFERRED_SLOTS_COUNT;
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

/// §2.13: a slot with a valid, a penalized and a slashed proof.
#[test]
fn a_slot_with_proofs_replays() {
    let mut rollup = Rollup::new();
    rollup.traffic(2);
    let valid = mock_proof(&rollup.public_data(1, 2));
    let mut wrong = rollup.public_data(1, 2);
    wrong.final_state_root = rollup.roots[0];
    let slot_blobs = || {
        let claimed = proof_blob(1, &valid, details());
        Blobs {
            batches: Vec::new(),
            proofs: vec![
                claimed,
                proof_blob(2, &valid, details()),
                proof_blob(3, &mock_proof(&wrong), details()),
            ],
        }
    };
    let pre_state_root = rollup.chain.root;
    let native = rollup.next(slot_blobs());
    let outcomes: Vec<_> = native.proof_receipts.iter().map(|r| &r.outcome).collect();
    assert!(matches!(outcomes[0], ProofOutcome::Valid(_)));
    assert!(matches!(
        outcomes[1],
        ProofOutcome::Invalid(InvalidProofError::ProverPenalized(_), _)
    ));
    assert!(matches!(
        outcomes[2],
        ProofOutcome::Invalid(InvalidProofError::ProverSlashed(_), _)
    ));

    let replayed = apply(
        3,
        pre_state_root,
        TestStorage::Verifier,
        native.witness,
        slot_blobs(),
    );
    assert_eq!(
        format!("{:?}", replayed.proof_receipts),
        format!("{:?}", native.proof_receipts)
    );
    assert_eq!(replayed.state_root, native.state_root);
    assert!(replayed.witness.is_empty());
}

/// Phase 8 S7 §2.14: a slot with a preferred batch's block and the forced catch-up's, which runs
/// the blobs deferred 239 slots before; the slot's own are deferred.
#[test]
fn a_slot_with_preferred_deferred_and_forced_blocks_replays() {
    set_soft_confirmations(true);
    let mut chain = Chain::genesis();
    register_non_preferred(&mut chain);
    chain.next(Blobs::batches(vec![non_preferred_blob(2, 0)]));
    while chain.slot < DEFERRED_SLOTS_COUNT {
        chain.next(Blobs::default());
    }
    let slot_blobs = || {
        Blobs::batches(vec![
            preferred_blob(3, 1, 0, Vec::new()),
            non_preferred_blob(4, 1),
        ])
    };
    let pre_state_root = chain.root;
    let native = chain.next(slot_blobs());
    let ids: Vec<u8> = native
        .batch_receipts
        .iter()
        .map(|receipt| receipt.batch_hash[0])
        .collect();
    assert_eq!(ids, [3, 2]);
    assert_eq!(
        visible_slot_number(&chain.storage).map(|slot| slot.get()),
        Some(2)
    );

    let replayed = apply(
        chain.slot,
        pre_state_root,
        TestStorage::Verifier,
        native.witness,
        slot_blobs(),
    );
    assert_eq!(
        format!("{:?}", replayed.batch_receipts),
        format!("{:?}", native.batch_receipts)
    );
    assert_eq!(replayed.state_root, native.state_root);
    assert!(replayed.witness.is_empty());
}

/// P8-103: the preferred sequencer slashed, a slot in recovery mode runs the deferred batch and
/// advances the visible slot by two; its replay from the witness alone agrees.
#[test]
fn a_slot_in_recovery_mode_replays() {
    set_soft_confirmations(true);
    let mut chain = Chain::genesis();
    register_non_preferred(&mut chain);
    chain.next(Blobs::batches(vec![non_preferred_blob(2, 0)]));
    chain.next(Blobs::default());
    chain.next(Blobs::default());
    // A plain batch is no preferred one: the preferred sequencer is slashed.
    chain.next(Blobs::batches(vec![blob(3, 0, batch(1))]));
    assert_eq!(sequencer_stake(&chain.storage, 0), None);

    let pre_state_root = chain.root;
    let native = chain.next(Blobs::default());
    assert_eq!(native.batch_receipts.len(), 1);
    assert_eq!(native.batch_receipts[0].batch_hash[0], 2);
    assert_eq!(
        visible_slot_number(&chain.storage).map(|slot| slot.get()),
        Some(3)
    );
    assert!(!native.witness.is_empty());

    let replayed = apply(
        chain.slot,
        pre_state_root,
        TestStorage::Verifier,
        native.witness,
        Blobs::default(),
    );
    assert_eq!(
        format!("{:?}", replayed.batch_receipts),
        format!("{:?}", native.batch_receipts)
    );
    assert_eq!(replayed.state_root, native.state_root);
    assert!(replayed.witness.is_empty());
}

/// P8-54: natively, the block of slot 3 finalizes the block of slot 2, which ran an Ethereum
/// transaction: it reads the EVM's unsealed block from Accessory state. A replay skips the
/// finalize hook, so a verifier storage, which holds none, replays both slots from their
/// witnesses alone.
#[test]
fn a_replay_of_a_block_after_an_evm_transaction_replays() {
    let mut config = config(CHAIN_ID);
    // The sender of `legacy_transfer` (key 1), with the SEL it sends and its fee.
    config.bank.gas_token_balances.push((
        eth_address("0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf"),
        selendra_modules_api::Amount::new(2 * 10u128.pow(18)),
    ));
    let mut chain = Chain::with_config(config);
    let eth = || Blobs::batches(vec![blob(1, 0, txs(vec![legacy_transfer()]))]);
    chain.next(Blobs::default());
    for (number, blobs) in [(2, eth as fn() -> Blobs), (3, Blobs::default)] {
        let pre_state_root = chain.root;
        let native = chain.next(blobs());
        let replayed = apply(
            number,
            pre_state_root,
            TestStorage::Verifier,
            native.witness,
            blobs(),
        );
        if number == 2 {
            assert!(matches!(
                native.batch_receipts[0].tx_receipts[0].receipt,
                selendra_modules_api::TxEffect::Successful(_)
            ));
        }
        assert_eq!(replayed.state_root, native.state_root);
        assert!(replayed.witness.is_empty());
    }
}
