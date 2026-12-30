//! `apply_slot`, slot by slot: the versions, the hooks and what they get, the blobs and the
//! outputs. The probe module records the hooks.

mod common;

use common::probe::{Seen, take_seen, write_oversized_values};
use common::*;
use selendra_interface::common::{RollupHeight, SlotNumber};
use selendra_interface::stf::BlobDiscardReason;

fn root_bytes(root: &Root) -> Vec<u8> {
    root.as_ref().to_vec()
}

/// The hooks of one block: natively the parent is finalized first, with the block's visible
/// hash (block 1's parent is genesis, for which the modules find nothing to finalize).
fn block(height: u64, root: &Root) -> Vec<Seen> {
    let root = root_bytes(root);
    Vec::from([
        #[cfg(feature = "native")]
        Seen::Finalize { root: root.clone() },
        Seen::Begin {
            height,
            root,
            cached: false,
        },
        Seen::End { height },
    ])
}

#[test]
fn the_versions_move_on_each_slot() {
    let mut chain = Chain::genesis();
    for number in 1..=5 {
        let before = chain.root;
        let output = chain.next(Blobs::default());
        assert_eq!(output.slot_number, SlotNumber::new(number));
        assert_eq!(output.rollup_height, RollupHeight::new(number));
        assert_eq!(visible_slot_number(&chain.storage).unwrap().get(), number);
        assert_ne!(output.state_root, before);
        assert_eq!(output.refused_unmetered_writes, 0);
    }
}

/// D4: the begin hooks of slot `n`'s block get the root after slot `n - 1`, the one
/// `apply_slot` returned for it.
#[test]
fn each_block_gets_the_root_after_the_slot_before() {
    let mut chain = Chain::genesis();
    for number in 1..=4 {
        let previous = chain.root;
        chain.next(Blobs::default());
        assert_eq!(take_seen(), block(number, &previous), "slot {number}");
    }
}

/// P8-28: block `h` is finalized in block `h + 1`'s slot, before its begin hooks and with the
/// visible hash they get; the newest block is not finalized.
#[cfg(feature = "native")]
#[test]
fn a_block_is_finalized_before_the_next_one_begins() {
    use selendra_state::{NativeStorage, SlotValue};

    let mut chain = Chain::genesis();
    let genesis_root = chain.root;
    chain.next(Blobs::default());
    let root_1 = chain.root;
    let first = take_seen();
    chain.next(Blobs::default());
    let second = take_seen();

    // Slot 1: one finalize call (of genesis), none for block 1.
    assert_eq!(first, block(1, &genesis_root));
    // Slot 2: block 1's, with block 2's visible hash, before block 2 begins.
    assert_eq!(second, block(2, &root_1));

    // The finalize hook's Accessory write is in the slot's change set.
    let key = Rt::<S>::default().probe.finalized;
    let stored = chain.storage.get_accessory(&key.slot_key());
    let expected = borsh::to_vec(&root_bytes(&root_1)).unwrap();
    assert_eq!(stored, Some(SlotValue::from(expected)));
}

/// A slot with two blocks: each has its own hooks, a fresh per-block cache, and the same visible
/// hash (the second does not advance the visible slot). The first block is finalized within the
/// slot.
#[test]
fn a_slot_runs_each_of_its_blocks() {
    let mut chain = Chain::genesis();
    chain.next(Blobs::default());
    take_seen();
    let previous = chain.root;
    let output = chain.next(Blobs::batches(vec![blob(1, SECOND_BLOCK, batch(1))]));
    assert_eq!(output.rollup_height, RollupHeight::new(3));
    assert_eq!(output.slot_number, SlotNumber::new(2));
    let expected = [block(2, &previous), block(3, &previous)].concat();
    assert_eq!(take_seen(), expected);
}

/// P8-59: a slot with no rollup block runs no hook and completes; only the slot number moves.
#[test]
fn a_slot_without_blocks_runs_no_hook() {
    let mut chain = Chain::genesis();
    chain.next(Blobs::default());
    take_seen();
    let output = chain.next(Blobs::batches(vec![blob(1, NO_BLOCKS, batch(1))]));
    assert_eq!(take_seen(), []);
    assert_eq!(output.rollup_height, RollupHeight::new(1));
    assert_eq!(output.slot_number, SlotNumber::new(2));
}

#[test]
fn an_oversized_unmetered_write_is_refused_and_counted() {
    let mut chain = Chain::genesis();
    write_oversized_values();
    let output = chain.next(Blobs::default());
    assert_eq!(output.refused_unmetered_writes, 1);
    assert_eq!(output.slot_number, SlotNumber::new(1));
}

/// A registered sequencer's batch has a receipt, with one for each of its transactions (the
/// [`batches`](batches.rs) tests cover what they do).
#[test]
fn a_selected_batch_runs() {
    let mut chain = Chain::genesis();
    let output = chain.next(Blobs::batches(vec![blob(1, 0, batch(2))]));
    assert_eq!(output.batch_receipts.len(), 1);
    assert_eq!(output.batch_receipts[0].tx_receipts.len(), 2);
    assert!(output.proof_receipts.is_empty());
    assert!(output.discarded_blobs.is_empty());
    assert_eq!(output.rollup_height, RollupHeight::new(1));
}

#[test]
fn a_discarded_blob_is_returned_with_its_reason() {
    let mut chain = Chain::genesis();
    let output = chain.next(Blobs::batches(vec![blob(5, 9, vec![0; 1001])]));
    let discarded: Vec<_> = output
        .discarded_blobs
        .iter()
        .map(|blob| (blob.hash.0, blob.reason.clone()))
        .collect();
    assert_eq!(
        discarded,
        [([5; 32], BlobDiscardReason::EmergencyRegistrationTooLarge)]
    );
}

#[test]
fn the_same_slots_give_the_same_results() {
    let run = || {
        let mut chain = Chain::genesis();
        let slots = [
            Blobs::default(),
            Blobs::batches(vec![blob(1, 0, batch(2)), blob(2, 9, vec![0; 1001])]),
            Blobs::batches(vec![blob(3, SECOND_BLOCK, batch(1))]),
        ];
        slots
            .into_iter()
            .map(|blobs| {
                let output = chain.next(blobs);
                (
                    output.state_root,
                    borsh::to_vec(&output.witness).unwrap(),
                    output.discarded_blobs,
                    output.rollup_height,
                    output.slot_number,
                )
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(run(), run());
}
