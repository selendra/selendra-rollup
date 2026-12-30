//! Soft confirmations' selection, slot by slot: sequence numbers, visible increases, deferral,
//! the forced catch-up, the caps and recovery. The numbers are the brief's (Phase 8 S7 §2); the
//! settlement of what these blobs escrow is in the state transition function's tests.
//!
//! `da(0)` is the preferred sequencer; `da(5)`, `U`'s, registers as another one.

mod common;

use common::*;
use proptest::prelude::*;
use selendra_blob_storage::{
    MAX_DEFERRED_BLOBS_PER_SLOT, MAX_PREFERRED_BATCHES_PER_SLOT, MAX_SAVED_PREFERRED_BLOBS,
    MAX_STORED_BLOB_BYTES,
};
use selendra_interface::stf::BlobDiscardReason as Reason;
use selendra_modules_api::{Amount, BlobDataWithId};
use selendra_sequencer_registry::DEFERRED_SLOTS_COUNT;

/// A chain with `da(5)` registered, the non-preferred sequencer.
fn chain() -> Chain {
    let mut chain = Chain::new();
    register(&mut chain.runner, BOND);
    chain
}

/// The preferred sequencer's batch blob `id`, with the sequence number `number`.
fn own(id: u8, number: u64, advance: u8) -> selendra_mock_da::MockBlob {
    blob(id, 0, preferred(number, advance, 1))
}

/// Runs `count` slots with no blobs.
fn idle(chain: &mut Chain, count: u64) {
    for _ in 0..count {
        chain.next(vec![], vec![]);
    }
}

/// §2.1: in-order batches make a block each, with their time, escrowed like any batch; their
/// increases add up and never pass the true slot.
#[test]
fn in_order_batches_make_a_block_each() {
    let mut chain = chain();
    idle(&mut chain, 2);
    let slot = chain.next(vec![own(1, 0, 1), own(2, 1, 2), own(3, 2, 5)], vec![]);
    assert!(slot.discarded.is_empty());
    assert_eq!(
        slot.shape(),
        [(1, vec![1]), (2, vec![2]), (0, vec![3])],
        "true slot 3: the third request is bounded by it"
    );
    assert_eq!((slot.true_slot, slot.visible), (3, 3));
    let times: Vec<_> = slot.blocks.iter().map(|b| b.info.timestamp).collect();
    assert_eq!(times, [Some(1_000), Some(1_001), Some(1_002)]);
    assert_eq!(slot.blob(1).reserved_gas_tokens, Some(Amount::new(CHECK)));
}

/// §2.2: an increase of 0 is allowed, and a request of 11 is lowered to the slot's cap of 10,
/// which the slot's later batches get nothing of.
#[test]
fn increases_are_bounded_over_the_slot() {
    let mut chain = chain();
    for number in 0..15 {
        let slot = chain.next(vec![own(1, number, 0)], vec![]);
        assert_eq!(slot.shape(), [(0, vec![1])]);
        assert_eq!(slot.visible, 0);
    }
    let slot = chain.next(vec![own(1, 15, 11), own(2, 16, 1)], vec![]);
    assert_eq!(slot.shape(), [(10, vec![1]), (0, vec![2])]);
    assert_eq!((slot.true_slot, slot.visible), (16, 10));
}

/// §2.3: a batch that arrives early waits, and both run in order once the gap is filled.
#[test]
fn an_early_batch_runs_after_the_gap_is_filled() {
    let mut chain = chain();
    let first = chain.next(vec![own(2, 1, 0)], vec![]);
    assert!(first.blocks.is_empty() && first.discarded.is_empty());
    let second = chain.next(vec![own(1, 0, 0)], vec![]);
    assert_eq!(second.shape(), [(0, vec![1]), (0, vec![2])]);
    // Its saved entry is gone: the number after it is the next one.
    let third = chain.next(vec![own(3, 2, 0)], vec![]);
    assert_eq!(third.shape(), [(0, vec![3])]);
}

/// §2.4: an old or repeated number is discarded, and nothing is slashed.
#[test]
fn old_and_repeated_numbers_are_discarded() {
    let mut chain = chain();
    chain.next(vec![own(1, 0, 0)], vec![]);
    // 2 waits for 1; 0 is old; a second 2 and, in the proof namespace, a third.
    let slot = chain.next(
        vec![own(2, 0, 0), own(3, 2, 0), own(4, 2, 0)],
        vec![blob(5, 0, preferred_proof(2, 1))],
    );
    assert!(slot.blocks.is_empty());
    assert_eq!(
        reasons(&slot.discarded),
        [
            (2, Reason::SequenceNumberTooLow),
            (4, Reason::DuplicateSequenceNumber),
            (5, Reason::DuplicateSequenceNumber),
        ]
    );
    // A number that is saved already.
    let slot = chain.next(vec![own(6, 2, 0)], vec![]);
    assert_eq!(
        reasons(&slot.discarded),
        [(6, Reason::DuplicateSequenceNumber)]
    );
    assert!(funds(&mut chain.runner).seq.is_some(), "not slashed");
    assert_eq!(chain.next(vec![own(7, 1, 0)], vec![]).ids(), [7, 3]);
}

/// §2.4: a full saved set and a blob too large to store are discarded without a slash; a blob
/// that runs at once needs neither.
#[test]
fn what_cannot_be_saved_is_discarded() {
    let mut chain = chain();
    let max = u64::try_from(MAX_SAVED_PREFERRED_BLOBS).unwrap();
    let blobs = (1..=max + 1)
        .map(|number| own(u8::try_from(number).unwrap(), number, 0))
        .collect();
    let slot = chain.next(blobs, vec![]);
    assert!(slot.blocks.is_empty());
    assert_eq!(
        reasons(&slot.discarded),
        [(65, Reason::TooManyDeferred)],
        "64 are kept"
    );

    let mut chain = self::chain();
    let large = blob(1, 0, preferred_proof(1, MAX_STORED_BLOB_BYTES));
    let slot = chain.next(vec![], vec![large]);
    assert_eq!(reasons(&slot.discarded), [(1, Reason::TooLargeToDefer)]);
    assert!(funds(&mut chain.runner).seq.is_some(), "not slashed");
    let large = blob(1, 0, preferred_proof(0, MAX_STORED_BLOB_BYTES));
    let slot = chain.next(vec![own(2, 1, 0)], vec![large]);
    assert_eq!(slot.shape(), [(0, vec![1, 2])]);
}

/// §2.4: an undecodable preferred blob slashes; a plain batch is one.
#[test]
fn an_undecodable_preferred_blob_slashes() {
    for data in [batch(1), vec![1; 3]] {
        let mut chain = chain();
        let slot = chain.next(vec![blob(1, 0, data)], vec![]);
        assert_eq!(
            reasons(&slot.discarded),
            [(1, Reason::SenderInsufficientStake)]
        );
        assert_eq!(funds(&mut chain.runner).seq, None);
    }
}

/// §2.5: a slot runs at most 32 preferred batches; the next waits for the next slot.
#[test]
fn a_slot_runs_a_capped_number_of_batches() {
    let mut chain = chain();
    let max = u64::try_from(MAX_PREFERRED_BATCHES_PER_SLOT).unwrap();
    let blobs = (0..=max)
        .map(|number| own(u8::try_from(number).unwrap(), number, 0))
        .collect();
    let slot = chain.next(blobs, vec![]);
    assert!(slot.discarded.is_empty());
    assert_eq!(slot.blocks.len(), MAX_PREFERRED_BATCHES_PER_SLOT);
    assert_eq!(chain.next(vec![], vec![]).shape(), [(0, vec![32])]);
}

/// §2.6: a proof joins the block of the batch after it; a trailing one waits for that batch.
#[test]
fn a_proof_joins_the_block_of_the_next_batch() {
    let mut chain = chain();
    let slot = chain.next(
        vec![own(1, 1, 0)],
        vec![
            blob(2, 0, preferred_proof(0, 3)),
            blob(3, 0, preferred_proof(2, 3)),
        ],
    );
    assert_eq!(slot.shape(), [(0, vec![2, 1])]);
    assert!(matches!(
        slot.blob(2).blob_data,
        BlobDataWithId::Proof { .. }
    ));
    assert_eq!(slot.blob(2).reserved_gas_tokens, Some(Amount::new(CHECK)));
    // It waits through a slot, then a later proof and the batch run with it.
    assert!(chain.next(vec![], vec![]).blocks.is_empty());
    let slot = chain.next(vec![own(4, 4, 0)], vec![blob(5, 0, preferred_proof(3, 3))]);
    assert_eq!(slot.shape(), [(0, vec![3, 5, 4])]);
}

/// §2.7: another sequencer's batch is deferred with twice its checks' cost reserved, and user
/// state unchanged; it runs in a block of its own after the batch that makes its slot visible,
/// with all of the reservation escrowed, and the entries are gone.
#[test]
fn a_non_preferred_batch_waits_for_its_slot() {
    let mut chain = chain();
    let before = funds(&mut chain.runner);
    let data = batch(3);
    let charge = u128::try_from(data.len()).unwrap() * PER_BYTE;
    let slot = chain.next(vec![blob(1, 5, data)], vec![]);
    assert!(slot.blocks.is_empty() && slot.discarded.is_empty());
    assert_eq!(chain.reserved(1, 1, 0), Some(6 * CHECK));
    let after = funds(&mut chain.runner);
    assert_eq!(after.u, Some(BOND - charge - 6 * CHECK));
    assert_eq!(
        (after.registry, after.bank_account, after.supply),
        (before.registry, before.bank_account, before.supply)
    );

    // The visible slot reaches slot 1 with the second batch.
    idle(&mut chain, 1);
    let slot = chain.next(vec![own(2, 0, 0), own(3, 1, 1)], vec![]);
    assert_eq!(slot.shape(), [(0, vec![2]), (1, vec![3]), (0, vec![1])]);
    assert_eq!(slot.blocks[2].info.timestamp, None);
    assert_eq!(
        slot.blob(1).reserved_gas_tokens,
        Some(Amount::new(6 * CHECK))
    );
    assert_eq!(chain.reserved(1, 1, 0), None);
    let released = funds(&mut chain.runner);
    assert_eq!(released.registry, before.registry - 8 * CHECK);
    assert_eq!(released.bank_account, before.bank_account + 8 * CHECK);
    // Nothing runs twice.
    assert_eq!(chain.next(vec![own(4, 2, 5)], vec![]).ids(), [4]);
}

/// A batch that reaches the true slot runs the slot's other blobs at once, after the stored ones.
#[test]
fn the_current_slots_blobs_run_when_its_slot_is_reached() {
    let mut chain = chain();
    chain.next(vec![blob(1, 5, batch(1))], vec![]);
    let slot = chain.next(vec![own(2, 0, 2), blob(3, 5, batch(1))], vec![]);
    assert_eq!(slot.shape(), [(2, vec![2]), (0, vec![1, 3])]);
    assert_eq!(slot.blob(3).reserved_gas_tokens, Some(Amount::new(CHECK)));
    assert_eq!(chain.reserved(3, 2, 0), None);
}

/// §2.8: with no preferred batch for the deferral window, the visible slot advances by 1 per
/// slot from then on, and the deferred blobs run with it.
#[test]
fn the_forced_catch_up_runs_deferred_blobs() {
    let mut chain = chain();
    chain.next(vec![blob(1, 5, batch(1))], vec![]);
    for _ in 1..DEFERRED_SLOTS_COUNT - 1 {
        assert!(chain.next(vec![], vec![]).blocks.is_empty());
    }
    let slot = chain.next(vec![], vec![]);
    assert_eq!((slot.true_slot, slot.visible), (DEFERRED_SLOTS_COUNT, 1));
    assert_eq!(slot.shape(), [(1, vec![1])]);
    assert_eq!(slot.blocks[0].info.timestamp, None);
    // And on: one per slot, a block even with nothing to run.
    let slot = chain.next(vec![], vec![]);
    assert_eq!(slot.shape(), [(1, vec![])]);
    assert_eq!(slot.visible, 2);
    // A batch that does not advance leaves the catch-up to its own block.
    let slot = chain.next(vec![own(2, 0, 0)], vec![]);
    assert_eq!(slot.shape(), [(0, vec![2]), (1, vec![])]);
    assert_eq!(slot.true_slot - slot.visible, DEFERRED_SLOTS_COUNT - 1);
}

/// §2.9: a reservation that no longer covers one check at the release price is refunded whole to
/// its sender's rollup address, and the blob is dropped.
#[test]
fn an_underfunded_deferred_blob_is_refunded() {
    let mut chain = chain();
    chain.next(vec![blob(1, 5, batch(1))], vec![]);
    // Full blocks raise the base fee past twice what it was.
    for number in 0..30 {
        let empty = blob(2, 0, preferred(number, 0, 0));
        chain.next_using(vec![empty], vec![], 100_000_000_000);
    }
    let held = chain.balance_of_u();
    let before = funds(&mut chain.runner);
    let slot = chain.next(vec![blob(3, 0, preferred(30, 1, 0))], vec![]);
    assert_eq!(
        reasons(&slot.discarded),
        [(1, Reason::InsufficientReservedGas)]
    );
    assert_eq!(slot.ids(), [3]);
    assert_eq!(chain.reserved(1, 1, 0), None);
    assert_eq!(chain.balance_of_u(), held + 2 * CHECK);
    assert_eq!(funds(&mut chain.runner).u, before.u);
}

/// An empty batch needs no check: it is deferred and runs with nothing reserved.
#[test]
fn an_empty_deferred_batch_runs() {
    let mut chain = chain();
    chain.next(vec![blob(1, 5, batch(0))], vec![]);
    let slot = chain.next(vec![own(2, 0, 1)], vec![]);
    assert_eq!(slot.shape(), [(1, vec![2]), (0, vec![1])]);
    assert_eq!(slot.blob(1).reserved_gas_tokens, Some(Amount::ZERO));
}

/// A sequencer whose stake does not cover the reservation pays the decoding only.
#[test]
fn a_reservation_needs_the_stake() {
    let mut chain = Chain::new();
    register(&mut chain.runner, 2 * CHECK);
    let slot = chain.next(vec![blob(1, 5, batch(1))], vec![]);
    assert_eq!(
        reasons(&slot.discarded),
        [(1, Reason::SenderInsufficientStake)]
    );
    assert_eq!(chain.reserved(1, 1, 0), None);
}

/// §2.11: emergency registrations are deferred with nothing reserved, at most five a slot, and
/// run when their slot is visible.
#[test]
fn emergency_registrations_are_deferred() {
    let mut chain = chain();
    let registration = borsh::to_vec(&tx(10)).unwrap();
    let blobs = (1..=6)
        .map(|id| blob(id, 9, registration.clone()))
        .collect();
    let before = funds(&mut chain.runner);
    let slot = chain.next(blobs, vec![blob(7, 9, proof(1))]);
    assert!(slot.blocks.is_empty());
    assert_eq!(
        reasons(&slot.discarded),
        [
            (6, Reason::MaxAllowedUnregisteredBlobs),
            (7, Reason::SenderInsufficientStake),
        ]
    );
    assert_eq!(funds(&mut chain.runner), before);
    let slot = chain.next(vec![own(8, 0, 1)], vec![]);
    assert_eq!(slot.shape(), [(1, vec![8]), (0, vec![1, 2, 3, 4, 5])]);
    assert_eq!(slot.blob(1).reserved_gas_tokens, None);
    assert!(matches!(
        slot.blob(1).blob_data,
        BlobDataWithId::EmergencyRegistration { .. }
    ));
}

/// §2.12: with no preferred sequencer the visible slot catches up by 2 per slot to lag 1, then
/// the chain is based. Stored blobs all run, and the saved preferred blobs are deleted.
#[test]
fn recovery_catches_up_then_is_based() {
    let mut chain = chain();
    // Lag 5: slots 1 and 3 hold a deferred blob, and a preferred batch waits for number 0.
    chain.next(vec![blob(1, 5, batch(1))], vec![]);
    idle(&mut chain, 1);
    chain.next(vec![blob(3, 5, batch(1)), own(9, 1, 0)], vec![]);
    idle(&mut chain, 2);
    chain.runner.with_kernel_state(|rt, state| {
        rt.sequencer_registry
            .slash_sequencer(&da(0), state)
            .unwrap();
    });

    // True 6, visible 0: slots 1 and 2.
    let slot = chain.next(vec![blob(6, 5, batch(1))], vec![]);
    assert_eq!(slot.shape(), [(2, vec![1])]);
    let slot = chain.next(vec![], vec![]);
    assert_eq!(slot.shape(), [(2, vec![3])]);
    // True 8, visible 4: slots 5 and 6.
    let slot = chain.next(vec![], vec![]);
    assert_eq!(slot.shape(), [(2, vec![6])]);
    let slot = chain.next(vec![], vec![]);
    assert_eq!(slot.shape(), [(2, vec![])]);
    assert_eq!((slot.true_slot, slot.visible), (9, 8));
    // Lag 2: this slot's blobs are stored and released in the same block.
    let slot = chain.next(vec![blob(7, 5, batch(1))], vec![]);
    assert_eq!(slot.shape(), [(2, vec![7])]);
    assert_eq!((slot.true_slot, slot.visible), (10, 10));
    // Based.
    let slot = chain.next(vec![blob(8, 5, batch(1))], vec![]);
    assert_eq!(slot.shape(), [(1, vec![8])]);
    assert_eq!(slot.blob(8).reserved_gas_tokens, Some(Amount::new(CHECK)));
    chain.runner.query(|rt, state| {
        assert_eq!(
            rt.sequencer_registry.preferred_sequencer(state).unwrap(),
            None
        );
    });
}

/// §2.12: a preferred sequencer that withdraws leaves recovery the same way, and its saved blobs
/// are gone: the number it waited for runs alone once it is back.
#[test]
fn recovery_drops_saved_preferred_blobs() {
    use selendra_blob_storage::PreferredSequence;

    let mut chain = chain();
    chain.next(vec![own(1, 1, 0)], vec![]);
    chain.runner.with_kernel_state(|rt, state| {
        rt.sequencer_registry
            .slash_sequencer(&da(0), state)
            .unwrap();
    });
    chain.next(vec![], vec![]);
    let sequence = chain
        .runner
        .with_kernel_state(|rt, state| rt.blob_storage.preferred_sequence(state));
    assert_eq!(sequence, Some(PreferredSequence::default()));
}

/// §2.13: the blob past the slot's deferral cap, and one too large to store, are discarded with
/// no charge.
#[test]
fn deferral_is_capped() {
    let mut chain = chain();
    let before = funds(&mut chain.runner);
    let large = blob(1, 5, vec![0; MAX_STORED_BLOB_BYTES + 1]);
    let slot = chain.next(vec![large], vec![]);
    assert_eq!(reasons(&slot.discarded), [(1, Reason::TooLargeToDefer)]);
    assert_eq!(funds(&mut chain.runner), before);

    let max = u8::try_from(MAX_DEFERRED_BLOBS_PER_SLOT).unwrap();
    let blobs = (0..=max).map(|id| blob(id, 5, batch(0))).collect();
    let slot = chain.next(blobs, vec![]);
    assert_eq!(reasons(&slot.discarded), [(128, Reason::TooManyDeferred)]);
    let charge = 128 * u128::try_from(batch(0).len()).unwrap() * PER_BYTE;
    assert_eq!(funds(&mut chain.runner).u, Some(BOND - charge));
    assert_eq!(
        chain.next(vec![own(200, 0, 2)], vec![]).ids().len(),
        1 + usize::from(max)
    );
}

/// The largest blob that may be stored fits one state value with what is stored beside it.
#[test]
fn the_largest_stored_blob_fits_a_state_value() {
    let mut chain = chain();
    // A proof blob of exactly the cap: its bytes after a `u32` length.
    let data = proof(MAX_STORED_BLOB_BYTES - 4);
    assert_eq!(data.len(), MAX_STORED_BLOB_BYTES);
    let slot = chain.next(vec![], vec![blob(1, 5, data)]);
    assert!(slot.discarded.is_empty());
    assert_eq!(chain.next(vec![own(2, 0, 2)], vec![]).ids(), [2, 1]);
}

/// §2.16: over random slots, the visible slot never passes the true one nor lags it by the
/// deferral window, and every deferred blob has run or was refunded once its slot is visible.
/// The idle slots at the start make the forced catch-up reachable.
#[derive(Debug, Clone)]
struct Step {
    /// The preferred sequencer's batches: the number's offset from the next one and the
    /// increase.
    own: Vec<(u64, u8)>,
    /// How many batches the other sequencer posts.
    others: u8,
}

fn step() -> impl Strategy<Value = Step> {
    (
        proptest::collection::vec((0_u64..3, 0_u8..12), 0..3),
        0_u8..3,
    )
        .prop_map(|(own, others)| Step { own, others })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(16))]

    #[test]
    fn the_lag_is_bounded_and_deferred_blobs_run(
        idle_slots in (DEFERRED_SLOTS_COUNT - 5)..(DEFERRED_SLOTS_COUNT + 5),
        steps in proptest::collection::vec(step(), 1..30),
    ) {
        let mut chain = chain();
        idle(&mut chain, idle_slots);
        let mut next = 0;
        let mut id = 0_u8;
        // The true slot of each blob of the other sequencer that has not run.
        let mut waiting = std::collections::BTreeMap::new();
        for step in steps {
            let mut blobs = Vec::new();
            for (offset, advance) in step.own {
                blobs.push(own(255, next + offset, advance));
            }
            for _ in 0..step.others {
                id += 1;
                waiting.insert(id, chain.slot + 1);
                blobs.push(blob(id, 5, batch(1)));
            }
            let slot = chain.next(blobs, vec![]);
            for ran in slot.ids() {
                if ran != 255 {
                    prop_assert!(waiting.remove(&ran).is_some(), "{ran} ran twice");
                }
            }
            for dropped in &slot.discarded {
                waiting.remove(&dropped.hash.0[0]);
            }
            next = chain
                .runner
                .with_kernel_state(|rt, state| rt.blob_storage.preferred_sequence(state))
                .map_or(0, |sequence| sequence.next);
            prop_assert!(slot.visible <= slot.true_slot);
            prop_assert!(slot.true_slot - slot.visible < DEFERRED_SLOTS_COUNT);
            prop_assert!(waiting.values().all(|at| *at > slot.visible));
        }
    }
}
