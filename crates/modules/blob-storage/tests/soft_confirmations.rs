//! Soft confirmations' selection, slot by slot: sequence numbers, visible increases, deferral,
//! the forced catch-up, the caps and recovery. The numbers are the brief's (Phase 8 S7 §2); the
//! settlement of what these blobs escrow is in the state transition function's tests.
//!
//! `da(0)` is the preferred sequencer; `da(5)`, `U`'s, registers as another one.

mod common;

use common::*;
use proptest::prelude::*;
use selendra_blob_storage::{
    MAX_DEFERRED_BLOBS_PER_SENDER_PER_SLOT, MAX_DEFERRED_BLOBS_PER_SLOT,
    MAX_PREFERRED_BLOBS_PER_SLOT, MAX_SAVED_PREFERRED_BLOBS, MAX_STORED_BLOB_BYTES,
};
use selendra_fee_params::FeeParams;
use selendra_interface::stf::BlobDiscardReason as Reason;
use selendra_modules_api::{Amount, BlobDataWithId, GasUnit, Percent};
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

/// §2.5: a slot runs at most 32 preferred blobs; the next waits for the next slot.
#[test]
fn a_slot_runs_a_capped_number_of_batches() {
    let mut chain = chain();
    let max = u64::try_from(MAX_PREFERRED_BLOBS_PER_SLOT).unwrap();
    // Empty batches: 32 escrows at rising prices are more than the bond.
    let blobs = (0..=max)
        .map(|number| {
            let id = u8::try_from(number).unwrap();
            blob(id, 0, preferred(number, 0, 0))
        })
        .collect();
    let slot = chain.next(blobs, vec![]);
    assert!(slot.discarded.is_empty());
    assert_eq!(slot.blocks.len(), MAX_PREFERRED_BLOBS_PER_SLOT);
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
    assert_eq!(slot.blocks[2].info.timestamp, Some(1_001));
    assert_eq!(
        slot.blob(1).reserved_gas_tokens,
        Some(Amount::new(6 * CHECK))
    );
    assert_eq!(chain.reserved(1, 1, 0), None);
    assert_eq!(chain.stored(1), (None, 0), "the entries are deleted");
    let released = funds(&mut chain.runner);
    // The second block's check is escrowed at 11, not 10.
    let escrowed = 6 * CHECK + CHECK + CHECK / 10 * 11;
    assert_eq!(released.registry, before.registry - escrowed);
    assert_eq!(released.bank_account, before.bank_account + escrowed);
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
    assert_eq!(
        slot.blob(3).reserved_gas_tokens,
        Some(Amount::new(CHECK / 10 * 11)),
        "its block is the second: the price may be 11"
    );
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
/// its sender's rollup address, and the blob is dropped, if its stake does not cover the rest.
#[test]
fn an_underfunded_deferred_blob_is_refunded() {
    let mut chain = Chain::new();
    register(&mut chain.runner, 3 * CHECK);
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
    assert_eq!(chain.stored(1), (None, 0), "the entries are deleted");
    assert_eq!(chain.balance_of_u(), held + 2 * CHECK);
    assert_eq!(funds(&mut chain.runner).u, before.u);
}

/// P8-83 (c): an empty batch is charged its decoding and not deferred.
#[test]
fn an_empty_batch_is_not_deferred() {
    let mut chain = chain();
    let data = batch(0);
    let charge = u128::try_from(data.len()).unwrap() * PER_BYTE;
    let slot = chain.next(vec![blob(1, 5, data)], vec![]);
    assert_eq!(reasons(&slot.discarded), [(1, Reason::EmptyBatch)]);
    assert_eq!(chain.reserved(1, 1, 0), None);
    assert_eq!(chain.stored(1), (None, 0));
    assert_eq!(funds(&mut chain.runner).u, Some(BOND - charge));
}

/// P8-83 (b): one sender takes at most 16 of a slot's places; the rest of its blobs pay nothing.
#[test]
fn a_sender_takes_a_capped_number_of_places() {
    let mut chain = chain();
    let max = u8::try_from(MAX_DEFERRED_BLOBS_PER_SENDER_PER_SLOT).unwrap();
    let data = batch(1);
    let charge = u128::try_from(data.len()).unwrap() * PER_BYTE;
    let blobs = (0..=max).map(|id| blob(id, 5, data.clone())).collect();
    let slot = chain.next(blobs, vec![]);
    assert_eq!(reasons(&slot.discarded), [(16, Reason::TooManyDeferred)]);
    let taken = u128::from(max) * (charge + 2 * CHECK);
    assert_eq!(funds(&mut chain.runner).u, Some(BOND - taken));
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

/// §2.12, P8-88: a preferred sequencer that withdraws leaves recovery the same way: its saved
/// blobs are deleted, and the next sequence number stays.
#[test]
fn recovery_drops_saved_preferred_blobs() {
    let mut chain = chain();
    chain.next(vec![own(1, 0, 0)], vec![]);
    chain.next(vec![own(2, 2, 0)], vec![]);
    let saved = |chain: &mut Chain| {
        chain.runner.with_kernel_state(|rt, state| {
            (
                rt.blob_storage.preferred_sequence(state).unwrap(),
                rt.blob_storage.saved_preferred_blob(2, state),
            )
        })
    };
    let (sequence, blob) = saved(&mut chain);
    assert!(sequence.saved.contains(&2) && blob.is_some());

    withdraw_preferred(&mut chain.runner);
    chain.next(vec![], vec![]);
    let (sequence, blob) = saved(&mut chain);
    assert_eq!((sequence.next, sequence.saved.len()), (1, 0));
    assert_eq!(blob, None);
}

/// P8-84: a blob that runs after full blocks is escrowed at the most its block's price can be.
#[test]
fn a_blob_behind_full_blocks_is_escrowed_at_its_blocks_price() {
    let mut chain = chain();
    let mut blobs: Vec<_> = (0..5_u8)
        .map(|number| blob(number + 10, 0, preferred(number.into(), 0, 0)))
        .collect();
    blobs.push(blob(15, 0, preferred(5, 1, 0)));
    blobs.push(blob(1, 5, batch(1)));
    let slot = chain.next_using(blobs, vec![], 100_000_000_000);
    assert_eq!(slot.prices, [10, 11, 12, 13, 14, 15, 16]);
    assert_eq!(slot.shape().last(), Some(&(0, vec![1])));
    assert_eq!(
        slot.blob(1).reserved_gas_tokens,
        Some(Amount::new(CHECK / 10 * 16))
    );
}

/// P8-90: with a block gas limit the elasticity does not divide, full blocks raise the base fee
/// by a little more than `(E − 1) / D`; the escrow is still exactly what its block's price asks.
#[test]
fn the_price_bound_is_exact_for_an_indivisible_gas_limit() {
    // The target is 40 000 gas, so a full block is 254.006 targets above it, not 254.
    const LIMIT: u64 = 255 * 40_000 + 254;
    let gas = |value| GasUnit::<2>::from([value; 2]);
    let params = FeeParams::new(
        gas(LIMIT),
        gas(LIMIT),
        gas(500_000),
        price(1),
        1,
        255,
        Percent::new(10).unwrap(),
    )
    .unwrap();
    let mut chain = Chain {
        runner: runner_with(params, 10_000_000_000_000_000),
        slot: 0,
    };
    let mut blobs: Vec<_> = (0..2_u8)
        .map(|number| blob(number + 10, 0, preferred(number.into(), 0, 0)))
        .collect();
    blobs.push(own(1, 2, 0));
    let slot = chain.next_using(blobs, vec![], LIMIT);
    assert!(slot.discarded.is_empty());
    assert_eq!(slot.prices, [10, 2_550, 650_266]);
    assert_eq!(
        slot.blob(1).reserved_gas_tokens,
        Some(Amount::new(CHECK / 10 * 650_266))
    );
}

/// P8-91: a change of the fee parameters that takes effect inside a slot, scheduled before it,
/// is in the price bound: a blob released after it is escrowed in full.
#[test]
fn a_fee_change_inside_a_slot_is_in_the_price_bound() {
    const ACTIVATE_AT: u64 = 100;
    let mut chain = chain();
    let gas = |value| GasUnit::<2>::from([value; 2]);
    // A denominator of 1: a full block doubles the fee.
    let faster = FeeParams::new(
        gas(100_000_000_000),
        gas(1_000_000_000),
        gas(500_000),
        price(1),
        1,
        2,
        Percent::new(10).unwrap(),
    )
    .unwrap();
    set_fee_params(&mut chain.runner, faster, ACTIVATE_AT);
    // Blocks 1 to 96, three slots of 32 empty batches.
    let empty = |number: u64| {
        let id = u8::try_from(number % 200).unwrap();
        blob(id, 0, preferred(number, 0, 0))
    };
    for slot in 0..3 {
        let numbers = slot * 32..(slot + 1) * 32;
        let slot = chain.next(numbers.map(empty).collect(), vec![]);
        assert_eq!(slot.blocks.len(), 32);
    }
    // Slot 4 defers the blob that slot 5 releases.
    chain.next(vec![blob(201, 5, batch(1))], vec![]);

    let mut blobs: Vec<_> = (96..99).map(empty).collect();
    blobs.push(own(202, 99, 4));
    let slot = chain.next_using(blobs, vec![], 100_000_000_000);
    assert!(slot.discarded.is_empty());
    assert_eq!(slot.prices, [10, 11, 12, 24, 48]);
    assert_eq!(slot.shape().last(), Some(&(0, vec![201])));
    assert_eq!(
        slot.blob(201).reserved_gas_tokens,
        Some(Amount::new(CHECK / 10 * 48))
    );
}

/// P8-92: registered senders' bytes leave room for the emergency registrations, whether the
/// slot's blobs run or wait.
#[test]
fn registered_bytes_leave_room_for_registrations() {
    let registration = borsh::to_vec(&tx(10)).unwrap();
    // A registered batch blob of `len` bytes.
    let sized = |id, len: usize| {
        let overhead = borsh::to_vec(&vec![tx(len)]).unwrap().len() - len;
        let data = borsh::to_vec(&vec![tx(len - overhead)]).unwrap();
        assert_eq!(data.len(), len);
        blob(id, 5, data)
    };
    for advance in [0, 2] {
        let mut chain = chain();
        chain.next(vec![], vec![]);
        // Five blobs take what registered senders may; a sixth of 5 000 bytes, before the
        // registration in DA order, would take what is kept for it.
        let mut blobs = vec![own(1, 0, advance)];
        blobs.extend((2..7).map(|id| sized(id, REGISTERED_BUDGET / 5)));
        blobs.push(sized(7, 5_000));
        blobs.push(blob(9, 9, registration.clone()));
        let slot = chain.next(blobs, vec![]);
        assert_eq!(reasons(&slot.discarded), [(7, Reason::OutOfCapacity)]);
        if advance == 0 {
            assert_eq!(chain.stored(2), (Some(6), 6));
        } else {
            assert_eq!(slot.ids(), [1, 2, 3, 4, 5, 6, 9]);
        }
    }
}

/// Defers `da(5)`'s one-transaction batch (id 1) in slot 1, then raises the base fee past twice
/// what it was with 30 slots of full blocks.
fn defer_then_raise_the_price(chain: &mut Chain) {
    chain.next(vec![blob(1, 5, batch(1))], vec![]);
    for number in 0..30 {
        let empty = blob(2, 0, preferred(number, 0, 0));
        chain.next_using(vec![empty], vec![], 100_000_000_000);
    }
}

/// P8-84: a deferred blob whose price rose past its reservation takes the rest from its active
/// sender's stake and runs.
#[test]
fn a_deferred_blob_is_topped_up_from_the_stake() {
    let mut chain = chain();
    defer_then_raise_the_price(&mut chain);
    let before = funds(&mut chain.runner);
    let slot = chain.next_using(
        vec![blob(3, 0, preferred(30, 1, 0))],
        vec![],
        100_000_000_000,
    );
    assert!(slot.discarded.is_empty());
    assert_eq!(slot.shape(), [(1, vec![3]), (0, vec![1])]);
    // One check at the release block's price.
    let needed = CHECK / 10 * slot.prices[1];
    assert!(needed > 2 * CHECK);
    assert_eq!(slot.blob(1).reserved_gas_tokens, Some(Amount::new(needed)));
    let after = funds(&mut chain.runner);
    assert_eq!(after.u, before.u.map(|stake| stake - (needed - 2 * CHECK)));
    assert_eq!(after.bank_account, before.bank_account + needed);
    assert_eq!(chain.reserved(1, 1, 0), None);
}

/// P8-84: a slashed sender has no stake to top up from: its blob is dropped and refunded.
#[test]
fn a_slashed_senders_underfunded_blob_is_refunded() {
    let mut chain = chain();
    defer_then_raise_the_price(&mut chain);
    chain.runner.with_kernel_state(|rt, state| {
        rt.sequencer_registry
            .slash_sequencer(&da(5), state)
            .unwrap();
    });
    let held = chain.balance_of_u();
    let slot = chain.next(vec![blob(3, 0, preferred(30, 1, 0))], vec![]);
    assert_eq!(
        reasons(&slot.discarded),
        [(1, Reason::InsufficientReservedGas)]
    );
    assert_eq!(slot.ids(), [3]);
    assert_eq!(chain.balance_of_u(), held + 2 * CHECK);
    assert_eq!(chain.stored(1), (None, 0));
}

/// P8-87: proofs count toward the slot's cap like batches.
#[test]
fn proofs_count_toward_the_slots_cap() {
    let mut chain = chain();
    // Twenty pairs of a proof and an empty batch.
    let (mut batches, mut proofs) = (Vec::new(), Vec::new());
    for pair in 0..20_u8 {
        let number = u64::from(pair) * 2;
        proofs.push(blob(pair, 0, preferred_proof(number, 1)));
        batches.push(blob(100 + pair, 0, preferred(number + 1, 0, 0)));
    }
    let slot = chain.next(batches, proofs);
    assert!(slot.discarded.is_empty());
    assert_eq!(slot.ids().len(), MAX_PREFERRED_BLOBS_PER_SLOT);
    assert_eq!(slot.blocks.len(), 16);
    assert_eq!(chain.next(vec![], vec![]).ids().len(), 8);
}

/// P8-87: 32 proofs with no batch among them are dropped, so that the sequence goes on.
#[test]
fn a_cap_of_proofs_with_no_batch_is_dropped() {
    let mut chain = chain();
    let proofs = (0..33_u8)
        .map(|number| blob(number, 0, preferred_proof(number.into(), 1)))
        .collect();
    let slot = chain.next(vec![blob(100, 0, preferred(33, 0, 0))], proofs);
    assert!(slot.blocks.is_empty());
    let dropped: Vec<_> = (0..32_u8).map(|id| (id, Reason::TooManyDeferred)).collect();
    assert_eq!(reasons(&slot.discarded), dropped);
    assert_eq!(chain.next(vec![], vec![]).shape(), [(0, vec![32, 100])]);
}

/// P8-88: a preferred sequencer short of stake loses its proof and its batch, but the batch's
/// block is made with its increase, and what it made visible runs.
#[test]
fn a_preferred_sequencer_short_of_stake_still_makes_its_blocks() {
    let mut chain = chain();
    chain.next(vec![blob(1, 5, batch(1))], vec![]);
    // 49 checks leave less than one of the bond's 50.
    let slot = chain.next(
        vec![
            blob(2, 0, preferred(0, 0, 49)),
            blob(4, 0, preferred(2, 1, 1)),
        ],
        vec![blob(3, 0, preferred_proof(1, 1))],
    );
    assert_eq!(
        reasons(&slot.discarded),
        [
            (3, Reason::SenderInsufficientStake),
            (4, Reason::SenderInsufficientStake),
        ]
    );
    assert_eq!(slot.shape(), [(0, vec![2]), (1, vec![]), (0, vec![1])]);
}

/// P8-88: three slots' deferred blobs released by two blocks of one slot.
#[test]
fn releases_follow_the_batch_that_makes_them_visible() {
    let mut chain = chain();
    for id in 1..=3 {
        chain.next(vec![blob(id, 5, batch(1))], vec![]);
    }
    let slot = chain.next(vec![own(10, 0, 2), own(11, 1, 1)], vec![]);
    assert!(slot.discarded.is_empty());
    assert_eq!(
        slot.shape(),
        [(2, vec![10]), (0, vec![1, 2]), (1, vec![11]), (0, vec![3]),]
    );
    for stored_at in 1..=3 {
        assert_eq!(chain.stored(stored_at), (None, 0));
    }
}

/// §2.13: a blob too large to store is discarded with no charge.
#[test]
fn a_blob_too_large_to_store_is_not_deferred() {
    let mut chain = chain();
    let before = funds(&mut chain.runner);
    let large = blob(1, 5, vec![0; MAX_STORED_BLOB_BYTES + 1]);
    let slot = chain.next(vec![large], vec![]);
    assert_eq!(reasons(&slot.discarded), [(1, Reason::TooLargeToDefer)]);
    assert_eq!(funds(&mut chain.runner), before);
}

/// P8-83 (a) and §2.13: the blob past the slot's 128 places is discarded with no charge, and
/// emergency registrations keep their own 5 places beside them.
#[test]
fn registrations_keep_their_places_in_a_full_slot() {
    let mut chain = Chain::new();
    // Nine sequencers: eight fill the slot.
    for byte in 20..29 {
        register_at(&mut chain.runner, byte, 40 * CHECK);
    }
    let per_sender = u8::try_from(MAX_DEFERRED_BLOBS_PER_SENDER_PER_SLOT).unwrap();
    let data = batch(1);
    let mut blobs: Vec<_> = (0..128_u8)
        .map(|id| blob(id, 20 + id / per_sender, data.clone()))
        .collect();
    assert_eq!(blobs.len(), MAX_DEFERRED_BLOBS_PER_SLOT as usize);
    blobs.push(blob(128, 28, data.clone()));
    let registration = borsh::to_vec(&tx(10)).unwrap();
    blobs.extend((130..136).map(|id| blob(id, 9, registration.clone())));

    let slot = chain.next(blobs, vec![]);
    assert_eq!(
        reasons(&slot.discarded),
        [
            (128, Reason::TooManyDeferred),
            (135, Reason::MaxAllowedUnregisteredBlobs),
        ]
    );
    assert_eq!(chain.stored(1), (Some(133), 133));
    let stake = chain.runner.query(|rt, state| {
        rt.sequencer_registry
            .sender_balance(&da(28), state)
            .unwrap()
    });
    assert_eq!(stake, Some(Amount::new(40 * CHECK)), "no charge");
    assert_eq!(chain.next(vec![own(200, 0, 2)], vec![]).ids().len(), 134);
    assert_eq!(chain.stored(1), (None, 0));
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
        let mut chain = Chain::new();
        // Enough for every reservation the steps can make.
        register(&mut chain.runner, 200 * CHECK);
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
                prop_assert!(
                    !waiting.contains_key(&dropped.hash.0[0]),
                    "a waiting blob was discarded: {dropped:?}"
                );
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
