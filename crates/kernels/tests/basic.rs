//! [`BasicKernel`](selendra_kernels::BasicKernel) slot by slot: one block per DA slot with every
//! selected blob, the versions, the visible hash and the operating mode. Ports of upstream's
//! based-sequencing tests (d9bd0556a), adapted to run on the kernel without the state
//! transition function.

mod common;

use common::*;
use selendra_interface::stf::BlobDiscardReason as Reason;
use selendra_modules_api::test_utils::context as sender_context;
use selendra_modules_api::{
    ChainState, HasKernel, KernelOperatingMode, OperatingMode, RollupBlockInfo,
};
use selendra_operating_mode::{CallMessage, MIN_MODE_SWITCH_LEAD, OperatingModeModule};
use selendra_state::{BorshCodec, Prefix, StateValue};

fn mode(runner: &mut Runner) -> OperatingMode {
    runner.with_kernel_state(|rt, state| rt.kernel().operating_mode(state))
}

/// Upstream `store_and_retrieve_standard_basic_kernel`: each slot's blobs run in that slot's one
/// block, in DA order.
#[test]
fn store_and_retrieve_standard_basic_kernel() {
    let mut runner = runner();
    let slots: [&[u8]; 3] = [&[0, 1, 2], &[3], &[4]];
    for (number, ids) in (1..).zip(slots) {
        let batches = ids.iter().map(|id| blob(*id, 0, batch(1))).collect();
        let slot = run_slot(&mut runner, root(1), batches, Vec::new());
        assert_eq!(slot.ids(), ids);
        assert!(slot.discarded.is_empty());
        slot.assert_versions(number);
    }
}

/// Upstream `check_blob_selection2`: the blobs past the size budget are discarded, the others run
/// in the slot's block. Proofs stand for the large blobs: a batch that size is escrowed per
/// transaction.
#[test]
fn check_blob_selection2() {
    let mut runner = runner();

    let first = run_slot(
        &mut runner,
        root(1),
        Vec::new(),
        vec![
            blob(1, 0, proof(20)),
            blob(2, 0, proof(45)),
            blob(3, 0, proof(10)),
            blob(4, 0, proof(BUDGET)),
        ],
    );
    assert_eq!(first.ids(), [1, 2, 3]);
    assert_eq!(first.reasons(), [(4, Reason::OutOfCapacity)]);

    // The first blob is bigger than the budget: the next one still runs.
    let second = run_slot(
        &mut runner,
        root(2),
        Vec::new(),
        vec![blob(5, 0, proof(BUDGET)), blob(6, 0, proof(50))],
    );
    assert_eq!(second.ids(), [6]);
    assert_eq!(second.reasons(), [(5, Reason::OutOfCapacity)]);

    // The edge: a blob of exactly the budget leaves no room.
    let third = run_slot(
        &mut runner,
        root(3),
        Vec::new(),
        vec![
            blob(7, 0, proof(REGISTERED_BUDGET - 4)),
            blob(8, 0, proof(50)),
        ],
    );
    assert_eq!(third.ids(), [7]);
    assert_eq!(third.reasons(), [(8, Reason::OutOfCapacity)]);

    let fourth = run_slot(&mut runner, root(4), Vec::new(), Vec::new());
    assert!(fourth.ids().is_empty());
    fourth.assert_versions(4);
}

/// Upstream `blobs_from_non_registered_sequencers_base_sequencing`: the emergency registrations
/// up to the cap run with the registered blobs; the rest of an unregistered sender's blobs are
/// discarded, each with its reason.
#[test]
fn blobs_from_non_registered_sequencers_base_sequencing() {
    let mut runner = runner();
    let mut batches: Vec<_> = (1..=4).map(|id| blob(id, 0, batch(1))).collect();
    batches.push(blob(5, 9, vec![0; 1001]));
    batches.push(blob(6, 9, vec![0xff; 100]));
    // The undecodable one counts towards the five; the oversized one does not.
    batches.extend((7..=11).map(|id| blob(id, 9, registration())));
    let proofs = vec![blob(12, 9, proof(1))];

    let slot = run_slot(&mut runner, root(1), batches, proofs);
    assert_eq!(slot.ids(), [1, 2, 3, 4, 7, 8, 9, 10]);
    assert_eq!(
        slot.reasons(),
        [
            (5, Reason::EmergencyRegistrationTooLarge),
            (6, Reason::InvalidSerialization),
            (11, Reason::MaxAllowedUnregisteredBlobs),
            (12, Reason::SenderInsufficientStake),
        ]
    );
}

/// Upstream `forced_registration_first_on_same_slot_as_preferred_blob`, without a preferred path:
/// a registration and a registered sender's batch of the same slot both run, in DA order.
#[test]
fn forced_registration_first_on_same_slot_as_a_registered_batch() {
    let mut runner = runner();
    let batches = vec![blob(1, 9, registration()), blob(2, 0, batch(0))];
    let slot = run_slot(&mut runner, root(1), batches, Vec::new());
    assert_eq!(slot.ids(), [1, 2]);
    assert!(slot.discarded.is_empty());
}

/// Upstream `chain_state_kernel_updates_basic_kernel`: after `n` slots the true slot, the visible
/// slot and the rollup height are all `n`.
#[test]
fn chain_state_kernel_updates_basic_kernel() {
    let mut runner = runner();
    for number in 1..=10 {
        let batches = vec![blob(1, 0, batch(1))];
        run_slot(&mut runner, root(1), batches, Vec::new()).assert_versions(number);
    }
}

#[test]
fn chain_id_and_block_time_are_chain_states() {
    let mut runner = runner();
    run_slot(&mut runner, root(1), Vec::new(), Vec::new());
    let (kernel, chain_state) = runner.with_kernel_state(|rt, state| {
        let kernel = rt.kernel();
        let facts = (kernel.chain_id(state), kernel.block_timestamp(state));
        let chain_state = &rt.chain_state;
        (
            facts,
            (
                ChainState::chain_id(chain_state, state),
                ChainState::block_timestamp(chain_state, state),
            ),
        )
    });
    assert_eq!(kernel, chain_state);
    assert_eq!(kernel.0, Some(1961));
    assert!(kernel.1.is_some());
}

/// Upstream `visible_hash_basic_kernel`: each block's visible hash is the previous slot's root,
/// so it changes every slot.
#[test]
fn visible_hash_basic_kernel() {
    let mut runner = runner();
    for number in 1..=10 {
        let slot = run_slot(&mut runner, root(number), Vec::new(), Vec::new());
        assert_eq!(slot.visible_hashes, [root(number)]);
    }
}

#[test]
fn an_empty_slot_makes_exactly_one_block() {
    let mut runner = runner();
    let slot = run_slot(&mut runner, root(1), Vec::new(), Vec::new());
    assert_eq!(
        slot.block().info,
        RollupBlockInfo {
            visible_slot_number_increase: 1,
            timestamp: None,
        }
    );
    assert!(slot.block().blobs.is_empty());
    assert!(slot.discarded.is_empty());
    slot.assert_versions(1);
}

/// The blobs and the discards are exactly blob-storage's, run on a twin state.
#[test]
fn the_selection_is_blob_storages() {
    let blobs = || {
        let batches = vec![
            blob(1, 9, vec![0xff; 100]),
            blob(2, 0, batch(2)),
            blob(3, 9, registration()),
            blob(4, 0, vec![0; BUDGET + 1]),
        ];
        let proofs = vec![blob(5, 0, proof(3)), blob(6, 9, proof(1))];
        (batches, proofs)
    };
    let (mut batches, mut proofs) = blobs();
    let (selected, discarded) = runner().with_kernel_state(|rt, state| {
        let blobs = selendra_interface::da::RelevantBlobIters {
            proof_blobs: proofs.as_mut_slice(),
            batch_blobs: batches.as_mut_slice(),
        };
        rt.blob_storage.select_blobs_in_da_order(blobs, state)
    });
    let (batches, proofs) = blobs();
    let slot = run_slot(&mut runner(), root(1), batches, proofs);
    assert_eq!(slot.block().blobs, selected);
    assert_eq!(slot.discarded, discarded);
    assert_eq!(slot.ids(), [2, 3, 5]);
}

#[test]
fn a_visible_lag_is_caught_up_in_one_block() {
    let mut runner = runner();
    for number in 1..=3 {
        runner.with_kernel_state(|rt, state| {
            let header = selendra_mock_da::MockBlockHeader::from_height(number);
            rt.chain_state.synchronize_chain(&header, &root(1), state);
            let info = RollupBlockInfo {
                visible_slot_number_increase: 0,
                timestamp: None,
            };
            rt.chain_state.begin_rollup_block(&info, state);
            rt.chain_state.end_rollup_block(&gas(0), state);
        });
    }
    let slot = run_slot(&mut runner, root(2), Vec::new(), Vec::new());
    assert_eq!(slot.block().info.visible_slot_number_increase, 4);
    assert_eq!(slot.true_slot.get(), 4);
    assert_eq!(slot.visible.get(), 4);
}

/// The operating-mode module's begin hook applies the scheduled switch; the kernel reads it.
#[test]
fn operating_mode_is_the_modules() {
    let mut runner = runner();
    assert_eq!(mode(&mut runner), OperatingMode::Operator);

    let activate_at = runner.height().saturating_add(MIN_MODE_SWITCH_LEAD);
    runner
        .call_module::<OperatingModeModule<S>>(
            CallMessage::ScheduleSwitch { activate_at },
            &sender_context::<S>(addr(A)),
        )
        .expect_committed();
    runner.advance_blocks(MIN_MODE_SWITCH_LEAD - 1);
    assert_eq!(mode(&mut runner), OperatingMode::Operator);
    runner.next_block();
    assert_eq!(mode(&mut runner), OperatingMode::Zk);
}

/// Corrupt state only: genesis sets the mode.
#[test]
fn operating_mode_without_a_mode_is_operator() {
    let mut runner = runner();
    let mut item = StateValue::<OperatingMode>::with_codec(Prefix::new(9, 0), BorshCodec);
    runner.with_block_state(|_, state| {
        assert_eq!(item.get(state), Ok(Some(OperatingMode::Operator)));
        let Ok(()) = item.delete(state);
    });
    assert_eq!(mode(&mut runner), OperatingMode::Operator);
}

/// P8-50: the gas a block used reaches chain-state through the kernel's `end_rollup_block`, and
/// moves the next block's base fee. A full block (twice the target) raises it; an empty one
/// cannot lower it from [`PRICE`] (the change rounds to zero).
#[test]
fn the_gas_a_block_used_moves_the_next_base_fee() {
    let next_base_fee = |gas_used| {
        let mut runner = runner();
        let first = run_slot_using(&mut runner, root(1), Vec::new(), Vec::new(), gas_used);
        assert_eq!(first.base_fees, [price(PRICE)]);
        run_slot(&mut runner, root(2), Vec::new(), Vec::new()).base_fees
    };
    assert_eq!(next_base_fee(gas(0)), [price(PRICE)]);
    assert_eq!(next_base_fee(gas(100_000_000_000)), [price(PRICE + 1)]);
}
