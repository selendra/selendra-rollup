//! The kernel's methods, `ChainInfo` and the getters.

mod common;

use common::*;
use selendra_fee_params::{CallMessage, FeeParamsModule, MIN_ACTIVATION_LEAD, next_base_fee};
use selendra_interface::common::{RollupHeight, SlotNumber, VisibleSlotNumber};
use selendra_interface::da::BlockHeaderTrait;
use selendra_modules_api::test_utils::context;
use selendra_modules_api::{
    BlockGasInfo, ChainInfo, ChainState, GasArray, GasPrice, GasUnit, Kernel, KernelStateAccessor,
    PrivilegedKernelAccessor,
};
use selendra_state::CheckpointVersions;

/// The earliest activation of a change scheduled by the runner's first call.
const EARLIEST: u64 = 1 + MIN_ACTIVATION_LEAD;

/// Begins blocks that use the gas target, which leaves the base fee as it is, until the next
/// block to begin is at `height`.
fn advance_to(runner: &mut Runner, height: u64) {
    let current = |runner: &mut Runner| {
        runner
            .query(|rt, state| rt.chain_state.rollup_height(state))
            .map_or(0, |height| height.get())
    };
    while current(runner) + 1 < height {
        begin(runner, block(0, None));
        end(runner, 50_000_000_000);
    }
}

fn read_versions(runner: &mut Runner) -> CheckpointVersions {
    runner.with_kernel_state(|rt, state| {
        let mut versions = None;
        state.refresh_versions(|reader| {
            let read = Kernel::<S>::read_versions(&rt.chain_state, reader);
            versions = Some(read);
            read
        });
        assert_eq!(
            Some(state.true_slot_number()),
            versions.map(|v| v.true_slot_number)
        );
        versions.unwrap()
    })
}

#[test]
fn read_versions_reads_chain_states_items() {
    let mut runner = runner();
    assert_eq!(read_versions(&mut runner), CheckpointVersions::GENESIS);
    for _ in 0..3 {
        sync(&mut runner, &header_at(T), root(1));
    }
    begin(&mut runner, block(2, None));
    assert_eq!(
        read_versions(&mut runner),
        CheckpointVersions {
            true_slot_number: SlotNumber::new(3),
            visible_slot_number: VisibleSlotNumber::new_dangerous(2),
            rollup_height: RollupHeight::new(1),
        }
    );
}

#[test]
fn synchronize_chain_records_the_slot() {
    let mut runner = runner();
    for (slot, millis, secs) in [
        (1, 5_999, 5),
        (2, 6_000, 6),
        (3, -1, 0),
        (4, i64::MIN, 0),
        (5, i64::MAX, 9_223_372_036_854_775),
    ] {
        sync(
            &mut runner,
            &header(millis),
            root(u8::try_from(slot).unwrap()),
        );
        runner.with_kernel_state(|rt, state| {
            assert_eq!(rt.chain_state.true_slot_number(state).get(), slot);
            assert_eq!(
                slot_root(state, slot),
                Some(root(u8::try_from(slot).unwrap()))
            );
            assert_eq!(slot_da_time(state, slot), Some(secs), "{millis}");
        });
    }
}

#[test]
fn the_true_slot_saturates() {
    let mut runner = runner();
    runner.with_kernel_state(|_, state| set_true_slot(state, SlotNumber::MAX));
    sync(&mut runner, &header_at(T), root(9));
    runner.with_kernel_state(|rt, state| {
        assert_eq!(rt.chain_state.true_slot_number(state), SlotNumber::MAX);
        assert_eq!(slot_root(state, u64::MAX), Some(root(9)));
    });
}

#[test]
fn the_visible_slot_never_passes_the_true_one() {
    let mut runner = runner();
    for _ in 0..5 {
        sync(&mut runner, &header_at(T), root(1));
    }
    for (number, (increase, visible)) in
        (1..).zip([(0, 0), (1, 1), (1, 2), (0, 2), (100, 5), (u64::MAX, 5)])
    {
        begin(&mut runner, block(increase, None));
        runner.with_kernel_state(|rt, state| {
            let chain_state = &rt.chain_state;
            assert_eq!(
                chain_state.rollup_height(state),
                Some(RollupHeight::new(number))
            );
            assert_eq!(
                chain_state.visible_slot_number(state),
                Some(VisibleSlotNumber::new_dangerous(visible)),
                "increase {increase}"
            );
        });
    }
}

#[test]
fn block_time_is_monotone_and_bounded_by_the_da_time() {
    let mut runner = runner();
    sync(&mut runner, &header_at(T + 100), root(1));
    // Every block stays on visible slot 0, whose floor (genesis) is below every value here.
    begin(&mut runner, block(0, Some(T + 10)));
    let mut time = |da: i64, claimed: Option<u64>| {
        sync(&mut runner, &header(da), root(1));
        begin(&mut runner, block(0, claimed));
        runner
            .query(|rt, state| ChainInfo::block_timestamp(&rt.chain_state, state))
            .unwrap()
    };
    let da = |secs: u64| i64::try_from(secs).unwrap() * 1000;
    // Inside `[parent, da]`.
    assert_eq!(time(da(T + 100), Some(T + 20)), T + 20);
    // Above the DA time.
    assert_eq!(time(da(T + 100), Some(u64::MAX)), T + 100);
    // Below the parent.
    assert_eq!(time(da(T + 200), Some(0)), T + 100);
    // No claim: the DA time.
    assert_eq!(time(da(T + 200), None), T + 200);
    // The DA time goes backwards.
    assert_eq!(time(da(T + 50), None), T + 200);
    assert_eq!(time(da(T + 50), Some(T + 300)), T + 200);
    // A negative DA time.
    assert_eq!(time(-1, None), T + 200);
    assert_eq!(time(-1, Some(T + 300)), T + 200);
}

/// P8-31: the visible slot's DA time is a floor, over the claim and over the current DA time,
/// but never below the parent's.
#[test]
fn block_time_is_at_least_the_visible_slots_da_time() {
    let mut runner = runner();
    for secs in [T + 100, T + 400, T + 600, T + 500] {
        sync(&mut runner, &header_at(secs), root(1));
    }
    let mut time = |increase, claimed| {
        begin(&mut runner, block(increase, claimed));
        runner
            .query(|rt, state| ChainInfo::block_timestamp(&rt.chain_state, state))
            .unwrap()
    };
    // A claim of 0: the floor, above the parent.
    assert_eq!(time(1, Some(0)), T + 100);
    // Visible slot 3: its DA time is above the current one (DA time went backwards).
    assert_eq!(time(2, None), T + 600);
    // Visible slot 4: the parent is above the floor.
    assert_eq!(time(1, Some(0)), T + 600);
}

/// P8-31: a sequencer claiming 0 in every block cannot freeze the time while it advances the
/// visible slot.
#[test]
fn a_zero_claim_follows_the_visible_slots_da_time() {
    let mut runner = runner();
    for slot in 1..=5 {
        sync(&mut runner, &header_at(T + 20 * slot), root(1));
    }
    for visible in 1..=8 {
        sync(&mut runner, &header_at(T + 20 * (5 + visible)), root(1));
        begin(&mut runner, block(1, Some(0)));
        let time = runner.query(|rt, state| ChainInfo::block_timestamp(&rt.chain_state, state));
        assert_eq!(time, Some(T + 20 * visible));
    }
}

#[test]
fn base_fee_follows_the_parents_usage_and_the_params_at_the_height() {
    let mut runner = runner();
    // Scheduled for chain-state's third block of those below.
    runner
        .call_module::<FeeParamsModule<S>>(
            CallMessage::SetFeeParams {
                params: other_params(),
                activate_at: RollupHeight::new(EARLIEST),
            },
            &context(addr(A)),
        )
        .expect_committed();
    advance_to(&mut runner, EARLIEST - 2);

    let first = begin(&mut runner, block(0, None));
    assert_eq!(
        first,
        BlockGasInfo::new(devnet_params().block_gas_limit(), price(INITIAL_BASE_FEE))
    );

    let mut parent = first;
    for (height, (used, params)) in (EARLIEST - 1..).zip([
        (80_000_000_000, devnet_params()),
        (100_000_000_000, other_params()),
        (200_000_000_000, other_params()),
    ]) {
        end(&mut runner, used);
        parent.update_gas_used(gas(used));
        runner.with_kernel_state(|_, state| assert_eq!(block_gas(state), Some(parent.clone())));
        let next = begin(&mut runner, block(0, None));
        let expected = next_base_fee(&parent, &params);
        // P8-33: at the activation height, the old parameters would give another fee.
        if height == EARLIEST {
            assert_ne!(expected, next_base_fee(&parent, &devnet_params()));
        }
        assert_ne!(expected, *parent.base_fee_per_gas());
        assert_eq!(next, BlockGasInfo::new(params.block_gas_limit(), expected));
        parent = next;
    }
}

/// P8-37: the next block's base fee, read before it begins, is the one it then gets: after a
/// full and an empty parent, with new parameters scheduled at its height, and with no parent.
#[test]
fn next_base_fee_is_the_fee_of_the_block_that_begins() {
    let next_then_begin = |runner: &mut Runner| {
        let next =
            runner.with_kernel_state(|rt, state| rt.chain_state.next_base_fee_per_gas(state));
        let info = begin(runner, block(0, None));
        assert_eq!(*info.base_fee_per_gas(), next);
        next
    };
    let mut runner = runner();
    // A higher floor from `EARLIEST` on.
    runner
        .call_module::<FeeParamsModule<S>>(
            CallMessage::SetFeeParams {
                params: other_params(),
                activate_at: RollupHeight::new(EARLIEST),
            },
            &context(addr(A)),
        )
        .expect_committed();

    // No parent.
    let first = next_then_begin(&mut runner);
    assert_eq!(first, price(INITIAL_BASE_FEE));
    // After a full block.
    end(&mut runner, 100_000_000_000);
    let second = next_then_begin(&mut runner);
    assert_ne!(second, first);
    // After an empty one.
    end(&mut runner, 0);
    let third = next_then_begin(&mut runner);
    assert_ne!(third, second);
    // At the activation height.
    end(&mut runner, 50_000_000_000);
    advance_to(&mut runner, EARLIEST);
    let fourth = next_then_begin(&mut runner);
    assert_eq!(fourth, other_params().min_base_fee_per_gas());
}

/// DA slots without rollup blocks do not decay the base fee.
#[test]
fn no_decay_over_empty_slots() {
    let fee_after = |empty_slots: u64| {
        let mut runner = runner();
        sync(&mut runner, &header_at(T), root(1));
        begin(&mut runner, block(1, None));
        end(&mut runner, 1);
        for slot in 0..empty_slots {
            sync(&mut runner, &header_at(T + 20 * slot), root(1));
        }
        sync(&mut runner, &header_at(T + 1_000), root(1));
        *begin(&mut runner, block(u64::MAX, None)).base_fee_per_gas()
    };
    assert_eq!(fee_after(10), fee_after(0));
}

#[test]
fn without_params_the_parents_limit_and_fee_are_kept() {
    let mut runner = runner();
    let first = begin(&mut runner, block(0, None));
    end(&mut runner, 1);
    runner.with_kernel_state(|_, state| delete_fee_params_item(state, 0));
    assert_eq!(begin(&mut runner, block(0, None)), first);
}

#[test]
fn without_params_or_parent_no_transaction_fits() {
    let mut runner = runner();
    runner.with_kernel_state(|_, state| delete_fee_params_item(state, 0));
    assert_eq!(
        begin(&mut runner, block(0, None)),
        BlockGasInfo::new(GasUnit::ZEROED, GasPrice::ZEROED)
    );
}

#[test]
fn without_an_initial_base_fee_the_floor_is_used() {
    let mut runner = runner();
    runner.with_kernel_state(|_, state| delete_fee_params_item(state, 1));
    let params = devnet_params();
    assert_eq!(
        begin(&mut runner, block(0, None)),
        BlockGasInfo::new(params.block_gas_limit(), params.min_base_fee_per_gas())
    );
}

#[test]
fn ending_without_a_block_writes_nothing() {
    let mut runner = runner();
    end(&mut runner, 5);
    runner.with_kernel_state(|_, state| assert_eq!(block_gas(state), None));
}

#[test]
fn visible_hash_is_the_root_before_the_visible_slot() {
    let mut runner = runner();
    for slot in 1..=4 {
        sync(&mut runner, &header_at(T), root(slot));
    }
    // Visible 0: the genesis root.
    assert_eq!(visible_hash(&mut runner), root(1));
    begin(&mut runner, block(3, None));
    assert_eq!(visible_hash(&mut runner), root(3));
    // Another block of the same visible slot.
    begin(&mut runner, block(0, None));
    assert_eq!(visible_hash(&mut runner), root(3));
    runner.with_kernel_state(|rt, state| {
        assert_eq!(rt.chain_state.genesis_root(state), Some(root(1)));
        // A missing entry: the genesis root.
        let Ok(()) = slot_roots().delete(&SlotNumber::new(3), state);
        assert_eq!(rt.chain_state.visible_hash(state), root(1));
        // Neither: the zero root.
        let Ok(()) = slot_roots().delete(&SlotNumber::ONE, state);
        assert_eq!(rt.chain_state.visible_hash(state), zero_root());
    });
}

#[test]
fn chain_info_is_the_current_blocks() {
    let (mut runtime, mut checkpoint) = genesis_at(7_000);
    let state = &mut KernelStateAccessor::new(&mut checkpoint);
    let chain_state = &mut runtime.chain_state;
    // P8-30: before the first block, the initial base fee.
    assert_eq!(
        chain_state.base_fee_per_gas(state),
        Some(price(INITIAL_BASE_FEE))
    );
    assert_eq!(ChainInfo::block_timestamp(chain_state, state), Some(7));
    // The kernel's methods give the same.
    assert_eq!(ChainState::block_timestamp(chain_state, state), Some(7));
    assert_eq!(ChainState::chain_id(chain_state, state), Some(CHAIN_ID));
    chain_state.synchronize_chain(&header_at(9), &root(1), state);
    chain_state.begin_rollup_block(&block(0, Some(8)), state);
    chain_state.end_rollup_block(&gas(100_000_000_000), state);
    chain_state.begin_rollup_block(&block(0, Some(8)), state);
    // The current block's, no longer the initial one.
    let current = *block_gas(state).unwrap().base_fee_per_gas();
    assert_ne!(current, price(INITIAL_BASE_FEE));
    assert_eq!(chain_state.base_fee_per_gas(state), Some(current));
    assert_eq!(ChainInfo::block_timestamp(chain_state, state), Some(8));
}

/// On state genesis never wrote, everything has its documented answer.
#[test]
fn empty_state() {
    let mut runtime = Rt::<S>::default();
    let mut checkpoint = empty_checkpoint();
    let state = &mut KernelStateAccessor::new(&mut checkpoint);
    let chain_state = &mut runtime.chain_state;

    assert_eq!(chain_state.true_slot_number(state), SlotNumber::GENESIS);
    assert_eq!(chain_state.rollup_height(state), None);
    assert_eq!(chain_state.visible_slot_number(state), None);
    assert_eq!(chain_state.chain_id(state), None);
    assert_eq!(chain_state.genesis_root(state), None);
    assert_eq!(chain_state.inner_code_commitment(state), None);
    assert_eq!(chain_state.outer_code_commitment(state), None);
    assert_eq!(chain_state.base_fee_per_gas(state), None);
    assert_eq!(ChainInfo::block_timestamp(chain_state, state), None);
    assert_eq!(ChainState::block_timestamp(chain_state, state), None);
    assert_eq!(ChainState::chain_id(chain_state, state), None);
    assert_eq!(chain_state.visible_hash(state), zero_root());
    chain_state.end_rollup_block(&gas(1), state);
    assert_eq!(block_gas(state), None);

    let info = chain_state.begin_rollup_block(&block(u64::MAX, Some(u64::MAX)), state);
    assert_eq!(info, BlockGasInfo::new(GasUnit::ZEROED, GasPrice::ZEROED));
    assert_eq!(height(state), Some(RollupHeight::new(1)));
    assert_eq!(visible_slot(state), Some(VisibleSlotNumber::GENESIS));
    assert_eq!(block_time(state), Some(0));
}

/// S11b: the DA hash of every slot is recorded, and it and the slot roots are read only up to
/// the visible slot.
#[test]
fn slot_hashes_are_recorded_and_read_up_to_the_visible_slot() {
    let mut runner = runner();
    for slot in 1..=3 {
        sync(
            &mut runner,
            &header_at(T + slot),
            root(u8::try_from(slot).unwrap()),
        );
    }
    // The visible slot is 2.
    begin(&mut runner, block(2, None));
    read_versions(&mut runner);
    runner.with_kernel_state(|rt, state| {
        let chain_state = &rt.chain_state;
        assert_eq!(
            chain_state.visible_slot_hash(SlotNumber::GENESIS, state),
            Ok(None)
        );
        for slot in 1..=2 {
            let number = SlotNumber::new(slot);
            assert_eq!(
                chain_state.visible_slot_hash(number, state),
                Ok(Some(header_at(T + slot).hash()))
            );
            assert_eq!(
                chain_state.visible_slot_root(number, state),
                Ok(Some(root(u8::try_from(slot).unwrap())))
            );
        }
        // Recorded, but past the visible slot.
        assert_eq!(
            chain_state.visible_slot_hash(SlotNumber::new(3), state),
            Ok(None)
        );
        assert_eq!(
            chain_state.visible_slot_root(SlotNumber::new(3), state),
            Ok(None)
        );
    });
}

/// P8-91: a pending change that would slow the fee's rise can still be replaced before it
/// applies, so the bound keeps to the current rule where that gives more.
#[test]
fn the_fee_bound_holds_when_a_pending_change_is_replaced() {
    let mut runner = runner();
    let current = devnet_params();
    // An elasticity of 1: full blocks would not raise the fee.
    let slower = selendra_fee_params::FeeParams::new(
        current.block_gas_limit(),
        current.max_tx_gas(),
        current.max_forced_tx_gas(),
        current.min_base_fee_per_gas(),
        current.base_fee_max_change_denominator(),
        1,
        current.percent_base_fee_to_burn(),
    )
    .unwrap();
    let schedule = |runner: &mut Runner, params, at| {
        runner
            .call_module::<FeeParamsModule<S>>(
                CallMessage::SetFeeParams {
                    params,
                    activate_at: RollupHeight::new(at),
                },
                &context(addr(A)),
            )
            .expect_committed();
    };
    schedule(&mut runner, slower, EARLIEST);
    advance_to(&mut runner, EARLIEST - 1);
    let bound =
        runner.with_kernel_state(|rt, state| rt.chain_state.max_base_fee_per_gas_after(3, state));

    schedule(&mut runner, devnet_params(), 2 * EARLIEST);
    let mut fee = price(0);
    for _ in 0..4 {
        fee = *begin(&mut runner, block(0, None)).base_fee_per_gas();
        end(&mut runner, 100_000_000_000);
    }
    assert_eq!(fee, bound);
}
