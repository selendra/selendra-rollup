//! Leaving: `InitiateWithdrawal` makes the sequencer inactive and starts a delay of
//! `DEFERRED_SLOTS_COUNT + 1` visible slots; `Withdraw` pays the stake out once it is over.
//!
//! Upstream's `registration_mechanism.rs` cases of leaving, module part: `test_exit_happy_path`
//! (`initiate_sets_ready_at_241_slots_on`, `withdraw_waits_for_the_delay`,
//! `withdraw_pays_the_stake_and_deletes_the_entry`), `cannot_exit_with_own_batch`
//! (`initiate_during_the_own_batch_is_rejected`), `test_exit_different_sender_fails`
//! (`initiate_by_another_sender_is_rejected`,
//! `withdraw_without_a_pending_withdrawal_or_by_another_sender_is_rejected`),
//! `test_get_preferred_sequencer` (`genesis.rs`), `test_get_preferred_sequencer_after_exit`
//! (`a_withdrawn_preferred_sequencer_is_no_longer_preferred`),
//! `test_non_registered_sequencer_is_not_allowed` (the `is_sender_allowed` asserts here). In-crate
//! (`tests.rs`): the failed payout and the slot overflow, which need state no call can reach.

mod common;

use common::*;
use selendra_modules_api::VersionReader;
use selendra_sequencer_registry::{
    BalanceState, CallMessage, DEFERRED_SLOTS_COUNT, SequencerRegistryError, WITHDRAWAL_DELAY_SLOTS,
};

fn initiate(runner: &mut Runner, sender: u8, blob_da: u8, target: u8) -> CallResultS {
    call(
        runner,
        sender,
        blob_da,
        CallMessage::InitiateWithdrawal {
            da_address: da(target),
        },
    )
}

fn withdraw(runner: &mut Runner, sender: u8, blob_da: u8, target: u8) -> CallResultS {
    call(
        runner,
        sender,
        blob_da,
        CallMessage::Withdraw {
            da_address: da(target),
        },
    )
}

type CallResultS = selendra_modules_api::test_utils::CallResult<S>;

fn visible_slot(runner: &mut Runner) -> u64 {
    runner.query(|_, state| state.current_visible_slot_number().get())
}

fn ready_at(runner: &mut Runner, target: u8) -> Option<u64> {
    match known(runner, target)?.balance_state {
        BalanceState::PendingWithdrawal { ready_at } => Some(ready_at.get()),
        BalanceState::Active => None,
    }
}

#[test]
fn the_delay_is_one_slot_after_the_longest_deferral() {
    assert_eq!(DEFERRED_SLOTS_COUNT, 240);
    assert_eq!(WITHDRAWAL_DELAY_SLOTS, 241);
}

/// `ready_at` is the current visible slot plus 241, wherever the chain is.
#[test]
fn initiate_sets_ready_at_241_slots_on() {
    let mut runner = runner();
    let now = visible_slot(&mut runner);
    initiate(&mut runner, SEQ, 7, 0).expect_committed();
    assert_eq!(ready_at(&mut runner, 0), Some(now + 241));
    // The stake is untouched, and the sequencer is no longer allowed.
    assert_eq!(stake(&mut runner, 0), Some(GENESIS_BOND));
    runner.query(|rt, state| {
        assert_eq!(
            rt.sequencer_registry.is_sender_allowed(&da(0), state),
            Err(selendra_sequencer_registry::NotAllowed::NotActive)
        );
        assert!(
            rt.sequencer_registry
                .is_sender_known(&da(0), state)
                .unwrap()
        );
    });

    // Another sequencer, later.
    register(&mut runner, U, 5, 600).expect_committed();
    runner.advance_blocks(30);
    let later = visible_slot(&mut runner);
    assert_eq!(later, now + 30);
    initiate(&mut runner, U, 7, 5).expect_committed();
    assert_eq!(ready_at(&mut runner, 5), Some(later + 241));
}

#[cfg(feature = "native")]
#[test]
fn initiate_and_withdraw_emit_events() {
    use selendra_sequencer_registry::Event;
    let mut runner = runner();
    let result = initiate(&mut runner, SEQ, 7, 0).expect_committed();
    assert_eq!(
        result.events_of::<Event<S>>(),
        [&Event::InitiatedWithdrawal {
            sequencer: addr(SEQ)
        }]
    );
    runner.advance_blocks(241);
    let result = withdraw(&mut runner, SEQ, 7, 0).expect_committed();
    assert_eq!(
        result.events_of::<Event<S>>(),
        [&Event::Withdrew {
            sequencer: addr(SEQ),
            amount_withdrawn: amount(GENESIS_BOND)
        }]
    );
}

#[test]
fn initiate_by_another_sender_is_rejected() {
    let mut runner = runner();
    let result = initiate(&mut runner, U, 7, 0);
    assert_rejected(
        &result,
        SequencerRegistryError::SenderMismatch {
            sender: addr(U).to_string(),
            registered: addr(SEQ).to_string(),
        },
    );
    assert_eq!(ready_at(&mut runner, 0), None);
    let result = initiate(&mut runner, U, 7, 9);
    assert_rejected(
        &result,
        SequencerRegistryError::NotRegistered {
            da_address: da(9).to_string(),
        },
    );
}

/// A sequencer may not start its withdrawal in a batch it posted itself: its blobs may still be
/// deferred.
#[test]
fn initiate_during_the_own_batch_is_rejected() {
    let mut runner = runner();
    let result = initiate(&mut runner, SEQ, 0, 0);
    assert_rejected(
        &result,
        SequencerRegistryError::CannotWithdrawDuringOwnBatch {
            da_address: da(0).to_string(),
        },
    );
    assert_eq!(ready_at(&mut runner, 0), None);
}

#[test]
fn initiate_twice_is_rejected() {
    let mut runner = runner();
    initiate(&mut runner, SEQ, 7, 0).expect_committed();
    let first = ready_at(&mut runner, 0);
    runner.next_block();
    let result = initiate(&mut runner, SEQ, 7, 0);
    assert_rejected(
        &result,
        SequencerRegistryError::WithdrawalAlreadyPending {
            da_address: da(0).to_string(),
        },
    );
    // The first `ready_at` stands.
    assert_eq!(ready_at(&mut runner, 0), first);
}

/// Withdrawing before `ready_at` is rejected (naming it), at `ready_at` it pays.
#[test]
fn withdraw_waits_for_the_delay() {
    let mut runner = runner();
    let now = visible_slot(&mut runner);
    initiate(&mut runner, SEQ, 7, 0).expect_committed();
    let ready = now + 241;

    // Straight away, then 239 and 240 slots after initiating (the last is one before ready, the
    // delay being 241 visible slots): rejected, naming `ready_at`.
    for blocks in [0, 239, 1] {
        runner.advance_blocks(blocks);
        assert_rejected(
            &withdraw(&mut runner, SEQ, 7, 0),
            SequencerRegistryError::WithdrawalNotReady { ready_at: ready },
        );
    }
    assert_eq!(visible_slot(&mut runner), ready - 1);
    assert_eq!(stake(&mut runner, 0), Some(GENESIS_BOND));
    assert_eq!(held(&mut runner), GENESIS_BOND);

    // At `ready_at` it pays.
    runner.advance_blocks(1);
    assert_eq!(visible_slot(&mut runner), ready);
    withdraw(&mut runner, SEQ, 7, 0).expect_committed();
    assert_eq!(known(&mut runner, 0), None);
}

#[test]
fn withdraw_pays_the_stake_and_deletes_the_entry() {
    let mut runner = runner();
    // `U` registers, deposits, and leaves.
    register(&mut runner, U, 5, 600).expect_committed();
    call(
        &mut runner,
        U,
        5,
        CallMessage::Deposit {
            da_address: da(5),
            amount: amount(150),
        },
    )
    .expect_committed();
    initiate(&mut runner, U, 7, 5).expect_committed();
    runner.advance_blocks(241);
    withdraw(&mut runner, U, 7, 5).expect_committed();
    assert_eq!(known(&mut runner, 5), None);
    assert_eq!(balance(&mut runner, user(U)), 10_000);
    assert_eq!(held(&mut runner), GENESIS_BOND);
    assert_eq!(supply(&mut runner), SUPPLY);
    runner.query(|rt, state| {
        assert!(
            !rt.sequencer_registry
                .is_sender_known(&da(5), state)
                .unwrap()
        );
        assert_eq!(
            rt.sequencer_registry.is_sender_allowed(&da(5), state),
            Err(selendra_sequencer_registry::NotAllowed::NotRegistered)
        );
    });
    // The DA address may register again.
    register(&mut runner, V, 5, 600).expect_committed();
    assert_eq!(known(&mut runner, 5), Some(active(addr(V), 600)));
}

/// A withdrawing preferred sequencer counts as no preferred sequencer once gone.
#[test]
fn a_withdrawn_preferred_sequencer_is_no_longer_preferred() {
    let mut runner = runner();
    initiate(&mut runner, SEQ, 7, 0).expect_committed();
    runner.advance_blocks(241);
    withdraw(&mut runner, SEQ, 7, 0).expect_committed();
    runner.query(|rt, state| {
        assert_eq!(
            rt.sequencer_registry.preferred_sequencer(state).unwrap(),
            None
        );
    });
}

#[test]
fn withdraw_without_a_pending_withdrawal_or_by_another_sender_is_rejected() {
    let mut runner = runner();
    assert_rejected(
        &withdraw(&mut runner, SEQ, 7, 0),
        SequencerRegistryError::NoPendingWithdrawal {
            da_address: da(0).to_string(),
        },
    );
    initiate(&mut runner, SEQ, 7, 0).expect_committed();
    runner.advance_blocks(241);
    assert_rejected(
        &withdraw(&mut runner, U, 7, 0),
        SequencerRegistryError::SenderMismatch {
            sender: addr(U).to_string(),
            registered: addr(SEQ).to_string(),
        },
    );
    assert_rejected(
        &withdraw(&mut runner, U, 7, 9),
        SequencerRegistryError::NotRegistered {
            da_address: da(9).to_string(),
        },
    );
    assert_eq!(stake(&mut runner, 0), Some(GENESIS_BOND));
    assert_eq!(balance(&mut runner, user(SEQ)), 500);
}

/// What `preferred_sequencer()` returns, as the DA address.
fn preferred(runner: &mut Runner) -> Option<Da> {
    runner.query(|rt, state| {
        rt.sequencer_registry
            .preferred_sequencer(state)
            .unwrap()
            .map(|(da, _)| da)
    })
}

/// Review finding 7 (S8): a preferred sequencer must be active. Starting a withdrawal makes
/// `preferred_sequencer()` `None` at once (not only at `Withdraw`); a deposit, which cancels the
/// withdrawal, makes it preferred again. Fails without the check: it would stay `da(0)`.
#[test]
fn a_preferred_sequencer_with_a_pending_withdrawal_is_not_preferred() {
    let mut runner = runner();
    assert_eq!(preferred(&mut runner), Some(da(0)));
    initiate(&mut runner, SEQ, 7, 0).expect_committed();
    assert_eq!(preferred(&mut runner), None);
    runner.advance_blocks(241);
    assert_eq!(preferred(&mut runner), None);
    // A deposit cancels the withdrawal.
    call(
        &mut runner,
        SEQ,
        7,
        CallMessage::Deposit {
            da_address: da(0),
            amount: amount(1),
        },
    )
    .expect_committed();
    assert_eq!(preferred(&mut runner), Some(da(0)));
    // After `Withdraw` too.
    initiate(&mut runner, SEQ, 7, 0).expect_committed();
    runner.advance_blocks(241);
    withdraw(&mut runner, SEQ, 7, 0).expect_committed();
    assert_eq!(preferred(&mut runner), None);
}

/// Review finding 7 (S8): another sequencer's pending withdrawal does not affect the preferred one.
#[test]
fn another_sequencers_pending_withdrawal_leaves_the_preferred_one() {
    let mut runner = runner();
    register(&mut runner, U, 5, 600).expect_committed();
    initiate(&mut runner, U, 7, 5).expect_committed();
    assert_eq!(preferred(&mut runner), Some(da(0)));
}

/// Review finding 3 (S8), upstream's behaviour kept: `Withdraw` leaves the `preferred_sequencer`
/// item, so a preferred sequencer that withdrew and registers the same DA address again is
/// preferred again.
#[test]
fn a_preferred_sequencer_that_withdrew_and_registers_again_is_preferred_again() {
    let mut runner = runner();
    initiate(&mut runner, SEQ, 7, 0).expect_committed();
    runner.advance_blocks(241);
    withdraw(&mut runner, SEQ, 7, 0).expect_committed();
    assert_eq!(preferred(&mut runner), None);
    register(&mut runner, SEQ, 0, 600).expect_committed();
    assert_eq!(preferred(&mut runner), Some(da(0)));
}

/// A slashed preferred sequencer is banned: it cannot register its DA address again (so it cannot
/// be preferred again), and the refusal writes nothing.
#[test]
fn a_slashed_sequencer_cannot_register_again() {
    let mut runner = runner();
    runner
        .transact(|rt, state| rt.sequencer_registry.slash_sequencer(&da(0), state))
        .unwrap();
    let (balance_before, held_before) = (balance(&mut runner, user(SEQ)), held(&mut runner));
    let result = register(&mut runner, SEQ, 0, MINIMUM_BOND);
    assert_rejected(
        &result,
        SequencerRegistryError::Slashed {
            da_address: da(0).to_string(),
        },
    );
    assert_eq!(known(&mut runner, 0), None);
    assert_eq!(balance(&mut runner, user(SEQ)), balance_before);
    assert_eq!(held(&mut runner), held_before);
    assert_eq!(preferred(&mut runner), None);
    // The ban is on the DA address: the owner may register another one.
    register(&mut runner, SEQ, 6, MINIMUM_BOND).expect_committed();
}

/// The own-batch guard is on the DA address of the blob, not on the owner (WA finding C1-F3;
/// upstream refused when the registration's rollup address was the batch sequencer's): an owner
/// of two DA registrations may withdraw one in a batch from the other, not the other itself.
#[test]
fn an_owner_may_withdraw_another_da_address_during_its_batch() {
    let mut runner = runner();
    register(&mut runner, U, 5, 600).expect_committed();
    register(&mut runner, U, 6, 600).expect_committed();
    // In a batch from DA 6 (the owner's), DA 6 itself may not start its withdrawal ...
    let result = initiate(&mut runner, U, 6, 6);
    assert_rejected(
        &result,
        SequencerRegistryError::CannotWithdrawDuringOwnBatch {
            da_address: da(6).to_string(),
        },
    );
    assert_eq!(ready_at(&mut runner, 6), None);
    // ... but DA 5, the same owner's other registration, may.
    initiate(&mut runner, U, 6, 5).expect_committed();
    assert!(ready_at(&mut runner, 5).is_some());
}
