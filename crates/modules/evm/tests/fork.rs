//! The fork schedule (upstream `test_update_hardfork`): who may schedule, the lead, the order of
//! forks, replacing and cancelling a pending fork, and when the block environment's fork changes.
//!
//! Upstream's hard forks were an unbounded unsorted `Vec<(u64, SpecId)>` with no checks (U19);
//! here there is one current fork and at most one pending, in a `Scheduled<EvmFork>`.

mod common;

use common::*;
use selendra_evm::{CallMessage, EvmError, EvmFork, MIN_FORK_LEAD};
use selendra_governance::{Activation, ScheduleError};

/// Block 1 is current: the earliest height is `1 + MIN_FORK_LEAD`.
const EARLIEST: u64 = 1 + MIN_FORK_LEAD;

#[test]
fn the_lead_is_an_hour_of_blocks() {
    assert_eq!(MIN_FORK_LEAD, 3600);
}

#[test]
fn only_the_admin_schedules_or_cancels() {
    let mut runner = runner();
    let result = call(&mut runner, U, schedule_fork(EvmFork::Osaka, EARLIEST));
    assert_rejected(
        &result,
        EvmError::NotAdmin {
            sender: addr(U).to_string(),
        },
    );
    assert_eq!(pending_fork(&mut runner, 1), None);
    call(&mut runner, A, schedule_fork(EvmFork::Osaka, EARLIEST)).expect_committed();
    let result = call(&mut runner, U, CallMessage::CancelFork);
    assert_rejected(
        &result,
        EvmError::NotAdmin {
            sender: addr(U).to_string(),
        },
    );
    assert!(pending_fork(&mut runner, 1).is_some());
}

#[test]
fn the_lead_one_short_is_too_early_and_exactly_the_lead_is_accepted() {
    let mut runner = runner();
    let result = call(&mut runner, A, schedule_fork(EvmFork::Osaka, EARLIEST - 1));
    assert_rejected(
        &result,
        EvmError::Schedule(ScheduleError::TooEarly {
            at: EARLIEST - 1,
            earliest: EARLIEST,
        }),
    );
    assert_eq!(pending_fork(&mut runner, 1), None);
    call(&mut runner, A, schedule_fork(EvmFork::Osaka, EARLIEST)).expect_committed();
    assert_eq!(
        pending_fork(&mut runner, 1),
        Some(Activation {
            at: at(EARLIEST),
            value: EvmFork::Osaka
        })
    );
}

#[test]
fn the_same_fork_is_not_newer() {
    let mut runner = runner();
    let result = call(&mut runner, A, schedule_fork(EvmFork::Prague, EARLIEST));
    assert_rejected(
        &result,
        EvmError::ForkNotNewer {
            current: EvmFork::Prague,
            requested: EvmFork::Prague,
        },
    );
    assert_eq!(pending_fork(&mut runner, 1), None);
}

#[test]
fn a_second_schedule_replaces_the_first() {
    let mut runner = runner();
    call(&mut runner, A, schedule_fork(EvmFork::Osaka, EARLIEST + 10)).expect_committed();
    let result = call(&mut runner, A, schedule_fork(EvmFork::Osaka, EARLIEST + 20));
    assert!(result.is_committed());
    assert_eq!(
        pending_fork(&mut runner, 1),
        Some(Activation {
            at: at(EARLIEST + 20),
            value: EvmFork::Osaka
        })
    );
    #[cfg(feature = "native")]
    assert_eq!(
        result.events_of::<selendra_evm::Event>(),
        vec![&selendra_evm::Event::ForkScheduled {
            fork: EvmFork::Osaka,
            activate_at: at(EARLIEST + 20),
            replaced: Some(Activation {
                at: at(EARLIEST + 10),
                value: EvmFork::Osaka
            }),
        }]
    );
}

#[cfg(feature = "native")]
#[test]
fn the_first_schedule_replaces_nothing() {
    let mut runner = runner();
    let result = call(&mut runner, A, schedule_fork(EvmFork::Osaka, EARLIEST)).expect_committed();
    assert_eq!(
        result.events_of::<selendra_evm::Event>(),
        vec![&selendra_evm::Event::ForkScheduled {
            fork: EvmFork::Osaka,
            activate_at: at(EARLIEST),
            replaced: None,
        }]
    );
}

#[test]
fn cancel_removes_the_pending_fork_and_needs_one() {
    let mut runner = runner();
    let result = call(&mut runner, A, CallMessage::CancelFork);
    assert_rejected(&result, EvmError::NoPendingFork);

    call(&mut runner, A, schedule_fork(EvmFork::Osaka, EARLIEST)).expect_committed();
    let result = call(&mut runner, A, CallMessage::CancelFork).expect_committed();
    assert_eq!(pending_fork(&mut runner, 1), None);
    #[cfg(feature = "native")]
    assert_eq!(
        result.events_of::<selendra_evm::Event>(),
        vec![&selendra_evm::Event::ForkCancelled {
            fork: EvmFork::Osaka,
            activate_at: at(EARLIEST),
        }]
    );
    #[cfg(not(feature = "native"))]
    let _ = result;
    assert_eq!(fork_at(&mut runner, EARLIEST), EvmFork::Prague);
    // Nothing is pending any more.
    let result = call(&mut runner, A, CallMessage::CancelFork);
    assert_rejected(&result, EvmError::NoPendingFork);
}

/// The block environment's fork changes exactly at `activate_at`, and a fork in effect is not
/// pending (so it cannot be cancelled) and is no longer newer.
#[test]
fn the_block_env_fork_changes_exactly_at_the_activation_height() {
    let mut runner = runner();
    call(&mut runner, A, schedule_fork(EvmFork::Osaka, EARLIEST)).expect_committed();
    assert_eq!(env(&mut runner).fork, EvmFork::Prague);
    // Up to the last block before the activation.
    runner.advance_blocks(EARLIEST - 2);
    assert_eq!(runner.height(), at(EARLIEST - 1));
    assert_eq!(env(&mut runner).fork, EvmFork::Prague);
    assert_eq!(env(&mut runner).number, EARLIEST - 1);
    assert_eq!(
        pending_fork(&mut runner, EARLIEST - 1).unwrap().value,
        EvmFork::Osaka
    );
    runner.next_block();
    assert_eq!(runner.height(), at(EARLIEST));
    assert_eq!(env(&mut runner).fork, EvmFork::Osaka);
    assert_eq!(pending_fork(&mut runner, EARLIEST), None);
    // It stays.
    runner.next_block();
    assert_eq!(env(&mut runner).fork, EvmFork::Osaka);

    // Osaka is in effect: it is not pending, and Prague and Osaka are not newer.
    assert_rejected(
        &call(&mut runner, A, CallMessage::CancelFork),
        EvmError::NoPendingFork,
    );
    let height = runner.height().get();
    for fork in [EvmFork::Prague, EvmFork::Osaka] {
        let result = call(&mut runner, A, schedule_fork(fork, height + MIN_FORK_LEAD));
        assert_rejected(
            &result,
            EvmError::ForkNotNewer {
                current: EvmFork::Osaka,
                requested: fork,
            },
        );
    }
}

/// The order is chronological: the declaration order of the forks.
#[test]
fn forks_are_ordered_chronologically() {
    assert!(EvmFork::Prague < EvmFork::Osaka);
    assert!(EvmFork::Osaka > EvmFork::Prague);
}

/// Regression (P7-21): the checks run in a fixed order, `ForkNotNewer` before `TooEarly`
/// (`schedule_fork` checks the fork first): a fork that is both not newer and too early is
/// `ForkNotNewer`. Only two forks exist (Prague, Osaka), so the other order's witness, a lower
/// fork that is still newer than the one in effect, cannot be built; this pins the order that
/// can be.
#[test]
fn a_fork_that_is_not_newer_and_too_early_is_not_newer() {
    let mut runner = runner();
    let result = call(&mut runner, A, schedule_fork(EvmFork::Prague, EARLIEST - 1));
    assert_rejected(
        &result,
        EvmError::ForkNotNewer {
            current: EvmFork::Prague,
            requested: EvmFork::Prague,
        },
    );
    // Too early alone is still `TooEarly` (the existing test above), so the order is observed.
    assert_eq!(pending_fork(&mut runner, 1), None);
}
