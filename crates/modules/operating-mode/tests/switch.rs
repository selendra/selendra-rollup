//! The switch through a runtime: scheduling (admin, mode, prover, lead), the begin-block hook
//! that applies or drops it, cancelling, rescheduling, and the events.
//!
//! Advancing the runner by `LEAD` (3600) blocks is the expensive part of a test here.

mod common;

use common::*;
use selendra_governance::{Activation, ScheduleError};
use selendra_modules_api::OperatingMode;
use selendra_modules_api::test_utils::TestRunner;
use selendra_operating_mode::{OperatingModeError, SwitchOutcome};
use selendra_prover_incentives::CallMessage as ProverCall;

/// Only the governance admin schedules: another sender is `not_admin`, and nothing is written.
#[test]
fn switch_requires_admin() {
    let mut runner = runner();
    let result = schedule(&mut runner, U, 1 + LEAD);
    assert_rejected(
        &result,
        OperatingModeError::NotAdmin {
            sender: addr(U).to_string(),
        },
    );
    assert_eq!(rejected(&result)["error_code"], "not_admin");
    assert_eq!(pending(&mut runner), None);
    assert_eq!(mode(&mut runner), OperatingMode::Operator);
}

/// A switch needs a bonded prover: none at genesis, or none after the last one exits.
#[test]
fn switch_requires_a_bonded_prover() {
    let mut none = TestRunner::<S, Rt<S>>::new(Rt::default(), &config_with(vec![])).unwrap();
    let result = schedule(&mut none, A, 1 + LEAD);
    assert_rejected(&result, OperatingModeError::NoBondedProver);
    assert_eq!(rejected(&result)["error_code"], "no_bonded_prover");
    assert_eq!(pending(&mut none), None);
    // A prover registers: the switch can be scheduled.
    prover(
        &mut none,
        U,
        ProverCall::Register {
            amount: amount(500),
        },
    )
    .expect_committed();
    schedule(&mut none, A, 1 + LEAD).expect_committed();

    let mut runner = runner();
    prover(&mut runner, G, ProverCall::Exit).expect_committed();
    assert_rejected(
        &schedule(&mut runner, A, 1 + LEAD),
        OperatingModeError::NoBondedProver,
    );
    assert_eq!(pending(&mut runner), None);
}

/// The activation height must be at least `LEAD` blocks ahead: one less is `too_early`, exactly
/// that is accepted. A rejected call writes nothing. (`NoHeightLeft` is tested in-crate: the
/// runner cannot reach a height near `u64::MAX`.)
#[test]
#[cfg_attr(not(feature = "native"), allow(unused_variables))]
fn switch_needs_the_lead() {
    assert_eq!(LEAD, 3600);
    let mut runner = runner();
    let h = runner.height().get();
    assert_eq!(h, 1);
    for early in [h + LEAD - 1, h, 0] {
        let result = schedule(&mut runner, A, early);
        assert_rejected(
            &result,
            OperatingModeError::Schedule(ScheduleError::TooEarly {
                at: early,
                earliest: h + LEAD,
            }),
        );
        assert_eq!(
            serde_json::Value::Object(rejected(&result)),
            serde_json::json!({"error_code": "too_early", "at": early, "earliest": h + LEAD})
        );
        assert_eq!(pending(&mut runner), None, "nothing written");
    }
    let result = schedule(&mut runner, A, h + LEAD).expect_committed();
    assert_eq!(
        pending(&mut runner),
        Some(Activation {
            at: at(h + LEAD),
            value: OperatingMode::Zk
        })
    );
    #[cfg(feature = "native")]
    {
        use selendra_operating_mode::Event;
        assert_eq!(
            result.events_of::<Event>(),
            [&Event::SwitchScheduled {
                mode: OperatingMode::Zk,
                activate_at: at(h + LEAD),
                replaced: None
            }]
        );
        assert_eq!(result.events.len(), 1);
    }
}

/// The mode is Operator before the activation height and Zk from it on; the hook clears the
/// pending switch and records `Applied`. Before then nothing is recorded.
#[test]
fn switch_applies_at_activation() {
    let mut runner = runner();
    assert_eq!(outcome(&mut runner), None);
    let due = 1 + LEAD;
    schedule(&mut runner, A, due).expect_committed();
    runner.advance_blocks(due - 2);
    assert_eq!(runner.height(), at(due - 1));
    assert_eq!(mode(&mut runner), OperatingMode::Operator);
    assert_eq!(pending(&mut runner).map(|p| p.at), Some(at(due)));
    assert_eq!(outcome(&mut runner), None);

    runner.advance_blocks(1);
    assert_eq!(runner.height(), at(due));
    assert_eq!(mode(&mut runner), OperatingMode::Zk);
    assert_eq!(pending(&mut runner), None);
    assert_eq!(
        outcome(&mut runner),
        Some(SwitchOutcome::Applied {
            at: at(due),
            mode: OperatingMode::Zk
        })
    );
    // It stays so.
    runner.advance_blocks(3);
    assert_eq!(mode(&mut runner), OperatingMode::Zk);
    assert_eq!(pending(&mut runner), None);
}

/// The last prover exits after the switch was scheduled: at the activation height the hook drops
/// the switch, the mode stays Operator and the outcome is `Aborted`.
#[test]
fn switch_aborts_without_provers_at_activation() {
    let mut runner = runner();
    let due = 1 + LEAD;
    schedule(&mut runner, A, due).expect_committed();
    prover(&mut runner, G, ProverCall::Exit).expect_committed();
    runner.advance_blocks(due - 1);
    assert_eq!(runner.height(), at(due));
    assert_eq!(mode(&mut runner), OperatingMode::Operator);
    assert_eq!(pending(&mut runner), None);
    assert_eq!(
        outcome(&mut runner),
        Some(SwitchOutcome::Aborted {
            at: at(due),
            mode: OperatingMode::Zk
        })
    );
    // Nothing is stuck: with a prover again, a new switch can be scheduled and applied.
    prover(
        &mut runner,
        U,
        ProverCall::Register {
            amount: amount(500),
        },
    )
    .expect_committed();
    schedule(&mut runner, A, due + LEAD).expect_committed();
}

/// After the switch the mode is Zk: scheduling again is `not_in_operator_mode` (there is no
/// switch back; that needs a runtime upgrade).
#[test]
fn zk_to_operator_is_impossible() {
    let mut runner = runner();
    let due = 1 + LEAD;
    schedule(&mut runner, A, due).expect_committed();
    runner.advance_blocks(due - 1);
    assert_eq!(mode(&mut runner), OperatingMode::Zk);
    let result = schedule(&mut runner, A, due + 2 * LEAD);
    assert_rejected(&result, OperatingModeError::NotInOperatorMode);
    assert_eq!(rejected(&result)["error_code"], "not_in_operator_mode");
    assert_eq!(pending(&mut runner), None);
    assert_eq!(mode(&mut runner), OperatingMode::Zk);
}

/// The admin cancels a pending switch; the mode never changes. Another sender is rejected, and so
/// is cancelling with nothing pending.
#[test]
#[cfg_attr(not(feature = "native"), allow(unused_variables))]
fn cancel_switch() {
    let mut runner = runner();
    assert_rejected(&cancel(&mut runner, A), OperatingModeError::NoPendingSwitch);
    let due = 1 + LEAD;
    schedule(&mut runner, A, due).expect_committed();
    assert_rejected(
        &cancel(&mut runner, U),
        OperatingModeError::NotAdmin {
            sender: addr(U).to_string(),
        },
    );
    assert_eq!(pending(&mut runner).map(|p| p.at), Some(at(due)));

    let result = cancel(&mut runner, A).expect_committed();
    assert_eq!(pending(&mut runner), None);
    #[cfg(feature = "native")]
    {
        use selendra_operating_mode::Event;
        assert_eq!(
            result.events_of::<Event>(),
            [&Event::SwitchCancelled {
                activate_at: at(due)
            }]
        );
    }
    assert_rejected(&cancel(&mut runner, A), OperatingModeError::NoPendingSwitch);
    runner.advance_blocks(due);
    assert_eq!(mode(&mut runner), OperatingMode::Operator);
    assert_eq!(outcome(&mut runner), None);
}

/// A new schedule replaces the pending one: the first height passes without a switch, the second
/// applies; the event names the height it replaced.
#[test]
#[cfg_attr(not(feature = "native"), allow(unused_variables))]
fn rescheduling_replaces_the_pending_switch() {
    let mut runner = runner();
    let first = 1 + LEAD;
    schedule(&mut runner, A, first).expect_committed();
    let second = first + 5;
    let result = schedule(&mut runner, A, second).expect_committed();
    assert_eq!(pending(&mut runner).map(|p| p.at), Some(at(second)));
    #[cfg(feature = "native")]
    {
        use selendra_operating_mode::Event;
        assert_eq!(
            result.events_of::<Event>(),
            [&Event::SwitchScheduled {
                mode: OperatingMode::Zk,
                activate_at: at(second),
                replaced: Some(at(first))
            }]
        );
    }
    runner.advance_blocks(first - 1);
    assert_eq!(runner.height(), at(first));
    assert_eq!(
        mode(&mut runner),
        OperatingMode::Operator,
        "the first was replaced"
    );
    runner.advance_blocks(4);
    assert_eq!(mode(&mut runner), OperatingMode::Operator);
    runner.advance_blocks(1);
    assert_eq!(runner.height(), at(second));
    assert_eq!(mode(&mut runner), OperatingMode::Zk);
}
