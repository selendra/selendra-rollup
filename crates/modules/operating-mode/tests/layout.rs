//! The module's identity and layout, the call tags, and the encodings (known answers computed
//! independently).

mod common;

use common::*;
use selendra_governance::Activation;
use selendra_modules_api::test_utils::{
    assert_call_tags, assert_consensus_roundtrip, assert_module_layout,
};
use selendra_modules_api::{OperatingMode, StateItem};
use selendra_operating_mode::{
    CallMessage, Event, OperatingModeError, OperatingModeModule, SwitchOutcome,
};

/// Discriminant 9, name `operating_mode`, three state items, holding governance (1) and prover
/// incentives (8).
#[test]
fn module_layout_known_answer() {
    assert_module_layout::<OperatingModeModule<S>>(
        9,
        "operating_mode",
        &[
            StateItem::new(0, "mode"),
            StateItem::new(1, "pending"),
            StateItem::new(2, "last_outcome"),
        ],
        &[(1, "governance"), (8, "prover_incentives")],
    );
}

/// Upstream-free: 0 `ScheduleSwitch`, 1 `CancelSwitch`; 2 is no call.
#[test]
fn call_encodings_known_answer() {
    assert_call_tags(&[
        (
            0,
            CallMessage::ScheduleSwitch {
                activate_at: at(300),
            },
        ),
        (1, CallMessage::CancelSwitch),
    ]);
    assert_eq!(
        borsh::to_vec(&CallMessage::ScheduleSwitch {
            activate_at: at(300)
        })
        .unwrap(),
        [0, 0x2c, 1, 0, 0, 0, 0, 0, 0]
    );
    assert_eq!(borsh::to_vec(&CallMessage::CancelSwitch).unwrap(), [1]);
    assert!(borsh::from_slice::<CallMessage>(&[2]).is_err());
    assert_eq!(
        serde_json::to_value(CallMessage::ScheduleSwitch {
            activate_at: at(300)
        })
        .unwrap(),
        serde_json::json!({"schedule_switch": {"activate_at": 300}})
    );
    assert_eq!(
        serde_json::to_value(CallMessage::CancelSwitch).unwrap(),
        serde_json::json!("cancel_switch")
    );
    assert!(
        serde_json::from_value::<CallMessage>(
            serde_json::json!({"schedule_switch": {"activate_at": 300, "x": 1}})
        )
        .is_err()
    );
}

/// The events' bytes: `SwitchScheduled` is tag 0, the mode tag (Zk is 1), `activate_at`, then the
/// option (`0`, or `1` and the height); `SwitchCancelled` is tag 1 and the height.
#[test]
fn event_encodings_known_answer() {
    let scheduled = Event::SwitchScheduled {
        mode: OperatingMode::Zk,
        activate_at: at(300),
        replaced: Some(at(7)),
    };
    assert_eq!(
        borsh::to_vec(&scheduled).unwrap(),
        [0, 1, 0x2c, 1, 0, 0, 0, 0, 0, 0, 1, 7, 0, 0, 0, 0, 0, 0, 0]
    );
    let unreplaced = Event::SwitchScheduled {
        mode: OperatingMode::Zk,
        activate_at: at(300),
        replaced: None,
    };
    assert_eq!(
        borsh::to_vec(&unreplaced).unwrap(),
        [0, 1, 0x2c, 1, 0, 0, 0, 0, 0, 0, 0]
    );
    let cancelled = Event::SwitchCancelled {
        activate_at: at(300),
    };
    assert_eq!(
        borsh::to_vec(&cancelled).unwrap(),
        [1, 0x2c, 1, 0, 0, 0, 0, 0, 0]
    );
    assert_eq!(
        serde_json::to_value(&scheduled).unwrap(),
        serde_json::json!({"switch_scheduled": {"mode": "zk", "activate_at": 300, "replaced": 7}})
    );
    for event in [scheduled, unreplaced, cancelled] {
        assert_consensus_roundtrip(&event);
    }
}

/// The stored values: `SwitchOutcome` is a tag (`0` applied, `1` aborted), the height and the
/// mode's tag; the pending switch is the height and the mode's tag (`Activation`).
#[test]
fn stored_encodings_known_answer() {
    let applied = SwitchOutcome::Applied {
        at: at(300),
        mode: OperatingMode::Zk,
    };
    let aborted = SwitchOutcome::Aborted {
        at: at(300),
        mode: OperatingMode::Zk,
    };
    assert_eq!(
        borsh::to_vec(&applied).unwrap(),
        [0, 0x2c, 1, 0, 0, 0, 0, 0, 0, 1]
    );
    assert_eq!(
        borsh::to_vec(&aborted).unwrap(),
        [1, 0x2c, 1, 0, 0, 0, 0, 0, 0, 1]
    );
    assert!(borsh::from_slice::<SwitchOutcome>(&[2, 0, 0, 0, 0, 0, 0, 0, 0, 1]).is_err());
    assert_eq!(
        serde_json::to_value(applied).unwrap(),
        serde_json::json!({"applied": {"at": 300, "mode": "zk"}})
    );
    let pending = Activation {
        at: at(300),
        value: OperatingMode::Zk,
    };
    assert_eq!(
        borsh::to_vec(&pending).unwrap(),
        [0x2c, 1, 0, 0, 0, 0, 0, 0, 1]
    );
    assert_consensus_roundtrip(&applied);
    assert_consensus_roundtrip(&aborted);
    assert_consensus_roundtrip(&pending);
    assert_consensus_roundtrip(&OperatingMode::Operator);
}

/// The error JSON: `error_code` in snake case, then the fields; a schedule error's own.
#[test]
fn error_details() {
    use selendra_governance::ScheduleError;
    use selendra_modules_api::ErrorDetail;
    let detail =
        |error: &OperatingModeError| serde_json::Value::Object(error.error_detail().unwrap());
    assert_eq!(
        detail(&OperatingModeError::NotAdmin {
            sender: "a".to_owned()
        }),
        serde_json::json!({"error_code": "not_admin", "sender": "a"})
    );
    for (error, code) in [
        (
            OperatingModeError::NotInOperatorMode,
            "not_in_operator_mode",
        ),
        (OperatingModeError::NoBondedProver, "no_bonded_prover"),
        (OperatingModeError::NoPendingSwitch, "no_pending_switch"),
        (OperatingModeError::ModeUnset, "mode_unset"),
    ] {
        assert_eq!(detail(&error), serde_json::json!({"error_code": code}));
    }
    for (error, code) in [
        (
            OperatingModeError::Governance {
                message: "m".to_owned(),
            },
            "governance",
        ),
        (
            OperatingModeError::ProverIncentives {
                message: "m".to_owned(),
            },
            "prover_incentives",
        ),
        (
            OperatingModeError::State {
                message: "m".to_owned(),
            },
            "state",
        ),
    ] {
        assert_eq!(
            detail(&error),
            serde_json::json!({"error_code": code, "message": "m"})
        );
    }
    assert_eq!(
        detail(&OperatingModeError::Schedule(ScheduleError::TooEarly {
            at: 1,
            earliest: 2
        })),
        serde_json::json!({"error_code": "too_early", "at": 1, "earliest": 2})
    );
    assert_eq!(
        detail(&OperatingModeError::Schedule(ScheduleError::NoHeightLeft {
            height: 9
        })),
        serde_json::json!({"error_code": "no_height_left", "height": 9})
    );
}

#[cfg(feature = "arbitrary")]
selendra_modules_api::consensus_roundtrip_tests! {
    call_message_round_trips: CallMessage,
    event_round_trips: Event,
    switch_outcome_round_trips: SwitchOutcome,
}
