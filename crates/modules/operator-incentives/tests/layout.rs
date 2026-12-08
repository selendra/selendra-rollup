//! The module's identity and layout, the call tag, and the encodings (known answers computed
//! independently).

mod common;

use common::*;
use selendra_modules_api::StateItem;
use selendra_modules_api::test_utils::{
    assert_call_tags, assert_consensus_roundtrip, assert_module_layout,
};
#[cfg(feature = "arbitrary")]
use selendra_operator_incentives::OperatorIncentivesConfig;
use selendra_operator_incentives::{
    CallMessage, Event, OperatorIncentives, OperatorIncentivesError,
};

/// Discriminant 7, name `operator_incentives`, one state item, holding governance (1).
#[test]
fn module_layout_known_answer() {
    assert_module_layout::<OperatorIncentives<S>>(
        7,
        "operator_incentives",
        &[StateItem::new(0, "reward_address")],
        &[(1, "governance")],
    );
}

fn update_message() -> CallMessage<S> {
    CallMessage::UpdateRewardAddress {
        new_reward_address: addr(0xaa),
    }
}

fn set_message() -> CallMessage<S> {
    CallMessage::SetRewardAddress {
        new_reward_address: addr(0xcc),
    }
}

/// The tag, then the address (a `Standard` address is tag 0 and 28 bytes); 2 is no call.
#[test]
fn call_encoding_known_answer() {
    assert_call_tags(&[(0, update_message()), (1, set_message())]);
    let mut set_bytes = vec![1u8, 0];
    set_bytes.extend([0xcc; 28]);
    assert_eq!(borsh::to_vec(&set_message()).unwrap(), set_bytes);
    assert_eq!(
        serde_json::to_value(set_message()).unwrap(),
        serde_json::json!({"set_reward_address": {"new_reward_address": addr(0xcc).to_string()}})
    );
    assert_consensus_roundtrip(&set_message());
    let mut expected = vec![0u8, 0];
    expected.extend([0xaa; 28]);
    assert_eq!(borsh::to_vec(&update_message()).unwrap(), expected);
    let mut bad = vec![2u8, 0];
    bad.extend([0xaa; 28]);
    assert!(borsh::from_slice::<CallMessage<S>>(&bad).is_err());
    assert_eq!(
        serde_json::to_value(update_message()).unwrap(),
        serde_json::json!({"update_reward_address": {"new_reward_address": addr(0xaa).to_string()}})
    );
    assert!(
        serde_json::from_value::<CallMessage<S>>(
            serde_json::json!({"update_reward_address": {"new_reward_address": addr(0xaa).to_string(), "x": 1}})
        )
        .is_err()
    );
    assert_consensus_roundtrip(&update_message());
}

/// The event's bytes (tag, the old, then the new address) and JSON.
#[test]
fn event_encoding_known_answer() {
    let event = Event::<S>::RewardAddressUpdated {
        old: addr(0xaa),
        new: addr(0xbb),
    };
    let mut expected = vec![0u8, 0];
    expected.extend([0xaa; 28]);
    expected.push(0);
    expected.extend([0xbb; 28]);
    assert_eq!(borsh::to_vec(&event).unwrap(), expected);
    assert_eq!(
        serde_json::to_value(&event).unwrap(),
        serde_json::json!({"reward_address_updated": {"old": addr(0xaa).to_string(), "new": addr(0xbb).to_string()}})
    );
    assert_consensus_roundtrip(&event);

    // The admin's override: tag 1, the admin, the old (`Option`: 0 none, 1 then the address), the
    // new.
    let event = Event::<S>::RewardAddressSetByAdmin {
        admin: addr(0xcc),
        old: Some(addr(0xaa)),
        new: addr(0xbb),
    };
    let mut expected = vec![1u8, 0];
    expected.extend([0xcc; 28]);
    expected.extend([1u8, 0]);
    expected.extend([0xaa; 28]);
    expected.push(0);
    expected.extend([0xbb; 28]);
    assert_eq!(borsh::to_vec(&event).unwrap(), expected);
    assert_eq!(
        serde_json::to_value(&event).unwrap(),
        serde_json::json!({"reward_address_set_by_admin": {
            "admin": addr(0xcc).to_string(),
            "old": addr(0xaa).to_string(),
            "new": addr(0xbb).to_string()
        }})
    );
    assert_consensus_roundtrip(&event);
    let unset = Event::<S>::RewardAddressSetByAdmin {
        admin: addr(0xcc),
        old: None,
        new: addr(0xbb),
    };
    let mut expected = vec![1u8, 0];
    expected.extend([0xcc; 28]);
    expected.push(0);
    expected.push(0);
    expected.extend([0xbb; 28]);
    assert_eq!(borsh::to_vec(&unset).unwrap(), expected);
    assert_consensus_roundtrip(&unset);
}

/// The error JSON: `error_code` in snake case, then the fields.
#[test]
fn error_details() {
    use selendra_modules_api::ErrorDetail;
    let detail =
        |error: &OperatorIncentivesError| serde_json::Value::Object(error.error_detail().unwrap());
    assert_eq!(
        detail(&OperatorIncentivesError::NotRewardAddress {
            sender: "a".to_owned()
        }),
        serde_json::json!({"error_code": "not_reward_address", "sender": "a"})
    );
    assert_eq!(
        detail(&OperatorIncentivesError::NotAdmin {
            sender: "a".to_owned()
        }),
        serde_json::json!({"error_code": "not_admin", "sender": "a"})
    );
    assert_eq!(
        detail(&OperatorIncentivesError::Governance {
            message: "m".to_owned()
        }),
        serde_json::json!({"error_code": "governance", "message": "m"})
    );
    assert_eq!(
        detail(&OperatorIncentivesError::RewardAddressUnset),
        serde_json::json!({"error_code": "reward_address_unset"})
    );
    assert_eq!(
        detail(&OperatorIncentivesError::State {
            message: "m".to_owned()
        }),
        serde_json::json!({"error_code": "state", "message": "m"})
    );
}

#[cfg(feature = "arbitrary")]
selendra_modules_api::consensus_roundtrip_tests! {
    call_message_round_trips: CallMessage<S>,
    event_round_trips: Event<S>,
    config_round_trips: OperatorIncentivesConfig<S>,
}
