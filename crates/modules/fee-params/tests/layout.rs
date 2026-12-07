//! The module's identity and layout, the call tag, and the encodings (known answers computed
//! independently: `docs/plans/s7_model.py` for the bytes).

mod common;

use common::*;
use selendra_fee_params::{CallMessage, Event, FeeParamsError, FeeParamsModule};
#[cfg(feature = "arbitrary")]
use selendra_fee_params::{FeeParams, FeeParamsConfig};
use selendra_governance::ScheduleError;
use selendra_interface::common::RollupHeight;
use selendra_modules_api::StateItem;
use selendra_modules_api::test_utils::{
    assert_call_tags, assert_consensus_roundtrip, assert_module_layout,
};

/// Discriminant 5, name `fee_params`, two state items, holding governance (1).
#[test]
fn module_layout_known_answer() {
    assert_module_layout::<FeeParamsModule<S>>(
        5,
        "fee_params",
        &[
            StateItem::new(0, "params"),
            StateItem::new(1, "initial_base_fee_per_gas"),
        ],
        &[(1, "governance")],
    );
}

#[test]
fn call_tags_known_answer() {
    assert_call_tags(&[(0, set(devnet_params(), 7))]);
    // 1 is no call: the decoder rejects it.
    let mut bytes = vec![1];
    bytes.extend(DEVNET_BYTES());
    bytes.extend(7u64.to_le_bytes());
    assert!(borsh::from_slice::<CallMessage<S>>(&bytes).is_err());
}

/// The devnet parameters' borsh, from Python (`struct.pack`): the three limits as `u64`s, the
/// floors as `u128`s, then `D = 48`, `E = 2`, burn `10`: 83 bytes.
#[allow(non_snake_case)]
fn DEVNET_BYTES() -> Vec<u8> {
    let hex = "00e876481700000000e876481700000000ca9a3b0000000000ca9a3b0000000020a107000000000020a107000000000000e1f50500000000000000000000000000e1f50500000000000000000000000030020a";
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

const DEVNET_JSON: &str = r#"{"block_gas_limit":[100000000000,100000000000],"max_tx_gas":[1000000000,1000000000],"max_forced_tx_gas":[500000,500000],"min_base_fee_per_gas":["100000000","100000000"],"base_fee_max_change_denominator":48,"elasticity_multiplier":2,"percent_base_fee_to_burn":10}"#;

#[test]
fn fee_params_encodings_known_answer() {
    let bytes = DEVNET_BYTES();
    assert_eq!(bytes.len(), 83);
    assert_eq!(borsh::to_vec(&devnet_params()).unwrap(), bytes);
    assert_eq!(
        borsh::from_slice::<Params>(&bytes).unwrap(),
        devnet_params()
    );
    // Short and long inputs are rejected.
    assert!(borsh::from_slice::<Params>(&bytes[..82]).is_err());
    let mut long = bytes.clone();
    long.push(0);
    assert!(borsh::from_slice::<Params>(&long).is_err());

    assert_eq!(
        serde_json::to_string(&devnet_params()).unwrap(),
        DEVNET_JSON
    );
    assert_eq!(
        serde_json::from_str::<Params>(DEVNET_JSON).unwrap(),
        devnet_params()
    );
    // Unknown fields and the array form are rejected.
    assert!(serde_json::from_str::<Params>(&DEVNET_JSON.replace('}', r#","x":1}"#)).is_err());
    assert!(serde_json::from_str::<Params>(
        r#"[[100000000000,100000000000],[1000000000,1000000000],[500000,500000],["100000000","100000000"],48,2,10]"#
    )
    .is_err());
    // The binary serde format round-trips (and validates).
    let binary = postcard::to_allocvec(&devnet_params()).unwrap();
    assert_eq!(
        postcard::from_bytes::<Params>(&binary).unwrap(),
        devnet_params()
    );
}

/// A call's bytes: the tag, the parameters, the height; its JSON.
#[test]
fn call_encodings_known_answer() {
    let message = set(devnet_params(), 7);
    let mut expected = vec![0];
    expected.extend(DEVNET_BYTES());
    expected.extend(7u64.to_le_bytes());
    assert_eq!(borsh::to_vec(&message).unwrap(), expected);
    assert_eq!(
        serde_json::to_string(&message).unwrap(),
        format!(r#"{{"set_fee_params":{{"params":{DEVNET_JSON},"activate_at":7}}}}"#)
    );
    assert!(
        serde_json::from_str::<CallMessage<S>>(&format!(
            r#"{{"set_fee_params":{{"params":{DEVNET_JSON},"activate_at":7,"x":1}}}}"#
        ))
        .is_err()
    );
}

/// The event's bytes (tag 0, the parameters, the height, the optional replaced height) and JSON.
#[test]
fn event_encodings_known_answer() {
    let event = Event::<S>::FeeParamsScheduled {
        params: devnet_params(),
        activate_at: RollupHeight::new(7),
        replaced: Some(RollupHeight::new(5)),
    };
    let mut expected = vec![0];
    expected.extend(DEVNET_BYTES());
    expected.extend(7u64.to_le_bytes());
    expected.push(1);
    expected.extend(5u64.to_le_bytes());
    assert_eq!(borsh::to_vec(&event).unwrap(), expected);
    assert_eq!(
        serde_json::to_string(&event).unwrap(),
        format!(
            r#"{{"fee_params_scheduled":{{"params":{DEVNET_JSON},"activate_at":7,"replaced":5}}}}"#
        )
    );
    assert_consensus_roundtrip(&event);
    assert_consensus_roundtrip(&Event::<S>::FeeParamsScheduled {
        params: other_params(),
        activate_at: RollupHeight::new(u64::MAX),
        replaced: None,
    });
}

/// The error JSON: `error_code` in snake case, then the fields; a schedule error is flattened.
#[test]
fn error_details() {
    use selendra_modules_api::ErrorDetail;
    let detail = |error: FeeParamsError| serde_json::Value::Object(error.error_detail().unwrap());
    assert_eq!(
        detail(FeeParamsError::NotAdmin {
            sender: "sel1x".to_owned()
        }),
        serde_json::json!({"error_code": "not_admin", "sender": "sel1x"})
    );
    assert_eq!(
        detail(FeeParamsError::Schedule(ScheduleError::TooEarly {
            at: 3,
            earliest: 5
        })),
        serde_json::json!({"error_code": "too_early", "at": 3, "earliest": 5})
    );
    assert_eq!(
        detail(FeeParamsError::Schedule(ScheduleError::NoHeightLeft {
            height: 9
        })),
        serde_json::json!({"error_code": "no_height_left", "height": 9})
    );
    assert_eq!(
        detail(FeeParamsError::Schedule(ScheduleError::NoHeightLeft {
            height: u64::MAX
        })),
        serde_json::json!({"error_code": "no_height_left", "height": 18_446_744_073_709_551_615u64})
    );
    assert_eq!(
        detail(FeeParamsError::ParamsUnset),
        serde_json::json!({"error_code": "params_unset"})
    );
    assert_eq!(
        detail(FeeParamsError::InitialBaseFeeUnset),
        serde_json::json!({"error_code": "initial_base_fee_unset"})
    );
    assert_eq!(
        detail(FeeParamsError::InitialBaseFeeBelowFloor {
            dimension: 1,
            initial_base_fee_per_gas: selendra_modules_api::Amount::new(1),
            min_base_fee_per_gas: selendra_modules_api::Amount::new(2),
        })["error_code"],
        "initial_base_fee_below_floor"
    );
    assert_eq!(
        detail(FeeParamsError::Governance {
            message: "x".to_owned()
        })["error_code"],
        "governance"
    );
    assert_eq!(
        detail(FeeParamsError::State {
            message: "x".to_owned()
        })["error_code"],
        "state"
    );
}

#[cfg(feature = "arbitrary")]
selendra_modules_api::consensus_roundtrip_tests! {
    fee_params_round_trips: FeeParams<selendra_modules_api::GasUnit<2>>,
    call_message_round_trips: CallMessage<S>,
    event_round_trips: Event<S>,
    config_round_trips: FeeParamsConfig<S>,
}

#[cfg(feature = "arbitrary")]
mod arbitrary_values {
    use proptest::prelude::*;

    use super::*;

    proptest! {
        /// The proptest strategy and the `arbitrary` impl give only valid parameters, which
        /// survive every encoding.
        #[test]
        fn generated_params_are_valid_and_round_trip(params in any::<Params>()) {
            let bytes = borsh::to_vec(&params).unwrap();
            prop_assert_eq!(borsh::from_slice::<Params>(&bytes).unwrap(), params.clone());
            let json = serde_json::to_string(&params).unwrap();
            prop_assert_eq!(serde_json::from_str::<Params>(&json).unwrap(), params.clone());
            prop_assert!(Params::new(
                params.block_gas_limit(),
                params.max_tx_gas(),
                params.max_forced_tx_gas(),
                params.min_base_fee_per_gas(),
                params.base_fee_max_change_denominator(),
                params.elasticity_multiplier(),
                params.percent_base_fee_to_burn(),
            ).is_ok());
        }
    }
}
