//! The module's genesis: the reward address; the strict JSON.

mod common;

use common::*;
use selendra_operator_incentives::OperatorIncentivesConfig;

#[test]
fn genesis_writes_the_reward_address() {
    let mut runner = runner();
    assert_eq!(reward_address(&mut runner), addr(R));
}

/// Exactly the one field, nothing else.
#[test]
fn config_json_is_strict() {
    let json = format!(r#"{{"reward_address":"{}"}}"#, addr(R));
    let parsed = serde_json::from_str::<OperatorIncentivesConfig<S>>(&json).unwrap();
    assert_eq!(parsed, config().operator_incentives);
    assert_eq!(serde_json::to_string(&parsed).unwrap(), json);
    let extra = format!(r#"{{"reward_address":"{}","x":1}}"#, addr(R));
    assert!(serde_json::from_str::<OperatorIncentivesConfig<S>>(&extra).is_err());
    assert!(serde_json::from_str::<OperatorIncentivesConfig<S>>("{}").is_err());
}
