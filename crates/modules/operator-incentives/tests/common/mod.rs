//! Shared by the test files: the test runtime (governance and the module), its genesis (admin
//! `ADMIN`, reward address `R`) and small helpers.
#![allow(dead_code)]

use selendra_governance::{Governance, GovernanceConfig};
use selendra_modules_api::test_utils::{
    CallResult, TestRunner, TestSpec, context, standard_address,
};
use selendra_modules_api::{DispatchCall, ErrorDetail, Genesis, Hooks, MessageCodec, Spec};
use selendra_operator_incentives::{
    CallMessage, OperatorIncentives, OperatorIncentivesConfig, OperatorIncentivesError,
};
use selendra_state::metered::{PhaseOutcome, RevertReason};

pub type S = TestSpec;
pub type Address = <S as Spec>::Address;

#[derive(Clone, Default, DispatchCall, MessageCodec, Genesis, Hooks)]
pub struct Rt<S: Spec> {
    pub governance: Governance<S>,
    pub operator_incentives: OperatorIncentives<S>,
}

pub type Runner = TestRunner<S, Rt<S>>;

/// The genesis reward address.
pub const R: u8 = 1;
pub const OTHER: u8 = 2;
pub const NEW: u8 = 3;
/// The governance admin.
pub const ADMIN: u8 = 9;

pub fn addr(byte: u8) -> Address {
    standard_address::<S>(byte)
}

pub fn config() -> RtGenesisConfig<S> {
    RtGenesisConfig {
        governance: GovernanceConfig { admin: addr(ADMIN) },
        operator_incentives: OperatorIncentivesConfig {
            reward_address: addr(R),
        },
    }
}

pub fn runner() -> Runner {
    TestRunner::new(Rt::default(), &config()).unwrap()
}

pub fn update(runner: &mut Runner, sender: u8, new: u8) -> CallResult<S> {
    runner.call_module::<OperatorIncentives<S>>(
        CallMessage::UpdateRewardAddress {
            new_reward_address: addr(new),
        },
        &context(addr(sender)),
    )
}

pub fn set(runner: &mut Runner, sender: u8, new: u8) -> CallResult<S> {
    runner.call_module::<OperatorIncentives<S>>(
        CallMessage::SetRewardAddress {
            new_reward_address: addr(new),
        },
        &context(addr(sender)),
    )
}

pub fn reward_address(runner: &mut Runner) -> Address {
    runner
        .query(|rt, state| rt.operator_incentives.reward_address(state))
        .unwrap()
}

/// The module error that reverted `result`, as its detail (`{"error_code": …}`).
pub fn rejected(result: &CallResult<S>) -> serde_json::Map<String, serde_json::Value> {
    let PhaseOutcome::Reverted(RevertReason::Module(error)) = &result.outcome else {
        panic!("not reverted by the module: {:?}", result.outcome)
    };
    error.error_detail().unwrap()
}

/// Asserts that `result` was reverted by exactly `error`.
#[track_caller]
pub fn assert_rejected(result: &CallResult<S>, error: OperatorIncentivesError) {
    assert_eq!(rejected(result), error.error_detail().unwrap());
}
