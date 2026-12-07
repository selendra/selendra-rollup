//! Shared by the test files: the test runtime (governance and fee_params), its genesis
//! (governance admin `A`; the devnet fee parameters) and small helpers.
#![allow(dead_code)]

use selendra_fee_params::{
    CallMessage, FeeParams, FeeParamsConfig, FeeParamsError, FeeParamsModule,
};
use selendra_governance::{Governance, GovernanceConfig};
use selendra_interface::common::RollupHeight;
use selendra_modules_api::test_utils::{
    CallResult, TestRunner, TestSpec, context, standard_address,
};
use selendra_modules_api::{
    Amount, DispatchCall, GasPrice, GasUnit, Genesis, Hooks, MessageCodec, Percent, Spec,
};
use selendra_state::metered::{PhaseOutcome, RevertReason};

pub type S = TestSpec;
pub type Address = <S as Spec>::Address;
pub type Params = FeeParams<GasUnit<2>>;

#[derive(Clone, Default, DispatchCall, MessageCodec, Genesis, Hooks)]
pub struct Rt<S: Spec> {
    pub governance: Governance<S>,
    pub fee_params: FeeParamsModule<S>,
}

pub type Runner = TestRunner<S, Rt<S>>;

pub const A: u8 = 1;
pub const B: u8 = 2;

pub fn addr(byte: u8) -> Address {
    standard_address::<S>(byte)
}

pub fn gas(value: u64) -> GasUnit<2> {
    GasUnit::from([value; 2])
}

pub fn price(value: u128) -> GasPrice<2> {
    GasPrice::from([Amount::new(value); 2])
}

pub fn burn(percent: u8) -> Percent {
    Percent::new(percent).unwrap()
}

/// The devnet values (README, TODO L32): limits `[1e11; 2]` / `[1e9; 2]` / `[5e5; 2]`, floor
/// `[1e8; 2]`, denominator 48, elasticity 2, burn 10 %.
pub fn devnet_params() -> Params {
    FeeParams::new(
        gas(100_000_000_000),
        gas(1_000_000_000),
        gas(500_000),
        price(100_000_000),
        48,
        2,
        burn(10),
    )
    .unwrap()
}

/// Valid parameters that differ from the devnet's in every field.
pub fn other_params() -> Params {
    FeeParams::new(
        GasUnit::from([200_000_000_000, 300_000_000_000]),
        GasUnit::from([20_000_000, 30_000_000]),
        GasUnit::from([100_000, 200_000]),
        GasPrice::from([Amount::new(5), Amount::new(7)]),
        8,
        3,
        burn(25),
    )
    .unwrap()
}

pub fn config(params: Params, initial: GasPrice<2>) -> RtGenesisConfig<S> {
    RtGenesisConfig {
        governance: GovernanceConfig { admin: addr(A) },
        fee_params: FeeParamsConfig {
            params,
            initial_base_fee_per_gas: initial,
        },
    }
}

/// The runtime at the devnet genesis (initial base fee 1 gwei per dimension), in block 1.
pub fn runner() -> Runner {
    TestRunner::new(
        Rt::default(),
        &config(devnet_params(), price(1_000_000_000)),
    )
    .unwrap()
}

pub fn call(runner: &mut Runner, sender: u8, message: CallMessage<S>) -> CallResult<S> {
    runner.call_module::<FeeParamsModule<S>>(message, &context(addr(sender)))
}

pub fn set(params: Params, activate_at: u64) -> CallMessage<S> {
    CallMessage::SetFeeParams {
        params,
        activate_at: RollupHeight::new(activate_at),
    }
}

pub fn params_at(runner: &mut Runner, height: u64) -> Params {
    runner
        .query(|rt, state| rt.fee_params.params_at(RollupHeight::new(height), state))
        .unwrap()
}

pub fn pending_at(
    runner: &mut Runner,
    height: u64,
) -> Option<selendra_governance::Activation<Params>> {
    runner
        .query(|rt, state| {
            rt.fee_params
                .pending_params(RollupHeight::new(height), state)
        })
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
pub fn assert_rejected(result: &CallResult<S>, error: FeeParamsError) {
    use selendra_modules_api::ErrorDetail;
    assert_eq!(rejected(result), error.error_detail().unwrap());
}
