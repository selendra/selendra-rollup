//! Shared by the test files: the test runtime (governance, bank, prover incentives and the
//! operating mode), its genesis and small helpers.
//!
//! Genesis: SEL balances `A` 1000 (the governance admin), `U` 10 000 and `G` 1500; `G` is the
//! genesis prover, bonding 1000 of the minimum 500. The mode is Operator, the block height 1.
#![allow(dead_code)]

use selendra_bank::{Bank, BankConfig};
use selendra_governance::{Activation, Governance, GovernanceConfig};
use selendra_interface::common::RollupHeight;
use selendra_modules_api::test_utils::{
    CallResult, TestRunner, TestSpec, context, standard_address,
};
use selendra_modules_api::{
    Amount, DispatchCall, ErrorDetail, Genesis, Hooks, MessageCodec, OperatingMode, Spec,
};
use selendra_operating_mode::{
    CallMessage, MIN_MODE_SWITCH_LEAD, OperatingModeError, OperatingModeModule, SwitchOutcome,
};
use selendra_prover_incentives::{
    CallMessage as ProverCall, ProverIncentives, ProverIncentivesConfig,
};
use selendra_state::metered::{PhaseOutcome, RevertReason};

pub type S = TestSpec;
pub type Address = <S as Spec>::Address;

#[derive(Clone, Default, DispatchCall, MessageCodec, Genesis, Hooks)]
pub struct Rt<S: Spec> {
    pub governance: Governance<S>,
    pub bank: Bank<S>,
    pub prover_incentives: ProverIncentives<S>,
    pub operating_mode: OperatingModeModule<S>,
}

pub type Runner = TestRunner<S, Rt<S>>;

/// The governance admin, a user and the genesis prover.
pub const A: u8 = 1;
pub const U: u8 = 2;
pub const G: u8 = 10;

pub const LEAD: u64 = MIN_MODE_SWITCH_LEAD;

pub fn addr(byte: u8) -> Address {
    standard_address::<S>(byte)
}

pub fn amount(value: u128) -> Amount {
    Amount::new(value)
}

pub fn at(height: u64) -> RollupHeight {
    RollupHeight::new(height)
}

pub fn config_with(provers: Vec<(u8, u128)>) -> RtGenesisConfig<S> {
    RtGenesisConfig {
        governance: GovernanceConfig { admin: addr(A) },
        bank: BankConfig {
            gas_token_balances: vec![
                (addr(A), amount(1000)),
                (addr(U), amount(10_000)),
                (addr(G), amount(1500)),
            ],
            tokens: Vec::new(),
        },
        prover_incentives: ProverIncentivesConfig {
            proving_penalty: Amount::ZERO,
            minimum_bond: amount(500),
            initial_provers: provers
                .into_iter()
                .map(|(byte, bond)| (addr(byte), amount(bond)))
                .collect(),
        },
        operating_mode: (),
    }
}

pub fn config() -> RtGenesisConfig<S> {
    config_with(vec![(G, 1000)])
}

pub fn runner() -> Runner {
    TestRunner::new(Rt::default(), &config()).unwrap()
}

pub fn call(runner: &mut Runner, sender: u8, message: CallMessage) -> CallResult<S> {
    runner.call_module::<OperatingModeModule<S>>(message, &context(addr(sender)))
}

pub fn schedule(runner: &mut Runner, sender: u8, activate_at: u64) -> CallResult<S> {
    call(
        runner,
        sender,
        CallMessage::ScheduleSwitch {
            activate_at: at(activate_at),
        },
    )
}

pub fn cancel(runner: &mut Runner, sender: u8) -> CallResult<S> {
    call(runner, sender, CallMessage::CancelSwitch)
}

/// `sender` calls the prover incentives module.
pub fn prover(runner: &mut Runner, sender: u8, message: ProverCall) -> CallResult<S> {
    runner.call_module::<ProverIncentives<S>>(message, &context(addr(sender)))
}

pub fn mode(runner: &mut Runner) -> OperatingMode {
    runner
        .query(|rt, state| rt.operating_mode.mode(state))
        .unwrap()
}

pub fn pending(runner: &mut Runner) -> Option<Activation<OperatingMode>> {
    runner
        .query(|rt, state| rt.operating_mode.pending_switch(state))
        .unwrap()
}

pub fn outcome(runner: &mut Runner) -> Option<SwitchOutcome> {
    runner
        .query(|rt, state| rt.operating_mode.last_outcome(state))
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
pub fn assert_rejected(result: &CallResult<S>, error: OperatingModeError) {
    assert_eq!(rejected(result), error.error_detail().unwrap());
}
