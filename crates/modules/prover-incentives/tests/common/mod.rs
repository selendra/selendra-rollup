//! Shared by the test files: the test runtime (governance, bank and the prover incentives), its
//! genesis and small helpers.
//!
//! Genesis: SEL balances `A` 1000 (the governance admin), `U` 10 000, `V` 10 000 and `G` 1500;
//! `G` is the genesis prover, bonding 1000 of the minimum 500. So the module's account holds
//! 1000, `G` 500, the count is 1, and the supply is 22 500.
#![allow(dead_code)]

use selendra_bank::{Bank, BankConfig, BankError, GAS_TOKEN_ID, TokenHolder};
use selendra_governance::{Governance, GovernanceConfig};
use selendra_modules_api::test_utils::{
    CallResult, TestRunner, TestSpec, context, standard_address,
};
use selendra_modules_api::{Amount, DispatchCall, ErrorDetail, Genesis, Hooks, MessageCodec, Spec};
use selendra_prover_incentives::{
    CallMessage, ProverIncentives, ProverIncentivesConfig, ProverIncentivesError,
};
use selendra_state::metered::{PhaseOutcome, RevertReason};

pub type S = TestSpec;
pub type Address = <S as Spec>::Address;

#[derive(Clone, Default, DispatchCall, MessageCodec, Genesis, Hooks)]
pub struct Rt<S: Spec> {
    pub governance: Governance<S>,
    pub bank: Bank<S>,
    pub prover_incentives: ProverIncentives<S>,
}

pub type Runner = TestRunner<S, Rt<S>>;

/// The governance admin, two users and the genesis prover.
pub const A: u8 = 1;
pub const U: u8 = 2;
pub const V: u8 = 3;
pub const G: u8 = 10;

pub const MINIMUM_BOND: u128 = 500;
pub const GENESIS_BOND: u128 = 1000;
pub const SUPPLY: u128 = 22_500;

pub fn addr(byte: u8) -> Address {
    standard_address::<S>(byte)
}

pub fn user(byte: u8) -> TokenHolder<S> {
    TokenHolder::User(addr(byte))
}

pub fn amount(value: u128) -> Amount {
    Amount::new(value)
}

pub fn config() -> RtGenesisConfig<S> {
    RtGenesisConfig {
        governance: GovernanceConfig { admin: addr(A) },
        bank: BankConfig {
            gas_token_balances: vec![
                (addr(A), amount(1000)),
                (addr(U), amount(10_000)),
                (addr(V), amount(10_000)),
                (addr(G), amount(1500)),
            ],
            tokens: Vec::new(),
        },
        prover_incentives: ProverIncentivesConfig {
            proving_penalty: Amount::ZERO,
            minimum_bond: amount(MINIMUM_BOND),
            initial_provers: vec![(addr(G), amount(GENESIS_BOND))],
        },
    }
}

pub fn runner() -> Runner {
    TestRunner::new(Rt::default(), &config()).unwrap()
}

pub fn call(runner: &mut Runner, sender: u8, message: CallMessage) -> CallResult<S> {
    runner.call_module::<ProverIncentives<S>>(message, &context(addr(sender)))
}

pub fn register(runner: &mut Runner, sender: u8, bond: u128) -> CallResult<S> {
    call(
        runner,
        sender,
        CallMessage::Register {
            amount: amount(bond),
        },
    )
}

pub fn deposit(runner: &mut Runner, sender: u8, value: u128) -> CallResult<S> {
    call(
        runner,
        sender,
        CallMessage::Deposit {
            amount: amount(value),
        },
    )
}

pub fn exit(runner: &mut Runner, sender: u8) -> CallResult<S> {
    call(runner, sender, CallMessage::Exit)
}

/// SEL balance of `holder`.
pub fn balance(runner: &mut Runner, holder: TokenHolder<S>) -> u128 {
    runner.query(|rt, state| {
        rt.bank
            .balance_of(holder, &GAS_TOKEN_ID, state)
            .unwrap()
            .get()
    })
}

pub fn module_account() -> TokenHolder<S> {
    ProverIncentives::<S>::default().account()
}

/// The SEL the module's account holds.
pub fn held(runner: &mut Runner) -> u128 {
    balance(runner, module_account())
}

/// The total supply of SEL.
pub fn supply(runner: &mut Runner) -> u128 {
    runner.query(|rt, state| {
        rt.bank
            .total_supply(&GAS_TOKEN_ID, state)
            .unwrap()
            .unwrap()
            .get()
    })
}

/// The bond of the prover `byte`, if registered.
pub fn bond(runner: &mut Runner, byte: u8) -> Option<u128> {
    runner.query(|rt, state| {
        rt.prover_incentives
            .bond_of(&addr(byte), state)
            .unwrap()
            .map(Amount::get)
    })
}

pub fn count(runner: &mut Runner) -> u32 {
    runner.query(|rt, state| rt.prover_incentives.bonded_prover_count(state).unwrap())
}

/// The sum of the bonds of every address a test uses.
pub fn bonds_sum(runner: &mut Runner) -> u128 {
    [A, U, V, G]
        .into_iter()
        .filter_map(|byte| bond(runner, byte))
        .sum()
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
pub fn assert_rejected(result: &CallResult<S>, error: ProverIncentivesError) {
    assert_eq!(rejected(result), error.error_detail().unwrap());
}

pub fn insufficient(holder: TokenHolder<S>, balance: u128, wanted: u128) -> ProverIncentivesError {
    ProverIncentivesError::Bank {
        error: BankError::InsufficientBalance {
            holder: holder.to_string(),
            token_id: GAS_TOKEN_ID.to_string(),
            balance: amount(balance),
            amount: amount(wanted),
        },
    }
}
