//! Shared by the test files: the test runtime (governance, bank and the registry), its genesis
//! and small helpers.
//!
//! Genesis: SEL balances `A` 1000 (the governance admin), `U` 10 000, `V` 10 000 and `SEQ` 1500;
//! `SEQ` is the genesis sequencer (DA address `D0`), bonding 1000 of the minimum 500, and the
//! preferred one. So the registry's account holds 1000, `SEQ` 500, and the supply is 22 500.
#![allow(dead_code)]

use selendra_bank::{Bank, BankConfig, BankError, GAS_TOKEN_ID, TokenHolder};
use selendra_governance::{Governance, GovernanceConfig};
use selendra_interface::crypto::CredentialId;
use selendra_interface::stf::ExecutionContext;
use selendra_mock_da::MockAddress;
use selendra_modules_api::test_utils::{
    CallResult, TestRunner, TestSpec, UNDISPATCHED_TIMESTAMP, standard_address,
};
use selendra_modules_api::{
    Amount, Context, Credential, DispatchCall, ErrorDetail, Genesis, Hooks, MessageCodec,
    SequencerType, Spec,
};
use selendra_sequencer_registry::{
    BalanceState, CallMessage, KnownSequencer, SequencerRegistry, SequencerRegistryConfig,
    SequencerRegistryError,
};
use selendra_state::metered::{PhaseOutcome, RevertReason};

pub type S = TestSpec;
pub type Address = <S as Spec>::Address;
pub type Da = MockAddress;

#[derive(Clone, Default, DispatchCall, MessageCodec, Genesis, Hooks)]
pub struct Rt<S: Spec> {
    pub governance: Governance<S>,
    pub bank: Bank<S>,
    pub sequencer_registry: SequencerRegistry<S>,
}

pub type Runner = TestRunner<S, Rt<S>>;

/// The governance admin, two users and the genesis sequencer's rollup address.
pub const A: u8 = 1;
pub const U: u8 = 2;
pub const V: u8 = 3;
pub const SEQ: u8 = 10;

pub const MINIMUM_BOND: u128 = 500;
pub const GENESIS_BOND: u128 = 1000;
pub const SUPPLY: u128 = 22_500;

pub fn addr(byte: u8) -> Address {
    standard_address::<S>(byte)
}

pub fn user(byte: u8) -> TokenHolder<S> {
    TokenHolder::User(addr(byte))
}

/// The DA address of 32 `byte`s. `da(0)` is the genesis sequencer's.
pub fn da(byte: u8) -> Da {
    MockAddress::new([byte; 32])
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
                (addr(SEQ), amount(1500)),
            ],
            tokens: Vec::new(),
        },
        sequencer_registry: SequencerRegistryConfig {
            seq_rollup_address: addr(SEQ),
            seq_da_address: da(0),
            seq_bond: amount(GENESIS_BOND),
            minimum_bond: amount(MINIMUM_BOND),
            is_preferred_sequencer: true,
        },
    }
}

pub fn runner() -> Runner {
    TestRunner::new(Rt::default(), &config()).unwrap()
}

/// The context of a call by `sender`, in a blob posted by the DA address `da_address`.
pub fn ctx(sender: u8, da_address: u8) -> Context<S> {
    Context::new(
        addr(sender),
        Credential::Multisig(CredentialId::from_bytes([0; 32])),
        addr(SEQ),
        da(da_address),
        ExecutionContext::Node,
        SequencerType::NonPreferred,
        // The runner sets its clock.
        UNDISPATCHED_TIMESTAMP,
    )
}

/// `sender` calls the registry in a blob of the DA address `da_address`.
pub fn call(
    runner: &mut Runner,
    sender: u8,
    da_address: u8,
    message: CallMessage<S>,
) -> CallResult<S> {
    runner.call_module::<SequencerRegistry<S>>(message, &ctx(sender, da_address))
}

/// `sender` registers `da(da_address)` (the blob's own address) with `bond`.
pub fn register(runner: &mut Runner, sender: u8, da_address: u8, bond: u128) -> CallResult<S> {
    call(
        runner,
        sender,
        da_address,
        CallMessage::Register {
            da_address: da(da_address),
            amount: amount(bond),
        },
    )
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

pub fn registry_account() -> TokenHolder<S> {
    SequencerRegistry::<S>::default().account()
}

/// The SEL the registry's account holds.
pub fn held(runner: &mut Runner) -> u128 {
    balance(runner, registry_account())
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

pub fn known(runner: &mut Runner, da_address: u8) -> Option<KnownSequencer<S>> {
    runner.query(|rt, state| {
        rt.sequencer_registry
            .known_sequencer(&da(da_address), state)
            .unwrap()
    })
}

pub fn stake(runner: &mut Runner, da_address: u8) -> Option<u128> {
    known(runner, da_address).map(|sequencer| sequencer.balance.get())
}

pub fn active(address: Address, balance: u128) -> KnownSequencer<S> {
    KnownSequencer {
        address,
        balance: amount(balance),
        balance_state: BalanceState::Active,
    }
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
pub fn assert_rejected(result: &CallResult<S>, error: SequencerRegistryError) {
    assert_eq!(rejected(result), error.error_detail().unwrap());
}

/// The error's `error_code`.
pub fn code(result: &CallResult<S>) -> String {
    rejected(result)["error_code"].as_str().unwrap().to_owned()
}

pub fn insufficient(holder: TokenHolder<S>, balance: u128, wanted: u128) -> SequencerRegistryError {
    SequencerRegistryError::Bank {
        error: BankError::InsufficientBalance {
            holder: holder.to_string(),
            token_id: GAS_TOKEN_ID.to_string(),
            balance: amount(balance),
            amount: amount(wanted),
        },
    }
}
