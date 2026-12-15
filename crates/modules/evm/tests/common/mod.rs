//! Shared by the test files: the test runtime (governance, bank, fee parameters, the test chain
//! info and the EVM, in that order: the chain info before the EVM), its genesis and helpers.
//!
//! Genesis: governance admin `A`; the devnet fee parameters (block gas limit `[1e11; 2]`); chain
//! info base fee `[3, 5]` and time 1000; the EVM at chain ID 1961, Prague, policy `everyone`, no
//! creators, no predeployed contract. The block height is 1.
#![allow(dead_code)]

use selendra_bank::{Bank, BankConfig};
use selendra_evm::test_utils::{TestChainInfo, TestChainInfoCall, TestChainInfoConfig};
use selendra_evm::{
    CallMessage, Code, CreationPolicy, Evm, EvmBlockEnv, EvmError, EvmFork, EvmGenesisConfig,
    EvmHash, EvmHeader, GenesisAccount, GenesisStorage, Word,
};
use selendra_fee_params::{FeeParams, FeeParamsConfig, FeeParamsModule};
use selendra_governance::{Activation, Governance, GovernanceConfig};
use selendra_interface::common::RollupHeight;
use selendra_modules_api::test_utils::{
    CallResult, TestRunner, TestSpec, context, standard_address,
};
use selendra_modules_api::{
    Amount, DispatchCall, ErrorDetail, GasPrice, GasUnit, Genesis, Hooks, MessageCodec, Percent,
    Spec,
};
use selendra_primitives::EthereumAddress;
use selendra_state::metered::{PhaseOutcome, RevertReason};

pub type S = TestSpec;
pub type Address = <S as Spec>::Address;
pub type Chain = TestChainInfo<S>;
pub type EvmModule = Evm<S, Chain>;

#[derive(Clone, Default, DispatchCall, MessageCodec, Genesis, Hooks)]
pub struct Rt<S: Spec> {
    pub governance: Governance<S>,
    pub bank: Bank<S>,
    pub fee_params: FeeParamsModule<S>,
    pub test_chain_info: TestChainInfo<S>,
    pub evm: Evm<S, TestChainInfo<S>>,
}

pub type Runner = TestRunner<S, Rt<S>>;

/// The governance admin, and a user.
pub const A: u8 = 1;
pub const U: u8 = 2;

pub fn addr(byte: u8) -> Address {
    standard_address::<S>(byte)
}

/// An EVM address with this byte repeated.
pub fn eth(byte: u8) -> EthereumAddress {
    EthereumAddress::new([byte; 20])
}

/// An EVM address whose last two bytes are `n` (big-endian) and the rest zero.
pub fn low_eth(n: u16) -> EthereumAddress {
    let mut bytes = [0u8; 20];
    bytes[18..].copy_from_slice(&n.to_be_bytes());
    EthereumAddress::new(bytes)
}

pub fn at(height: u64) -> RollupHeight {
    RollupHeight::new(height)
}

pub fn word(byte: u8) -> Word {
    let mut bytes = [0u8; 32];
    bytes[31] = byte;
    Word::from_be_bytes(bytes)
}

pub fn price(a: u128, b: u128) -> GasPrice<2> {
    GasPrice::from([Amount::new(a), Amount::new(b)])
}

pub fn fee_params() -> FeeParams<GasUnit<2>> {
    FeeParams::new(
        GasUnit::from([100_000_000_000; 2]),
        GasUnit::from([1_000_000_000; 2]),
        GasUnit::from([500_000; 2]),
        price(100_000_000, 100_000_000),
        48,
        2,
        Percent::new(10).unwrap(),
    )
    .unwrap()
}

/// Code that is a valid contract (`PUSH1 0; PUSH1 0; RETURN`), with `tag` as its second byte.
pub fn code(tag: u8) -> Code {
    Code::new(vec![0x60, tag, 0x60, 0x00, 0xf3]).unwrap()
}

pub fn predeploy(address: EthereumAddress, code: Code) -> GenesisAccount {
    GenesisAccount {
        address,
        nonce: 1,
        code,
        storage: GenesisStorage::default(),
    }
}

/// The EVM's genesis: chain ID 1961, Prague, zero coinbase, the minimum code size limit, policy
/// `everyone`, nothing else.
pub fn evm_config() -> EvmGenesisConfig {
    EvmGenesisConfig {
        chain_id: 1961,
        fork: EvmFork::Prague,
        coinbase: EthereumAddress::new([0; 20]),
        max_code_size: 24_576,
        creation_policy: CreationPolicy::Everyone,
        creators: Vec::new(),
        accounts: Vec::new(),
    }
}

pub fn config_with(evm: EvmGenesisConfig) -> RtGenesisConfig<S> {
    RtGenesisConfig {
        governance: GovernanceConfig { admin: addr(A) },
        bank: BankConfig {
            gas_token_balances: Vec::new(),
            tokens: Vec::new(),
        },
        fee_params: FeeParamsConfig {
            params: fee_params(),
            initial_base_fee_per_gas: price(1_000_000_000, 1_000_000_000),
        },
        test_chain_info: TestChainInfoConfig {
            base_fee: price(3, 5),
            timestamp: 1000,
        },
        evm,
    }
}

pub fn runner_with(evm: EvmGenesisConfig) -> Runner {
    TestRunner::new(Rt::default(), &config_with(evm)).unwrap()
}

pub fn runner() -> Runner {
    runner_with(evm_config())
}

pub fn call(runner: &mut Runner, sender: u8, message: CallMessage) -> CallResult<S> {
    runner.call_module::<EvmModule>(message, &context(addr(sender)))
}

/// A call to the test chain info module (anyone may make it).
pub fn chain(runner: &mut Runner, message: TestChainInfoCall<S>) -> CallResult<S> {
    runner
        .call_module::<TestChainInfo<S>>(message, &context(addr(U)))
        .expect_committed()
}

pub fn set_chain(runner: &mut Runner, base_fee: Option<GasPrice<2>>, timestamp: Option<u64>) {
    chain(
        runner,
        TestChainInfoCall::Set {
            base_fee,
            timestamp,
        },
    );
}

pub fn schedule_fork(fork: EvmFork, activate_at: u64) -> CallMessage {
    CallMessage::ScheduleFork {
        fork,
        activate_at: at(activate_at),
    }
}

pub fn env(runner: &mut Runner) -> EvmBlockEnv {
    runner.query(|rt, state| rt.evm.block_env(state)).unwrap()
}

pub fn head(runner: &mut Runner) -> EvmHeader {
    runner.query(|rt, state| rt.evm.head(state)).unwrap()
}

pub fn block_hash(runner: &mut Runner, number: u64) -> Option<EvmHash> {
    runner
        .query(|rt, state| rt.evm.block_hash(number, state))
        .unwrap()
}

pub fn pending_fork(runner: &mut Runner, height: u64) -> Option<Activation<EvmFork>> {
    runner
        .query(|rt, state| rt.evm.pending_fork(at(height), state))
        .unwrap()
}

pub fn fork_at(runner: &mut Runner, height: u64) -> EvmFork {
    runner
        .query(|rt, state| rt.evm.fork_at(at(height), state))
        .unwrap()
}

pub fn is_creator(runner: &mut Runner, address: EthereumAddress) -> bool {
    runner
        .query(|rt, state| rt.evm.is_creator(&address, state))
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
pub fn assert_rejected(result: &CallResult<S>, error: EvmError) {
    assert_eq!(rejected(result), error.error_detail().unwrap());
}
