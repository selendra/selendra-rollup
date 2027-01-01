//! Shared by the test files: the test runtime (governance, bank, fee parameters, the test chain
//! info and the EVM, in that order: the chain info before the EVM), its genesis and helpers.
//!
//! Genesis: governance admin `A`; the devnet fee parameters (block gas limit `[1e11; 2]`); chain
//! info base fee `[3, 5]` and time 1000; the EVM at chain ID 1961, Prague, policy `everyone`, no
//! creators, no predeployed contract. The block height is 1.
#![allow(dead_code)]

pub mod block;
pub mod bytecode;

use selendra_bank::{Bank, BankConfig, GAS_TOKEN_ID, TokenHolder};
use selendra_evm::test_utils::{TestChainInfo, TestChainInfoCall, TestChainInfoConfig};
use selendra_evm::{
    AccessListItem, CallData, CallMessage, Code, CreationPolicy, EVM_GAS_RATIO, Event, Evm,
    EvmAccount, EvmBlockEnv, EvmError, EvmFork, EvmGenesisConfig, EvmHash, EvmHeader,
    GenesisAccount, GenesisStorage, PrecompileSet, Word, evm_gas_charge,
};
use selendra_fee_params::{FeeParams, FeeParamsConfig, FeeParamsModule};
use selendra_governance::{Activation, Governance, GovernanceConfig};
use selendra_interface::TxHash;
use selendra_interface::common::{RollupHeight, SafeVec};
use selendra_modules_api::Credential;
use selendra_modules_api::test_utils::{
    CallResult, TestRunner, TestSpec, context, context_with, standard_address,
};
use selendra_modules_api::transaction::UniquenessData;
use selendra_modules_api::{
    AccountAddress, Amount, DispatchCall, ErrorDetail, GasArray, GasPrice, GasUnit, Genesis, Hooks,
    MessageCodec, Percent, Spec,
};
use selendra_primitives::EthereumAddress;
use selendra_primitives::crypto::EthereumPublicKey;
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
        precompiles: PrecompileSet::EMPTY,
        creators: Vec::new(),
        accounts: Vec::new(),
    }
}

pub fn config_with(evm: EvmGenesisConfig) -> RtGenesisConfig<S> {
    config_funded(evm, &[])
}

/// The genesis with SEL balances for these EVM addresses (the bank's genesis funds them).
pub fn config_funded(
    evm: EvmGenesisConfig,
    funds: &[(EthereumAddress, u128)],
) -> RtGenesisConfig<S> {
    RtGenesisConfig {
        governance: GovernanceConfig { admin: addr(A) },
        bank: BankConfig {
            gas_token_balances: funds
                .iter()
                .map(|(address, amount)| (vm(*address), Amount::new(*amount)))
                .collect(),
            tokens: Vec::new(),
        },
        fee_params: FeeParamsConfig {
            params: fee_params(),
            initial_base_fee_per_gas: price(1_000_000_000, 1_000_000_000),
        },
        test_chain_info: TestChainInfoConfig {
            base_fee: price(3, 5),
            timestamp: 1000,
            chain_id: evm.chain_id,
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

// -------------------------------------------------------------------------------------------
// Executing EVM transactions (Phase 7 S4a)

/// The `Vm` account of an EVM address.
pub fn vm(address: EthereumAddress) -> Address {
    <S as Spec>::Address::from_ethereum_address(address)
}

/// A runner whose accounts are funded in the bank's genesis, with the runner's gas price set to
/// the chain info's base fee (`[3, 5]`: an EVM price of 8).
pub fn exec_runner(evm: EvmGenesisConfig, funds: &[(EthereumAddress, u128)]) -> Runner {
    let mut runner = TestRunner::new(Rt::default(), &config_funded(evm, funds)).unwrap();
    runner.set_gas(GasUnit::from([Runner::DEFAULT_GAS_LIMIT; 2]), price(3, 5));
    runner
}

/// The compressed public keys of the secp256k1 private keys 1 and 2.
const SECP256K1_KEYS: [&str; 2] = [
    "0x0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
    "0x02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
];

/// The secp256k1 public key of private key `n` (1 or 2).
pub fn key(n: usize) -> EthereumPublicKey {
    SECP256K1_KEYS[n - 1].parse().unwrap()
}

/// The Ethereum address of [`key`]`(n)`: an account that may create contracts (a creation must
/// be signed by the sender's own key).
pub fn key_address(n: usize) -> EthereumAddress {
    key(n).ethereum_address()
}

thread_local! {
    static TX_HASHES: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// A rollup transaction hash distinct from every one this test thread made before (a counter in
/// the last eight bytes). Each test runs on its own thread, so a test's hashes are the same on
/// every run; [`reset_tx_hashes`] restarts the counter (the replay-parity test).
pub fn next_tx_hash() -> TxHash {
    let n = TX_HASHES.with(|counter| {
        let n = counter.get();
        counter.set(n + 1);
        n
    });
    let mut bytes = [0xab; 32];
    bytes[24..].copy_from_slice(&n.to_be_bytes());
    TxHash::new(bytes)
}

/// Restarts the transaction hash counter of this thread.
pub fn reset_tx_hashes() {
    TX_HASHES.with(|counter| counter.set(0));
}

/// The context of a transaction from the EVM account `sender` with uniqueness `uniqueness`. If
/// `sender` is the address of [`key`] 1 or 2 the credential is that key (it may create
/// contracts); otherwise it is a multisig credential acting as `sender` (it may only call).
pub fn exec_context(
    sender: EthereumAddress,
    uniqueness: UniquenessData,
) -> selendra_modules_api::Context<S> {
    let credential = [1, 2]
        .into_iter()
        .find(|n| key_address(*n) == sender)
        .map(|n| Credential::Secp256k1(key(n)));
    match credential {
        Some(credential) => exec_context_with(sender, credential, uniqueness),
        None => context(vm(sender))
            .with_uniqueness(uniqueness)
            .with_tx_hash(next_tx_hash()),
    }
}

/// The context of a transaction acting as the EVM account `sender`, authenticated by
/// `credential`.
pub fn exec_context_with(
    sender: EthereumAddress,
    credential: Credential,
    uniqueness: UniquenessData,
) -> selendra_modules_api::Context<S> {
    context_with(vm(sender), credential, vm(sender))
        .with_uniqueness(uniqueness)
        .with_tx_hash(next_tx_hash())
}

/// An `Execute` call with no access list.
pub fn execute_message(
    to: Option<EthereumAddress>,
    value: u128,
    data: Vec<u8>,
    gas_limit: u64,
) -> CallMessage {
    CallMessage::Execute {
        to,
        value: Amount::new(value),
        data: CallData::new(data).unwrap(),
        gas_limit,
        access_list: SafeVec::default(),
    }
}

thread_local! {
    static LAST_EXEC: std::cell::RefCell<Option<(EthereumAddress, u64, CallMessage)>> =
        const { std::cell::RefCell::new(None) };
}

/// What the pending entries of the last [`exec`] charged, if it ran as the first transaction of
/// its block with its own gas limit as the effective one (capped by the transaction cap) and no
/// logs: the cumulative gas is `evm_gas`.
pub fn last_exec_pending(evm_gas: u64) -> GasUnit<2> {
    let (sender, nonce, message) = LAST_EXEC
        .with(|last| last.borrow().clone())
        .expect("no exec");
    let CallMessage::Execute { gas_limit, .. } = &message else {
        panic!("not an Execute")
    };
    exec_pending_charge(
        sender,
        nonce,
        &message,
        (*gas_limit).min(selendra_evm::MAX_EVM_TX_GAS),
        evm_gas,
        &[],
    )
}

/// The EVM gas of the last [`exec`] that charged `total` (the meter's gas less the event's):
/// `g` with `charged(g) + last_exec_pending(g) == total`. The pending charge depends on `g` only
/// through its RLP width, so one candidate per width is tried.
#[track_caller]
pub fn evm_gas_in(total: GasUnit<2>) -> u64 {
    for width in 0..4u32 {
        let probe = if width == 0 {
            0
        } else {
            1u64 << (8 * (width - 1))
        };
        let Some(rest) = total.checked_sub(last_exec_pending(probe)) else {
            continue;
        };
        let rest: [u64; 2] = rest.into();
        let gas = rest[0] / EVM_GAS_RATIO[0];
        if charged(gas)
            .checked_combine(last_exec_pending(gas))
            .is_some_and(|sum| sum == total)
        {
            return gas;
        }
    }
    panic!("no EVM gas explains the charge {total:?}")
}

/// Runs an `Execute` call from `sender` with the transaction nonce `nonce`.
pub fn exec(
    runner: &mut Runner,
    sender: EthereumAddress,
    nonce: u64,
    message: CallMessage,
) -> CallResult<S> {
    LAST_EXEC.with(|last| *last.borrow_mut() = Some((sender, nonce, message.clone())));
    runner.call_module::<EvmModule>(message, &exec_context(sender, UniquenessData::Nonce(nonce)))
}

/// The SEL balance of an EVM address.
pub fn balance(runner: &mut Runner, address: EthereumAddress) -> u128 {
    runner
        .query(|rt, state| {
            rt.bank
                .balance_of(TokenHolder::User(vm(address)), &GAS_TOKEN_ID, state)
        })
        .unwrap()
        .get()
}

/// The bank's module account's SEL (reserved fees; never an EVM balance).
pub fn module_balance(runner: &mut Runner) -> u128 {
    runner
        .query(|rt, state| {
            rt.bank
                .balance_of(rt.bank.module_account(), &GAS_TOKEN_ID, state)
        })
        .unwrap()
        .get()
}

/// The total supply of SEL.
pub fn supply(runner: &mut Runner) -> u128 {
    runner
        .query(|rt, state| rt.bank.total_supply(&GAS_TOKEN_ID, state))
        .unwrap()
        .unwrap()
        .get()
}

/// The contract record at `address`.
pub fn account(runner: &mut Runner, address: EthereumAddress) -> Option<EvmAccount> {
    runner
        .query(|rt, state| rt.evm.account(&address, state))
        .unwrap()
}

/// The code stored under `hash`.
pub fn stored_code(runner: &mut Runner, hash: EvmHash) -> Option<Code> {
    runner.query(|rt, state| rt.evm.code(&hash, state)).unwrap()
}

/// A storage slot of a contract.
pub fn slot(runner: &mut Runner, address: EthereumAddress, slot: u8) -> Word {
    runner
        .query(|rt, state| rt.evm.storage_at(&address, &word(slot), state))
        .unwrap()
}

/// The address a creation by `sender` with nonce `nonce` makes.
pub fn created_by(sender: EthereumAddress, nonce: u64) -> EthereumAddress {
    alloy_primitives::Address::from(sender).create(nonce).into()
}

/// The gas the meter is charged for `evm_gas` EVM gas: `evm_gas × EVM_GAS_RATIO` per dimension.
pub fn charged(evm_gas: u64) -> GasUnit<2> {
    GasUnit::from(evm_gas_charge(evm_gas, EVM_GAS_RATIO).unwrap())
}

/// What emitting `event` costs (`event_base + event_per_byte·(key + borsh length)`): charged
/// with or without the `native` feature (without it the event is charged and dropped).
pub fn event_cost(event: &Event) -> GasUnit<2> {
    use selendra_modules_api::ModuleEvent;
    let units = borsh::object_length(event).unwrap() + "evm/".len() + event.event_name().len();
    let costs = &<S as Spec>::GAS_SCHEDULE;
    costs
        .event_base
        .checked_combine(
            costs
                .event_per_byte
                .checked_scalar_product(u64::try_from(units).unwrap())
                .unwrap(),
        )
        .unwrap()
}

/// Asserts that `result` was committed, that it charged exactly `evm_gas` EVM gas, the pending
/// entries of the last [`exec`] ([`last_exec_pending`]) and the `expected` event, and (with the `native` feature) that it emitted exactly `expected`.
#[track_caller]
pub fn assert_executed(result: &CallResult<S>, expected: Event, evm_gas: u64) {
    assert!(result.is_committed(), "{:?}", result.outcome);
    assert_eq!(
        result.gas_used,
        charged(evm_gas)
            .checked_combine(last_exec_pending(evm_gas))
            .unwrap()
            .checked_combine(event_cost(&expected))
            .unwrap()
    );
    #[cfg(feature = "native")]
    assert_eq!(result.events_of::<Event>(), [&expected]);
}

/// The `Executed` event of a call from `sender` that ended with `status`.
pub fn executed(
    sender: EthereumAddress,
    to: Option<EthereumAddress>,
    created: Option<EthereumAddress>,
    status: selendra_evm::ExecutionStatus,
    gas_used: u64,
) -> Event {
    Event::Executed {
        sender,
        to,
        created,
        status,
        gas_used,
    }
}

/// An access list entry.
pub fn access_item(address: EthereumAddress, keys: u8) -> AccessListItem {
    AccessListItem {
        address,
        storage_keys: SafeVec::try_from((0..keys).map(word).collect::<Vec<_>>()).unwrap(),
    }
}

/// What the cache puts of the `Execute` that the last [`exec`] (or [`exec_context`]) ran charge:
/// the leaves of `message` from `sender` with nonce `nonce`, that ran with the effective gas
/// limit `effective`, used `gas_used` (the block's cumulative gas being `cumulative`) and logged
/// `logs`. The EVM price is 8 (the runner's gas price `[3, 5]`).
pub fn exec_pending_charge(
    sender: EthereumAddress,
    nonce: u64,
    message: &CallMessage,
    effective: u64,
    cumulative: u64,
    logs: &[alloy_primitives::Log],
) -> GasUnit<2> {
    let tx = block::fields_of(
        sender,
        UniquenessData::Nonce(nonce),
        message,
        effective,
        block::last_tx_hash(),
    );
    block::pending_charge(
        tx.leaf().len(),
        block::receipt_leaf(true, cumulative, logs).len(),
    )
}
