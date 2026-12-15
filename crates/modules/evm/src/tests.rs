//! In-crate tests: corrupt state the hooks must survive (raw writes by prefix, which no call or
//! reader exposes), and what a repeated begin hook does.

use selendra_bank::{Bank, BankConfig};
use selendra_fee_params::{FeeParams, FeeParamsConfig, FeeParamsModule};
use selendra_governance::{Governance, GovernanceConfig};
use selendra_interface::da::DaSpec;
use selendra_modules_api::test_utils::MockKernel;
use selendra_modules_api::test_utils::{TestRunner, TestSpec, standard_address};
use selendra_modules_api::{
    Amount, DispatchCall, GasPrice, GasUnit, Genesis, Hooks, MessageCodec, Module, Percent, Spec,
};
use selendra_modules_api::{ChainInfo, GenesisStateAccessor};
use selendra_primitives::EthereumAddress;
use selendra_state::test_storage::TestStorage;
use selendra_state::{ArrayWitness, BorshCodec, KernelStateValue, Prefix, StateValue};

use crate::test_utils::{TestChainInfo, TestChainInfoConfig};
use crate::{
    CallMessage, CreationPolicy, EMPTY_TRIE_ROOT, Evm, EvmBlockEnv, EvmConfig, EvmFork,
    EvmGenesisConfig, EvmHash, EvmHeader,
};

type S = TestSpec;

#[derive(Clone, Default, DispatchCall, MessageCodec, Genesis, Hooks)]
struct Rt<S: Spec> {
    governance: Governance<S>,
    bank: Bank<S>,
    fee_params: FeeParamsModule<S>,
    test_chain_info: TestChainInfo<S>,
    evm: Evm<S, TestChainInfo<S>>,
}

fn price(a: u128, b: u128) -> GasPrice<2> {
    GasPrice::from([Amount::new(a), Amount::new(b)])
}

fn eth(byte: u8) -> EthereumAddress {
    EthereumAddress::new([byte; 20])
}

/// The EVM's genesis fork is Osaka (so that a missing schedule, which defaults to Prague, shows).
fn runner() -> TestRunner<S, Rt<S>> {
    TestRunner::new(Rt::default(), &rt_config(evm_genesis())).unwrap()
}

fn evm_genesis() -> EvmGenesisConfig {
    EvmGenesisConfig {
        chain_id: 1961,
        fork: EvmFork::Osaka,
        coinbase: eth(0xcc),
        max_code_size: 40_000,
        creation_policy: CreationPolicy::Allowlist,
        creators: Vec::new(),
        accounts: Vec::new(),
    }
}

fn rt_config(evm: EvmGenesisConfig) -> RtGenesisConfig<S> {
    let params = FeeParams::new(
        GasUnit::from([100_000_000_000; 2]),
        GasUnit::from([1_000_000_000; 2]),
        GasUnit::from([500_000; 2]),
        price(100_000_000, 100_000_000),
        48,
        2,
        Percent::new(10).unwrap(),
    )
    .unwrap();
    RtGenesisConfig {
        governance: GovernanceConfig {
            admin: standard_address::<S>(1),
        },
        bank: BankConfig {
            gas_token_balances: Vec::new(),
            tokens: Vec::new(),
        },
        fee_params: FeeParamsConfig {
            params,
            initial_base_fee_per_gas: price(1_000_000_000, 1_000_000_000),
        },
        test_chain_info: TestChainInfoConfig {
            base_fee: price(3, 5),
            timestamp: 1000,
        },
        evm,
    }
}

/// The module's own items, by their prefixes (discriminant 15).
fn forks_item() -> StateValue<selendra_governance::Scheduled<EvmFork>> {
    StateValue::with_codec(Prefix::new(15, 1), BorshCodec)
}

fn config_item() -> StateValue<EvmConfig> {
    StateValue::with_codec(Prefix::new(15, 2), BorshCodec)
}

fn head_item() -> StateValue<EvmHeader> {
    StateValue::with_codec(Prefix::new(15, 8), BorshCodec)
}

fn env_item() -> StateValue<EvmBlockEnv> {
    StateValue::with_codec(Prefix::new(15, 9), BorshCodec)
}

fn env(runner: &mut TestRunner<S, Rt<S>>) -> EvmBlockEnv {
    runner.query(|rt, state| rt.evm.block_env(state)).unwrap()
}

fn hash_of(runner: &mut TestRunner<S, Rt<S>>, number: u64) -> Option<EvmHash> {
    runner
        .query(|rt, state| rt.evm.block_hash(number, state))
        .unwrap()
}

/// The genesis values are in force when nothing is corrupt (the baseline of the tests below).
#[test]
fn the_baseline_has_the_genesis_values() {
    let mut runner = runner();
    let env = env(&mut runner);
    assert_eq!(env.fork, EvmFork::Osaka);
    assert_eq!(env.coinbase, eth(0xcc));
    assert_eq!(env.max_code_size, 40_000);
    assert_eq!(env.gas_limit, 100_000_000_000);
}

/// The configuration deleted: the coinbase and code size limit are the genesis defaults (zero,
/// 24,576), the schedule still applies, the gas limit is 0, and nothing panics.
#[test]
fn the_config_deleted_takes_the_defaults_and_a_zero_gas_limit() {
    let mut runner = runner();
    runner
        .transact(|_, state| -> Result<(), ()> { config_item().delete(state).map_err(|_| ()) })
        .unwrap();
    runner.next_block();
    let env = env(&mut runner);
    assert_eq!(env.number, 2);
    assert_eq!(env.coinbase, eth(0));
    assert_eq!(env.max_code_size, 24_576);
    assert_eq!(env.fork, EvmFork::Osaka);
    assert_eq!(env.gas_limit, 0);
    // The calls that need the configuration fail with a typed error, not a panic.
    let result = runner.call_module::<Evm<S, TestChainInfo<S>>>(
        CallMessage::SetCoinbase { coinbase: eth(1) },
        &selendra_modules_api::test_utils::context(standard_address::<S>(1)),
    );
    assert!(!result.is_committed());
    assert!(runner.query(|rt, state| rt.evm.config(state)).is_err());
}

/// The fork schedule deleted: Prague (the default) and a zero gas limit, the configuration still
/// applies.
#[test]
fn the_forks_deleted_take_prague_and_a_zero_gas_limit() {
    let mut runner = runner();
    runner
        .transact(|_, state| -> Result<(), ()> { forks_item().delete(state).map_err(|_| ()) })
        .unwrap();
    runner.next_block();
    let env = env(&mut runner);
    assert_eq!(env.fork, EvmFork::Prague);
    assert_eq!(env.coinbase, eth(0xcc));
    assert_eq!(env.max_code_size, 40_000);
    assert_eq!(env.gas_limit, 0);
    assert!(
        runner
            .query(|rt, state| rt.evm.fork_at(h(2), state))
            .is_err()
    );
}

fn h(height: u64) -> selendra_interface::common::RollupHeight {
    selendra_interface::common::RollupHeight::new(height)
}

fn header(number: u64, state_root: u8, timestamp: u64, base_fee: u64) -> EvmHeader {
    EvmHeader {
        parent_hash: EvmHash::default(),
        coinbase: eth(0xcc),
        state_root: EvmHash::from_bytes([state_root; 32]),
        transactions_root: EMPTY_TRIE_ROOT,
        receipts_root: EMPTY_TRIE_ROOT,
        logs_bloom: [0; 256],
        number,
        gas_limit: 1,
        gas_used: 0,
        timestamp,
        prevrandao: EvmHash::default(),
        base_fee,
    }
}

/// The head deleted (and the block environment, so that the end hook does not rewrite it): the
/// begin hook seals nothing, writes no block hash, and still writes the block environment, with
/// the parent values 0 and the chain info's own time and base fee.
#[test]
fn the_head_deleted_writes_no_hash_but_still_the_environment() {
    let mut runner = runner();
    runner
        .transact(|_, state| -> Result<(), ()> {
            head_item().delete(state).map_err(|_| ())?;
            env_item().delete(state).map_err(|_| ())
        })
        .unwrap();
    runner.next_block();
    assert!(runner.query(|rt, state| rt.evm.head(state)).is_err());
    assert_eq!(hash_of(&mut runner, 1), None);
    // Block 0's hash from the first begin hook is still there; nothing new was written.
    assert!(hash_of(&mut runner, 0).is_some());
    let current = env(&mut runner);
    assert_eq!(current.number, 2);
    assert_eq!(current.parent_hash, EvmHash::default());
    assert_eq!(current.timestamp, 1000);
    assert_eq!(current.base_fee, 8);
    // With the chain info cleared too, the parent values 0 are used.
    runner
        .transact(|_, state| -> Result<(), ()> { env_item().delete(state).map_err(|_| ()) })
        .unwrap();
    runner
        .call_module::<TestChainInfo<S>>(
            crate::test_utils::TestChainInfoCall::Clear,
            &selendra_modules_api::test_utils::context(standard_address::<S>(2)),
        )
        .expect_committed();
    runner.next_block();
    let cleared = env(&mut runner);
    assert_eq!((cleared.timestamp, cleared.base_fee), (0, 0));
}

/// A head whose number is not `h − 1` is not resealed: its hash stays, no hash is written for it,
/// the environment's parent hash is zero, and its time and base fee are still the parent values.
#[test]
fn a_head_that_is_not_the_parent_is_not_resealed() {
    for number in [0u64, 5, 50, u64::MAX] {
        let mut runner = runner();
        let genesis_hash = hash_of(&mut runner, 0);
        assert!(genesis_hash.is_some());
        // Block 1 is current, so the next begin is height 2: a head with number 1 would be the
        // parent; any other number is not.
        let corrupt = header(number, 0x77, 5000, 9);
        runner
            .transact(|_, state| -> Result<(), ()> {
                head_item().set(&corrupt, state).map_err(|_| ())?;
                // The end hook must not overwrite the head.
                env_item().delete(state).map_err(|_| ())
            })
            .unwrap();
        runner.next_block();
        assert_eq!(
            runner.query(|rt, state| rt.evm.head(state)).unwrap(),
            corrupt
        );
        // Block 0's entry, written by the first begin hook, is all there is.
        let expected = if number == 0 { genesis_hash } else { None };
        assert_eq!(hash_of(&mut runner, number), expected);
        let env = env(&mut runner);
        assert_eq!(env.parent_hash, EvmHash::default());
        // The chain info (time 1000, base fee 8) against the head's (5000, 9): the time is the
        // later one, the base fee is the chain info's.
        assert_eq!(env.timestamp, 5000);
        assert_eq!(env.base_fee, 8);
    }
}

/// A repeated begin (the end hook already wrote this height's header): nothing is resealed, so a
/// sealed header's hash never changes, and the environment is rewritten with a zero parent hash.
#[test]
fn a_repeated_begin_does_not_reseal() {
    let mut runner = runner();
    let root = runner.root();
    let before = runner.query(|rt, state| rt.evm.head(state)).unwrap();
    assert_eq!(before.number, 0);
    // The end hook writes header 1; then the begin hook runs again at height 1.
    runner.with_block_state(|rt, state| {
        Module::end_rollup_block_hook(&mut rt.evm, state);
        Module::begin_rollup_block_hook(&mut rt.evm, &root, state);
    });
    let head = runner.query(|rt, state| rt.evm.head(state)).unwrap();
    assert_eq!(head.number, 1);
    // Header 1 is unsealed (zero state root) and has no hash entry.
    assert_eq!(head.state_root, EvmHash::default());
    assert_eq!(hash_of(&mut runner, 1), None);
    assert_eq!(env(&mut runner).parent_hash, EvmHash::default());
    // The next real begin seals it.
    runner.next_block();
    assert!(hash_of(&mut runner, 1).is_some());
}

fn genesis_state() -> GenesisStateAccessor<S> {
    let checkpoint = MockKernel::checkpoint(TestStorage::default(), ArrayWitness::default());
    GenesisStateAccessor::<S>::new(checkpoint).unwrap()
}

fn genesis_header() -> <<S as Spec>::Da as DaSpec>::BlockHeader {
    Default::default()
}

/// Regression (P7-19, U17): genesis writes nothing before validation finishes. The whole
/// runtime's genesis runs on an accessor with a valid prefix of fields and one bad predeploy;
/// it fails, and none of the EVM's items was written (the accessor is read after the failure,
/// before it is dropped).
#[test]
fn a_rejected_genesis_writes_nothing() {
    let mut evm = evm_genesis();
    evm.chain_id = 7;
    evm.creators = vec![eth(1), eth(2)];
    let good = crate::GenesisAccount {
        address: eth(0xa1),
        nonce: 1,
        code: crate::Code::new(vec![0x60, 0, 0x60, 0, 0xf3]).unwrap(),
        storage: crate::GenesisStorage::default(),
    };
    let mut bad = good.clone();
    bad.address = eth(0xa2);
    bad.nonce = u64::MAX;
    evm.accounts = vec![good.clone(), bad];
    let mut rt = Rt::<S>::default();
    let mut state = genesis_state();
    let error = Genesis::genesis(
        &mut rt,
        &genesis_header(),
        &rt_config(evm.clone()),
        &mut state,
    )
    .unwrap_err();
    assert!(error.to_string().contains("nonce"), "{error}");
    let evm = &rt.evm;
    assert_eq!(evm.chain_id.get(&mut state).unwrap(), None);
    assert_eq!(evm.forks.get(&mut state).unwrap(), None);
    assert_eq!(evm.config.get(&mut state).unwrap(), None);
    for address in [eth(1), eth(2)] {
        assert_eq!(evm.creators.get(&address, &mut state).unwrap(), None);
    }
    for address in [eth(0xa1), eth(0xa2)] {
        assert_eq!(evm.accounts.get(&address, &mut state).unwrap(), None);
    }
    assert_eq!(
        evm.code.get(&good.code.code_hash(), &mut state).unwrap(),
        None
    );
    assert_eq!(
        evm.storage
            .get(
                &crate::StorageKey::new(eth(0xa1), crate::Word::ZERO),
                &mut state
            )
            .unwrap(),
        None
    );
    assert_eq!(evm.head.get(&mut state).unwrap(), None);
    // The dependencies' genesis did run: the accessor is live, so the checks above mean something.
    assert!(rt.test_chain_info.block_timestamp(&mut state).is_some());
}

/// Regression (P7-20): block 0's header needs the chain info's time and base fee and the fee
/// parameters' gas limit; each unavailable one is a genesis error naming it, in that order.
#[test]
fn genesis_errors_when_an_input_of_block_zero_is_unavailable() {
    let config = rt_config(evm_genesis());
    let mut rt = Rt::<S>::default();

    // Nothing ran before the EVM: the time is the first thing missing.
    let mut state = genesis_state();
    let error = rt
        .evm
        .init_module(&config.evm, &mut state)
        .unwrap_err()
        .to_string();
    assert!(error.contains("block time is unavailable"), "{error}");
    assert_eq!(rt.evm.chain_id.get(&mut state).unwrap(), None);

    // The time is there, the base fee is not.
    let mut state = genesis_state();
    Module::genesis(
        &mut rt.test_chain_info,
        &genesis_header(),
        &config.test_chain_info,
        &mut state,
    )
    .unwrap();
    let mut base_fee: KernelStateValue<GasPrice<2>> =
        KernelStateValue::with_codec(Prefix::new(230, 0), BorshCodec);
    base_fee.delete(&mut state).unwrap();
    let error = rt
        .evm
        .init_module(&config.evm, &mut state)
        .unwrap_err()
        .to_string();
    assert!(error.contains("base fee is unavailable"), "{error}");

    // The chain info is complete, the fee parameters were never set.
    let mut state = genesis_state();
    Module::genesis(
        &mut rt.test_chain_info,
        &genesis_header(),
        &config.test_chain_info,
        &mut state,
    )
    .unwrap();
    let error = rt
        .evm
        .init_module(&config.evm, &mut state)
        .unwrap_err()
        .to_string();
    assert!(error.contains("block gas limit is unavailable"), "{error}");
    assert_eq!(rt.evm.head.get(&mut state).unwrap(), None);

    // With everything set, the same call succeeds.
    let mut state = genesis_state();
    Module::genesis(
        &mut rt.test_chain_info,
        &genesis_header(),
        &config.test_chain_info,
        &mut state,
    )
    .unwrap();
    Module::genesis(
        &mut rt.fee_params,
        &genesis_header(),
        &config.fee_params,
        &mut state,
    )
    .unwrap();
    rt.evm.init_module(&config.evm, &mut state).unwrap();
}

/// Regression (P7-24): a second begin hook at the same height, with a different visible root,
/// does not reseal header `h − 1`: `head` and `block_hashes[h − 1]` keep their values (a zero
/// state root means "not sealed yet", and header 0 was sealed by the first begin hook).
#[test]
fn a_second_begin_at_the_same_height_does_not_reseal_the_parent() {
    let mut runner = runner();
    // A different root: another chain's.
    let mut other_config = evm_genesis();
    other_config.chain_id = 1962;
    let other = TestRunner::<S, Rt<S>>::new(Rt::default(), &rt_config(other_config)).unwrap();
    let (first_root, second_root) = (runner.root(), other.root());
    assert_ne!(first_root, second_root);
    let sealed = runner.query(|rt, state| rt.evm.head(state)).unwrap();
    assert_eq!(sealed.number, 0);
    assert_ne!(sealed.state_root, EvmHash::default());
    let hash = hash_of(&mut runner, 0).unwrap();
    assert_eq!(hash, sealed.hash());
    runner.with_block_state(|rt, state| {
        Module::begin_rollup_block_hook(&mut rt.evm, &second_root, state);
    });
    assert_eq!(
        runner.query(|rt, state| rt.evm.head(state)).unwrap(),
        sealed
    );
    assert_eq!(hash_of(&mut runner, 0), Some(hash));
    // The environment still names the sealed parent, and the root it saw is the new one.
    assert_eq!(env(&mut runner).parent_hash, hash);
}

// -------------------------------------------------------------------------------------------
// `Execute` against state the calls cannot reach

use std::collections::BTreeSet;

use revm::primitives::Address as RevmAddress;
use revm::state::{Account, AccountInfo, Bytecode};
use selendra_modules_api::Credential;
use selendra_modules_api::test_utils::{context_with, evm_address};
use selendra_modules_api::transaction::UniquenessData;
use selendra_state::StateMap;
use selendra_state::metered::{PhaseOutcome, RevertReason};

use crate::{
    Code, EVM_GAS_RATIO, EvmAccount, GenesisAccount, GenesisStorage, KECCAK_EMPTY, evm_gas_charge,
};

fn accounts_item() -> StateMap<EthereumAddress, EvmAccount> {
    StateMap::with_codec(Prefix::new(15, 4), BorshCodec)
}

fn code_item() -> StateMap<EvmHash, Code> {
    StateMap::with_codec(Prefix::new(15, 6), BorshCodec)
}

/// Code that returns nothing: `PUSH1 0 PUSH1 0 RETURN`.
fn returning_code() -> Code {
    Code::new(vec![0x60, 0x00, 0x60, 0x00, 0xf3]).unwrap()
}

fn runner_with_contract(address: EthereumAddress) -> TestRunner<S, Rt<S>> {
    let mut config = evm_genesis();
    config.accounts = vec![GenesisAccount {
        address,
        nonce: 1,
        code: returning_code(),
        storage: GenesisStorage::default(),
    }];
    TestRunner::new(Rt::default(), &rt_config(config)).unwrap()
}

/// A call of `Execute` to `to` with 100,000 gas, from the EVM account `sender` (a multisig
/// credential acting as it), with the transaction nonce `nonce`.
fn call_execute(
    runner: &mut TestRunner<S, Rt<S>>,
    sender: EthereumAddress,
    nonce: u64,
    to: EthereumAddress,
) -> selendra_modules_api::test_utils::CallResult<S> {
    // The chain info's base fee is `[3, 5]`: a gas price of 8.
    runner.set_gas(GasUnit::from([1_000_000_000; 2]), price(3, 5));
    let sender = evm_address::<S>(sender.as_bytes()[0]);
    let context = context_with::<S>(
        sender,
        Credential::Multisig(selendra_interface::crypto::CredentialId::from_bytes(
            [0; 32],
        )),
        sender,
    )
    .with_uniqueness(UniquenessData::Nonce(nonce));
    runner.call_module::<Evm<S, TestChainInfo<S>>>(
        CallMessage::Execute {
            to: Some(to),
            value: Amount::new(0),
            data: Default::default(),
            gas_limit: 100_000,
            access_list: Default::default(),
        },
        &context,
    )
}

fn error_code(result: &selendra_modules_api::test_utils::CallResult<S>) -> (String, String) {
    let PhaseOutcome::Reverted(RevertReason::Module(error)) = &result.outcome else {
        panic!("not reverted by the module: {:?}", result.outcome)
    };
    let detail = error.error_detail().unwrap();
    (
        detail["error_code"].as_str().unwrap().to_string(),
        detail
            .get("message")
            .and_then(|message| message.as_str())
            .unwrap_or_default()
            .to_string(),
    )
}

/// Regression (P7-29): code missing for a stored hash is found after the EVM started, so the
/// transaction is charged its whole effective gas limit (100,000 here), not the validation
/// failure's 21,000 or nothing. It is a `state` error (corrupt state).
#[test]
fn missing_code_is_charged_the_whole_effective_gas_limit() {
    let target = eth(0xa1);
    let mut runner = runner_with_contract(target);
    // Baseline: with its code the contract runs (and costs 21,000 + a little).
    let baseline = call_execute(&mut runner, eth(0x11), 0, target);
    assert!(baseline.is_committed(), "{:?}", baseline.outcome);
    // Delete the code entry.
    let hash = returning_code().code_hash();
    runner
        .transact(|_, state| -> Result<(), ()> { code_item().delete(&hash, state).map_err(|_| ()) })
        .unwrap();
    let result = call_execute(&mut runner, eth(0x11), 0, target);
    let (code, message) = error_code(&result);
    assert_eq!(code, "state");
    assert!(message.contains("no code stored"), "{message}");
    assert_eq!(
        result.gas_used,
        GasUnit::from(evm_gas_charge(100_000, EVM_GAS_RATIO).unwrap())
    );
}

/// Regression (P7-33): a caller that has an `accounts` record (a contract reached through an
/// address override) runs with the transaction's nonce, and its record keeps its stored nonce
/// (revm's bump of the caller's nonce is not written).
#[test]
fn a_caller_with_a_record_keeps_its_stored_nonce() {
    let (caller, target) = (eth(0x11), eth(0x99));
    let mut runner = runner();
    runner
        .transact(|_, state| -> Result<(), ()> {
            accounts_item()
                .set(
                    &caller,
                    &EvmAccount {
                        nonce: 7,
                        code_hash: KECCAK_EMPTY,
                    },
                    state,
                )
                .map_err(|_| ())
        })
        .unwrap();
    let result = call_execute(&mut runner, caller, 3, target);
    assert!(result.is_committed(), "{:?}", result.outcome);
    let record = runner
        .query(|rt, state| rt.evm.account(&caller, state))
        .unwrap()
        .unwrap();
    assert_eq!(record.nonce, 7);
    assert_eq!(record.code_hash, KECCAK_EMPTY);
}

/// Regression (P7-32h): a block environment that is not this block's (the begin hook did not run
/// for this height) is `block_env_stale`, and nothing is charged.
#[test]
fn a_stale_block_environment_is_refused_and_charges_nothing() {
    let mut runner = runner();
    runner
        .transact(|_, state| -> Result<(), ()> {
            let mut stale = env_item().get(state).map_err(|_| ())?.ok_or(())?;
            stale.number = 0;
            env_item().set(&stale, state).map_err(|_| ())
        })
        .unwrap();
    let result = call_execute(&mut runner, eth(0x11), 0, eth(0x99));
    let (code, _) = error_code(&result);
    assert_eq!(code, "block_env_stale");
    assert_eq!(result.gas_used, GasUnit::from([0, 0]));
}

/// Regression (P7-34): two contracts created in one transaction with the same code queue one
/// `code.set`, not two (the first is not stored yet when the second is planned).
#[test]
fn equal_code_created_twice_in_one_transaction_is_planned_once() {
    let mut runner = runner();
    let created = |address: RevmAddress| {
        let info = AccountInfo::default()
            .with_nonce(1)
            .with_code(Bytecode::new_raw(
                returning_code().as_bytes().to_vec().into(),
            ));
        let mut account = Account::from(info);
        account.mark_created();
        account.mark_touch();
        (address, account)
    };
    let accounts = [
        created(RevmAddress::from([1; 20])),
        created(RevmAddress::from([2; 20])),
    ];
    let planned = runner.query(|rt, state| {
        let mut set = BTreeSet::new();
        accounts
            .iter()
            .map(|(address, account)| {
                rt.evm
                    .plan_account(
                        EthereumAddress::from(*address),
                        account,
                        false,
                        &mut set,
                        state,
                    )
                    .unwrap()
                    .code
                    .is_some()
            })
            .collect::<Vec<_>>()
    });
    assert_eq!(planned, [true, false]);
}
