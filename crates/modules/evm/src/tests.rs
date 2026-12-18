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
    EvmGenesisConfig, EvmHash, EvmHeader, PrecompileSet,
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
        precompiles: PrecompileSet::EMPTY,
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
    .with_uniqueness(UniquenessData::Nonce(nonce))
    .with_tx_hash(selendra_interface::TxHash::new([0x77; 32]));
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

// -------------------------------------------------------------------------------------------
// The EVM block (Phase 7 S4b)

mod block {
    use alloy_consensus::proofs::ordered_trie_root_encoded;
    use alloy_consensus::{Receipt, ReceiptWithBloom};
    use alloy_primitives::{Address, B256, Bytes, Log, LogData, hex};
    use alloy_rlp::{Decodable, Header};
    use proptest::prelude::*;
    use selendra_interface::TxHash;
    use selendra_modules_api::Amount;
    use selendra_modules_api::transaction::UniquenessData;
    use selendra_state::{CacheSize, SlotKey};

    use super::*;
    use crate::pending::{
        BLOCK_KEY_BYTES, CHUNK_BYTES, CHUNK_KEY_BYTES, ENTRY_KEY_BYTES, PENDING_BLOCK_SIZE,
        PENDING_ENTRY_SIZE, PendingBlock, PendingTxEntry, block_key, chunk_key, chunks, entry_key,
    };
    use crate::types::receipt_leaf;
    use crate::{AccessListItem, SELENDRA_TX_TYPE, SelendraTransaction, Word};

    /// The cache keys: prefix `[15, 255]`, a tag and big-endian numbers, and the lengths the gas
    /// formulas use.
    #[test]
    fn the_cache_keys_are_pinned() {
        assert_eq!(block_key().as_ref(), [15, 255, 0]);
        assert_eq!(
            entry_key(0x0102).as_ref(),
            [15, 255, 1, 0, 0, 0, 0, 0, 0, 1, 2]
        );
        assert_eq!(
            chunk_key(0x0102, 0x0304).as_ref(),
            [15, 255, 2, 0, 0, 0, 0, 0, 0, 1, 2, 0, 0, 3, 4]
        );
        assert_eq!(block_key().len() as u64, BLOCK_KEY_BYTES);
        assert_eq!(entry_key(1).len() as u64, ENTRY_KEY_BYTES);
        assert_eq!(chunk_key(1, 1).len() as u64, CHUNK_KEY_BYTES);
        assert_eq!(CHUNK_BYTES, 1 << 19);
        // The sizes the puts are charged for.
        assert_eq!(PendingBlock::empty(1).cache_size(), PENDING_BLOCK_SIZE);
        assert_eq!(PENDING_BLOCK_SIZE, 288);
        assert_eq!(
            PendingTxEntry {
                tx_len: 1,
                receipt_len: 2
            }
            .cache_size(),
            PENDING_ENTRY_SIZE
        );
        assert_eq!(PENDING_ENTRY_SIZE, 16);
        assert_eq!(vec![0u8; 10].cache_size(), 18);
        let _: SlotKey = block_key();
    }

    /// The chunks of `tx ++ receipt`: all of `CHUNK_BYTES` but the last, joining back.
    #[test]
    fn chunks_cut_in_order_and_rejoin() {
        let size = CHUNK_BYTES as usize;
        for (tx, receipt) in [
            (1, 1),
            (size - 1, 1),
            (size, 1),
            (size, size),
            (3, 2 * size),
        ] {
            let tx_leaf: Vec<u8> = (0..tx).map(|n| (n % 251) as u8).collect();
            let receipt_leaf: Vec<u8> = (0..receipt).map(|n| (n % 13) as u8).collect();
            let pieces = chunks(&tx_leaf, &receipt_leaf);
            assert_eq!(pieces.len(), (tx + receipt).div_ceil(size));
            assert!(pieces[..pieces.len() - 1].iter().all(|p| p.len() == size));
            assert!(pieces.iter().all(|piece| piece.capacity() == piece.len()));
            let joined: Vec<u8> = pieces.concat();
            assert_eq!(joined, [tx_leaf, receipt_leaf].concat());
        }
    }

    fn log(topics: usize, data: usize) -> Log {
        Log {
            address: Address::from([0x42; 20]),
            data: LogData::new(
                (0..topics).map(|n| B256::from([n as u8 + 1; 32])).collect(),
                Bytes::from(vec![0xee; data]),
            )
            .unwrap(),
        }
    }

    /// The receipt leaf is `0x53` and alloy's `ReceiptWithBloom` RLP, with two logs.
    #[test]
    fn the_receipt_leaf_is_alloys_with_the_type_byte() {
        let logs = vec![log(2, 3), log(0, 0)];
        let (leaf, bloom) = receipt_leaf(true, 21_000, &logs);
        let receipt = Receipt {
            status: true.into(),
            cumulative_gas_used: 21_000,
            logs: logs.clone(),
        }
        .with_bloom();
        assert_eq!(bloom, receipt.logs_bloom);
        let mut expected = vec![SELENDRA_TX_TYPE];
        expected.extend(alloy_rlp::encode(&receipt));
        assert_eq!(leaf, expected);
        // The status of a revert or halt is 0 (`0x80`), a success 1 (`0x01`).
        let (failed, _) = receipt_leaf(false, 5, &[]);
        let (ok, _) = receipt_leaf(true, 5, &[]);
        assert_eq!(failed[0], 0x53);
        // 0x53, the list header (long form: the bloom is 259 bytes), then the status.
        assert_eq!(failed[1..4], hex!("f9 0106"));
        assert_eq!(failed[4], 0x80);
        assert_eq!(ok[4], 0x01);
        // The empty receipt, field by field: the cumulative gas 5, the zero bloom, no logs.
        let mut by_hand = hex!("53 f9 0106 01 05 b9 0100").to_vec();
        by_hand.extend([0u8; 256]);
        by_hand.push(0xc0);
        assert_eq!(ok, by_hand);
    }

    /// What a decoder reads of a transaction leaf.
    #[derive(Debug, PartialEq, Eq)]
    struct Decoded {
        chain_id: u64,
        hash: [u8; 32],
        from: [u8; 20],
        kind: u64,
        value: u64,
        gas_price: u128,
        gas_limit: u64,
        to: Vec<u8>,
        wei: u128,
        input: Vec<u8>,
        access_list: Vec<(Vec<u8>, Vec<Vec<u8>>)>,
    }

    fn decode(leaf: &[u8]) -> Decoded {
        assert_eq!(leaf[0], SELENDRA_TX_TYPE);
        let mut buf = &leaf[1..];
        let list = Header::decode(&mut buf).unwrap();
        assert!(list.list);
        assert_eq!(list.payload_length, buf.len(), "the list is the whole leaf");
        let bytes = |buf: &mut &[u8]| Bytes::decode(buf).unwrap().to_vec();
        let decoded = Decoded {
            chain_id: u64::decode(&mut buf).unwrap(),
            hash: bytes(&mut buf).try_into().unwrap(),
            from: bytes(&mut buf).try_into().unwrap(),
            kind: u64::decode(&mut buf).unwrap(),
            value: u64::decode(&mut buf).unwrap(),
            gas_price: u128::decode(&mut buf).unwrap(),
            gas_limit: u64::decode(&mut buf).unwrap(),
            to: bytes(&mut buf),
            wei: u128::decode(&mut buf).unwrap(),
            input: bytes(&mut buf),
            access_list: {
                let list = Header::decode(&mut buf).unwrap();
                assert!(list.list);
                let (mut items, rest) = buf.split_at(list.payload_length);
                buf = rest;
                let mut out = Vec::new();
                while !items.is_empty() {
                    let item = Header::decode(&mut items).unwrap();
                    let (mut entry, rest) = items.split_at(item.payload_length);
                    items = rest;
                    let address = bytes(&mut entry);
                    let keys = Header::decode(&mut entry).unwrap();
                    let (mut keys_buf, rest) = entry.split_at(keys.payload_length);
                    assert!(rest.is_empty());
                    let mut keys = Vec::new();
                    while !keys_buf.is_empty() {
                        keys.push(bytes(&mut keys_buf));
                    }
                    out.push((address, keys));
                }
                out
            },
        };
        assert!(buf.is_empty());
        decoded
    }

    fn uniqueness() -> impl Strategy<Value = UniquenessData> {
        prop_oneof![
            any::<u64>().prop_map(UniquenessData::Nonce),
            any::<u64>().prop_map(UniquenessData::Generation),
            any::<u64>().prop_map(UniquenessData::Window),
        ]
    }

    proptest! {
        /// The transaction leaf decodes to the eleven fields it was built from, and
        /// `encoded_len` is the length of the encoding; the hash is keccak-256 of the leaf.
        #[test]
        fn the_transaction_leaf_round_trips(
            chain_id in any::<u64>(),
            hash in any::<[u8; 32]>(),
            from in any::<[u8; 20]>(),
            uniqueness in uniqueness(),
            gas_price in any::<u128>(),
            gas_limit in any::<u64>(),
            to in proptest::option::of(any::<[u8; 20]>()),
            value in any::<u128>(),
            input in proptest::collection::vec(any::<u8>(), 0..300),
            access in proptest::collection::vec(
                (any::<[u8; 20]>(), proptest::collection::vec(any::<[u8; 32]>(), 0..4)),
                0..4,
            ),
        ) {
            let access_list: Vec<AccessListItem> = access
                .iter()
                .map(|(address, keys)| AccessListItem {
                    address: EthereumAddress::new(*address),
                    storage_keys: keys
                        .iter()
                        .map(|key| Word::from_be_bytes(*key))
                        .collect::<Vec<_>>()
                        .try_into()
                        .unwrap(),
                })
                .collect();
            let transaction = SelendraTransaction {
                chain_id,
                rollup_tx_hash: TxHash::new(hash),
                from: EthereumAddress::new(from),
                uniqueness,
                gas_price,
                gas_limit,
                to: to.map(EthereumAddress::new),
                value: Amount::new(value),
                input: &input,
                access_list: &access_list,
            };
            let mut leaf = Vec::new();
            transaction.encode_2718(&mut leaf);
            prop_assert_eq!(leaf.len(), transaction.encoded_len());
            prop_assert_eq!(transaction.hash().to_bytes(), alloy_primitives::keccak256(&leaf).0);
            let (kind, number) = match uniqueness {
                UniquenessData::Nonce(n) => (0, n),
                UniquenessData::Generation(n) => (1, n),
                UniquenessData::Window(n) => (2, n),
            };
            prop_assert_eq!(
                decode(&leaf),
                Decoded {
                    chain_id,
                    hash,
                    from,
                    kind,
                    value: number,
                    gas_price,
                    gas_limit,
                    to: to.map(|to| to.to_vec()).unwrap_or_default(),
                    wei: value,
                    input,
                    access_list: access
                        .into_iter()
                        .map(|(a, keys)| (a.to_vec(), keys.into_iter().map(|k| k.to_vec()).collect()))
                        .collect(),
                }
            );
        }

        /// The receipt leaf minus its type byte decodes with alloy's receipt decoder to the
        /// status, cumulative gas, bloom and logs it was built from.
        #[test]
        fn the_receipt_leaf_round_trips(
            success in any::<bool>(),
            cumulative in any::<u64>(),
            shapes in proptest::collection::vec((0usize..=4, 0usize..100), 0..5),
        ) {
            let logs: Vec<Log> = shapes.iter().map(|(t, d)| log(*t, *d)).collect();
            let (leaf, bloom) = receipt_leaf(success, cumulative, &logs);
            let mut buf = &leaf[1..];
            let decoded = <ReceiptWithBloom<Receipt<Log>> as Decodable>::decode(&mut buf).unwrap();
            prop_assert!(buf.is_empty());
            prop_assert_eq!(decoded.receipt.status.coerce_status(), success);
            prop_assert_eq!(decoded.receipt.cumulative_gas_used, cumulative);
            prop_assert_eq!(decoded.logs_bloom, bloom);
            prop_assert_eq!(decoded.receipt.logs, logs);
        }
    }

    /// A stale `PendingBlock` (another block's) is an empty block for this height: the header
    /// has the empty roots and the next `Execute` is transaction 0.
    #[test]
    fn a_stale_pending_block_is_empty() {
        // The block as it is with no stale entry.
        let mut clean = runner();
        let result = call_execute(&mut clean, eth(0x11), 0, eth(0x99));
        assert!(result.is_committed(), "{:?}", result.outcome);
        clean.next_block();
        let clean_head = head(&mut clean);
        assert_ne!(clean_head.transactions_root, EMPTY_TRIE_ROOT);

        let mut runner = runner();
        let height = env(&mut runner).number;
        let stale = PendingBlock {
            number: height - 1,
            count: 5,
            gas_used: 12_345,
            logs: 9,
            bloom: [0xff; 256],
        };
        runner.with_block_state(|_, block| block.cache_put(&block_key(), stale.clone()));
        let result = call_execute(&mut runner, eth(0x11), 0, eth(0x99));
        assert!(result.is_committed(), "{:?}", result.outcome);
        // The transaction took index 0 of an empty block: the header is the clean one.
        runner.next_block();
        let after = head(&mut runner);
        assert_eq!(after.transactions_root, clean_head.transactions_root);
        assert_eq!(after.receipts_root, clean_head.receipts_root);
        assert_eq!(after.gas_used, clean_head.gas_used);
        assert_eq!(after.logs_bloom, clean_head.logs_bloom);
    }

    /// A stale `PendingBlock` and no transaction: the empty header.
    #[test]
    fn a_stale_pending_block_alone_gives_empty_roots() {
        let mut runner = runner();
        let height = env(&mut runner).number;
        runner.with_block_state(|_, block| {
            block.cache_put(
                &block_key(),
                PendingBlock {
                    number: height - 1,
                    count: 3,
                    gas_used: 7,
                    logs: 1,
                    bloom: [0xff; 256],
                },
            );
        });
        runner.next_block();
        let header = head(&mut runner);
        assert_eq!(header.transactions_root, EMPTY_TRIE_ROOT);
        assert_eq!(header.receipts_root, EMPTY_TRIE_ROOT);
        assert_eq!(header.gas_used, 0);
        assert_eq!(header.logs_bloom, [0; 256]);
    }

    /// A `PendingBlock` that counts 2 transactions when only entry 0 is there: the roots are over
    /// the one leaf, and nothing panics.
    #[test]
    fn a_missing_entry_is_left_out_of_the_roots() {
        let mut runner = runner();
        let result = call_execute(&mut runner, eth(0x11), 0, eth(0x99));
        assert!(result.is_committed(), "{:?}", result.outcome);
        let (tx_leaf, receipt) = runner.with_block_state(|_, block| {
            let entry = *block.cache_get::<PendingTxEntry>(&entry_key(0)).unwrap();
            let bytes = block
                .cache_get::<Vec<u8>>(&chunk_key(0, 0))
                .unwrap()
                .clone();
            let (tx, receipt) = bytes.split_at(entry.tx_len as usize);
            let mut pending = block
                .cache_get::<PendingBlock>(&block_key())
                .unwrap()
                .clone();
            assert_eq!(pending.count, 1);
            pending.count = 2;
            block.cache_put(&block_key(), pending);
            (tx.to_vec(), receipt.to_vec())
        });
        runner.next_block();
        let header = head(&mut runner);
        assert_eq!(
            header.transactions_root.to_bytes(),
            ordered_trie_root_encoded(&[tx_leaf]).0
        );
        assert_eq!(
            header.receipts_root.to_bytes(),
            ordered_trie_root_encoded(&[receipt]).0
        );
        assert_eq!(header.gas_used, 21_000);
    }

    /// A chunk missing, or chunks that do not add up to the entry's lengths, leave the
    /// transaction out.
    #[test]
    fn a_missing_chunk_or_wrong_lengths_leave_the_transaction_out() {
        for damage in 0..2 {
            let mut runner = runner();
            let result = call_execute(&mut runner, eth(0x11), 0, eth(0x99));
            assert!(result.is_committed(), "{:?}", result.outcome);
            runner.with_block_state(|_, block| {
                let entry = *block.cache_get::<PendingTxEntry>(&entry_key(0)).unwrap();
                if damage == 0 {
                    // The entry asks for a second chunk that is not there.
                    block.cache_put(
                        &entry_key(0),
                        PendingTxEntry {
                            tx_len: entry.tx_len,
                            receipt_len: entry.receipt_len + CHUNK_BYTES,
                        },
                    );
                } else {
                    // The chunk is shorter than the entry says.
                    block.cache_put(&chunk_key(0, 0), vec![1u8, 2, 3]);
                }
            });
            runner.next_block();
            let header = head(&mut runner);
            assert_eq!(header.transactions_root, EMPTY_TRIE_ROOT);
            assert_eq!(header.receipts_root, EMPTY_TRIE_ROOT);
        }
    }

    fn head(runner: &mut TestRunner<S, Rt<S>>) -> EvmHeader {
        runner.query(|rt, state| rt.evm.head(state)).unwrap()
    }
}

/// The error code and the `reason` of a call refused with `invalid_transaction`.
fn invalid_reason(result: &selendra_modules_api::test_utils::CallResult<S>) -> (String, String) {
    let PhaseOutcome::Reverted(RevertReason::Module(error)) = &result.outcome else {
        panic!("not reverted by the module: {:?}", result.outcome)
    };
    let detail = error.error_detail().unwrap();
    (
        detail["error_code"].as_str().unwrap().to_string(),
        detail["reason"].as_str().unwrap_or_default().to_string(),
    )
}

/// P7-51: `executor::initial_gas` is revm's own initial gas `I` for the transaction at the block's
/// fork: a transaction whose gas limit is `I` passes revm's initial gas check (it runs: here a halt or a
/// success; a transaction with data may be refused for EIP-7623's floor instead, never for its
/// initial gas), and one whose gas limit is `I - 1` is refused for its initial gas. Each `I` is
/// also written out by hand (21,000, 4 per zero and 16 per non-zero data byte, 2,400 per access
/// list address and 1,900 per key, 32,000 and 2 per initcode word for a creation), under both
/// forks the module supports.
#[test]
fn the_initial_gas_is_the_gas_limit_revms_validation_accepts() {
    use crate::executor::{self, Tx};
    use crate::{AccessListItem, CallData, Word};
    use revm::primitives::{Bytes, U256};
    use selendra_primitives::crypto::EthereumPublicKey;

    let sender_key: EthereumPublicKey =
        "0x0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
            .parse()
            .unwrap();
    let sender = sender_key.ethereum_address();
    let item = AccessListItem {
        address: eth(0x66),
        storage_keys: selendra_interface::common::SafeVec::try_from(vec![
            Word::from_be_bytes([1; 32]),
            Word::from_be_bytes([2; 32]),
        ])
        .unwrap(),
    };
    // (to, data, access list, I by hand)
    type Case = (Option<EthereumAddress>, Vec<u8>, Vec<AccessListItem>, u64);
    let cases: Vec<Case> = vec![
        (Some(eth(0x55)), vec![], vec![], 21_000),
        // 3 zero bytes and 2 non-zero: 3 × 4 + 2 × 16.
        (
            Some(eth(0x55)),
            vec![0, 0, 0, 1, 2],
            vec![],
            21_000 + 12 + 32,
        ),
        // One address with two keys: 2,400 + 2 × 1,900.
        (Some(eth(0x55)), vec![], vec![item], 21_000 + 2_400 + 3_800),
        // A creation with 40 zero bytes of init code: 32,000, 40 × 4, 2 words × 2.
        (None, vec![0; 40], vec![], 21_000 + 32_000 + 160 + 4),
    ];
    for fork in [EvmFork::Prague, EvmFork::Osaka] {
        for (to, data, access, by_hand) in &cases {
            let mut config = evm_genesis();
            config.creation_policy = CreationPolicy::Everyone;
            config.fork = fork;
            let mut runner = TestRunner::new(Rt::default(), &rt_config(config)).unwrap();
            runner.set_gas(GasUnit::from([1_000_000_000; 2]), price(3, 5));
            let env = env(&mut runner);
            let transaction = Tx {
                caller: sender.into(),
                to: to.map(Into::into),
                value: U256::ZERO,
                data: Bytes::copy_from_slice(data),
                nonce: 0,
                gas_limit: 0,
                gas_price: 8,
                chain_id: 1961,
                access_list: access.clone(),
            };
            let initial = executor::initial_gas(&env, 1961, &transaction).unwrap();
            assert_eq!(initial, *by_hand, "{fork:?} {to:?} {data:?}");

            let run = |runner: &mut TestRunner<S, Rt<S>>, gas_limit: u64| {
                let context = context_with::<S>(
                    <S as Spec>::Address::try_from(&sender.as_bytes()[..]).unwrap(),
                    Credential::Secp256k1(sender_key),
                    evm_address::<S>(9),
                )
                .with_uniqueness(UniquenessData::Nonce(0))
                .with_tx_hash(selendra_interface::TxHash::new([0x77; 32]));
                runner.call_module::<Evm<S, TestChainInfo<S>>>(
                    CallMessage::Execute {
                        to: *to,
                        value: Amount::new(0),
                        data: CallData::new(data.clone()).unwrap(),
                        gas_limit,
                        access_list: selendra_interface::common::SafeVec::try_from(access.clone())
                            .unwrap(),
                    },
                    &context,
                )
            };
            // At `I` revm's initial gas check passes: the transaction runs (a halt or a success),
            // or, when it carries data and EIP-7623's floor is above `I`, it is refused for the
            // floor, never for the initial gas.
            let at = run(&mut runner, initial);
            if at.is_committed() {
                // (A creation has no floor in revm's initial gas.)
                assert!(data.is_empty() || to.is_none(), "{fork:?} {to:?}");
            } else {
                let (code, message) = invalid_reason(&at);
                assert_eq!(code, "invalid_transaction");
                assert!(message.contains("gas floor"), "{fork:?} {to:?}: {message}");
                assert!(!data.is_empty());
            }
            // One below, revm refuses it for its initial gas, which is `I`.
            let below = run(&mut runner, initial - 1);
            assert!(
                !below.is_committed(),
                "{fork:?} {to:?}: {:?}",
                below.outcome
            );
            let (code, message) = invalid_reason(&below);
            assert_eq!(code, "invalid_transaction");
            assert!(
                message.contains(&format!(
                    "call gas cost ({initial}) exceeds the gas limit ({})",
                    initial - 1
                )),
                "{fork:?} {to:?}: {message}"
            );
        }
    }
}
