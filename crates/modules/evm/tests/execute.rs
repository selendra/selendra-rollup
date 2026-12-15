//! The `Execute` call (Phase 7 S4a): value moves through the bank, contracts keep their state,
//! gas is charged per dimension, and what the EVM cannot do is an error that changes nothing but
//! the gas.
//!
//! The contracts are hand-assembled (`common/bytecode.rs`). EOAs are funded in the bank's
//! genesis; the runner's gas price is the chain info's base fee (`[3, 5]`, an EVM price of 8).

mod common;

use alloy_primitives::{Address as AlloyAddress, keccak256};
use common::bytecode::*;
use common::*;
use selendra_bank::{BalanceKey, GAS_TOKEN_ID, TokenHolder};
use selendra_evm::test_utils::TestChainInfoCall;
use selendra_evm::{
    CallMessage, Code, CreationPolicy, EvmError, EvmHash, ExecutionStatus, KECCAK_EMPTY,
    MAX_EVM_TX_GAS, VALIDATION_FAILURE_GAS, executed_event_reserve,
};
use selendra_modules_api::test_utils::{CallResult, context};
use selendra_modules_api::transaction::UniquenessData;
use selendra_modules_api::{Amount, Credential, Gas, GasArray, GasUnit};
use selendra_primitives::EthereumAddress;
use selendra_state::{BorshCodec, Prefix, StateMap};

const BOB: u8 = 0x22;
const CAROL: u8 = 0x33;

/// The contracts' addresses (predeployed at genesis; not reserved: not 18 zero bytes).
const STORAGE_AT: u8 = 0xa1;
const REVERTER_AT: u8 = 0xa2;
const LOOP_AT: u8 = 0xa3;
const FACTORY_AT: u8 = 0xa4;
const BLOCK_VALUES_AT: u8 = 0xa5;
/// Creates a child that self-destructs to `0x55…`, then pays the child (P7-27).
const PAYING_FACTORY_AT: u8 = 0xa6;
/// Creates a child whose constructor reverts, endowed with the call's value (P7-32b).
const REVERTING_FACTORY_AT: u8 = 0xa7;
/// Creates two children with the same code (P7-32g).
const TWIN_FACTORY_AT: u8 = 0xa8;

const RICH: u128 = 1_000_000_000_000;

fn contract(runtime: &[u8]) -> Code {
    Code::new(runtime.to_vec()).unwrap()
}

/// The genesis with every test contract predeployed (nonce 1, no storage).
fn config() -> selendra_evm::EvmGenesisConfig {
    let mut config = evm_config();
    config.coinbase = eth(0xcc);
    config.accounts = vec![
        predeploy(eth(STORAGE_AT), contract(&STORAGE)),
        predeploy(eth(REVERTER_AT), contract(&REVERTER)),
        predeploy(eth(LOOP_AT), contract(&LOOP)),
        predeploy(eth(FACTORY_AT), contract(&FACTORY)),
        predeploy(eth(BLOCK_VALUES_AT), contract(&BLOCK_VALUES)),
        predeploy(
            eth(PAYING_FACTORY_AT),
            contract(&create_then_pay(&selfdestruct_to_init([0x55; 20]))),
        ),
        predeploy(
            eth(REVERTING_FACTORY_AT),
            contract(&create_endowed(&REVERTER)),
        ),
        predeploy(
            eth(TWIN_FACTORY_AT),
            contract(&create_twice(&DEPLOYS_STOP_INIT)),
        ),
    ];
    config
}

fn funded(evm: selendra_evm::EvmGenesisConfig) -> Runner {
    exec_runner(
        evm,
        &[
            (key_address(1), RICH),
            (eth(BOB), RICH),
            (eth(CAROL), RICH),
            (key_address(2), RICH),
        ],
    )
}

fn runner() -> Runner {
    funded(config())
}

/// Reads `key` of `address`'s storage straight from state (a deleted entry is `None`, which
/// `storage_at` cannot tell from a zero value).
fn raw_storage(
    runner: &mut Runner,
    address: EthereumAddress,
    slot: u8,
) -> Option<selendra_evm::Word> {
    let map = StateMap::<selendra_evm::StorageKey, selendra_evm::Word>::with_codec(
        Prefix::new(15, 5),
        BorshCodec,
    );
    runner
        .query(|_, state| map.get(&selendra_evm::StorageKey::new(address, word(slot)), state))
        .unwrap()
}

/// The EVM gas a committed `Execute` charged: the meter's gas, less the event's cost, divided by
/// the ratio. `event` is any event of the shape the call emits (its cost does not depend on its
/// values).
#[track_caller]
fn evm_gas_of(result: &CallResult<S>, event: &selendra_evm::Event) -> u64 {
    assert!(result.is_committed(), "{:?}", result.outcome);
    evm_gas_in(result.gas_used.checked_sub(event_cost(event)).unwrap())
}

// -------------------------------------------------------------------------------------------
// 1. Value and gas

#[test]
fn a_transfer_between_eoas_moves_sel_and_charges_the_intrinsic_gas() {
    let (alice, bob) = (key_address(1), eth(BOB));
    let mut runner = runner();
    let supply_before = supply(&mut runner);
    let result = exec(
        &mut runner,
        alice,
        0,
        execute_message(Some(bob), 400, vec![], 100_000),
    );
    assert_executed(
        &result,
        executed(alice, Some(bob), None, ExecutionStatus::Success, 21_000),
        21_000,
    );
    // The meter was charged 21,000 × ratio in each dimension, plus the pending entries and the
    // event.
    assert_eq!(
        result.gas_used,
        charged(21_000)
            .checked_combine(last_exec_pending(21_000))
            .unwrap()
            .checked_combine(event_cost(&executed(
                alice,
                Some(bob),
                None,
                ExecutionStatus::Success,
                0
            )))
            .unwrap()
    );
    assert_eq!(balance(&mut runner, alice), RICH - 400);
    assert_eq!(balance(&mut runner, bob), RICH + 400);
    assert_eq!(supply(&mut runner), supply_before);
    assert_eq!(module_balance(&mut runner), 0);
    // EOAs have no record: their nonce is the uniqueness module's (D4).
    assert_eq!(account(&mut runner, alice), None);
    assert_eq!(account(&mut runner, bob), None);
}

#[test]
fn a_value_above_the_balance_is_a_validation_failure() {
    let (alice, bob) = (key_address(1), eth(0x66));
    let mut runner = exec_runner(config(), &[(alice, 100)]);
    let before = (balance(&mut runner, alice), supply(&mut runner));
    let result = exec(
        &mut runner,
        alice,
        0,
        execute_message(Some(bob), 101, vec![], 100_000),
    );
    let detail = rejected(&result);
    assert_eq!(detail["error_code"], "invalid_transaction");
    assert!(
        detail["reason"].as_str().unwrap().contains("lack of funds"),
        "{detail:?}"
    );
    // The validation-failure gas, nothing else.
    assert_eq!(result.gas_used, charged(VALIDATION_FAILURE_GAS));
    assert_eq!((balance(&mut runner, alice), supply(&mut runner)), before);
    assert_eq!(balance(&mut runner, bob), 0);
}

/// The validation-failure charge is `min(21,000, effective gas limit)`: never more than the meter
/// can pay.
#[test]
fn a_validation_failure_never_charges_more_than_the_effective_limit() {
    let (alice, bob) = (key_address(1), eth(BOB));
    let mut runner = runner();
    // About 10,000 EVM gas can be paid for (the reserve of the event and of the pending entries
    // is left, and it grows with the gas limit).
    let fields = block::TxFields {
        chain_id: 1961,
        tx_hash: block::next_tx_hash_preview(),
        from: alice,
        uniqueness: UniquenessData::Nonce(0),
        gas_price: 8,
        gas_limit: 0,
        to: Some(bob),
        value: RICH + 1,
        input: vec![],
        access_list: vec![],
    };
    let bound = block::TxFields {
        gas_limit: u64::MAX,
        ..fields.clone()
    };
    let t = bound.leaf().len() as u64;
    let reserve_at = |g: u64| {
        executed_event_reserve::<S>()
            .checked_combine(selendra_evm::pending_cost::<S>(
                selendra_evm::max_leaves_len(t, g),
            ))
            .unwrap()
    };
    let gas: [u64; 2] = reserve_at(10_000)
        .checked_combine(charged(10_000))
        .unwrap()
        .into();
    runner.set_gas(GasUnit::from(gas), price(3, 5));
    let result = exec(
        &mut runner,
        alice,
        0,
        execute_message(Some(bob), RICH + 1, vec![], 100_000),
    );
    let effective = block::effective_limit::<S>(
        &fields,
        100_000,
        MAX_EVM_TX_GAS,
        GasUnit::from(gas),
        None,
        price(3, 5),
    );
    assert!(effective > 5_000 && effective <= 10_000, "{effective}");
    assert_eq!(rejected(&result)["error_code"], "invalid_transaction");
    assert_eq!(result.gas_used, charged(effective));
    // Nothing affordable: the gas limit is zero, and so is the charge.
    runner.set_gas(GasUnit::from([0, 0]), price(3, 5));
    let result = exec(
        &mut runner,
        alice,
        0,
        execute_message(Some(bob), 1, vec![], 100_000),
    );
    assert_eq!(rejected(&result)["error_code"], "invalid_transaction");
    assert_eq!(result.gas_used, GasUnit::from([0, 0]));
}

// -------------------------------------------------------------------------------------------
// 3. Creation

#[test]
fn a_creation_with_a_nonce_makes_the_address_from_the_nonce() {
    let alice = key_address(1);
    let mut runner = runner();
    let init = deploy(&STORAGE);
    let first = created_by(alice, 5);
    assert_eq!(
        first,
        AlloyAddress::from(alice).create(5).into(),
        "alloy's CREATE address"
    );
    let result = exec(
        &mut runner,
        alice,
        5,
        execute_message(None, 0, init.clone(), 1_000_000),
    );
    let event = executed(alice, None, Some(first), ExecutionStatus::Success, 0);
    let gas = evm_gas_of(&result, &event);
    // 53,000 for a creation, the call data, the init code's words, its execution and the code
    // deposit (200 a byte).
    assert!(gas > 53_000 + 200 * STORAGE.len() as u64, "{gas}");
    #[cfg(feature = "native")]
    assert_eq!(
        result.events_of::<selendra_evm::Event>(),
        [&executed(
            alice,
            None,
            Some(first),
            ExecutionStatus::Success,
            gas
        )]
    );
    // The record: nonce 1 (EIP-161), the code's hash; the code is stored under it.
    let hash = EvmHash::from(keccak256(STORAGE));
    let record = account(&mut runner, first).unwrap();
    assert_eq!((record.nonce, record.code_hash), (1, hash));
    assert_eq!(
        stored_code(&mut runner, hash).unwrap().as_bytes(),
        STORAGE.as_slice()
    );
    // The next nonce makes the next address; the code is stored once.
    let second = created_by(alice, 6);
    assert_ne!(first, second);
    let result = exec(
        &mut runner,
        alice,
        6,
        execute_message(None, 0, init, 1_000_000),
    );
    assert!(result.is_committed());
    assert_eq!(account(&mut runner, second).unwrap().code_hash, hash);
}

#[test]
fn a_creation_needs_a_nonce() {
    let alice = key_address(1);
    let mut runner = runner();
    let message = execute_message(None, 0, deploy(&STORAGE), 1_000_000);
    for uniqueness in [UniquenessData::Generation(3), UniquenessData::Window(3)] {
        let result =
            runner.call_module::<EvmModule>(message.clone(), &exec_context(alice, uniqueness));
        assert_rejected(&result, EvmError::CreateNeedsNonce);
        assert_eq!(result.gas_used, GasUnit::from([0, 0]));
    }
    // No uniqueness data at all (a context built by hand).
    let result =
        runner.call_module::<EvmModule>(message, &context(vm(alice)).with_tx_hash(next_tx_hash()));
    assert_rejected(&result, EvmError::CreateNeedsNonce);
    assert_eq!(result.gas_used, GasUnit::from([0, 0]));
    // A call does not need one: the caller's nonce is 0.
    let result = runner.call_module::<EvmModule>(
        execute_message(Some(eth(BOB)), 1, vec![], 100_000),
        &exec_context(alice, UniquenessData::Generation(3)),
    );
    assert!(result.is_committed());
}

// -------------------------------------------------------------------------------------------
// 4. Storage and value to contracts

#[test]
fn storage_is_written_read_back_and_deleted() {
    let (alice, store) = (key_address(1), eth(STORAGE_AT));
    let mut runner = runner();
    let result = exec(
        &mut runner,
        alice,
        0,
        execute_message(Some(store), 0, word_data(7), 100_000),
    );
    assert!(result.is_committed());
    assert_eq!(slot(&mut runner, store, 0), word(7));
    // A second transaction reads it back (`storage[1] = storage[0]`).
    let result = exec(
        &mut runner,
        alice,
        1,
        execute_message(Some(store), 0, vec![0], 100_000),
    );
    assert!(result.is_committed());
    assert_eq!(slot(&mut runner, store, 1), word(7));
    assert_eq!(raw_storage(&mut runner, store, 1), Some(word(7)));
    // Writing zero deletes the entry (no zero values are stored).
    assert_eq!(raw_storage(&mut runner, store, 0), Some(word(7)));
    let result = exec(
        &mut runner,
        alice,
        2,
        execute_message(Some(store), 0, word_data(0), 100_000),
    );
    assert!(result.is_committed());
    assert_eq!(raw_storage(&mut runner, store, 0), None);
    assert_eq!(slot(&mut runner, store, 0), selendra_evm::Word::ZERO);
    // The contract's record is untouched (no nonce change, no new code).
    let record = account(&mut runner, store).unwrap();
    assert_eq!(record.nonce, 1);
}

#[test]
fn value_sent_to_a_contract_is_its_bank_balance() {
    let (alice, store) = (key_address(1), eth(STORAGE_AT));
    let mut runner = runner();
    let supply_before = supply(&mut runner);
    let result = exec(
        &mut runner,
        alice,
        0,
        execute_message(Some(store), 2_500, vec![], 100_000),
    );
    assert!(result.is_committed());
    assert_eq!(balance(&mut runner, store), 2_500);
    assert_eq!(balance(&mut runner, alice), RICH - 2_500);
    assert_eq!(supply(&mut runner), supply_before);
}

// -------------------------------------------------------------------------------------------
// 5, 6. Revert and halt

#[test]
fn a_revert_is_ok_and_charges_gas_but_changes_nothing() {
    let (alice, reverter) = (key_address(1), eth(REVERTER_AT));
    let mut runner = runner();
    let before = (
        balance(&mut runner, alice),
        balance(&mut runner, reverter),
        supply(&mut runner),
    );
    let result = exec(
        &mut runner,
        alice,
        0,
        execute_message(Some(reverter), 500, vec![], 200_000),
    );
    // 21,000, two pushes, a cold `SSTORE` setting a slot (22,100), two pushes.
    let gas = 21_000 + 3 + 3 + 22_100 + 3 + 3;
    assert_executed(
        &result,
        executed(alice, Some(reverter), None, ExecutionStatus::Revert, gas),
        gas,
    );
    assert_eq!(
        (
            balance(&mut runner, alice),
            balance(&mut runner, reverter),
            supply(&mut runner)
        ),
        before
    );
    assert_eq!(raw_storage(&mut runner, reverter, 0), None);
}

#[test]
fn running_out_of_gas_is_a_halt_that_uses_all_the_gas() {
    let (alice, looping) = (key_address(1), eth(LOOP_AT));
    let mut runner = runner();
    let result = exec(
        &mut runner,
        alice,
        0,
        execute_message(Some(looping), 10, vec![], 100_000),
    );
    assert_executed(
        &result,
        executed(alice, Some(looping), None, ExecutionStatus::Halt, 100_000),
        100_000,
    );
    // The value was not moved.
    assert_eq!(balance(&mut runner, looping), 0);
    assert_eq!(balance(&mut runner, alice), RICH);
}

// -------------------------------------------------------------------------------------------
// 7. The sender

#[test]
fn a_native_account_cannot_execute() {
    let mut runner = runner();
    let sender = addr(U);
    let result = runner.call_module::<EvmModule>(
        execute_message(Some(eth(BOB)), 0, vec![], 100_000),
        &context(sender)
            .with_uniqueness(UniquenessData::Nonce(0))
            .with_tx_hash(next_tx_hash()),
    );
    assert_rejected(
        &result,
        EvmError::SenderNotEvm {
            sender: sender.to_string(),
        },
    );
    assert_eq!(result.gas_used, GasUnit::from([0, 0]));
}

// -------------------------------------------------------------------------------------------
// 8. The creation policy

fn allowlist() -> selendra_evm::EvmGenesisConfig {
    let mut config = config();
    config.creation_policy = CreationPolicy::Allowlist;
    config.creators = vec![key_address(2)];
    config
}

#[test]
fn under_the_allowlist_a_creation_by_a_non_creator_is_refused_before_it_runs() {
    let alice = key_address(1);
    let mut runner = funded(allowlist());
    let result = exec(
        &mut runner,
        alice,
        0,
        execute_message(None, 0, deploy(&STORAGE), 1_000_000),
    );
    assert_rejected(&result, EvmError::CreatorNotAllowed { address: alice });
    // The validation-failure gas; nothing was created.
    assert_eq!(result.gas_used, charged(VALIDATION_FAILURE_GAS));
    assert_eq!(account(&mut runner, created_by(alice, 0)), None);
}

#[test]
fn under_the_allowlist_a_creator_creates() {
    let creator = key_address(2);
    let mut runner = funded(allowlist());
    let result = exec(
        &mut runner,
        creator,
        0,
        execute_message(None, 0, deploy(&STORAGE), 1_000_000),
    );
    assert!(result.is_committed());
    assert!(account(&mut runner, created_by(creator, 0)).is_some());
}

/// A contract that `CREATE`s is checked after it ran: the sender's gas is charged and nothing is
/// committed.
#[test]
fn under_the_allowlist_a_nested_creation_by_a_non_creator_is_refused_after_it_ran() {
    let (alice, factory) = (key_address(1), eth(FACTORY_AT));
    let mut runner = funded(allowlist());
    let child = created_by(factory, 1);
    let result = exec(
        &mut runner,
        alice,
        0,
        execute_message(Some(factory), 0, vec![], 1_000_000),
    );
    assert_rejected(&result, EvmError::CreatorNotAllowed { address: alice });
    // More than the validation failure's gas: the transaction's.
    assert!(
        result.gas_used.checked_sub(charged(32_000)).is_some(),
        "{:?}",
        result.gas_used
    );
    assert_eq!(account(&mut runner, child), None);
    assert_eq!(account(&mut runner, factory).unwrap().nonce, 1);

    // A creator calling it creates the child (nonce 1, no code).
    let creator = key_address(2);
    let result = exec(
        &mut runner,
        creator,
        0,
        execute_message(Some(factory), 0, vec![], 1_000_000),
    );
    assert!(result.is_committed());
    let record = account(&mut runner, child).unwrap();
    assert_eq!((record.nonce, record.code_hash), (1, KECCAK_EMPTY));
    assert_eq!(account(&mut runner, factory).unwrap().nonce, 2);
    assert_eq!(stored_code(&mut runner, KECCAK_EMPTY), None);
}

#[test]
fn under_everyone_anyone_creates_and_a_nested_creation_works() {
    let (alice, factory) = (key_address(1), eth(FACTORY_AT));
    let mut runner = runner();
    let result = exec(
        &mut runner,
        alice,
        0,
        execute_message(None, 0, deploy(&STORAGE), 1_000_000),
    );
    assert!(result.is_committed());
    let result = exec(
        &mut runner,
        alice,
        1,
        execute_message(Some(factory), 0, vec![], 1_000_000),
    );
    assert!(result.is_committed());
    assert!(account(&mut runner, created_by(factory, 1)).is_some());
}

/// A policy change applies from the next block; the creators list is live.
#[test]
fn the_policy_applies_from_the_next_block_and_the_creators_list_at_once() {
    let alice = key_address(1);
    let mut runner = runner();
    let create = |runner: &mut Runner, nonce: u64| {
        exec(
            runner,
            alice,
            nonce,
            execute_message(None, 0, deploy(&STORAGE), 1_000_000),
        )
    };
    call(
        &mut runner,
        A,
        CallMessage::SetCreationPolicy {
            policy: CreationPolicy::Allowlist,
        },
    )
    .expect_committed();
    // Still the block's own policy: `Everyone`.
    assert!(create(&mut runner, 0).is_committed());
    runner.next_block();
    let result = create(&mut runner, 1);
    assert_rejected(&result, EvmError::CreatorNotAllowed { address: alice });
    // `UpdateCreators` applies to the transactions after it in the same block.
    call(
        &mut runner,
        A,
        CallMessage::UpdateCreators {
            add: [alice].into_iter().collect::<Vec<_>>().try_into().unwrap(),
            remove: Default::default(),
        },
    )
    .expect_committed();
    assert!(create(&mut runner, 1).is_committed());
}

// -------------------------------------------------------------------------------------------
// 9. Self-destruct

#[test]
fn a_constructor_that_self_destructs_to_itself_burns_the_value() {
    let alice = key_address(1);
    let mut runner = runner();
    let supply_before = supply(&mut runner);
    let created = created_by(alice, 0);
    let result = exec(
        &mut runner,
        alice,
        0,
        execute_message(None, 1_000, SELFDESTRUCT_TO_SELF_INIT.to_vec(), 1_000_000),
    );
    assert!(result.is_committed());
    assert_eq!(supply(&mut runner), supply_before - 1_000);
    assert_eq!(balance(&mut runner, alice), RICH - 1_000);
    assert_eq!(balance(&mut runner, created), 0);
    // No record is left (EIP-6780: created in this transaction), and no code.
    assert_eq!(account(&mut runner, created), None);
}

#[test]
fn a_constructor_that_self_destructs_to_another_account_pays_it() {
    let (alice, beneficiary) = (key_address(1), eth(0x55));
    let mut runner = runner();
    let supply_before = supply(&mut runner);
    let created = created_by(alice, 0);
    let result = exec(
        &mut runner,
        alice,
        0,
        execute_message(None, 1_000, selfdestruct_to_init([0x55; 20]), 1_000_000),
    );
    assert!(result.is_committed());
    assert_eq!(supply(&mut runner), supply_before);
    assert_eq!(balance(&mut runner, beneficiary), 1_000);
    assert_eq!(balance(&mut runner, alice), RICH - 1_000);
    assert_eq!(balance(&mut runner, created), 0);
    assert_eq!(account(&mut runner, created), None);
}

// -------------------------------------------------------------------------------------------
// 10. The gas limit

/// P5-46: a meter with funds runs the transaction with what the funds can pay for, however much
/// gas the call asks for (upstream returned `u64::MAX`). The reserve of the pending entries is
/// part of what the funds must pay (S4b): a meter that holds exactly the EVM gas, the event's
/// reserve and the pending entries' reserve runs the whole of the gas asked.
#[test]
fn the_gas_limit_is_bounded_by_the_funds() {
    let (alice, looping) = (key_address(1), eth(LOOP_AT));
    let fields = block::TxFields {
        chain_id: 1961,
        tx_hash: block::next_tx_hash_preview(),
        from: alice,
        uniqueness: UniquenessData::Nonce(0),
        gas_price: 8,
        gas_limit: 0,
        to: Some(looping),
        value: 0,
        input: vec![],
        access_list: vec![],
    };
    // Funds for 50,000 EVM gas at 8 a gas, plus the reserve for that gas limit.
    let exact = 8 * 50_000
        + block::reserve::<S>(&fields, 50_000)
            .checked_value(price(3, 5))
            .unwrap()
            .get();
    let mut runner = runner();
    runner.set_funds(Some(Amount::new(exact)));
    let message = execute_message(Some(looping), 0, vec![], 50_000);
    let result = exec(&mut runner, alice, 0, message.clone());
    assert_executed(
        &result,
        executed(alice, Some(looping), None, ExecutionStatus::Halt, 50_000),
        50_000,
    );

    // Asking for far more than the funds can pay for: the gas limit is what the funds pay for
    // (the largest limit that fits with its reserve: a little below 50,000, as the reserve grows with it), never the
    // 10,000,000 asked.
    let mut runner = funded(config());
    runner.set_funds(Some(Amount::new(exact)));
    let message = execute_message(Some(looping), 0, vec![], 10_000_000);
    let result = exec(&mut runner, alice, 0, message.clone());
    let effective = block::effective_limit::<S>(
        &fields,
        10_000_000,
        MAX_EVM_TX_GAS,
        GasUnit::from([Runner::DEFAULT_GAS_LIMIT; 2]),
        Some(exact),
        price(3, 5),
    );
    assert!(effective > 40_000 && effective <= 50_000, "{effective}");
    let event = executed(alice, Some(looping), None, ExecutionStatus::Halt, effective);
    assert_eq!(
        result.gas_used,
        charged(effective)
            .checked_combine(exec_pending_charge(
                alice,
                0,
                &message,
                effective,
                effective,
                &[]
            ))
            .unwrap()
            .checked_combine(event_cost(&event))
            .unwrap()
    );
    #[cfg(feature = "native")]
    assert_eq!(result.events_of::<selendra_evm::Event>(), [&event]);
}

/// Upstream returned `u64::MAX` for a meter with no gas left but some funds.
#[test]
fn a_meter_with_no_gas_left_runs_nothing() {
    let (alice, bob) = (key_address(1), eth(BOB));
    let mut runner = runner();
    runner.set_gas(GasUnit::from([0, 0]), price(3, 5));
    runner.set_funds(Some(Amount::new(1_000_000_000)));
    let result = exec(
        &mut runner,
        alice,
        0,
        execute_message(Some(bob), 1, vec![], 1_000_000),
    );
    assert_eq!(rejected(&result)["error_code"], "invalid_transaction");
    // Queries are metered too: give the meter back its gas to read.
    runner.set_gas(GasUnit::from([Runner::DEFAULT_GAS_LIMIT; 2]), price(3, 5));
    runner.set_funds(None);
    assert_eq!(balance(&mut runner, bob), RICH);
}

#[test]
fn a_transaction_never_runs_with_more_than_the_gas_cap() {
    let (alice, looping) = (key_address(1), eth(LOOP_AT));
    let mut runner = runner();
    assert_eq!(MAX_EVM_TX_GAS, 16_777_216);
    assert_eq!(env(&mut runner).tx_gas_cap, MAX_EVM_TX_GAS);
    let result = exec(
        &mut runner,
        alice,
        0,
        execute_message(Some(looping), 0, vec![], 30_000_000),
    );
    assert_executed(
        &result,
        executed(
            alice,
            Some(looping),
            None,
            ExecutionStatus::Halt,
            MAX_EVM_TX_GAS,
        ),
        MAX_EVM_TX_GAS,
    );
}

/// The gas the `Executed` event costs fits [`EXECUTED_EVENT_UNITS`], the largest shape included.
#[test]
fn the_event_reserve_covers_the_largest_event() {
    let largest = executed(
        eth(1),
        Some(eth(2)),
        Some(eth(3)),
        ExecutionStatus::Halt,
        u64::MAX,
    );
    let cost: [u64; 2] = event_cost(&largest).into();
    let reserve: [u64; 2] = executed_event_reserve::<S>().into();
    assert!(
        cost[0] <= reserve[0] && cost[1] <= reserve[1],
        "{cost:?} {reserve:?}"
    );
    let units = borsh::object_length(&largest).unwrap() + "evm/Executed".len();
    assert!(
        units <= selendra_evm::EXECUTED_EVENT_UNITS as usize,
        "{units}"
    );
}

// -------------------------------------------------------------------------------------------
// 11. The fallback environment

#[test]
fn a_fallback_environment_runs_nothing_and_the_chain_goes_on() {
    let (alice, bob) = (key_address(1), eth(BOB));
    let mut runner = runner();
    chain(&mut runner, TestChainInfoCall::Clear);
    runner.next_block();
    let fallback = env(&mut runner);
    assert_eq!((fallback.gas_limit, fallback.tx_gas_cap), (0, 0));
    let result = exec(
        &mut runner,
        alice,
        0,
        execute_message(Some(bob), 1, vec![], 100_000),
    );
    assert_eq!(rejected(&result)["error_code"], "invalid_transaction");
    assert_eq!(result.gas_used, GasUnit::from([0, 0]));
    assert_eq!(balance(&mut runner, bob), RICH);

    set_chain(&mut runner, Some(price(3, 5)), Some(2000));
    runner.next_block();
    assert!(env(&mut runner).gas_limit > 0);
    let result = exec(
        &mut runner,
        alice,
        0,
        execute_message(Some(bob), 1, vec![], 100_000),
    );
    assert!(result.is_committed());
    assert_eq!(balance(&mut runner, bob), RICH + 1);
}

// -------------------------------------------------------------------------------------------
// 12. Code size

#[test]
fn code_above_the_limit_halts_and_a_raised_limit_applies_from_the_next_block() {
    let alice = key_address(1);
    let mut runner = runner();
    // 24,577 bytes: one above EIP-170's limit.
    let result = exec(
        &mut runner,
        alice,
        0,
        execute_message(None, 0, init_returning_zeros(24_577), 10_000_000),
    );
    let event = executed(alice, None, None, ExecutionStatus::Halt, 0);
    let gas = evm_gas_of(&result, &event);
    // A halt uses all the gas it was given.
    assert_eq!(gas, 10_000_000);
    assert_eq!(account(&mut runner, created_by(alice, 0)), None);
    // The limit is raised: it applies from the next block.
    call(
        &mut runner,
        A,
        CallMessage::SetMaxCodeSize { bytes: 40_000 },
    )
    .expect_committed();
    let result = exec(
        &mut runner,
        alice,
        0,
        execute_message(None, 0, init_returning_zeros(30_000), 10_000_000),
    );
    assert!(result.is_committed());
    assert_eq!(
        account(&mut runner, created_by(alice, 0)),
        None,
        "still 24,576 this block"
    );
    runner.next_block();
    let result = exec(
        &mut runner,
        alice,
        0,
        execute_message(None, 0, init_returning_zeros(30_000), 10_000_000),
    );
    assert!(result.is_committed());
    let record = account(&mut runner, created_by(alice, 0)).unwrap();
    let code = stored_code(&mut runner, record.code_hash).unwrap();
    assert_eq!(code.as_bytes().len(), 30_000);
}

// -------------------------------------------------------------------------------------------
// 13. What a contract sees of the block

#[test]
fn a_contract_sees_the_block_it_runs_in() {
    let (alice, values) = (key_address(1), eth(BLOCK_VALUES_AT));
    let mut runner = runner();
    runner.advance_blocks(2);
    let block = env(&mut runner);
    assert_eq!(block.number, 3);
    let result = exec(
        &mut runner,
        alice,
        0,
        execute_message(Some(values), 0, vec![], 1_000_000),
    );
    assert!(result.is_committed());
    let read = |runner: &mut Runner, n: u8| slot(runner, values, n).to_be_bytes();
    let number_of = |bytes: [u8; 32]| u64::from_be_bytes(bytes[24..].try_into().unwrap());
    assert_eq!(number_of(read(&mut runner, 0)), block.number);
    assert_eq!(number_of(read(&mut runner, 1)), block.timestamp);
    assert_eq!(number_of(read(&mut runner, 2)), 1961);
    assert_eq!(number_of(read(&mut runner, 3)), block.base_fee);
    assert_eq!(block.base_fee, 8);
    // `GASPRICE`: the native price through the ratio (`[3, 5]` × `[1, 1]`).
    assert_eq!(number_of(read(&mut runner, 4)), 8);
    assert_eq!(number_of(read(&mut runner, 5)), block.gas_limit);
    let coinbase = read(&mut runner, 6);
    assert_eq!(coinbase[12..], [0xcc; 20]);
    assert_eq!(read(&mut runner, 7), block.prevrandao.to_bytes());
    // The sealed parent's hash.
    let parent = block_hash(&mut runner, block.number - 1).unwrap();
    assert_eq!(read(&mut runner, 8), parent.to_bytes());
    assert_eq!(parent, block.parent_hash);
    // `BLOCKHASH` of the current block is zero (no entry); block 1 is in the window.
    assert_eq!(raw_storage(&mut runner, values, 9), None);
    assert_eq!(
        read(&mut runner, 10),
        block_hash(&mut runner, 1).unwrap().to_bytes()
    );
}

#[test]
fn blockhash_outside_the_window_is_zero() {
    let (alice, values) = (key_address(1), eth(BLOCK_VALUES_AT));
    let mut runner = runner();
    // At height 300 the window holds blocks 44 to 299: block 1 is out.
    runner.advance_blocks(299);
    assert_eq!(env(&mut runner).number, 300);
    assert_eq!(block_hash(&mut runner, 1), None);
    let result = exec(
        &mut runner,
        alice,
        0,
        execute_message(Some(values), 0, vec![], 1_000_000),
    );
    assert!(result.is_committed());
    assert_eq!(raw_storage(&mut runner, values, 10), None);
    let parent = block_hash(&mut runner, 299).unwrap();
    assert_eq!(
        slot(&mut runner, values, 8).to_be_bytes(),
        parent.to_bytes()
    );
}

// -------------------------------------------------------------------------------------------
// 14. EIP-3607

#[test]
fn a_contract_cannot_be_a_sender() {
    let store = eth(STORAGE_AT);
    let mut runner = exec_runner(config(), &[(store, RICH)]);
    let result = exec(
        &mut runner,
        store,
        0,
        execute_message(Some(eth(BOB)), 1, vec![], 100_000),
    );
    let detail = rejected(&result);
    assert_eq!(detail["error_code"], "invalid_transaction");
    assert!(
        detail["reason"].as_str().unwrap().contains("deployed code"),
        "{detail:?}"
    );
    assert_eq!(result.gas_used, charged(VALIDATION_FAILURE_GAS));
    assert_eq!(balance(&mut runner, store), RICH);
}

// -------------------------------------------------------------------------------------------
// 15. The access list

#[test]
fn the_access_list_is_charged_per_address_and_key() {
    let (alice, bob) = (key_address(1), eth(BOB));
    let mut runner = runner();
    let with_list = |items: Vec<selendra_evm::AccessListItem>| CallMessage::Execute {
        to: Some(bob),
        value: Amount::new(1),
        data: Default::default(),
        gas_limit: 100_000,
        access_list: items.try_into().unwrap(),
    };
    // 21,000 + 2,400 an address + 1,900 a key.
    for (nonce, (items, gas)) in [
        (vec![], 21_000),
        (vec![access_item(bob, 0)], 23_400),
        (vec![access_item(bob, 2)], 27_200),
        (
            vec![access_item(bob, 1), access_item(eth(0x77), 3)],
            21_000 + 4_800 + 4 * 1_900,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let result = exec(&mut runner, alice, nonce as u64, with_list(items));
        assert_executed(
            &result,
            executed(alice, Some(bob), None, ExecutionStatus::Success, gas),
            gas,
        );
        // One transaction a block: the pending entries' charge assumes the first of its block.
        runner.next_block();
    }
}

// -------------------------------------------------------------------------------------------
// 17. Replay parity

/// The same transactions on two fresh runners give the same roots and gas.
#[test]
fn the_same_transactions_give_the_same_roots_and_gas() {
    let (alice, bob, store) = (key_address(1), eth(BOB), eth(STORAGE_AT));
    let run = || {
        // The rollup transaction hashes are in the block: the same on both runs.
        reset_tx_hashes();
        let mut runner = runner();
        let mut gas = Vec::new();
        let mut roots = Vec::new();
        for (nonce, message) in [
            execute_message(Some(bob), 10, vec![], 100_000),
            execute_message(Some(store), 20, vec![], 100_000),
            execute_message(Some(store), 0, word_data(9), 100_000),
            execute_message(None, 5, deploy(&STORAGE), 1_000_000),
            execute_message(Some(eth(REVERTER_AT)), 1, vec![], 200_000),
            execute_message(Some(eth(FACTORY_AT)), 0, vec![], 1_000_000),
            execute_message(Some(eth(LOOP_AT)), 0, vec![], 50_000),
        ]
        .into_iter()
        .enumerate()
        {
            gas.push(exec(&mut runner, alice, nonce as u64, message).gas_used);
            runner.next_block();
            roots.push(runner.root());
        }
        (gas, roots)
    };
    assert_eq!(run(), run());
}

// -------------------------------------------------------------------------------------------
// 11. A creation must be signed by the sender's own key (P7-28)

/// Regression (P7-28): the key whose address is the sender creates (the other tests of this file
/// create this way); the creation's address follows the transaction nonce.
#[test]
fn a_creation_signed_by_the_senders_own_key_succeeds() {
    let alice = key_address(1);
    let mut runner = runner();
    let context = exec_context_with(
        alice,
        Credential::Secp256k1(key(1)),
        UniquenessData::Nonce(4),
    );
    let result = runner.call_module::<EvmModule>(
        execute_message(None, 0, deploy(&STORAGE), 1_000_000),
        &context,
    );
    assert!(result.is_committed(), "{:?}", result.outcome);
    assert!(account(&mut runner, created_by(alice, 4)).is_some());
}

/// Regression (P7-28): a multisig or an ed25519 credential acting as `Vm(a)`, or another
/// secp256k1 key, cannot create as `a`, and is charged nothing; the same contexts can call.
#[test]
fn a_creation_by_another_credential_acting_as_the_sender_is_refused() {
    let alice = key_address(1);
    let other_key = Credential::Secp256k1(key(2));
    let multisig = Credential::Multisig(selendra_interface::crypto::CredentialId::from_bytes(
        [9; 32],
    ));
    let ed25519 = Credential::Ed25519(
        "0xd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
            .parse()
            .unwrap(),
    );
    let mut runner = runner();
    for credential in [multisig, ed25519, other_key] {
        let context = exec_context_with(alice, credential, UniquenessData::Nonce(0));
        let result = runner.call_module::<EvmModule>(
            execute_message(None, 0, deploy(&STORAGE), 1_000_000),
            &context,
        );
        assert_rejected(&result, EvmError::CreateNeedsOwnKey);
        assert_eq!(result.gas_used, GasUnit::from([0, 0]));
        assert_eq!(account(&mut runner, created_by(alice, 0)), None);
        // A call from the same context works.
        let result = runner.call_module::<EvmModule>(
            execute_message(Some(eth(BOB)), 1, vec![], 100_000),
            &context,
        );
        assert!(result.is_committed(), "{:?}", result.outcome);
    }
}

// -------------------------------------------------------------------------------------------
// 12. Self-destructed accounts end with no balance (P7-27)

/// Regression (P7-27): value sent to an account **after** it self-destructed in the same
/// transaction (EIP-6780: it was created in it) is burned with the account: revm 43 leaves the
/// balance, and the commit used to credit it to an address with no record.
#[test]
fn value_sent_to_a_self_destructed_account_is_burned() {
    let (alice, factory) = (key_address(1), eth(PAYING_FACTORY_AT));
    let mut runner = runner();
    let supply_before = supply(&mut runner);
    let child = created_by(factory, 1);
    let result = exec(
        &mut runner,
        alice,
        0,
        execute_message(Some(factory), 1_000, vec![], 1_000_000),
    );
    assert!(result.is_committed(), "{:?}", result.outcome);
    assert_eq!(supply(&mut runner), supply_before - 1_000);
    assert_eq!(balance(&mut runner, alice), RICH - 1_000);
    assert_eq!(balance(&mut runner, factory), 0);
    assert_eq!(balance(&mut runner, child), 0);
    assert_eq!(raw_balance(&mut runner, child), None);
    assert_eq!(account(&mut runner, child), None);
    assert_eq!(balance(&mut runner, eth(0x55)), 0);
    // The factory created the child: its nonce is 2.
    assert_eq!(account(&mut runner, factory).unwrap().nonce, 2);
}

/// Regression (P7-27): the address of a creation that already held SEL (sent before) self-
/// destructs to itself: what it held and the value are both burned.
#[test]
fn a_prefunded_creation_address_that_self_destructs_to_itself_burns_everything() {
    let (alice, bob) = (key_address(1), eth(BOB));
    let mut runner = runner();
    let supply_before = supply(&mut runner);
    let created = created_by(alice, 0);
    let result = exec(
        &mut runner,
        bob,
        0,
        execute_message(Some(created), 700, vec![], 100_000),
    );
    assert!(result.is_committed(), "{:?}", result.outcome);
    assert_eq!(balance(&mut runner, created), 700);
    let result = exec(
        &mut runner,
        alice,
        0,
        execute_message(None, 1_000, SELFDESTRUCT_TO_SELF_INIT.to_vec(), 1_000_000),
    );
    assert!(result.is_committed(), "{:?}", result.outcome);
    assert_eq!(supply(&mut runner), supply_before - 1_700);
    assert_eq!(balance(&mut runner, created), 0);
    assert_eq!(raw_balance(&mut runner, created), None);
    assert_eq!(balance(&mut runner, alice), RICH - 1_000);
    assert_eq!(balance(&mut runner, bob), RICH - 700);
    assert_eq!(account(&mut runner, created), None);
}

// -------------------------------------------------------------------------------------------
// 13. Creation, value and revert corners (P7-32)

/// A revert inside a nested `CREATE`: the child writes nothing (no record, no storage, none of
/// the endowment), and the factory, which called it, survives with its nonce bumped.
#[test]
fn a_reverted_nested_creation_writes_nothing_of_the_child() {
    let (alice, factory) = (key_address(1), eth(REVERTING_FACTORY_AT));
    let mut runner = runner();
    let supply_before = supply(&mut runner);
    let child = created_by(factory, 1);
    let result = exec(
        &mut runner,
        alice,
        0,
        execute_message(Some(factory), 500, vec![], 1_000_000),
    );
    assert!(result.is_committed(), "{:?}", result.outcome);
    // The transaction succeeded; the child did not exist.
    assert_eq!(account(&mut runner, child), None);
    assert_eq!(raw_storage(&mut runner, child, 0), None);
    assert_eq!(balance(&mut runner, child), 0);
    assert_eq!(raw_balance(&mut runner, child), None);
    // The endowment came back to the factory, which keeps its record and code; the nonce bump
    // of the `CREATE` stays (Ethereum's rule).
    assert_eq!(balance(&mut runner, factory), 500);
    assert_eq!(supply(&mut runner), supply_before);
    let record = account(&mut runner, factory).unwrap();
    assert_eq!(record.nonce, 2);
    assert!(stored_code(&mut runner, record.code_hash).is_some());
}

/// A direct creation whose init code returns nothing: a record (nonce 1, no code), no `code`
/// entry.
#[test]
fn a_creation_that_returns_no_code_leaves_a_record_with_empty_code() {
    let alice = key_address(1);
    let mut runner = runner();
    let created = created_by(alice, 0);
    let result = exec(
        &mut runner,
        alice,
        0,
        execute_message(None, 0, DEPLOYS_NOTHING_INIT.to_vec(), 1_000_000),
    );
    assert!(result.is_committed(), "{:?}", result.outcome);
    let record = account(&mut runner, created).unwrap();
    assert_eq!((record.nonce, record.code_hash), (1, KECCAK_EMPTY));
    assert_eq!(stored_code(&mut runner, KECCAK_EMPTY), None);
}

/// A call with no value to an account that does not exist creates nothing: no record and no
/// balance entry.
#[test]
fn a_zero_value_call_to_a_missing_account_writes_nothing() {
    let (alice, nobody) = (key_address(1), eth(0x77));
    let mut runner = runner();
    let supply_before = supply(&mut runner);
    let result = exec(
        &mut runner,
        alice,
        0,
        execute_message(Some(nobody), 0, vec![], 100_000),
    );
    assert!(result.is_committed(), "{:?}", result.outcome);
    assert_eq!(account(&mut runner, nobody), None);
    assert_eq!(raw_balance(&mut runner, nobody), None);
    assert_eq!(supply(&mut runner), supply_before);
    assert_eq!(balance(&mut runner, alice), RICH);
}

/// Value to a precompile's address: it holds the balance (the EVM treats it as any account), the
/// supply does not change and no record is written.
#[test]
fn value_sent_to_a_precompile_address_stays_there() {
    let (alice, ecrecover) = (key_address(1), low_eth(1));
    let mut runner = runner();
    let supply_before = supply(&mut runner);
    let result = exec(
        &mut runner,
        alice,
        0,
        execute_message(Some(ecrecover), 5, vec![], 100_000),
    );
    assert!(result.is_committed(), "{:?}", result.outcome);
    assert_eq!(balance(&mut runner, ecrecover), 5);
    assert_eq!(balance(&mut runner, alice), RICH - 5);
    assert_eq!(supply(&mut runner), supply_before);
    assert_eq!(account(&mut runner, ecrecover), None);
}

/// Value to oneself changes nothing.
#[test]
fn value_sent_to_oneself_changes_nothing() {
    let alice = key_address(1);
    let mut runner = runner();
    let supply_before = supply(&mut runner);
    let result = exec(
        &mut runner,
        alice,
        0,
        execute_message(Some(alice), 100, vec![], 100_000),
    );
    assert!(result.is_committed(), "{:?}", result.outcome);
    assert_eq!(balance(&mut runner, alice), RICH);
    assert_eq!(supply(&mut runner), supply_before);
}

/// P7-34: two contracts created in one transaction with the same code share one `code` entry
/// (the crate-internal test pins that it is planned once).
#[test]
fn two_contracts_with_the_same_code_share_one_code_entry() {
    let (alice, factory) = (key_address(1), eth(TWIN_FACTORY_AT));
    let mut runner = runner();
    let result = exec(
        &mut runner,
        alice,
        0,
        execute_message(Some(factory), 0, vec![], 1_000_000),
    );
    assert!(result.is_committed(), "{:?}", result.outcome);
    let (first, second) = (created_by(factory, 1), created_by(factory, 2));
    let hash = EvmHash::from(keccak256([0u8]));
    for child in [first, second] {
        let record = account(&mut runner, child).unwrap();
        assert_eq!((record.nonce, record.code_hash), (1, hash));
    }
    assert_eq!(stored_code(&mut runner, hash).unwrap().as_bytes(), [0u8]);
}

/// `GasPriceTooHigh`: a gas price whose EVM price (the sum of the dimensions' prices through the
/// ratio) does not fit a `u64` is refused with the validation-failure gas.
#[test]
fn a_gas_price_that_does_not_fit_an_evm_price_is_a_validation_failure() {
    let alice = key_address(1);
    let mut runner = runner();
    runner.set_gas(
        GasUnit::from([Runner::DEFAULT_GAS_LIMIT; 2]),
        price(u128::from(u64::MAX) + 1, 0),
    );
    let result = exec(
        &mut runner,
        alice,
        0,
        execute_message(Some(eth(BOB)), 1, vec![], 100_000),
    );
    assert_rejected(&result, EvmError::GasPriceTooHigh);
    assert_eq!(result.gas_used, charged(VALIDATION_FAILURE_GAS));
    assert_eq!(balance(&mut runner, eth(BOB)), RICH);
}

/// The balance entry of `address` in the bank's state, if there is one (a zero balance is not
/// stored: this tells "no entry" from a query's zero).
fn raw_balance(runner: &mut Runner, address: EthereumAddress) -> Option<Amount> {
    let map = StateMap::<BalanceKey<S>, Amount>::with_codec(Prefix::new(2, 1), BorshCodec);
    runner
        .query(|_, state| {
            map.get(
                &BalanceKey::new(TokenHolder::User(vm(address)), GAS_TOKEN_ID),
                state,
            )
        })
        .unwrap()
}

// -------------------------------------------------------------------------------------------
// 14. Conservation (brief 5.16)

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig::with_cases(24))]

    /// Whatever the transactions (transfers among funded EOAs, a payable contract, a reverting
    /// contract, a precompile, a fresh address and the coinbase; some above the sender's
    /// balance and so refused), the total supply of SEL is the sum of the balances of every
    /// holder involved (the EOAs, the contracts, the precompile, the fresh address, the coinbase
    /// and the bank's module account), after each transaction. Nothing in these transactions
    /// burns, so the supply also never changes.
    #[test]
    fn the_supply_is_the_sum_of_the_balances_after_every_transaction(
        transactions in proptest::collection::vec(
            (0usize..3, 0usize..8, 0u128..(2 * RICH)),
            1..12,
        ),
    ) {
        let senders = [key_address(1), eth(BOB), eth(CAROL)];
        let targets = [
            key_address(1),
            eth(BOB),
            eth(CAROL),
            eth(STORAGE_AT),
            eth(REVERTER_AT),
            low_eth(1),
            eth(0x77),
            eth(0xcc),
        ];
        let holders = [
            key_address(1),
            eth(BOB),
            eth(CAROL),
            key_address(2),
            eth(STORAGE_AT),
            eth(REVERTER_AT),
            low_eth(1),
            eth(0x77),
            eth(0xcc),
        ];
        let mut runner = runner();
        let total = supply(&mut runner);
        for (nonce, (sender, target, value)) in transactions.into_iter().enumerate() {
            let result = exec(
                &mut runner,
                senders[sender],
                nonce as u64,
                execute_message(Some(targets[target]), value, vec![], 100_000),
            );
            // Either it ran, or revm refused it for the funds (the value above the balance).
            proptest::prop_assert!(
                result.is_committed() || rejected(&result)["error_code"] == "invalid_transaction",
                "{:?}",
                result.outcome
            );
            let held: u128 = holders
                .iter()
                .map(|holder| balance(&mut runner, *holder))
                .sum::<u128>()
                + module_balance(&mut runner);
            proptest::prop_assert_eq!(supply(&mut runner), held);
            proptest::prop_assert_eq!(supply(&mut runner), total);
        }
    }
}
