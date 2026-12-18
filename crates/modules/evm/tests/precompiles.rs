//! The EVM's precompile provider through the module (Phase 7 S8): the bank-balance precompile at
//! `0x…010000`, read by a contract, switched on and off by the governance admin from the next
//! block, and what a call to it does at the top level.
//!
//! The contract is hand-assembled (`CALLER`): it copies its call data (52 bytes, `account ‖
//! token_id`) to memory, `STATICCALL`s the precompile with it and stores what it saw.

mod common;

use alloy_primitives::hex;
use common::*;
use selendra_bank::{GAS_TOKEN_ID, TokenConfig};
use selendra_evm::{
    BANK_BALANCE_GAS, BANK_BALANCE_PRECOMPILE, CallMessage, Code, EvmError, ExecutionStatus,
    PrecompileSet, SelendraPrecompile, Word,
};
use selendra_modules_api::test_utils::TestRunner;
use selendra_modules_api::{Amount, GasUnit, TokenId};
use selendra_primitives::EthereumAddress;

/// The runtime of the test contract (40 bytes). With 52 bytes of call data:
/// - `storage[0]` = the `STATICCALL`'s success flag (a zero is an absent entry);
/// - `storage[1]` = `RETURNDATASIZE`;
/// - `storage[2]` = the first word of memory, where the call's 32 bytes of output went;
/// - `storage[3]` = 1: the contract carried on after the call.
///
/// ```text
/// PUSH1 52 PUSH1 0 PUSH1 64 CALLDATACOPY
/// PUSH1 32 PUSH1 0 PUSH1 52 PUSH1 64 PUSH3 0x010000 GAS STATICCALL
/// PUSH1 0 SSTORE
/// RETURNDATASIZE PUSH1 1 SSTORE
/// PUSH1 0 MLOAD PUSH1 2 SSTORE
/// PUSH1 1 PUSH1 3 SSTORE STOP
/// ```
const CALLER: [u8; 40] = hex!(
    "60346000604037"
    "6020600060346040"
    "62010000"
    "5afa"
    "600055"
    "3d600155"
    "600051600255"
    "6001600355"
    "00"
);

const CALLER_AT: u8 = 0xa1;
const HOLDER: u8 = 0x11;
const RICH: u128 = 1_000_000_000_000;
/// A token the bank has at genesis: the last byte is its decimals.
fn token() -> TokenId {
    let mut bytes = [0x22; 32];
    bytes[31] = 6;
    TokenId::new(bytes)
}

const BALANCE: u128 = 0x0102_0304_0506;

fn on() -> PrecompileSet {
    PrecompileSet::EMPTY.with(SelendraPrecompile::BankBalance, true)
}

fn bank_address() -> EthereumAddress {
    BANK_BALANCE_PRECOMPILE
}

fn runner_with_set(set: PrecompileSet) -> Runner {
    let mut evm = evm_config();
    evm.precompiles = set;
    evm.accounts = vec![predeploy(
        eth(CALLER_AT),
        Code::new(CALLER.to_vec()).unwrap(),
    )];
    let mut config = config_funded(evm, &[(key_address(1), RICH)]);
    config.bank.tokens.push(TokenConfig {
        token_id: token(),
        name: "Test".to_string().try_into().unwrap(),
        symbol: "TST".to_string().try_into().unwrap(),
        balances: vec![(vm(eth(HOLDER)), Amount::new(BALANCE))],
        admins: Vec::new(),
        supply_cap: None,
    });
    let mut runner = TestRunner::new(Rt::default(), &config).unwrap();
    runner.set_gas(GasUnit::from([Runner::DEFAULT_GAS_LIMIT; 2]), price(3, 5));
    runner
}

fn input(account: EthereumAddress, token: TokenId) -> Vec<u8> {
    let mut bytes = account.as_ref().to_vec();
    bytes.extend(token.as_bytes());
    bytes
}

/// The word of a `u128`.
fn amount_word(amount: u128) -> Word {
    let mut bytes = [0u8; 32];
    bytes[16..].copy_from_slice(&amount.to_be_bytes());
    Word::from_be_bytes(bytes)
}

/// Calls the test contract with `input` from Alice (nonce `nonce`): it must commit.
#[track_caller]
fn call_contract(runner: &mut Runner, nonce: u64, input: Vec<u8>) {
    let result = exec(
        runner,
        key_address(1),
        nonce,
        execute_message(Some(eth(CALLER_AT)), 0, input, 3_000_000),
    );
    assert!(result.is_committed(), "{:?}", result.outcome);
}

/// What the contract stored: the success flag, `RETURNDATASIZE`, the word, the marker.
fn stored(runner: &mut Runner) -> [Word; 4] {
    [0, 1, 2, 3].map(|n| slot(runner, eth(CALLER_AT), n))
}

/// A contract reads a non-SEL balance of the bank's genesis; the receipt has no logs.
#[test]
fn a_contract_reads_a_token_balance() {
    let mut runner = runner_with_set(on());
    call_contract(&mut runner, 0, input(eth(HOLDER), token()));
    assert_eq!(
        stored(&mut runner),
        [word(1), word(32), amount_word(BALANCE), word(1)]
    );
    // An account with none, and a token nobody holds: zero.
    call_contract(&mut runner, 1, input(eth(0x77), token()));
    assert_eq!(
        stored(&mut runner),
        [word(1), word(32), Word::ZERO, word(1)]
    );
    call_contract(&mut runner, 2, input(eth(HOLDER), TokenId::new([0x33; 32])));
    assert_eq!(
        stored(&mut runner),
        [word(1), word(32), Word::ZERO, word(1)]
    );
    // The block has no log: the precompile emits none.
    runner.next_block();
    assert_eq!(head(&mut runner).logs_bloom, [0; 256]);
}

/// A transfer of the token in an earlier transaction of the block is seen (the bank is the
/// source, and no write path exists from the EVM, so it cannot change during a run).
#[test]
fn the_balance_follows_the_bank() {
    use selendra_modules_api::test_utils::context;
    let mut runner = runner_with_set(on());
    call_contract(&mut runner, 0, input(eth(HOLDER), token()));
    assert_eq!(slot(&mut runner, eth(CALLER_AT), 2), amount_word(BALANCE));
    let transfer = selendra_bank::CallMessage::<S>::Transfer {
        to: vm(eth(0x55)),
        coins: selendra_bank::Coins {
            amount: Amount::new(1_000),
            token_id: token(),
        },
    };
    runner
        .call_module::<selendra_bank::Bank<S>>(transfer, &context(vm(eth(HOLDER))))
        .expect_committed();
    call_contract(&mut runner, 1, input(eth(HOLDER), token()));
    assert_eq!(
        slot(&mut runner, eth(CALLER_AT), 2),
        amount_word(BALANCE - 1_000)
    );
    call_contract(&mut runner, 2, input(eth(0x55), token()));
    assert_eq!(slot(&mut runner, eth(CALLER_AT), 2), amount_word(1_000));
}

/// SEL is refused: the call fails, the contract continues, the transaction succeeds.
#[test]
fn sel_is_refused_and_the_contract_continues() {
    let mut runner = runner_with_set(on());
    call_contract(&mut runner, 0, input(key_address(1), GAS_TOKEN_ID));
    assert_eq!(
        stored(&mut runner),
        [Word::ZERO, Word::ZERO, Word::ZERO, word(1)]
    );
}

/// P7-63: an account with no balance in a token reads as zero (a success, a 32-byte word), not a
/// halt. The contract always sends 52 bytes (it copies 52 zero-padded bytes of call data), so
/// 51 bytes of call data here is the zero account and the zero token: a zero balance. A
/// wrong-length halt is covered by `a_bad_top_level_input_halts_and_charges_the_whole_limit`
/// (this file) and `bad_inputs_halt_without_a_read` (`src/precompiles.rs`).
#[test]
fn an_account_with_no_balance_reads_zero() {
    let mut runner = runner_with_set(on());
    call_contract(&mut runner, 0, vec![0; 51]);
    assert_eq!(
        stored(&mut runner),
        [word(1), word(32), Word::ZERO, word(1)]
    );
}

/// Disabled at genesis: an ordinary empty account (success, no output).
#[test]
fn disabled_at_genesis_is_an_empty_account() {
    let mut runner = runner_with_set(PrecompileSet::EMPTY);
    call_contract(&mut runner, 0, input(eth(HOLDER), token()));
    assert_eq!(
        stored(&mut runner),
        [word(1), Word::ZERO, Word::ZERO, word(1)]
    );
}

fn set_precompile(enabled: bool) -> CallMessage {
    CallMessage::SetPrecompile {
        precompile: SelendraPrecompile::BankBalance,
        enabled,
    }
}

/// `SetPrecompile` applies from the next block; a transaction later in the same block sees
/// the old set.
#[test]
fn set_precompile_applies_from_the_next_block() {
    let mut runner = runner_with_set(on());
    assert_eq!(env(&mut runner).precompiles, on());
    call_contract(&mut runner, 0, input(eth(HOLDER), token()));
    assert_eq!(slot(&mut runner, eth(CALLER_AT), 1), word(32));

    call(&mut runner, A, set_precompile(false)).expect_committed();
    assert_eq!(
        runner
            .query(|rt, state| rt.evm.config(state))
            .unwrap()
            .precompiles,
        PrecompileSet::EMPTY
    );
    // Same block: the snapshot still has it on.
    assert_eq!(env(&mut runner).precompiles, on());
    call_contract(&mut runner, 1, input(eth(HOLDER), token()));
    assert_eq!(slot(&mut runner, eth(CALLER_AT), 1), word(32));
    assert_eq!(slot(&mut runner, eth(CALLER_AT), 2), amount_word(BALANCE));
    // Next block: off.
    runner.next_block();
    assert_eq!(env(&mut runner).precompiles, PrecompileSet::EMPTY);
    call_contract(&mut runner, 2, input(eth(HOLDER), token()));
    assert_eq!(slot(&mut runner, eth(CALLER_AT), 1), Word::ZERO);
    assert_eq!(slot(&mut runner, eth(CALLER_AT), 2), Word::ZERO);

    // On again, from the next block; setting the value it has is accepted.
    call(&mut runner, A, set_precompile(true)).expect_committed();
    call(&mut runner, A, set_precompile(true)).expect_committed();
    call_contract(&mut runner, 3, input(eth(HOLDER), token()));
    assert_eq!(slot(&mut runner, eth(CALLER_AT), 1), Word::ZERO);
    runner.next_block();
    assert_eq!(env(&mut runner).precompiles, on());
    call_contract(&mut runner, 4, input(eth(HOLDER), token()));
    assert_eq!(slot(&mut runner, eth(CALLER_AT), 1), word(32));
    assert_eq!(slot(&mut runner, eth(CALLER_AT), 2), amount_word(BALANCE));
}

#[test]
fn only_the_admin_switches_a_precompile() {
    let mut runner = runner_with_set(on());
    let result = call(&mut runner, U, set_precompile(false));
    assert_rejected(
        &result,
        EvmError::NotAdmin {
            sender: addr(U).to_string(),
        },
    );
    assert_eq!(
        runner
            .query(|rt, state| rt.evm.config(state))
            .unwrap()
            .precompiles,
        on()
    );
    runner.next_block();
    assert_eq!(env(&mut runner).precompiles, on());
}

#[cfg(feature = "native")]
#[test]
fn set_precompile_emits_its_event() {
    use selendra_evm::Event;
    let mut runner = runner_with_set(on());
    let result = call(&mut runner, A, set_precompile(false)).expect_committed();
    assert_eq!(
        result.events_of::<Event>(),
        vec![&Event::PrecompileSet {
            precompile: SelendraPrecompile::BankBalance,
            enabled: false
        }]
    );
}

#[test]
fn set_precompile_encodings() {
    let message = set_precompile(true);
    // The tag (8), the precompile's tag (0), the flag (1).
    assert_eq!(borsh::to_vec(&message).unwrap(), [8, 0, 1]);
    assert_eq!(
        borsh::from_slice::<CallMessage>(&[8, 0, 0]).unwrap(),
        set_precompile(false)
    );
    assert!(borsh::from_slice::<CallMessage>(&[8, 1, 0]).is_err());
    assert!(borsh::from_slice::<CallMessage>(&[8, 0, 2]).is_err());
    let json = serde_json::to_string(&message).unwrap();
    assert_eq!(
        json,
        r#"{"set_precompile":{"precompile":"bank_balance","enabled":true}}"#
    );
    assert_eq!(serde_json::from_str::<CallMessage>(&json).unwrap(), message);
    assert!(serde_json::from_str::<CallMessage>(&json.replace("true}", "true,\"x\":1}")).is_err());
    assert!(serde_json::from_str::<CallMessage>(&json.replace("bank_balance", "other")).is_err());
    assert_eq!(
        message.call_target(),
        selendra_modules_api::CallTarget::Module(15)
    );
}

/// A top-level `Execute` of the precompile with 51 bytes: `Ok`, a halt, the whole effective
/// gas limit charged, and no `RunError::Custom` (which would be `InvalidTransaction`). Each case
/// is the first transaction of its block (the pending-entry charge depends on the cumulative
/// gas).
#[test]
fn a_bad_top_level_input_halts_and_charges_the_whole_limit() {
    let alice = key_address(1);
    for data in [vec![0x11; 51], vec![0x11; 53], Vec::new()] {
        let mut runner = runner_with_set(on());
        let result = exec(
            &mut runner,
            alice,
            0,
            execute_message(Some(bank_address()), 0, data, 100_000),
        );
        assert_executed(
            &result,
            executed(
                alice,
                Some(bank_address()),
                None,
                ExecutionStatus::Halt,
                100_000,
            ),
            100_000,
        );
    }
    // SEL, through the top level: the same halt.
    let mut runner = runner_with_set(on());
    let result = exec(
        &mut runner,
        alice,
        0,
        execute_message(
            Some(bank_address()),
            0,
            input(eth(HOLDER), GAS_TOKEN_ID),
            100_000,
        ),
    );
    assert_executed(
        &result,
        executed(
            alice,
            Some(bank_address()),
            None,
            ExecutionStatus::Halt,
            100_000,
        ),
        100_000,
    );
    // Too little gas for the read (the limit covers the intrinsic gas only): a halt too.
    let mut runner = runner_with_set(on());
    let result = exec(
        &mut runner,
        alice,
        0,
        execute_message(
            Some(bank_address()),
            0,
            input(eth(HOLDER), token()),
            21_000 + 832 + BANK_BALANCE_GAS - 1,
        ),
    );
    let limit = 21_000 + 832 + BANK_BALANCE_GAS - 1;
    assert_executed(
        &result,
        executed(
            alice,
            Some(bank_address()),
            None,
            ExecutionStatus::Halt,
            limit,
        ),
        limit,
    );
}

/// A good input at the top level succeeds and costs the intrinsic gas, the call data and 2,100.
#[test]
fn a_good_top_level_call_costs_2100_over_the_intrinsic_gas() {
    let mut runner = runner_with_set(on());
    let alice = key_address(1);
    let result = exec(
        &mut runner,
        alice,
        0,
        execute_message(
            Some(bank_address()),
            0,
            input(eth(HOLDER), token()),
            100_000,
        ),
    );
    // 21,000 + 52 non-zero bytes of call data at 16 each + 2,100 (the floor is lower).
    let expected = 21_000 + 52 * 16 + BANK_BALANCE_GAS;
    assert_executed(
        &result,
        executed(
            alice,
            Some(bank_address()),
            None,
            ExecutionStatus::Success,
            expected,
        ),
        expected,
    );
}

/// Value sent to the precompile stays at its address (an account like any other), and the
/// supply does not change.
#[test]
fn value_sent_to_the_precompile_stays_there() {
    let mut runner = runner_with_set(on());
    let alice = key_address(1);
    let supply_before = supply(&mut runner);
    let result = exec(
        &mut runner,
        alice,
        0,
        execute_message(
            Some(bank_address()),
            400,
            input(eth(HOLDER), token()),
            100_000,
        ),
    );
    assert!(result.is_committed(), "{:?}", result.outcome);
    assert_eq!(balance(&mut runner, bank_address()), 400);
    assert_eq!(balance(&mut runner, alice), RICH - 400);
    assert_eq!(supply(&mut runner), supply_before);
}

/// A call to the address while disabled reaches an empty account: success, whatever the input.
#[test]
fn a_disabled_precompile_address_is_an_empty_account() {
    let mut runner = runner_with_set(PrecompileSet::EMPTY);
    let alice = key_address(1);
    let result = exec(
        &mut runner,
        alice,
        0,
        execute_message(Some(bank_address()), 0, vec![0x11; 51], 100_000),
    );
    // 51 non-zero bytes of call data: 21,000 + 16 each is below EIP-7623's floor, 21,000 + 40
    // each (Prague), which is what the transaction uses.
    let expected = 21_000 + 40 * 51;
    assert_executed(
        &result,
        executed(
            alice,
            Some(bank_address()),
            None,
            ExecutionStatus::Success,
            expected,
        ),
        expected,
    );
}
