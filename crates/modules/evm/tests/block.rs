//! The EVM block (Phase 7 S4b): every `Execute` that runs is a transaction of the block with a
//! receipt and its logs, and the header's roots, bloom and gas used say so.
//!
//! The expected leaves are built here (`common/block.rs`) with code that does not share the
//! module's encoders: the transaction's from `alloy_rlp`'s primitives, the receipt's from
//! alloy's receipt types. The contracts are hand-assembled.

mod common;
#[path = "common/eth.rs"]
mod ethx;

use alloy_primitives::{Address as AlloyAddress, B256, Bloom, Bytes, Log, LogData, hex};
use common::block::{self, TxFields};
use common::bytecode::*;
use common::*;
use proptest::prelude::*;
use selendra_evm::{
    CHUNK_BYTES, CallMessage, Code, CreationPolicy, EMPTY_TRIE_ROOT, EvmError, EvmHeader,
    ExecutionStatus, MAX_EVM_TX_GAS,
};
use selendra_fee_params::FeeParams;
use selendra_modules_api::capabilities::TransactionAuthenticator;
use selendra_modules_api::test_utils::context;
use selendra_modules_api::transaction::UniquenessData;
use selendra_modules_api::{AccountAddress, Credential};
use selendra_modules_api::{Amount, Gas, GasArray, GasUnit, Percent};
use selendra_primitives::EthereumAddress;

const BOB: u8 = 0x22;

/// The contracts (predeployed at genesis).
const LOGGER_AT: u8 = 0xb1;
const NESTED_AT: u8 = 0xb2;
const LOG_THEN_REVERT_AT: u8 = 0xb3;
const SURVIVOR_AT: u8 = 0xb4;
const BIG_AT: u8 = 0xb5;
const LOG0_LOOP_AT: u8 = 0xb6;
const LOG4_LOOP_AT: u8 = 0xb7;
const REVERTER_AT: u8 = 0xa2;
const LOOP_AT: u8 = 0xa3;
const FACTORY_AT: u8 = 0xa4;
const BLOCK_VALUES_AT: u8 = 0xa5;

const RICH: u128 = 1_000_000_000_000;

// -------------------------------------------------------------------------------------------
// Assembly

/// `PUSH32 value`.
fn push32(value: [u8; 32]) -> Vec<u8> {
    let mut code = vec![0x7f];
    code.extend(value);
    code
}

/// The word every logger writes to the start of its memory, so its data is not all zeros.
const PATTERN: [u8; 32] = [0xc3; 32];

/// The topic `n` of the loggers.
fn topic(n: u8) -> [u8; 32] {
    [0x10 + n; 32]
}

/// The data of a log of `len` bytes read from memory after [`PATTERN`] was stored at 0.
fn log_data(len: usize) -> Vec<u8> {
    let mut data = PATTERN.to_vec();
    data.resize(len.max(32), 0);
    data.truncate(len);
    data
}

/// `MSTORE(0, PATTERN)`.
fn store_pattern() -> Vec<u8> {
    let mut code = push32(PATTERN);
    code.extend([0x60, 0x00, 0x52]);
    code
}

/// `LOGn(0, len, topic(0) .. topic(n - 1))`: pushes the topics last first, then the size and the
/// offset (the top of the stack), then the opcode.
fn log_op(topics: u8, len: u16) -> Vec<u8> {
    let mut code = Vec::new();
    for n in (0..topics).rev() {
        code.extend(push32(topic(n)));
    }
    code.push(0x61);
    code.extend(len.to_be_bytes());
    code.extend([0x60, 0x00, 0xa0 + topics]);
    code
}

/// The log `log_op(topics, len)` emits from `address`.
fn log_of(address: u8, topics: u8, len: u16) -> Log {
    Log {
        address: AlloyAddress::from([address; 20]),
        data: LogData::new(
            (0..topics).map(|n| B256::from(topic(n))).collect(),
            Bytes::from(log_data(len.into())),
        )
        .unwrap(),
    }
}

/// `CALL(gas, address, 0, 0, 0, 0, 0)` and drop the result.
fn call_op(address: u8) -> Vec<u8> {
    let mut code = vec![
        0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x73,
    ];
    code.extend([address; 20]);
    code.extend([0x5a, 0xf1, 0x50]);
    code
}

/// The logger: `LOG0` to `LOG4`, each with `n * 7` bytes of data (so lengths vary), in order.
fn logger() -> Vec<u8> {
    let mut code = store_pattern();
    for n in 0..=4u8 {
        code.extend(log_op(n, u16::from(n) * 7));
    }
    code.push(0x00);
    code
}

/// The logs [`logger`] emits at `address`.
fn logger_logs(address: u8) -> Vec<Log> {
    (0..=4u8)
        .map(|n| log_of(address, n, u16::from(n) * 7))
        .collect()
}

/// A contract that calls the logger, then logs `LOG1` itself.
fn nested() -> Vec<u8> {
    let mut code = store_pattern();
    code.extend(call_op(LOGGER_AT));
    code.extend(log_op(1, 5));
    code.push(0x00);
    code
}

/// A contract that logs `LOG1` and reverts.
fn log_then_revert() -> Vec<u8> {
    let mut code = store_pattern();
    code.extend(log_op(1, 9));
    code.extend([0x60, 0x00, 0x60, 0x00, 0xfd]);
    code
}

/// A contract that logs `LOG1`, calls the one that logs and reverts (its log is dropped), and
/// logs `LOG2`.
fn survivor() -> Vec<u8> {
    let mut code = store_pattern();
    code.extend(log_op(1, 3));
    code.extend(call_op(LOG_THEN_REVERT_AT));
    code.extend(log_op(2, 4));
    code.push(0x00);
    code
}

/// 20 `LOG0`s of 64 KiB of memory each: 1,310,720 bytes of log data.
fn big() -> Vec<u8> {
    let mut code = Vec::new();
    for _ in 0..20 {
        // PUSH3 0x010000, PUSH1 0, LOG0.
        code.extend([0x62, 0x01, 0x00, 0x00, 0x60, 0x00, 0xa0]);
    }
    code.push(0x00);
    code
}

/// A loop of `LOGn` with no data until the gas runs out:
/// `JUMPDEST PUSH1 0 PUSH1 0 LOGn PUSH1 0 JUMP` (with `n` topics of zero below).
fn log_loop(topics: u8) -> Vec<u8> {
    let mut code = vec![0x5b];
    for _ in 0..topics {
        code.extend([0x60, 0x00]);
    }
    code.extend([0x60, 0x00, 0x60, 0x00, 0xa0 + topics, 0x60, 0x00, 0x56]);
    code
}

fn contract(code: &[u8]) -> Code {
    Code::new(code.to_vec()).unwrap()
}

fn config_with_policy(policy: CreationPolicy) -> selendra_evm::EvmGenesisConfig {
    let mut config = evm_config();
    config.creation_policy = policy;
    config.coinbase = eth(0xcc);
    config.accounts = vec![
        predeploy(eth(LOGGER_AT), contract(&logger())),
        predeploy(eth(NESTED_AT), contract(&nested())),
        predeploy(eth(LOG_THEN_REVERT_AT), contract(&log_then_revert())),
        predeploy(eth(SURVIVOR_AT), contract(&survivor())),
        predeploy(eth(BIG_AT), contract(&big())),
        predeploy(eth(LOG0_LOOP_AT), contract(&log_loop(0))),
        predeploy(eth(LOG4_LOOP_AT), contract(&log_loop(4))),
        predeploy(eth(REVERTER_AT), contract(&REVERTER)),
        predeploy(eth(LOOP_AT), contract(&LOOP)),
        predeploy(eth(FACTORY_AT), contract(&FACTORY)),
        predeploy(eth(BLOCK_VALUES_AT), contract(&BLOCK_VALUES)),
    ];
    config
}

fn funded_runner(config: selendra_evm::EvmGenesisConfig) -> Runner {
    exec_runner(
        config,
        &[
            (key_address(1), RICH),
            (key_address(2), RICH),
            (eth(BOB), RICH),
        ],
    )
}

// -------------------------------------------------------------------------------------------
// The chain under test: a runner and the leaves the test expects of its current block

/// One transaction the block is expected to hold.
struct Chain {
    runner: Runner,
    txs: Vec<Vec<u8>>,
    receipts: Vec<Vec<u8>>,
    gas: u64,
    logs: Vec<Log>,
    nonce: u64,
}

impl Chain {
    fn new(config: selendra_evm::EvmGenesisConfig) -> Self {
        Self::on(funded_runner(config))
    }

    fn on(runner: Runner) -> Self {
        Chain {
            runner,
            txs: Vec::new(),
            receipts: Vec::new(),
            gas: 0,
            logs: Vec::new(),
            nonce: 0,
        }
    }

    /// Runs `message` from Alice, which must be committed, and adds the transaction it becomes
    /// to the expected block: the EVM gas it used is the one its charge explains, and it must be
    /// `expected_gas` if given. Returns the gas used.
    #[track_caller]
    fn send(
        &mut self,
        message: CallMessage,
        success: bool,
        logs: Vec<Log>,
        expected_gas: Option<u64>,
    ) -> u64 {
        let alice = key_address(1);
        let CallMessage::Execute { gas_limit, .. } = &message else {
            panic!("not an Execute")
        };
        let effective = (*gas_limit).min(MAX_EVM_TX_GAS);
        let nonce = self.nonce;
        let result = exec(&mut self.runner, alice, nonce, message.clone());
        assert!(result.is_committed(), "{:?}", result.outcome);
        self.nonce += 1;
        let to = match &message {
            CallMessage::Execute { to, .. } => *to,
            _ => None,
        };
        let event = executed(alice, to, None, ExecutionStatus::Success, 0);
        let total = result.gas_used.checked_sub(event_cost(&event)).unwrap();
        let tx_hash = block::last_tx_hash();
        let fields = block::fields_of(
            alice,
            UniquenessData::Nonce(nonce),
            &message,
            effective,
            tx_hash,
        );
        let tx_leaf = fields.leaf();
        let before = self.gas;
        let gas = block::solve_gas(total, |g| {
            block::pending_charge(
                tx_leaf.len(),
                block::receipt_leaf(success, before + g, &logs).len(),
            )
        });
        if let Some(expected) = expected_gas {
            assert_eq!(gas, expected);
        }
        self.gas += gas;
        self.receipts
            .push(block::receipt_leaf(success, self.gas, &logs));
        self.txs.push(tx_leaf);
        self.logs.extend(logs);
        gas
    }

    /// A transfer of 1 wei to Bob.
    fn transfer(&mut self) -> u64 {
        self.send(
            execute_message(Some(eth(BOB)), 1, vec![], 100_000),
            true,
            vec![],
            Some(21_000),
        )
    }

    /// Ends the block and checks the header against the expected leaves. Returns it.
    #[track_caller]
    fn end_block(&mut self) -> EvmHeader {
        let number = env(&mut self.runner).number;
        self.runner.next_block();
        let header = head(&mut self.runner);
        assert_eq!(header.number, number);
        assert_eq!(header.transactions_root, block::root(&self.txs));
        assert_eq!(header.receipts_root, block::root(&self.receipts));
        assert_eq!(header.gas_used, self.gas);
        assert!(header.gas_used <= header.gas_limit);
        let bloom: Bloom = block::bloom_of(&self.logs);
        assert_eq!(header.logs_bloom, bloom.0.0);
        self.txs.clear();
        self.receipts.clear();
        self.logs.clear();
        self.gas = 0;
        header
    }
}

// -------------------------------------------------------------------------------------------
// 1. Known answers

/// The transaction's leaf, each field's RLP written out.
#[test]
fn the_transaction_leaf_known_answer() {
    let hash = hex!("1111111111111111111111111111111111111111111111111111111111111111");
    let from = [0x22; 20];
    let to = [0x33; 20];
    // 0x53, then the list: [1961, hash, from, 0, 5, 8, 21000, to, 1000, 0xabcd, []].
    let mut leaf = hex!("53 f85b").to_vec(); // type; a list of 91 bytes (long form: f8 5b)
    leaf.extend(hex!("8207a9")); // chain_id 1961 = 0x07a9
    leaf.extend(hex!("a0")); // rollup_tx_hash: a 32-byte string
    leaf.extend(hash);
    leaf.extend(hex!("94")); // from: a 20-byte string
    leaf.extend(from);
    leaf.extend(hex!("80")); // uniqueness kind 0 (nonce): zero is 0x80
    leaf.extend(hex!("05")); // uniqueness value 5
    leaf.extend(hex!("08")); // gas_price 8
    leaf.extend(hex!("825208")); // gas_limit 21000 = 0x5208
    leaf.extend(hex!("94")); // to: a 20-byte string
    leaf.extend(to);
    leaf.extend(hex!("8203e8")); // value 1000 = 0x03e8
    leaf.extend(hex!("82abcd")); // input
    leaf.extend(hex!("c0")); // access list: the empty list
    let fields = TxFields {
        chain_id: 1961,
        tx_hash: selendra_interface::TxHash::new(hash),
        from: EthereumAddress::new(from),
        uniqueness: UniquenessData::Nonce(5),
        gas_price: 8,
        gas_limit: 21_000,
        to: Some(EthereumAddress::new(to)),
        value: 1000,
        input: vec![0xab, 0xcd],
        access_list: vec![],
    };
    assert_eq!(fields.leaf(), leaf);
    let module = selendra_evm::SelendraTransaction {
        chain_id: 1961,
        rollup_tx_hash: selendra_interface::TxHash::new(hash),
        from: EthereumAddress::new(from),
        uniqueness: UniquenessData::Nonce(5),
        gas_price: 8,
        gas_limit: 21_000,
        to: Some(EthereumAddress::new(to)),
        value: Amount::new(1000),
        input: &[0xab, 0xcd],
        access_list: &[],
    };
    let mut encoded = Vec::new();
    module.encode_2718(&mut encoded);
    assert_eq!(encoded, leaf);
    assert_eq!(module.encoded_len(), leaf.len());
    assert_eq!(
        module.hash().to_bytes(),
        alloy_primitives::keccak256(&leaf).0
    );
    // The hash of this leaf, fixed.
    assert_eq!(
        module.hash().to_string(),
        "0xc6c4d9a8b0054ffc273f35a5dae94d199474da4db32700752e2af545d1e816bb"
    );
}

/// A creation (`to` empty), a generation-based transaction (kind 1) and an access list with two
/// keys.
#[test]
fn the_transaction_leaf_variants_known_answers() {
    let hash = [0x44; 32];
    let from = [0x55; 20];
    // A creation, window-based (kind 2, value 300 = 0x012c), no value, no input.
    let mut creation = hex!("53 f846").to_vec(); // a list of 70 bytes
    creation.extend(hex!("8207a9")); // chain_id
    creation.extend(hex!("a0"));
    creation.extend(hash); // rollup_tx_hash
    creation.extend(hex!("94"));
    creation.extend(from); // from
    creation.extend(hex!("02")); // kind 2
    creation.extend(hex!("82012c")); // value 300
    creation.extend(hex!("80")); // gas_price 0
    creation.extend(hex!("83100000")); // gas_limit 1_048_576 = 0x100000
    creation.extend(hex!("80")); // to: empty string (a creation)
    creation.extend(hex!("80")); // value 0
    creation.extend(hex!("80")); // input: empty
    creation.extend(hex!("c0")); // access list
    let tx = |uniqueness, gas_price, gas_limit, to, access_list: Vec<_>| TxFields {
        chain_id: 1961,
        tx_hash: selendra_interface::TxHash::new(hash),
        from: EthereumAddress::new(from),
        uniqueness,
        gas_price,
        gas_limit,
        to,
        value: 0,
        input: vec![],
        access_list,
    };
    let creation_fields = tx(UniquenessData::Window(300), 0, 1_048_576, None, vec![]);
    assert_eq!(creation_fields.leaf(), creation);

    // Generation 1, an access list of one address with two keys, the module's own encoder.
    let list = vec![selendra_evm::AccessListItem {
        address: EthereumAddress::new([0x66; 20]),
        storage_keys: vec![word(1), word(2)].try_into().unwrap(),
    }];
    let mut expected = hex!("53 f8 9f").to_vec(); // a list of 159 bytes
    expected.extend(hex!("8207a9 a0"));
    expected.extend(hash);
    expected.extend(hex!("94"));
    expected.extend(from);
    expected.extend(hex!("01")); // kind 1
    expected.extend(hex!("07")); // value 7
    expected.extend(hex!("08")); // gas_price
    expected.extend(hex!("825208")); // gas_limit
    expected.extend(hex!("80")); // to: empty
    expected.extend(hex!("80 80")); // value, input
    // The access list: a list of 91 bytes holding one entry, a list of 89 bytes: the address (a
    // 20-byte string) and a list of the two 32-byte keys (66 bytes).
    expected.extend(hex!("f85b f859 94"));
    expected.extend([0x66; 20]);
    expected.extend(hex!("f842 a0"));
    expected.extend(word(1).to_be_bytes());
    expected.extend(hex!("a0"));
    expected.extend(word(2).to_be_bytes());
    let fields = tx(UniquenessData::Generation(7), 8, 21_000, None, list.clone());
    assert_eq!(fields.leaf(), expected);
    let module = selendra_evm::SelendraTransaction {
        chain_id: 1961,
        rollup_tx_hash: selendra_interface::TxHash::new(hash),
        from: EthereumAddress::new(from),
        uniqueness: UniquenessData::Generation(7),
        gas_price: 8,
        gas_limit: 21_000,
        to: None,
        value: Amount::new(0),
        input: &[],
        access_list: &list,
    };
    let mut encoded = Vec::new();
    module.encode_2718(&mut encoded);
    assert_eq!(encoded, expected);
    assert_eq!(module.encoded_len(), expected.len());
    let mut encoded = Vec::new();
    selendra_evm::SelendraTransaction {
        gas_price: 0,
        gas_limit: 1_048_576,
        uniqueness: UniquenessData::Window(300),
        access_list: &[],
        ..module
    }
    .encode_2718(&mut encoded);
    assert_eq!(encoded, creation);
}

// -------------------------------------------------------------------------------------------
// 3. The header's roots

/// Blocks of 0, 1, 2 and 129 transfers (129 crosses the RLP index ordering at 128): the roots
/// are those of the leaves built here, the header hash changes with them and `BLOCKHASH` of the
/// block in the next one is that hash.
#[test]
fn the_header_roots_follow_the_transactions() {
    let mut last = None;
    for count in [0usize, 1, 2, 129] {
        let mut chain = Chain::new(config_with_policy(CreationPolicy::Everyone));
        for _ in 0..count {
            chain.transfer();
        }
        let number = env(&mut chain.runner).number;
        let header = chain.end_block();
        if count == 0 {
            assert_eq!(header.transactions_root, EMPTY_TRIE_ROOT);
            assert_eq!(header.receipts_root, EMPTY_TRIE_ROOT);
            assert_eq!(header.gas_used, 0);
            assert_eq!(header.logs_bloom, [0; 256]);
        } else {
            assert_ne!(header.transactions_root, EMPTY_TRIE_ROOT);
            assert_eq!(header.gas_used, 21_000 * count as u64);
            // The same block without its transactions hashes differently.
            let empty = EvmHeader {
                transactions_root: EMPTY_TRIE_ROOT,
                receipts_root: EMPTY_TRIE_ROOT,
                gas_used: 0,
                ..header
            };
            assert_ne!(empty.hash(), header.hash());
        }
        assert_ne!(Some(header.hash()), last);
        last = Some(header.hash());
        // The next block sees it through `BLOCKHASH`.
        let sealed = block_hash(&mut chain.runner, number).unwrap();
        assert_eq!(sealed, header.hash());
        chain.nonce = 0;
        let result = exec(
            &mut chain.runner,
            key_address(2),
            0,
            execute_message(Some(eth(BLOCK_VALUES_AT)), 0, vec![], 1_000_000),
        );
        assert!(result.is_committed(), "{:?}", result.outcome);
        assert_eq!(
            slot(&mut chain.runner, eth(BLOCK_VALUES_AT), 8).to_be_bytes(),
            header.hash().to_bytes()
        );
    }
}

// -------------------------------------------------------------------------------------------
// 4. Status and cumulative gas

#[test]
fn success_revert_and_halt_have_receipts_and_a_validation_failure_has_none() {
    let mut chain = Chain::new(config_with_policy(CreationPolicy::Everyone));
    let alice = key_address(1);
    let transfer = chain.transfer();
    assert_eq!(transfer, 21_000);
    // A revert: 21,000, two pushes, a cold `SSTORE` setting a slot (22,100), two pushes.
    let revert = chain.send(
        execute_message(Some(eth(REVERTER_AT)), 500, vec![], 200_000),
        false,
        vec![],
        Some(21_000 + 3 + 3 + 22_100 + 3 + 3),
    );
    // A halt (out of gas): the gas used is the effective gas limit.
    let halt = chain.send(
        execute_message(Some(eth(LOOP_AT)), 10, vec![], 100_000),
        false,
        vec![],
        Some(100_000),
    );
    // A validation failure (a value above the balance) is refused and is not in the block.
    let result = exec(
        &mut chain.runner,
        alice,
        chain.nonce,
        execute_message(Some(eth(BOB)), RICH * 10, vec![], 100_000),
    );
    assert_eq!(rejected(&result)["error_code"], "invalid_transaction");
    let header = chain.end_block();
    assert_eq!(header.gas_used, transfer + revert + halt);
    assert_eq!(chain.gas, 0);
}

// -------------------------------------------------------------------------------------------
// 5. Logs and the bloom

#[test]
fn logs_are_in_the_receipt_in_execution_order_and_in_the_bloom() {
    let mut chain = Chain::new(config_with_policy(CreationPolicy::Everyone));
    // Directly: LOG0 to LOG4.
    chain.send(
        execute_message(Some(eth(LOGGER_AT)), 0, vec![], 300_000),
        true,
        logger_logs(LOGGER_AT),
        None,
    );
    // Through a nested call: the callee's logs, then the caller's.
    let mut nested_logs = logger_logs(LOGGER_AT);
    nested_logs.push(log_of(NESTED_AT, 1, 5));
    chain.send(
        execute_message(Some(eth(NESTED_AT)), 0, vec![], 400_000),
        true,
        nested_logs,
        None,
    );
    // A nested call that logs and then reverts: its log is gone, the caller's two stay.
    chain.send(
        execute_message(Some(eth(SURVIVOR_AT)), 0, vec![], 400_000),
        true,
        vec![log_of(SURVIVOR_AT, 1, 3), log_of(SURVIVOR_AT, 2, 4)],
        None,
    );
    // A transaction that reverts as a whole has no logs.
    chain.send(
        execute_message(Some(eth(LOG_THEN_REVERT_AT)), 0, vec![], 400_000),
        false,
        vec![],
        None,
    );
    let header = chain.end_block();
    assert_ne!(header.logs_bloom, [0; 256]);
}

// -------------------------------------------------------------------------------------------
// 6. Large logs

#[test]
fn a_receipt_above_the_value_limit_is_stored_in_chunks() {
    let mut chain = Chain::new(config_with_policy(CreationPolicy::Everyone));
    let logs: Vec<Log> = (0..20)
        .map(|_| Log {
            address: AlloyAddress::from([BIG_AT; 20]),
            data: LogData::new(vec![], Bytes::from(vec![0u8; 65_536])).unwrap(),
        })
        .collect();
    let message = execute_message(Some(eth(BIG_AT)), 0, vec![], 16_000_000);
    let receipt_len = block::receipt_leaf(true, 11_000_000, &logs).len();
    let tx_len = block::fields_of(
        key_address(1),
        UniquenessData::Nonce(0),
        &message,
        16_000_000,
        selendra_interface::TxHash::new([0; 32]),
    )
    .leaf()
    .len();
    // About 1.3 MB of log data: three chunks of at most 2^19 bytes.
    assert!(receipt_len > 1_310_720);
    assert!(block::chunk_count(tx_len, receipt_len) >= 3);
    assert!(receipt_len as u64 > 2 * CHUNK_BYTES);
    let gas = chain.send(message, true, logs, None);
    assert!(gas > 10_000_000, "{gas}");
    chain.end_block();
}

// -------------------------------------------------------------------------------------------
// 7. The reserve is enough

/// The worst bytes-per-gas patterns: `LOG0` and `LOG4` with no data in a loop until the gas runs
/// out (a halt: no logs, but the reserve was for the most). The meter holds exactly the EVM gas,
/// the event's reserve and the pending entries' reserve of the gas limit asked: the call is
/// `Ok`, never refused by the meter, and its charge is `gas_used × ratio + pending_cost(L) +
/// event`.
#[test]
fn a_log_loop_on_an_exact_meter_halts_and_pays() {
    let alice = key_address(1);
    for code in [log_loop(0), log_loop(4)] {
        let mut config = config_with_policy(CreationPolicy::Everyone);
        config.accounts.push(predeploy(eth(0xc1), contract(&code)));
        let mut runner = funded_runner(config);
        let ask = 1_000_000;
        let message = execute_message(Some(eth(0xc1)), 0, vec![], ask);
        let fields = block::fields_of(
            alice,
            UniquenessData::Nonce(0),
            &message,
            ask,
            block::next_tx_hash_preview(),
        );
        let gas = charged(ask)
            .checked_combine(block::reserve::<S>(&fields, ask))
            .unwrap();
        runner.set_gas(gas, price(3, 5));
        runner.set_funds(Some(gas.checked_value(price(3, 5)).unwrap()));
        let result = exec(&mut runner, alice, 0, message);
        assert!(result.is_committed(), "{:?}", result.outcome);
        let event = executed(alice, Some(eth(0xc1)), None, ExecutionStatus::Halt, ask);
        let pending = block::pending_charge(
            fields.leaf().len(),
            block::receipt_leaf(false, ask, &[]).len(),
        );
        assert_eq!(
            result.gas_used,
            charged(ask)
                .checked_combine(pending)
                .unwrap()
                .checked_combine(event_cost(&event))
                .unwrap()
        );
    }
}

/// A random run of logs (topics, data length, repeats) on a meter that holds exactly what was
/// reserved for the gas it uses: `Ok`, and the exact charge.
fn unrolled(topics: u8, len: u16, repeats: usize) -> Vec<u8> {
    let mut code = store_pattern();
    for _ in 0..repeats {
        code.extend(log_op(topics, len));
    }
    code.push(0x00);
    code
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    #[test]
    fn the_reserve_covers_random_logs(
        topics in 0u8..=4,
        len in 0u16..=300,
        repeats in 1usize..=30,
        shortfall in prop_oneof![Just(0u64), 1u64..2_000],
    ) {
        let alice = key_address(1);
        let code = unrolled(topics, len, repeats);
        // A dry run on a rich meter finds the gas the program uses.
        let mut config = config_with_policy(CreationPolicy::Everyone);
        config.accounts.push(predeploy(eth(0xc1), contract(&code)));
        let mut chain = Chain::new(config.clone());
        let logs: Vec<Log> = (0..repeats).map(|_| log_of(0xc1, topics, len)).collect();
        let message = execute_message(Some(eth(0xc1)), 0, vec![], 2_000_000);
        let used = chain.send(message, true, logs.clone(), None);
        // The meter holds exactly the reserve for `ask` (the gas used less a shortfall that makes
        // the program run out of gas, or exactly it).
        let ask = used.saturating_sub(shortfall).max(21_000);
        let mut runner = funded_runner(config);
        let message = execute_message(Some(eth(0xc1)), 0, vec![], ask);
        let fields = block::fields_of(
            alice,
            UniquenessData::Nonce(0),
            &message,
            ask,
            block::next_tx_hash_preview(),
        );
        let gas = charged(ask).checked_combine(block::reserve::<S>(&fields, ask)).unwrap();
        runner.set_gas(gas, price(3, 5));
        runner.set_funds(Some(gas.checked_value(price(3, 5)).unwrap()));
        let result = exec(&mut runner, alice, 0, message.clone());
        // Never the meter's out-of-gas: the call is committed (Success or Halt).
        prop_assert!(result.is_committed(), "{:?}", result.outcome);
        let event = executed(alice, Some(eth(0xc1)), None, ExecutionStatus::Success, 0);
        let total = result.gas_used.checked_sub(event_cost(&event)).unwrap();
        let tx_leaf = fields.leaf();
        let success = ask >= used;
        let (expected_logs, expected_used) = if success { (logs, used) } else { (vec![], ask) };
        let pending = block::pending_charge(
            tx_leaf.len(),
            block::receipt_leaf(success, expected_used, &expected_logs).len(),
        );
        prop_assert_eq!(total, charged(expected_used).checked_combine(pending).unwrap());
    }
}

// -------------------------------------------------------------------------------------------
// 7b. The reserve on a meter that binds (P7-36, P7-40)

/// What binds the effective gas limit of a squeezed run.
#[derive(Clone, Copy, Debug)]
enum Bound {
    /// The meter's gas.
    Gas,
    /// The meter's funds (its gas is large).
    Funds,
}

/// A run of `code` (at `0xc1`) asking for `ask` EVM gas on a meter that holds `squeeze` units
/// less than what `ask` needs (`ask × ratio + R(ask)`): gas per dimension, or `8 × squeeze` of
/// funds at the price `[3, 5]`.
struct Squeezed {
    result: selendra_modules_api::test_utils::CallResult<S>,
    /// The effective gas limit the brief's section 4 gives (computed by the tests' own code).
    effective: u64,
    /// The transaction, its gas limit the effective one.
    fields: TxFields,
    gas: GasUnit<2>,
    funds: Option<u128>,
}

fn squeezed_run(code: &[u8], ask: u64, bound: Bound, squeeze: u64) -> Squeezed {
    let alice = key_address(1);
    let mut config = config_with_policy(CreationPolicy::Everyone);
    config.accounts.push(predeploy(eth(0xc1), contract(code)));
    let mut runner = funded_runner(config);
    // Read before the meter is squeezed.
    let cap = env(&mut runner).gas_limit.min(MAX_EVM_TX_GAS);
    let message = execute_message(Some(eth(0xc1)), 0, vec![], ask);
    let mut fields = block::fields_of(
        alice,
        UniquenessData::Nonce(0),
        &message,
        ask,
        block::next_tx_hash_preview(),
    );
    let exact = charged(ask)
        .checked_combine(block::reserve::<S>(&fields, ask))
        .unwrap();
    let (gas, funds) = match bound {
        Bound::Gas => (
            exact
                .checked_sub(GasUnit::from([squeeze; 2]))
                .unwrap_or(GasUnit::ZEROED),
            None,
        ),
        Bound::Funds => (
            GasUnit::from([Runner::DEFAULT_GAS_LIMIT; 2]),
            Some(
                exact
                    .checked_value(price(3, 5))
                    .unwrap()
                    .get()
                    .saturating_sub(u128::from(squeeze) * 8),
            ),
        ),
    };
    runner.set_gas(gas, price(3, 5));
    runner.set_funds(funds.map(Amount::new));
    let effective = block::effective_limit::<S>(&fields, ask, cap, gas, funds, price(3, 5));
    fields.gas_limit = effective;
    let result = exec(&mut runner, alice, 0, message);
    Squeezed {
        result,
        effective,
        fields,
        gas,
        funds,
    }
}

impl Squeezed {
    /// The call is `Ok` (never the meter's out-of-gas), its charge is `gas_used × ratio +
    /// pending_cost(L) + event` for a transaction that used `gas_used` (the gas limit it ran
    /// with: a halt), and the meter held it.
    #[track_caller]
    fn assert_halt_paid(&self) {
        let alice = key_address(1);
        assert!(self.result.is_committed(), "{:?}", self.result.outcome);
        let event = executed(
            alice,
            Some(eth(0xc1)),
            None,
            ExecutionStatus::Halt,
            self.effective,
        );
        let pending = block::pending_charge(
            self.fields.leaf().len(),
            block::receipt_leaf(false, self.effective, &[]).len(),
        );
        let expected = charged(self.effective)
            .checked_combine(pending)
            .unwrap()
            .checked_combine(event_cost(&event))
            .unwrap();
        assert_eq!(self.result.gas_used, expected);
        self.assert_within_the_meter();
    }

    /// The total native charge is at most the meter's gas and funds.
    #[track_caller]
    fn assert_within_the_meter(&self) {
        assert!(
            self.gas.checked_sub(self.result.gas_used).is_some(),
            "{:?} above the meter's gas {:?}",
            self.result.gas_used,
            self.gas
        );
        if let Some(funds) = self.funds {
            let value = self.result.gas_used.checked_value(price(3, 5)).unwrap();
            assert!(value.get() <= funds, "{value:?} above the funds {funds}");
        }
    }
}

/// The runtime on [`DistinctCostSpec`] (every cost a different prime, `cache_put_per_byte`
/// `[197, 199]` against the EVM ratio `[1, 1]`), with Alice and Bob funded.
type D = selendra_modules_api::test_utils::DistinctCostSpec;

fn distinct_runner(
    config: selendra_evm::EvmGenesisConfig,
) -> selendra_modules_api::test_utils::TestRunner<D, Rt<D>> {
    use selendra_bank::BankConfig;
    use selendra_evm::test_utils::TestChainInfoConfig;
    use selendra_fee_params::FeeParamsConfig;
    use selendra_governance::GovernanceConfig;
    use selendra_modules_api::test_utils::standard_address;
    let vm = |address| <D as selendra_modules_api::Spec>::Address::from_ethereum_address(address);
    let genesis = RtGenesisConfig::<D> {
        governance: GovernanceConfig {
            admin: standard_address::<D>(A),
        },
        bank: BankConfig {
            gas_token_balances: [key_address(1), eth(BOB)]
                .into_iter()
                .map(|address| (vm(address), Amount::new(RICH)))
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
            chain_id: config.chain_id,
        },
        evm: config,
    };
    selendra_modules_api::test_utils::TestRunner::new(Rt::default(), &genesis).unwrap()
}

/// A run of `code` (at `0xc1`) asking for `ask` EVM gas on [`D`] with the meter `gas` and
/// `funds`: the effective limit the tests' own code finds, the transaction with it, and the
/// call's result.
fn distinct_run(
    code: &[u8],
    ask: u64,
    gas: GasUnit<2>,
    funds: Option<u128>,
) -> (
    u64,
    TxFields,
    selendra_modules_api::test_utils::CallResult<D>,
) {
    use selendra_modules_api::test_utils::context_with;
    let alice = key_address(1);
    let mut config = config_with_policy(CreationPolicy::Everyone);
    config.accounts.push(predeploy(eth(0xc1), contract(code)));
    let mut runner = distinct_runner(config);
    runner.set_gas(gas, price(3, 5));
    runner.set_funds(funds.map(Amount::new));
    let message = execute_message(Some(eth(0xc1)), 0, vec![], ask);
    let mut fields = block::fields_of(
        alice,
        UniquenessData::Nonce(0),
        &message,
        ask,
        block::next_tx_hash_preview(),
    );
    // The block's gas limit (1e11 in the devnet fee parameters) is above the transaction cap.
    let effective =
        block::effective_limit::<D>(&fields, ask, MAX_EVM_TX_GAS, gas, funds, price(3, 5));
    fields.gas_limit = effective;
    let vm = <D as selendra_modules_api::Spec>::Address::from_ethereum_address(alice);
    let context = context_with::<D>(vm, Credential::Secp256k1(key(1)), vm)
        .with_uniqueness(UniquenessData::Nonce(0))
        .with_tx_hash(block::next_tx_hash_preview());
    let result = runner
        .call_module::<selendra_evm::Evm<D, selendra_evm::test_utils::TestChainInfo<D>>>(
            message, &context,
        );
    (effective, fields, result)
}

/// The run `distinct_run` made was `Ok` (never the meter's out-of-gas), halted using the whole
/// effective limit, and was charged exactly `effective × ratio + pending_cost(L) + event`,
/// within the meter's gas and funds.
#[track_caller]
fn assert_distinct_halt_paid(
    effective: u64,
    fields: &TxFields,
    result: &selendra_modules_api::test_utils::CallResult<D>,
    gas: GasUnit<2>,
    funds: Option<u128>,
) {
    let alice = key_address(1);
    assert!(result.is_committed(), "{:?}", result.outcome);
    let event = executed(
        alice,
        Some(eth(0xc1)),
        None,
        ExecutionStatus::Halt,
        effective,
    );
    let units = borsh::object_length(&event).unwrap() + "evm/Executed".len();
    let costs = &<D as selendra_modules_api::Spec>::GAS_SCHEDULE;
    let event_cost = costs
        .event_base
        .checked_combine(
            costs
                .event_per_byte
                .checked_scalar_product(u64::try_from(units).unwrap())
                .unwrap(),
        )
        .unwrap();
    let leaves = fields.leaf().len() + block::receipt_leaf(false, effective, &[]).len();
    let expected = charged(effective)
        .checked_combine(selendra_evm::pending_cost::<D>(
            u64::try_from(leaves).unwrap(),
        ))
        .unwrap()
        .checked_combine(event_cost)
        .unwrap();
    assert_eq!(result.gas_used, expected);
    assert!(gas.checked_sub(result.gas_used).is_some());
    if let Some(funds) = funds {
        let value = result.gas_used.checked_value(price(3, 5)).unwrap();
        assert!(value.get() <= funds, "{value:?} above the funds {funds}");
    }
}

/// P7-98: on a schedule where storing a log byte costs more than the `LOG` gas pays
/// (`cache_put_per_byte` `[197, 199]` against 8 gas a byte), an `Rlp` call that emits 1.3 MB of
/// logs on a meter of its signed gas limit is limited up front, so it is never left uncharged:
/// it commits and pays at least its EVM gas. (Before, it ran with the signed limit, the logs'
/// chunk puts ran out of gas, and the call failed without the EVM gas being charged.)
#[test]
fn an_rlp_call_with_dear_log_storage_pays_its_evm_gas() {
    let alice = key_address(1);
    let signed = 16_000_000;
    let mut p = ethx::P::new(ethx::Kind::Eip1559);
    p.to = Some(eth(BIG_AT).into());
    p.value = 0;
    p.gas_limit = signed;
    let built = ethx::build(&p, ethx::CHAIN_ID, ethx::secret(1));
    let mut auth = ethx::state_with([u64::MAX; 2]);
    let output =
        ethx::Auth::authenticate(&ethx::baked(&built.raw), ethx::CHAIN_ID, &mut auth).unwrap();
    let ethx::TestCall::Evm(message) = output.call else {
        panic!("not an EVM call")
    };

    let mut runner = distinct_runner(config_with_policy(CreationPolicy::Everyone));
    runner.set_gas(GasUnit::from([signed; 2]), price(3, 5));
    runner.set_funds(None);
    let vm = <D as selendra_modules_api::Spec>::Address::from_ethereum_address(alice);
    let context =
        selendra_modules_api::test_utils::context_with::<D>(vm, Credential::Secp256k1(key(1)), vm)
            .with_uniqueness(UniquenessData::Nonce(0))
            .with_tx_hash(block::next_tx_hash_preview());
    let result = runner
        .call_module::<selendra_evm::Evm<D, selendra_evm::test_utils::TestChainInfo<D>>>(
            message, &context,
        );
    assert!(
        result.is_committed(),
        "{:?}, {:?} used",
        result.outcome,
        result.gas_used
    );
    // The effective limit is below what the logs need, so the call halts out of gas and uses the
    // whole of it: the meter's total is at least that EVM gas, which is more than a transfer's.
    runner.next_block();
    let used = runner
        .query(|rt, state| rt.evm.head(state))
        .unwrap()
        .gas_used;
    assert!(used > 21_000, "{used}");
    assert!(
        result.gas_used.checked_sub(charged(used)).is_some(),
        "{:?} used, EVM gas {used}",
        result.gas_used
    );
}

/// P7-100: the same dear schedule, on a meter roomy enough for the logs' storage: the `Rlp` call
/// succeeds with its logs stored and pays exactly `g_used × ratio + (used_end − I × ratio −
/// m × k)⁺` per dimension, with `m = min(cache_put_per_byte, 8 × ratio) = 8` and `k =
/// receipt_len − 280`: the part of the storage above 8 a byte is paid on top of the EVM gas.
#[test]
fn an_rlp_call_with_dear_log_storage_that_succeeds_pays_it_above_the_log_gas() {
    let alice = key_address(1);
    let signed = 11_000_000;
    let mut p = ethx::P::new(ethx::Kind::Eip1559);
    p.to = Some(eth(BIG_AT).into());
    p.value = 0;
    p.gas_limit = signed;
    let built = ethx::build(&p, ethx::CHAIN_ID, ethx::secret(1));
    let mut auth = ethx::state_with([u64::MAX; 2]);
    let output =
        ethx::Auth::authenticate(&ethx::baked(&built.raw), ethx::CHAIN_ID, &mut auth).unwrap();
    let ethx::TestCall::Evm(message) = output.call else {
        panic!("not an EVM call")
    };

    let gas = GasUnit::from([300_000_000; 2]);
    let mut runner = distinct_runner(config_with_policy(CreationPolicy::Everyone));
    runner.set_gas(gas, price(3, 5));
    runner.set_funds(None);
    let vm = <D as selendra_modules_api::Spec>::Address::from_ethereum_address(alice);
    let context =
        selendra_modules_api::test_utils::context_with::<D>(vm, Credential::Secp256k1(key(1)), vm)
            .with_uniqueness(UniquenessData::Nonce(0))
            .with_tx_hash(block::next_tx_hash_preview());
    let result = runner
        .call_module::<selendra_evm::Evm<D, selendra_evm::test_utils::TestChainInfo<D>>>(
            message, &context,
        );
    assert!(
        result.is_committed(),
        "{:?}, {:?} used",
        result.outcome,
        result.gas_used
    );
    runner.next_block();
    let header = runner.query(|rt, state| rt.evm.head(state)).unwrap();
    let used = header.gas_used;

    // The receipt in the block is a success (type 2) with the 20 logs of `big`.
    let logs: Vec<Log> = (0..20)
        .map(|_| Log {
            address: AlloyAddress::from([BIG_AT; 20]),
            data: LogData::new(vec![], Bytes::from(vec![0u8; 65_536])).unwrap(),
        })
        .collect();
    let mut receipt = block::receipt_leaf(true, used, &logs);
    receipt[0] = 0x02;
    let receipt_len = u64::try_from(receipt.len()).unwrap();
    assert_eq!(header.receipts_root, block::root(&[receipt]));
    assert_eq!(header.logs_bloom, block::bloom_of(&logs).0.0);
    assert_eq!(
        header.transactions_root,
        block::root(std::slice::from_ref(&built.raw))
    );

    // `used_end`: the pending entries and the event, all the meter used before the EVM charge.
    let event = executed(
        alice,
        Some(eth(BIG_AT)),
        None,
        ExecutionStatus::Success,
        used,
    );
    let units = borsh::object_length(&event).unwrap() + "evm/Executed".len();
    let costs = &<D as selendra_modules_api::Spec>::GAS_SCHEDULE;
    let used_end: [u64; 2] = costs
        .event_base
        .checked_combine(
            costs
                .event_per_byte
                .checked_scalar_product(u64::try_from(units).unwrap())
                .unwrap(),
        )
        .unwrap()
        .checked_combine(selendra_evm::pending_cost::<D>(
            u64::try_from(built.raw.len()).unwrap() + receipt_len,
        ))
        .unwrap()
        .into();
    // A call without call data or access list: `I` is the base 21,000.
    let intrinsic = 21_000;
    let k = receipt_len - 280;
    let m = 8;
    let expected: [u64; 2] =
        std::array::from_fn(|d| used + used_end[d].saturating_sub(intrinsic + m * k));
    // `receipt_len` 1,311,593: `k` = 1,311,313 and `m × k` = 10,490,504. `g_used` 10,528,716.
    // `used_end` `[258,493,924, 261,118,508]`, so the totals are `10,528,716 +
    // (used_end − 21,000 − 10,490,504)`.
    assert_eq!(receipt_len, 1_311_593);
    assert_eq!(used, 10_528_716);
    assert_eq!(used_end, [258_493_924, 261_118_508]);
    assert_eq!(expected, [258_511_136, 261_135_720]);
    assert_eq!(result.gas_used, GasUnit::from(expected));
    assert!(gas.checked_sub(result.gas_used).is_some());
}

/// P7-36: on a meter whose reserve is dear (`cache_put_per_byte` `[197, 199]` against the ratio
/// `[1, 1]`), the reserve of the first pass's limit (the 2,000,000 asked) is far more than the
/// meter's 3,000,000: the old second pass gave 0 and refused the call. The effective limit is
/// now the largest `g` that fits with its own reserve: a known answer, and the halting loop
/// runs on exactly it and is charged exactly it.
#[test]
fn a_meter_bound_limit_is_the_largest_that_fits_with_its_reserve() {
    let gas = GasUnit::from([3_000_000; 2]);
    let (effective, fields, result) = distinct_run(&log_loop(0), 2_000_000, gas, None);
    assert_eq!(effective, 109_543);
    // It fits, and one more does not.
    assert!(block::fits::<D>(&fields, effective, gas, None, price(3, 5)));
    assert!(!block::fits::<D>(
        &fields,
        effective + 1,
        gas,
        None,
        price(3, 5)
    ));
    assert_distinct_halt_paid(effective, &fields, &result, gas, None);
}

/// P7-40: the reserve on a log loop, with the meter's gas or funds below what the asked gas
/// needs (so the effective limit comes from the meter): `Ok`, never the meter's out-of-gas, and
/// the charge is `gas_used × ratio + pending_cost(L) + event`.
#[test]
fn a_log_loop_on_a_squeezed_meter_halts_and_pays() {
    for code in [log_loop(0), log_loop(4)] {
        for bound in [Bound::Gas, Bound::Funds] {
            for squeeze in [1, 1_000, 20_000, 100_000] {
                let run = squeezed_run(&code, 1_000_000, bound, squeeze);
                assert!(run.effective > 21_000, "{bound:?} {squeeze}");
                assert!(run.effective < 1_000_000, "{bound:?} {squeeze}");
                run.assert_halt_paid();
            }
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    /// P7-36 and P7-40: on a random meter (the dear reserve of [`D`]), gas-bound or
    /// funds-bound, the effective limit fits and one more does not (unless the ask binds), and
    /// the run pays exactly its charge within the meter.
    #[test]
    fn a_random_meter_gives_the_largest_fitting_limit(
        funds_bound in any::<bool>(),
        gas_a in 1_000_000u64..40_000_000,
        gas_b in 1_000_000u64..40_000_000,
        funds in 10_000_000u128..200_000_000,
        loop_topics in prop_oneof![Just(0u8), Just(4u8)],
    ) {
        let ask = 1_000_000;
        let (gas, funds) = if funds_bound {
            (GasUnit::from([Runner::DEFAULT_GAS_LIMIT; 2]), Some(funds))
        } else {
            (GasUnit::from([gas_a, gas_b]), None)
        };
        let (effective, fields, result) = distinct_run(&log_loop(loop_topics), ask, gas, funds);
        prop_assert!(block::fits::<D>(&fields, effective, gas, funds, price(3, 5)));
        prop_assert!(
            effective == ask
                || !block::fits::<D>(&fields, effective + 1, gas, funds, price(3, 5))
        );
        prop_assert!(effective > 21_000, "{}", effective);
        assert_distinct_halt_paid(effective, &fields, &result, gas, funds);
    }
}

// -------------------------------------------------------------------------------------------
// 8. Gas known answer

#[test]
fn a_transfer_charges_the_evm_gas_the_pending_entries_and_the_event() {
    let mut chain = Chain::new(config_with_policy(CreationPolicy::Everyone));
    let alice = key_address(1);
    let message = execute_message(Some(eth(BOB)), 1, vec![], 100_000);
    let result = exec(&mut chain.runner, alice, 0, message.clone());
    let fields = block::fields_of(
        alice,
        UniquenessData::Nonce(0),
        &message,
        100_000,
        block::last_tx_hash(),
    );
    let receipt = block::receipt_leaf(true, 21_000, &[]);
    // The leaves' lengths: the independent encoders'.
    let pending = block::pending_charge(fields.leaf().len(), receipt.len());
    let event = executed(
        alice,
        Some(eth(BOB)),
        None,
        ExecutionStatus::Success,
        21_000,
    );
    assert_eq!(
        result.gas_used,
        charged(21_000)
            .checked_combine(pending)
            .unwrap()
            .checked_combine(event_cost(&event))
            .unwrap()
    );
    // One chunk: (2 + 1) puts and `3 + 288 + 11 + 16 + 23 + L` bytes, a unit each (the schedule).
    let length = (fields.leaf().len() + receipt.len()) as u64;
    assert_eq!(pending, GasUnit::from([3 + 341 + length; 2]));
}

// -------------------------------------------------------------------------------------------
// 9. The block's gas limit

#[test]
fn a_transaction_above_the_blocks_remaining_gas_is_refused() {
    let alice = key_address(1);
    // A block of 10,000,000 EVM gas.
    let mut genesis = config_funded(
        config_with_policy(CreationPolicy::Everyone),
        &[(alice, RICH), (eth(BOB), RICH)],
    );
    genesis.fee_params.params = FeeParams::new(
        GasUnit::from([10_000_000; 2]),
        GasUnit::from([10_000_000; 2]),
        GasUnit::from([100_000; 2]),
        price(100_000_000, 100_000_000),
        48,
        2,
        Percent::new(10).unwrap(),
    )
    .unwrap();
    let mut runner =
        selendra_modules_api::test_utils::TestRunner::new(Rt::default(), &genesis).unwrap();
    runner.set_gas(GasUnit::from([Runner::DEFAULT_GAS_LIMIT; 2]), price(3, 5));
    let mut chain = Chain::on(runner);
    assert_eq!(env(&mut chain.runner).gas_limit, 10_000_000);
    let looping = |gas| execute_message(Some(eth(LOOP_AT)), 0, vec![], gas);
    // Two halts of 4,000,000 use 8,000,000.
    chain.send(looping(4_000_000), false, vec![], Some(4_000_000));
    chain.send(looping(4_000_000), false, vec![], Some(4_000_000));
    // A transfer asking for 3,000,000 does not fit the 2,000,000 left: refused, not capped. It
    // is charged nothing and is not in the block.
    let transfer = |gas| execute_message(Some(eth(BOB)), 1, vec![], gas);
    let result = exec(&mut chain.runner, alice, chain.nonce, transfer(3_000_000));
    assert_rejected(
        &result,
        EvmError::BlockGasExceeded {
            gas_limit: 3_000_000,
            remaining: 2_000_000,
        },
    );
    // A refusal charges nothing (P7-41): earlier transactions filled the block, not this one.
    assert_eq!(result.gas_used, GasUnit::from([0, 0]));
    // One that fits exactly succeeds (and uses all of it: a halt).
    chain.send(looping(2_000_000), false, vec![], Some(2_000_000));
    // The block is full: even a plain transfer is refused, with 0 left.
    let result = exec(&mut chain.runner, alice, chain.nonce, transfer(21_000));
    assert_rejected(
        &result,
        EvmError::BlockGasExceeded {
            gas_limit: 21_000,
            remaining: 0,
        },
    );
    assert_eq!(result.gas_used, GasUnit::from([0, 0]));
    let header = chain.end_block();
    assert_eq!(header.gas_used, 10_000_000);
    assert_eq!(header.gas_limit, 10_000_000);
    // The next block accepts it.
    let gas = chain.send(transfer(21_000), true, vec![], Some(21_000));
    assert_eq!(gas, 21_000);
    chain.end_block();
}

// -------------------------------------------------------------------------------------------
// 10. No entry on failure

#[test]
fn a_creation_refused_after_the_run_leaves_no_entry() {
    let mut chain = Chain::new(config_with_policy(CreationPolicy::Allowlist));
    chain.transfer();
    // A nested `CREATE` by a sender that is not a creator runs, then is refused (step 9).
    let result = exec(
        &mut chain.runner,
        key_address(1),
        chain.nonce,
        execute_message(Some(eth(FACTORY_AT)), 0, vec![], 1_000_000),
    );
    assert_rejected(
        &result,
        EvmError::CreatorNotAllowed {
            address: key_address(1),
        },
    );
    // A validation failure too.
    let result = exec(
        &mut chain.runner,
        key_address(1),
        chain.nonce,
        execute_message(Some(eth(BOB)), RICH * 10, vec![], 100_000),
    );
    assert_eq!(rejected(&result)["error_code"], "invalid_transaction");
    chain.transfer();
    chain.end_block();
}

// -------------------------------------------------------------------------------------------
// 11. A missing transaction hash

#[test]
fn a_context_without_a_transaction_hash_is_refused() {
    let mut chain = Chain::new(config_with_policy(CreationPolicy::Everyone));
    let alice = key_address(1);
    let before = (balance(&mut chain.runner, alice), supply(&mut chain.runner));
    let result = chain.runner.call_module::<EvmModule>(
        execute_message(Some(eth(BOB)), 1, vec![], 100_000),
        &context(vm(alice)).with_uniqueness(UniquenessData::Nonce(0)),
    );
    assert_rejected(&result, EvmError::MissingTxHash);
    assert_eq!(result.gas_used, GasUnit::from([0, 0]));
    assert_eq!(
        (balance(&mut chain.runner, alice), supply(&mut chain.runner)),
        before
    );
    // Nothing was stored: the block is empty.
    let header = chain.end_block();
    assert_eq!(header.transactions_root, EMPTY_TRIE_ROOT);
    assert_eq!(header.gas_used, 0);
}

// -------------------------------------------------------------------------------------------
// 13. Replay parity

/// The same block (transfers, logs, a revert) on two fresh runners gives the same head hash.
#[test]
fn the_same_block_gives_the_same_head_hash() {
    let run = || {
        reset_tx_hashes();
        let mut chain = Chain::new(config_with_policy(CreationPolicy::Everyone));
        chain.transfer();
        chain.send(
            execute_message(Some(eth(NESTED_AT)), 0, vec![], 400_000),
            true,
            {
                let mut logs = logger_logs(LOGGER_AT);
                logs.push(log_of(NESTED_AT, 1, 5));
                logs
            },
            None,
        );
        chain.send(
            execute_message(Some(eth(REVERTER_AT)), 5, vec![], 200_000),
            false,
            vec![],
            None,
        );
        chain.end_block().hash()
    };
    assert_eq!(run(), run());
}
