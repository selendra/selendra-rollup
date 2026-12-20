//! The block history under test (Phase 7 S9): a runner that sends `Execute` and `Rlp`
//! transactions from Alice (key 1), and what the records of each are expected to hold, computed
//! here with code that does not share the module's (the leaves from `common/block.rs` and alloy's
//! types, the sender from the signing key, the contract address from `create`).
//!
//! The contracts are hand-assembled: `emitter(n)` is a `LOGn` of the topics and data in its call
//! data (`n` words of topics, then the data), so a test chooses each log exactly.
#![allow(dead_code)]

use alloy_consensus::{Receipt, RlpEncodableReceipt};
use alloy_primitives::{Address as AlloyAddress, B256, Bytes, Log, LogData};
use selendra_evm::test_utils::{RecordItems, record_items};
use selendra_evm::{
    CallMessage, EvmBlockRecord, EvmHash, EvmTransaction, MAX_EVM_TX_GAS, TxPosition,
};
use selendra_modules_api::Credential;
use selendra_modules_api::capabilities::TransactionAuthenticator;
use selendra_modules_api::transaction::UniquenessData;
use selendra_primitives::EthereumAddress;

use crate::common::block::{self, TxFields};
use crate::common::bytecode::{FACTORY, LOOP, REVERTER, init_returning_zeros};
use crate::common::{
    EvmModule, Runner, created_by, eth, evm_config, exec, exec_context_with, exec_runner,
    execute_message, key, key_address, predeploy,
};
use crate::eth as ethx;
use crate::eth::{CHAIN_ID, Kind, P};

/// The `LOGn` emitters are at `EMITTER_AT + n`.
pub const EMITTER_AT: u8 = 0xc0;
/// A contract that emits 10,001 `LOG0`s.
pub const MANY_AT: u8 = 0xc5;
/// A contract that emits 10,000 `LOG0`s: the most one query returns.
pub const EXACT_AT: u8 = 0xc7;
/// A contract that emits 20 `LOG0`s of 64 KiB.
pub const BIG_AT: u8 = 0xc6;
/// A contract that reverts.
pub const REVERTER_AT: u8 = 0xa2;
/// A contract that never stops (a halt).
pub const LOOP_AT: u8 = 0xa3;
/// Bob: an account with funds and no code.
pub const BOB: u8 = 0x22;
/// The base fee the runner's chain info gives: `[3, 5]`, 8 per EVM gas.
pub const BASE_FEE: u64 = 8;

pub const RICH: u128 = 1_000_000_000_000_000_000;

/// The topic `n`.
pub fn topic(n: u8) -> [u8; 32] {
    [0x10 + n; 32]
}

/// The call data of an emitter: the topics' words, then the data.
pub fn emit_data(topics: &[[u8; 32]], data: &[u8]) -> Vec<u8> {
    let mut bytes = topics.concat();
    bytes.extend_from_slice(data);
    bytes
}

/// The log an emitter at `at` emits for this call data.
pub fn log_of(at: u8, topics: &[[u8; 32]], data: &[u8]) -> Log {
    Log {
        address: AlloyAddress::from([at; 20]),
        data: LogData::new(
            topics.iter().map(|t| B256::from(*t)).collect(),
            Bytes::from(data.to_vec()),
        )
        .unwrap(),
    }
}

/// `LOGn(0, calldatasize - 32 n, topic_0 .. topic_{n-1})` of the call data:
///
/// ```text
/// (for i = n-1 down to 0) PUSH1 32 i CALLDATALOAD
/// PUSH1 32 n CALLDATASIZE SUB          the size of the data
/// DUP1 PUSH1 32 n PUSH1 0 CALLDATACOPY copies the data to memory 0
/// PUSH1 0 LOGn STOP
/// ```
pub fn emitter(n: u8) -> Vec<u8> {
    let mut code = Vec::new();
    for i in (0..n).rev() {
        code.extend([0x60, 32 * i, 0x35]);
    }
    code.extend([0x60, 32 * n, 0x36, 0x03]);
    code.extend([0x80, 0x60, 32 * n, 0x60, 0x00, 0x37]);
    code.extend([0x60, 0x00, 0xa0 + n, 0x00]);
    code
}

/// `count` `LOG0`s with no data: a counter loop.
///
/// ```text
/// PUSH2 count
/// loop(3): JUMPDEST PUSH1 0 PUSH1 0 LOG0 PUSH1 1 SWAP1 SUB DUP1 PUSH1 3 JUMPI STOP
/// ```
pub fn many_logs(count: u16) -> Vec<u8> {
    let [high, low] = count.to_be_bytes();
    vec![
        0x61, high, low, 0x5b, 0x60, 0x00, 0x60, 0x00, 0xa0, 0x60, 0x01, 0x90, 0x03, 0x80, 0x60,
        0x03, 0x57, 0x00,
    ]
}

/// 20 `LOG0`s of 64 KiB of zeros each: 1,310,720 bytes of log data.
pub fn big_logs() -> Vec<u8> {
    let mut code = Vec::new();
    for _ in 0..20 {
        code.extend([0x62, 0x01, 0x00, 0x00, 0x60, 0x00, 0xa0]);
    }
    code.push(0x00);
    code
}

fn contract(code: &[u8]) -> selendra_evm::Code {
    selendra_evm::Code::new(code.to_vec()).unwrap()
}

/// The genesis: devnet policy, the contracts above predeployed.
pub fn config() -> selendra_evm::EvmGenesisConfig {
    let mut config = evm_config();
    config.coinbase = eth(0xcc);
    config.accounts = (0..=4)
        .map(|n| predeploy(eth(EMITTER_AT + n), contract(&emitter(n))))
        .collect();
    config.accounts.extend([
        predeploy(eth(MANY_AT), contract(&many_logs(10_001))),
        predeploy(eth(EXACT_AT), contract(&many_logs(10_000))),
        predeploy(eth(BIG_AT), contract(&big_logs())),
        predeploy(eth(REVERTER_AT), contract(&REVERTER)),
        predeploy(eth(LOOP_AT), contract(&LOOP)),
        predeploy(eth(0xa4), contract(&FACTORY)),
    ]);
    config
}

/// A runner on [`config`] with Alice (key 1), key 2 and Bob funded.
pub fn runner() -> Runner {
    exec_runner(
        config(),
        &[
            (key_address(1), RICH),
            (key_address(2), RICH),
            (eth(BOB), RICH),
        ],
    )
}

/// What the records of one transaction are expected to hold.
#[derive(Debug, Clone)]
pub struct Sent {
    /// The transaction leaf: the signed bytes of an `Rlp` call, a Selendra transaction.
    pub leaf: Vec<u8>,
    /// The expected hash: keccak-256 of the leaf.
    pub hash: EvmHash,
    pub from: EthereumAddress,
    pub contract_address: Option<EthereumAddress>,
    pub gas_used: u64,
    pub price: u128,
    pub log_index_start: u64,
    pub logs: Vec<Log>,
    /// The receipt leaf, built by hand from the cumulative gas.
    pub receipt_leaf: Vec<u8>,
    pub success: bool,
}

/// A chain of blocks Alice sends transactions in.
pub struct History {
    pub runner: Runner,
    /// Alice's next nonce (`Execute` and `Rlp` share the sequence).
    pub nonce: u64,
    /// The base fee of the current block: a test that changes the chain's sets it too.
    pub base_fee: u64,
    next_base_fee: u64,
    next_price: Option<selendra_modules_api::GasPrice<2>>,
    /// The current block's transactions.
    pub block: Vec<Sent>,
    cumulative: u64,
    logs: u64,
}

/// The receipt leaf of a transaction of type byte `ty` (`None`: legacy), from alloy's types.
pub fn receipt_leaf(ty: Option<u8>, success: bool, cumulative: u64, logs: &[Log]) -> Vec<u8> {
    let receipt = Receipt {
        status: success.into(),
        cumulative_gas_used: cumulative,
        logs: logs.to_vec(),
    };
    let with_bloom = receipt.with_bloom();
    let mut leaf: Vec<u8> = ty.into_iter().collect();
    with_bloom
        .receipt
        .rlp_encode_with_bloom(&with_bloom.logs_bloom, &mut leaf);
    leaf
}

/// Ethereum's effective gas price, by hand: `base + min(priority, max_fee − base)`.
pub fn effective_price(base_fee: u64, max_fee: u128, priority: u128) -> u128 {
    let base = u128::from(base_fee);
    base + priority.min(max_fee - base)
}

/// The gas the EVM reported for a committed call, from its `Executed` event.
pub fn executed_gas(
    result: &selendra_modules_api::test_utils::CallResult<crate::common::S>,
) -> u64 {
    result
        .events_of::<selendra_evm::Event>()
        .into_iter()
        .find_map(|event| match event {
            selendra_evm::Event::Executed { gas_used, .. } => Some(*gas_used),
            _ => None,
        })
        .expect("an Executed event")
}

impl History {
    pub fn new() -> Self {
        Self::on(runner())
    }

    pub fn on(runner: Runner) -> Self {
        Self {
            runner,
            nonce: 0,
            base_fee: BASE_FEE,
            next_base_fee: BASE_FEE,
            next_price: None,
            block: Vec::new(),
            cumulative: 0,
            logs: 0,
        }
    }

    fn push(&mut self, mut sent: Sent, ty: Option<u8>) -> Sent {
        self.cumulative += sent.gas_used;
        sent.receipt_leaf = receipt_leaf(ty, sent.success, self.cumulative, &sent.logs);
        sent.log_index_start = self.logs;
        self.logs += sent.logs.len() as u64;
        self.block.push(sent.clone());
        sent
    }

    /// Runs `message` (an `Execute`) from Alice, which must be committed, and expects it to emit
    /// `logs` and end with `success`.
    #[track_caller]
    pub fn execute(&mut self, message: CallMessage, success: bool, logs: Vec<Log>) -> Sent {
        let alice = key_address(1);
        let CallMessage::Execute { gas_limit, to, .. } = &message else {
            panic!("not an Execute")
        };
        let effective = (*gas_limit).min(MAX_EVM_TX_GAS);
        let nonce = self.nonce;
        let result = exec(&mut self.runner, alice, nonce, message.clone());
        assert!(result.is_committed(), "{:?}", result.outcome);
        self.nonce += 1;
        let leaf = block::fields_of(
            alice,
            UniquenessData::Nonce(nonce),
            &message,
            effective,
            block::last_tx_hash(),
        )
        .leaf();
        let sent = Sent {
            hash: EvmHash::keccak256(&leaf),
            leaf,
            from: alice,
            contract_address: to.is_none().then(|| created_by(alice, nonce)),
            gas_used: executed_gas(&result),
            price: u128::from(self.base_fee),
            log_index_start: 0,
            logs,
            receipt_leaf: Vec::new(),
            success,
        };
        self.push(sent, Some(0x53))
    }

    /// An `Execute` call of `to` with `data`.
    pub fn call(
        &mut self,
        to: u8,
        data: Vec<u8>,
        gas_limit: u64,
        success: bool,
        logs: Vec<Log>,
    ) -> Sent {
        self.execute(
            execute_message(Some(eth(to)), 0, data, gas_limit),
            success,
            logs,
        )
    }

    /// A transfer of 1 wei to Bob.
    pub fn transfer(&mut self) -> Sent {
        self.call(BOB, vec![], 100_000, true, vec![])
    }

    /// An `Execute` creation of a contract of 10 zero bytes.
    pub fn create(&mut self) -> Sent {
        self.execute(
            execute_message(None, 0, init_returning_zeros(10), 200_000),
            true,
            vec![],
        )
    }

    /// Alice's signed Ethereum transaction `p` (its nonce is set here), run as the `Rlp` call
    /// the authenticator makes of it.
    #[track_caller]
    pub fn rlp(&mut self, mut p: P, success: bool, logs: Vec<Log>) -> Sent {
        let alice = key_address(1);
        p.nonce = self.nonce;
        let built = ethx::build(&p, CHAIN_ID, ethx::secret(1));
        let mut state = ethx::state_with([u64::MAX; 2]);
        let output =
            ethx::Auth::authenticate(&ethx::baked(&built.raw), CHAIN_ID, &mut state).unwrap();
        let ethx::TestCall::Evm(message) = output.call else {
            panic!("not an EVM call")
        };
        let context = exec_context_with(
            alice,
            Credential::Secp256k1(key(1)),
            UniquenessData::Nonce(p.nonce),
        );
        let result = self.runner.call_module::<EvmModule>(message, &context);
        assert!(result.is_committed(), "{:?}", result.outcome);
        self.nonce += 1;
        let ty = match p.kind {
            Kind::Legacy => None,
            Kind::Eip2930 => Some(1),
            Kind::Eip1559 => Some(2),
        };
        let sent = Sent {
            hash: EvmHash::keccak256(&built.raw),
            leaf: built.raw,
            from: alice,
            contract_address: p.to.is_none().then(|| created_by(alice, p.nonce)),
            gas_used: executed_gas(&result),
            price: effective_price(self.base_fee, p.price, p.priority),
            log_index_start: 0,
            logs,
            receipt_leaf: Vec::new(),
            success,
        };
        self.push(sent, ty)
    }

    /// Sets the chain's base fee to `a + b` (the price `[a, b]`) from the next block on.
    pub fn set_next_base_fee(&mut self, a: u128, b: u128) {
        crate::common::set_chain(&mut self.runner, Some(crate::common::price(a, b)), None);
        self.next_base_fee = u64::try_from(a + b).unwrap();
        self.next_price = Some(crate::common::price(a, b));
    }

    /// Ends `blocks` empty blocks (or what the block held, for the first).
    pub fn advance(&mut self, blocks: u64) {
        for _ in 0..blocks {
            self.end_block();
        }
    }

    /// Ends `blocks` blocks, re-running each one's finalize hook with `kept` blocks kept.
    pub fn advance_with_kept(&mut self, blocks: u64, kept: u64) {
        for _ in 0..blocks {
            self.end_block();
            self.finalize_kept(kept);
        }
    }

    /// Re-runs the finalize hook of the newest block with `kept` blocks kept (the real hook
    /// has run once already, with 10,000).
    pub fn finalize_kept(&mut self, kept: u64) {
        let root = self.runner.root();
        self.runner.query_accessory(|rt, state| {
            selendra_evm::test_utils::finalize_with_kept(&mut rt.evm, &root, kept, state);
        });
    }

    /// Ends the block: the next one begins, the finalize hook has sealed this one. Returns the
    /// number of the block ended and clears the expected transactions.
    pub fn end_block(&mut self) -> u64 {
        let number = self.runner.height().get();
        self.runner.next_block();
        self.base_fee = self.next_base_fee;
        // The meter's price is the block's base fee, as the fee enforcer makes it (the EVM
        // prices `GASPRICE` and the validation from it).
        if let Some(price) = self.next_price {
            self.runner.set_gas(
                selendra_modules_api::GasUnit::from([Runner::DEFAULT_GAS_LIMIT; 2]),
                price,
            );
        }
        self.block.clear();
        self.cumulative = 0;
        self.logs = 0;
        number
    }
}

/// The record items of the runner's EVM module.
pub fn items(runner: &mut Runner) -> RecordItems {
    record_items(&runner.runtime().evm)
}

/// The sealed block `n`, from the runner's accessory state.
pub fn block_by_number(runner: &mut Runner, n: u64) -> Option<EvmBlockRecord> {
    runner.query_accessory(|rt, state| rt.evm.block_by_number(n, state))
}

pub fn transaction_at(runner: &mut Runner, block: u64, index: u64) -> Option<EvmTransaction> {
    runner.query_accessory(|rt, state| rt.evm.transaction_at(TxPosition { block, index }, state))
}

pub fn transaction_by_hash(runner: &mut Runner, hash: EvmHash) -> Option<EvmTransaction> {
    runner.query_accessory(|rt, state| rt.evm.transaction_by_hash(&hash, state))
}

pub fn block_transactions(runner: &mut Runner, n: u64) -> Option<Vec<EvmTransaction>> {
    runner.query_accessory(|rt, state| rt.evm.block_transactions(n, state))
}

/// The leaves of a block: its transactions' two leaves, joined from the stored chunks.
pub fn stored_leaves(runner: &mut Runner, n: u64) -> Vec<(Vec<u8>, Vec<u8>)> {
    let items = items(runner);
    let count = block_by_number(runner, n).expect("block").tx_count;
    (0..count)
        .map(|index| {
            runner.query_accessory(|_, state| {
                let record = items
                    .transactions
                    .get(&TxPosition { block: n, index }, state)
                    .unwrap()
                    .unwrap();
                let total = record.tx_len + record.receipt_len;
                let mut bytes = Vec::new();
                for chunk in 0..total.div_ceil(selendra_evm::CHUNK_BYTES) {
                    let at = selendra_evm::ChunkPosition {
                        block: n,
                        index,
                        chunk: u32::try_from(chunk).unwrap(),
                    };
                    bytes.extend(items.tx_chunks.get(&at, state).unwrap().unwrap());
                }
                let receipt = bytes.split_off(record.tx_len as usize);
                (bytes, receipt)
            })
        })
        .collect()
}

/// The EIP-1559 transaction a test sends: a call of `to` with `data` and these fees.
pub fn eip1559(to: Option<u8>, data: Vec<u8>, gas_limit: u64, max_fee: u128, priority: u128) -> P {
    P {
        gas_limit,
        price: max_fee,
        priority,
        to: to.map(|to| [to; 20]),
        value: 0,
        data,
        ..P::new(Kind::Eip1559)
    }
}

/// `TxFields` for a transaction of a hand-made leaf (the module's own encoder is not used).
pub fn fields(from: EthereumAddress, nonce: u64, to: Option<u8>) -> TxFields {
    TxFields {
        chain_id: 1961,
        tx_hash: selendra_interface::TxHash::new([0; 32]),
        from,
        uniqueness: UniquenessData::Nonce(nonce),
        gas_price: 8,
        gas_limit: 21_000,
        to: to.map(eth),
        value: 0,
        input: vec![],
        access_list: vec![],
    }
}
