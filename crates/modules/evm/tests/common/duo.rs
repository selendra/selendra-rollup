//! Selendra and plain revm side by side (Phase 7 S10b, M5): [`Duo`] sends each transaction to the
//! module (the test runner, an `Execute` call) and to plain revm ([`Plain`]) and compares what
//! each made of it, so a test gets its expected values, its gas included, from plain revm and
//! never from a number only Selendra produced.
//!
//! **Compared per transaction:** both refuse it, or both run it with the same status, the same
//! logs and the same EVM gas. Selendra's `Execute` exposes neither a call's output nor a
//! revert's data, so those come from plain revm only (the module and the plain side run the same
//! revm interpreter: what differs is what the module reads and writes). What each configuration
//! compares:
//! - **Every configuration (native, the guest `--no-default-features`, 32-bit):** the EVM gas,
//!   through the meter (the call charged exactly `gas_used × ratio`, the pending entries of the
//!   transaction's and receipt's leaves, built from plain revm's logs and cumulative gas, and the
//!   `Executed` event built from plain revm's status and gas); and, **once the block ends, each
//!   transaction's status, logs (address, topics, data) and cumulative gas**, through the EVM
//!   header Selendra commits: its receipts root is the ordered trie of the receipt leaves built
//!   from plain revm's results, and its logs bloom and gas used are the blooms' OR and the
//!   block's total. One difference in any receipt changes the root (the failure then names the
//!   block, not the transaction).
//! - **With the `native` feature, in addition:** the `Executed` event of each transaction, and
//!   at the block's end the stored records' receipts one by one (so the failure names the first
//!   transaction that differs).
//!
//! **Compared after every transaction**, for every account either side touched: the SEL balance,
//! the code, the nonce of a contract, and every storage slot plain revm's cache holds; and the
//! total supply of SEL against the sum of plain revm's balances. Externally owned accounts'
//! nonces are not compared (D4: they are the uniqueness module's): the plain side sets the
//! sender's nonce to the transaction's for its run and back to zero after it.
//!
//! **The fee correction** is [`Plain::run`]'s and nothing else.
#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::{Address, Log};
use alloy_sol_types::SolCall;
use selendra_evm::{EvmFork, EvmGenesisConfig, EvmHash, ExecutionStatus, Word};
use selendra_modules_api::{GasArray, GasUnit};
use selendra_primitives::EthereumAddress;

use crate::common::block;
use crate::common::bytecode;
use crate::common::key_address;
use crate::common::{
    Runner, access_item, account, balance, block_hash, charged, created_by, env, eth, event_cost,
    evm_config, exec, exec_pending_charge, exec_runner, execute_message, executed, head, predeploy,
    price, stored_code, supply, word,
};
use crate::plain::{Plain, PlainOutcome, PlainStatus};
use crate::sol::{self, Token};
use alloy_primitives::U256;
use alloy_sol_types::{SolConstructor, SolEvent};

/// The coinbase of the Duo's chain.
pub const COINBASE: u8 = 0xcc;

/// What a transaction was, for the failure message.
#[derive(Debug, Clone)]
struct Sent {
    sender: EthereumAddress,
    nonce: u64,
    to: Option<EthereumAddress>,
    value: u128,
    data: Vec<u8>,
    gas_limit: u64,
}

/// What the block's receipts should hold for a transaction that ran.
struct Expected {
    success: bool,
    cumulative: u64,
    logs: Vec<Log>,
}

pub struct Duo {
    pub runner: Runner,
    pub plain: Plain,
    nonces: BTreeMap<EthereumAddress, u64>,
    known: BTreeSet<EthereumAddress>,
    /// The EVM gas the block has used (plain revm's).
    cumulative: u64,
    sent: Vec<Sent>,
    expected: Vec<Expected>,
}

fn alloy(address: EthereumAddress) -> Address {
    Address::from(address)
}

fn hex(bytes: &[u8]) -> String {
    alloy_primitives::hex::encode(bytes)
}

impl Duo {
    /// A chain (Prague, chain ID 1961, coinbase `0xcc…`, policy `everyone`) whose accounts hold
    /// `funds`, with `contracts` predeployed (nonce 1, no storage), at block 1.
    pub fn new(funds: &[(EthereumAddress, u128)], contracts: &[(EthereumAddress, &[u8])]) -> Self {
        let mut config: EvmGenesisConfig = evm_config();
        config.coinbase = eth(COINBASE);
        config.accounts = contracts
            .iter()
            .map(|(address, code)| {
                predeploy(*address, selendra_evm::Code::new(code.to_vec()).unwrap())
            })
            .collect();
        let mut runner = exec_runner(config, funds);
        // A meter that can pay for any transaction, so an `Execute` always runs with the gas
        // limit it asked for (at most the transaction cap): `execute.rs` never lowers it.
        runner.set_gas(GasUnit::from([1u64 << 50; 2]), price(3, 5));
        let block = env(&mut runner);
        let mut plain = Plain::new(&block, 1961, u128::from(block.base_fee));
        let mut known = BTreeSet::new();
        for (address, amount) in funds {
            plain.insert(alloy(*address), *amount, 0, &[], &[]);
            known.insert(*address);
        }
        for (address, code) in contracts {
            plain.insert(alloy(*address), 0, 1, code, &[]);
            known.insert(*address);
        }
        let mut duo = Self {
            runner,
            plain,
            nonces: BTreeMap::new(),
            known,
            cumulative: 0,
            sent: Vec::new(),
            expected: Vec::new(),
        };
        duo.sync_block_hashes();
        duo
    }

    /// The hashes `BLOCKHASH` can ask for at the current block: the 256 before it, from the
    /// module's state (zero where it keeps none).
    fn sync_block_hashes(&mut self) {
        let number = env(&mut self.runner).number;
        for n in number.saturating_sub(256)..number {
            let hash =
                block_hash(&mut self.runner, n).map_or(alloy_primitives::B256::ZERO, Into::into);
            self.plain.set_block_hash(n, hash);
        }
    }

    /// The next uniqueness nonce of `sender`.
    pub fn next_nonce(&self, sender: EthereumAddress) -> u64 {
        self.nonces.get(&sender).copied().unwrap_or(0)
    }

    /// The address a creation by `sender` makes next.
    pub fn next_created(&self, sender: EthereumAddress) -> EthereumAddress {
        created_by(sender, self.next_nonce(sender))
    }

    /// Sends a transaction to both sides and compares them. `Err` describes the first
    /// difference, with the transactions sent so far.
    pub fn step(
        &mut self,
        sender: EthereumAddress,
        to: Option<EthereumAddress>,
        value: u128,
        data: Vec<u8>,
        gas_limit: u64,
    ) -> Result<PlainOutcome, String> {
        self.step_listed(sender, to, value, data, gas_limit, &[])
    }

    /// [`step`](Self::step) with an access list (`(address, storage slots)` entries, duplicates
    /// kept): the `Execute`'s list on Selendra's side, the transaction's on plain revm's.
    pub fn step_listed(
        &mut self,
        sender: EthereumAddress,
        to: Option<EthereumAddress>,
        value: u128,
        data: Vec<u8>,
        gas_limit: u64,
        access_list: &[(EthereumAddress, Vec<u8>)],
    ) -> Result<PlainOutcome, String> {
        let nonce = self.next_nonce(sender);
        self.nonces.insert(sender, nonce + 1);
        self.known.insert(sender);
        self.known.extend(to);
        let this = Sent {
            sender,
            nonce,
            to,
            value,
            data: data.clone(),
            gas_limit,
        };
        self.sent.push(this.clone());

        let plain_list: Vec<(Address, Vec<alloy_primitives::B256>)> = access_list
            .iter()
            .map(|(address, slots)| {
                let keys = slots
                    .iter()
                    .map(|n| word(*n).to_be_bytes().into())
                    .collect();
                (alloy(*address), keys)
            })
            .collect();
        let plain = self.plain.run_listed(
            alloy(sender),
            nonce,
            to.map(alloy),
            value,
            &data,
            gas_limit,
            false,
            &plain_list,
        );
        let mut message = execute_message(to, value, data, gas_limit);
        if let selendra_evm::CallMessage::Execute {
            access_list: listed,
            ..
        } = &mut message
        {
            *listed = selendra_interface::common::SafeVec::try_from(
                access_list
                    .iter()
                    .map(|(address, slots)| {
                        let mut item = access_item(*address, 0);
                        item.storage_keys = selendra_interface::common::SafeVec::try_from(
                            slots.iter().map(|n| word(*n)).collect::<Vec<_>>(),
                        )
                        .unwrap();
                        item
                    })
                    .collect::<Vec<_>>(),
            )
            .unwrap();
        }
        let result = exec(&mut self.runner, sender, nonce, message.clone());
        let fail = |this: &Self, what: String| -> String {
            let mut text = format!("{what}\nthe transactions so far:\n");
            for (i, s) in this.sent.iter().enumerate() {
                text += &format!(
                    "  #{i} from {} nonce {} to {} value {} gas {} data 0x{}\n",
                    s.sender,
                    s.nonce,
                    s.to.map_or("(create)".to_string(), |to| to.to_string()),
                    s.value,
                    s.gas_limit,
                    hex(&s.data),
                );
            }
            text
        };

        match (&plain, result.is_committed()) {
            (PlainOutcome::Refused(_), false) => {}
            (PlainOutcome::Refused(why), true) => {
                return Err(fail(
                    self,
                    format!("plain revm refused the transaction ({why}), Selendra ran it"),
                ));
            }
            (PlainOutcome::Ran { status, .. }, false) => {
                return Err(fail(
                    self,
                    format!(
                        "plain revm ran the transaction ({status:?}), Selendra refused it: {:?}",
                        result.outcome
                    ),
                ));
            }
            (
                PlainOutcome::Ran {
                    status,
                    gas_used,
                    logs,
                    created,
                    ..
                },
                true,
            ) => {
                let status = match status {
                    PlainStatus::Success => ExecutionStatus::Success,
                    PlainStatus::Revert => ExecutionStatus::Revert,
                    PlainStatus::Halt(_) => ExecutionStatus::Halt,
                };
                self.cumulative += gas_used;
                let created = (to.is_none() && status == ExecutionStatus::Success)
                    .then(|| created.map(EthereumAddress::from))
                    .flatten();
                if let Some(created) = created {
                    self.known.insert(created);
                }
                let event = executed(sender, to, created, status, *gas_used);
                // The effective gas limit is the asked one: at most the transaction cap and far
                // below the meter's budget.
                let expected = charged(*gas_used)
                    .checked_combine(exec_pending_charge(
                        sender,
                        nonce,
                        &message,
                        gas_limit,
                        self.cumulative,
                        logs,
                    ))
                    .and_then(|sum| sum.checked_combine(event_cost(&event)))
                    .unwrap();
                if result.gas_used != expected {
                    return Err(fail(
                        self,
                        format!(
                            "the gas charged is {:?}, but plain revm's {gas_used} EVM gas, {} \
                             logs and status {status:?} make {expected:?}",
                            result.gas_used,
                            logs.len()
                        ),
                    ));
                }
                #[cfg(feature = "native")]
                {
                    let events = result.events_of::<selendra_evm::Event>();
                    if events != [&event] {
                        return Err(fail(
                            self,
                            format!(
                                "the Executed event is {events:?}, plain revm's make {event:?}"
                            ),
                        ));
                    }
                }
                self.expected.push(Expected {
                    success: status == ExecutionStatus::Success,
                    cumulative: self.cumulative,
                    logs: logs.clone(),
                });
            }
        }
        self.compare_state()
            .map_err(|difference| fail(self, difference))?;
        Ok(plain)
    }

    /// [`step`](Self::step), panicking with the difference.
    #[track_caller]
    pub fn send(
        &mut self,
        sender: EthereumAddress,
        to: Option<EthereumAddress>,
        value: u128,
        data: Vec<u8>,
        gas_limit: u64,
    ) -> PlainOutcome {
        self.step(sender, to, value, data, gas_limit)
            .unwrap_or_else(|difference| panic!("{difference}"))
    }

    /// Creates a contract from `init` and returns its address; panics unless it succeeded.
    #[track_caller]
    pub fn deploy(
        &mut self,
        sender: EthereumAddress,
        init: Vec<u8>,
        value: u128,
    ) -> EthereumAddress {
        let expected = self.next_created(sender);
        let outcome = self.send(sender, None, value, init, 8_000_000);
        let PlainOutcome::Ran {
            status: PlainStatus::Success,
            created: Some(created),
            ..
        } = outcome
        else {
            panic!("the creation failed: {outcome:?}");
        };
        assert_eq!(EthereumAddress::from(created), expected);
        expected
    }

    /// Calls `call` on `to` from `sender` with `value`: both sides must succeed, and the decoded
    /// return value (plain revm's) comes back with the outcome.
    #[track_caller]
    pub fn call<C: SolCall>(
        &mut self,
        sender: EthereumAddress,
        to: EthereumAddress,
        value: u128,
        call: &C,
    ) -> (C::Return, PlainOutcome) {
        let outcome = self.send(sender, Some(to), value, call.abi_encode(), 5_000_000);
        let PlainOutcome::Ran {
            status: PlainStatus::Success,
            output,
            ..
        } = &outcome
        else {
            panic!("the call failed: {outcome:?}");
        };
        let returned = C::abi_decode_returns(output).expect("the return value decodes");
        (returned, outcome)
    }

    /// Compares every account either side touched, and the supply.
    fn compare_state(&mut self) -> Result<(), String> {
        let plain = self.plain.accounts();
        self.known
            .extend(plain.keys().copied().map(EthereumAddress::from));
        let known: Vec<EthereumAddress> = self.known.iter().copied().collect();
        let mut plain_total = alloy_primitives::U256::ZERO;
        for address in known {
            let theirs = plain.get(&alloy(address)).cloned().unwrap_or_default();
            plain_total += theirs.balance;
            let ours = balance(&mut self.runner, address);
            if alloy_primitives::U256::from(ours) != theirs.balance {
                return Err(format!(
                    "the SEL balance of {address} is {ours} in Selendra, {} in plain revm",
                    theirs.balance
                ));
            }
            let record = account(&mut self.runner, address);
            let code = match record {
                Some(record) if record.code_hash != selendra_evm::KECCAK_EMPTY => {
                    let code = stored_code(&mut self.runner, record.code_hash)
                        .ok_or_else(|| format!("{address}: its code is not stored"))?;
                    code.as_bytes().to_vec()
                }
                _ => Vec::new(),
            };
            if code != theirs.code.to_vec() {
                return Err(format!(
                    "the code of {address} is 0x{} in Selendra, 0x{} in plain revm",
                    hex(&code),
                    hex(&theirs.code)
                ));
            }
            // The nonce of a contract (an externally owned account's is not compared: D4). A
            // created account with no code has a record, and the nonce 1 it was given.
            let our_nonce = record.map_or(0, |record| record.nonce);
            if our_nonce != theirs.nonce {
                return Err(format!(
                    "the nonce of {address} is {our_nonce} in Selendra, {} in plain revm",
                    theirs.nonce
                ));
            }
            for (slot, value) in &theirs.storage {
                let ours: alloy_primitives::U256 = self
                    .runner
                    .query(|rt, state| rt.evm.storage_at(&address, &Word::from(*slot), state))
                    .unwrap()
                    .into();
                if ours != *value {
                    return Err(format!(
                        "slot {slot} of {address} is {ours} in Selendra, {value} in plain revm"
                    ));
                }
            }
        }
        let ours = supply(&mut self.runner);
        if alloy_primitives::U256::from(ours) != plain_total {
            return Err(format!(
                "the SEL supply is {ours} in Selendra, the balances of plain revm add up to {plain_total}"
            ));
        }
        Ok(())
    }

    /// Ends the block: the next one begins (with the chain info's time and base fee, which a
    /// test may have set), plain revm follows. First the ended block's receipts are compared with
    /// plain revm's, in every configuration, through the EVM header (the receipts root over the
    /// receipt leaves built from plain revm's status, cumulative gas and logs; the logs bloom;
    /// the gas used), and with the `native` feature also one by one from the stored records.
    pub fn end_block(&mut self) -> Result<(), String> {
        let number = self.runner.height().get();
        self.runner.next_block();
        let expected = std::mem::take(&mut self.expected);
        #[cfg(feature = "native")]
        {
            let transactions = self
                .runner
                .query_accessory(|rt, state| rt.evm.block_transactions(number, state))
                .ok_or_else(|| format!("block {number} has no records"))?;
            if transactions.len() != expected.len() {
                return Err(format!(
                    "block {number} records {} transactions, {} ran",
                    transactions.len(),
                    expected.len()
                ));
            }
            for (index, (record, expected)) in transactions.iter().zip(&expected).enumerate() {
                let receipt = &record.receipt;
                if receipt.success != expected.success
                    || receipt.cumulative_gas_used != expected.cumulative
                    || receipt.logs != expected.logs
                {
                    return Err(format!(
                        "block {number}, transaction {index}: the receipt is {receipt:?}, plain \
                         revm's are success {}, cumulative gas {}, logs {:?}",
                        expected.success, expected.cumulative, expected.logs
                    ));
                }
            }
        }
        let header = head(&mut self.runner);
        let leaves: Vec<Vec<u8>> = expected
            .iter()
            .map(|e| block::receipt_leaf(e.success, e.cumulative, &e.logs))
            .collect();
        let logs = expected.iter().flat_map(|e| &e.logs);
        if header.number != number
            || header.receipts_root != block::root(&leaves)
            || header.logs_bloom != block::bloom_of(logs).0.0
            || header.gas_used != expected.last().map_or(0, |e| e.cumulative)
        {
            return Err(format!(
                "block {number}: the header's receipts root is {:?}, logs bloom ends 0x{}, gas \
                 used {} (block {}); plain revm's {} receipts make root {:?}, gas used {}",
                header.receipts_root,
                hex(&header.logs_bloom[224..]),
                header.gas_used,
                header.number,
                expected.len(),
                block::root(&leaves),
                expected.last().map_or(0, |e| e.cumulative),
            ));
        }
        self.cumulative = 0;
        let block = env(&mut self.runner);
        self.plain.set_block(&block);
        self.plain.set_gas_price(u128::from(block.base_fee));
        self.sync_block_hashes();
        Ok(())
    }

    /// The block hash the module holds for `number`.
    pub fn module_block_hash(&mut self, number: u64) -> Option<EvmHash> {
        block_hash(&mut self.runner, number)
    }
}

/// The hand-assembled contracts of the differential test's world, at fixed addresses.
pub const STORAGE_AT: u8 = 0xa1;
pub const REVERTER_AT: u8 = 0xa2;
pub const LOOP_AT: u8 = 0xa3;
pub const FACTORY_AT: u8 = 0xa4;
/// Self-destructs when called ([`bytecode::SELF_DESTRUCT`]).
pub const KILLER_AT: u8 = 0xa5;
/// Creates a child that self-destructs in its constructor, then pays it the call's value in the
/// same transaction (`create_then_pay`).
pub const PAYER_AT: u8 = 0xa6;

/// The code of the hand-assembled contracts, at their addresses.
pub fn hand_assembled() -> Vec<(EthereumAddress, Vec<u8>)> {
    vec![
        (eth(STORAGE_AT), bytecode::STORAGE.to_vec()),
        (eth(REVERTER_AT), bytecode::REVERTER.to_vec()),
        (eth(LOOP_AT), bytecode::LOOP.to_vec()),
        (eth(FACTORY_AT), bytecode::FACTORY.to_vec()),
        (eth(KILLER_AT), bytecode::SELF_DESTRUCT.to_vec()),
        (
            eth(PAYER_AT),
            bytecode::create_then_pay(&bytecode::SELFDESTRUCT_TO_SELF_INIT),
        ),
    ]
}

pub fn fork() -> EvmFork {
    EvmFork::Prague
}

/// Decodes a log as the event `E`.
#[track_caller]
pub fn decode<E: SolEvent>(log: &Log) -> E {
    E::decode_raw_log(log.topics().iter().copied(), &log.data.data).expect("the log decodes")
}

impl Duo {
    /// Sends a call that must end in a revert, and returns the revert's data.
    #[track_caller]
    pub fn reverting<C: SolCall>(
        &mut self,
        sender: EthereumAddress,
        to: EthereumAddress,
        call: &C,
    ) -> alloy_primitives::Bytes {
        let outcome = self.send(sender, Some(to), 0, call.abi_encode(), 5_000_000);
        match outcome {
            PlainOutcome::Ran {
                status: PlainStatus::Revert,
                output,
                ..
            } => output,
            other => panic!("the call did not revert: {other:?}"),
        }
    }
}

/// The third externally owned account of the worlds (it holds SEL and may call, not create: only
/// an address's own key may create).
pub fn eoa3() -> EthereumAddress {
    eth(0x33)
}

/// What the three accounts hold.
pub const RICH: u128 = 1_000_000_000_000_000_000_000;

/// The Solidity contracts of the worlds.
#[derive(Debug, Clone, Copy)]
pub struct World {
    pub token_a: EthereumAddress,
    pub token_b: EthereumAddress,
    pub pair: EthereumAddress,
    pub router: EthereumAddress,
    pub factory: EthereumAddress,
    pub reverts: EthereumAddress,
    pub events: EthereumAddress,
    pub values: EthereumAddress,
}

/// One token unit's scale in the worlds: 10^18.
pub const UNIT: u128 = 1_000_000_000_000_000_000;

/// The ABI of an address.
pub fn sol_address(address: EthereumAddress) -> Address {
    alloy(address)
}

/// A Duo with the three accounts funded, the hand-assembled contracts predeployed, and the
/// Solidity contracts deployed by key 1 (transactions of the Duo, compared like any other):
/// two tokens of 10^6 units each, minted to key 1, which gives 10^4 of each to key 2 and to
/// [`eoa3`]; a pair of them, funded with 10^5 of the first and 2 × 10^5 of the second; a router
/// that all three accounts have approved for both tokens; a `CREATE2` factory; and the contracts
/// that revert, log and show the block.
pub fn world() -> (Duo, World) {
    let hand = hand_assembled();
    let contracts: Vec<(EthereumAddress, &[u8])> = hand
        .iter()
        .map(|(address, code)| (*address, code.as_slice()))
        .collect();
    let funds = [
        (key_address(1), RICH),
        (key_address(2), RICH),
        (eoa3(), RICH),
    ];
    let mut duo = Duo::new(&funds, &contracts);
    let deployer = key_address(1);
    let supply = U256::from(1_000_000 * UNIT);
    let token = |name: &str, symbol: &str| {
        sol::creation_with(
            sol::TOKEN,
            &Token::constructorCall {
                name_: name.to_string(),
                symbol_: symbol.to_string(),
                supply,
            }
            .abi_encode(),
        )
    };
    let token_a = duo.deploy(deployer, token("Alpha", "ALP"), 0);
    let token_b = duo.deploy(deployer, token("Beta", "BET"), 0);
    let pair = duo.deploy(
        deployer,
        sol::creation_with(
            sol::PAIR,
            &sol::Pair::constructorCall {
                tokenA: alloy(token_a),
                tokenB: alloy(token_b),
            }
            .abi_encode(),
        ),
        0,
    );
    let router = duo.deploy(
        deployer,
        sol::creation_with(
            sol::ROUTER,
            &sol::Router::constructorCall { pair_: alloy(pair) }.abi_encode(),
        ),
        0,
    );
    let factory = duo.deploy(deployer, sol::creation(sol::CREATE2_FACTORY), 0);
    let reverts = duo.deploy(deployer, sol::creation(sol::REVERTS), 0);
    let events = duo.deploy(deployer, sol::creation(sol::EVENTS), 0);
    let values = duo.deploy(deployer, sol::creation(sol::BLOCK_VALUES), 0);
    for user in [key_address(2), eoa3()] {
        for token in [token_a, token_b] {
            duo.call(
                deployer,
                token,
                0,
                &Token::transferCall {
                    to: alloy(user),
                    amount: U256::from(10_000 * UNIT),
                },
            );
        }
    }
    for user in [deployer, key_address(2), eoa3()] {
        for token in [token_a, token_b] {
            duo.call(
                user,
                token,
                0,
                &Token::approveCall {
                    spender: alloy(router),
                    amount: U256::MAX,
                },
            );
        }
    }
    duo.call(
        deployer,
        router,
        0,
        &sol::Router::addLiquidityCall {
            tokenA: alloy(token_a),
            tokenB: alloy(token_b),
            amountA: U256::from(100_000 * UNIT),
            amountB: U256::from(200_000 * UNIT),
            to: alloy(deployer),
        },
    );
    let world = World {
        token_a,
        token_b,
        pair,
        router,
        factory,
        reverts,
        events,
        values,
    };
    (duo, world)
}
