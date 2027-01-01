//! `Rlp` transactions against plain revm (Phase 7 S10b, P7-86 and P7-88): the same differential
//! comparison as `tests/differential.rs`, but for signed Ethereum transactions (legacy, EIP-2930
//! with an access list, EIP-1559 with a tip) through the RLP authenticator and the real
//! `FeeEnforcer`, on a runtime that charges the sender's SEL.
//!
//! The world is the one of the differential test (`common/duo.rs`: three funded accounts, the
//! Solidity contracts); it is built there, as transactions compared with plain revm, and then
//! written as the genesis of a fee runtime (as `tests/bench_fixtures.rs` does), whose state starts
//! equal to plain revm's.
//!
//! **Compared, per transaction:** both ran it, with the same EVM gas (the call is charged exactly
//! `gas_used × ratio`: D1), and, once the block ends, the same status, logs and cumulative gas
//! through the EVM header's receipts root, logs bloom and gas used (in every configuration; with
//! `native` also the `Executed` event). After each, every account either side touched: SEL
//! balance, code, the nonce of a contract and every storage slot plain revm holds.
//!
//! **Not compared: the sender's and the coinbase's SEL, and the supply** (D6): plain revm burns
//! the base fee and pays the tip to the coinbase; Selendra's settlement pays the tip to the
//! sequencer and rounds in the payer's favour. For the sender the test asserts instead that it
//! paid, besides the value, at most `gas_used × effective price` (what Ethereum charges) and at
//! least `gas_used × base fee` (the base share), and that a contract storing `tx.gasprice` stores
//! the effective price on both sides.
//!
//! `an_rlp_call_above_the_per_transaction_cap_is_refused` and
//! `an_rlp_call_at_the_per_transaction_cap_runs_and_one_above_is_refused` (P7-86) pin, through
//! this path, the refusal of a signed gas limit above the per-transaction cap from the fee
//! parameters' `max_tx_gas`, where Ethereum (with no such cap below 2^24) runs it.
#![allow(dead_code)]

mod common;
#[path = "common/duo.rs"]
mod duo;
#[path = "common/eth.rs"]
mod eth;
#[path = "common/plain.rs"]
mod plain;
#[path = "common/sol.rs"]
mod sol;

use std::collections::{BTreeMap, BTreeSet};

use alloy_consensus::{Receipt, ReceiptEnvelope};
use alloy_eips::eip2718::Encodable2718;
use alloy_primitives::{Address, B256, Log, U256};
use alloy_sol_types::SolCall;
use common::block;
use common::{EvmModule, charged, eth as eth_address, key_address, next_tx_hash, vm};
use duo::{Duo, UNIT, World, eoa3, sol_address, world};
use eth::{CHAIN_ID, Kind, P, TestCall, build, secret};
use plain::{PlainOutcome, PlainStatus, Pricing};
use selendra_bank::{Bank, BankConfig, GAS_TOKEN_ID, TokenHolder};
use selendra_capabilities::FeeEnforcer;
use selendra_evm::test_utils::{TestChainInfo, TestChainInfoConfig};
use selendra_evm::{
    CallMessage, EMPTY_TRIE_ROOT, Evm, EvmError, EvmGenesisConfig, ExecutionStatus, GenesisAccount,
    GenesisStorage, Word,
};
use selendra_fee_params::{FeeParams, FeeParamsConfig, FeeParamsModule};
use selendra_fee_sponsor::FeeSponsor;
use selendra_fee_tokens::{FeeTokens, FeeTokensConfig};
use selendra_governance::{Governance, GovernanceConfig};
use selendra_interface::common::{RollupHeight, SlotNumber};
use selendra_modules_api::authenticator::SelendraAuthenticator;
use selendra_modules_api::capabilities::{GasEnforcer, TipTo, TransactionAuthenticator};
use selendra_modules_api::test_utils::{
    FeeCallResult, HasGasEnforcer, MockAddress, MockKernel, TestRunner, TestSpec, context_with,
    standard_address,
};
use selendra_modules_api::transaction::UniquenessData;
use selendra_modules_api::{
    Amount, BasicGasMeter, CallTarget, Context, Credential, DispatchCall, EncodeCall, GasMeter,
    GasPrice, GasUnit, Genesis, Hooks, MessageCodec, OperatingMode, Percent, Spec, TxDetails,
};
use selendra_operator_incentives::{OperatorIncentives, OperatorIncentivesConfig};
use selendra_price_oracle::{PriceOracle, PriceOracleConfig};
use selendra_primitives::EthereumAddress;
use selendra_prover_incentives::{ProverIncentives, ProverIncentivesConfig};
use selendra_sequencer_registry::{SequencerRegistry, SequencerRegistryConfig};
use selendra_state::{ArrayWitness, CheckpointVersions, TxScratchpad};
use sol::{Reverts, Router, Token};

type S = TestSpec;
type Address20 = <S as Spec>::Address;

/// The modules the enforcer touches, then the chain info and the EVM (genesis runs in field
/// order): the runtime of `tests/fees.rs`.
#[derive(Clone, Default, DispatchCall, MessageCodec, Genesis, Hooks)]
struct Rt<S: Spec> {
    governance: Governance<S>,
    bank: Bank<S>,
    fee_params: FeeParamsModule<S>,
    sequencer_registry: SequencerRegistry<S>,
    operator_incentives: OperatorIncentives<S>,
    prover_incentives: ProverIncentives<S>,
    price_oracle: PriceOracle<S>,
    fee_tokens: FeeTokens<S>,
    fee_sponsor: FeeSponsor<S>,
    test_chain_info: TestChainInfo<S>,
    evm: Evm<S, TestChainInfo<S>>,
}

impl<S: Spec> HasGasEnforcer<S> for Rt<S> {
    fn gas_enforcer(&mut self) -> impl GasEnforcer<S> {
        FeeEnforcer::new(
            &mut self.bank,
            &self.fee_tokens,
            &mut self.fee_sponsor,
            &self.fee_params,
            &self.operator_incentives,
            &mut self.prover_incentives,
            &mut self.sequencer_registry,
        )
    }
}

type Runner = TestRunner<S, Rt<S>>;
type Call = <Rt<S> as DispatchCall>::Decodable;
type Auth =
    SelendraAuthenticator<S, eth::TestRuntime, eth::Versions, selendra_evm::RlpAuthenticator>;

const A: u8 = 1;
const SEQ: u8 = 10;
const OP: u8 = 50;
const T: u8 = 90;

fn addr(byte: u8) -> Address20 {
    standard_address::<S>(byte)
}

fn price(a: u128, b: u128) -> GasPrice<2> {
    GasPrice::from([Amount::new(a), Amount::new(b)])
}

/// The base fee of the runtime's block: the chain info's `[3, 5]` through the ratio `[1, 1]`.
const BASE_FEE: u128 = 8;

fn genesis(
    evm: EvmGenesisConfig,
    funds: &[(EthereumAddress, u128)],
    fee_params: FeeParams<GasUnit<2>>,
) -> RtGenesisConfig<S> {
    let mut balances: Vec<(Address20, Amount)> = funds
        .iter()
        .map(|(account, amount)| (vm(*account), Amount::new(*amount)))
        .collect();
    balances.extend([A].map(|byte| (addr(byte), Amount::new(1_000_000_000))));
    balances.push((addr(SEQ), Amount::new(1_500)));
    RtGenesisConfig {
        governance: GovernanceConfig { admin: addr(A) },
        bank: BankConfig {
            gas_token_balances: balances,
            tokens: Vec::new(),
        },
        fee_params: FeeParamsConfig {
            params: fee_params,
            initial_base_fee_per_gas: price(1_000_000_000, 1_000_000_000),
        },
        sequencer_registry: SequencerRegistryConfig {
            seq_rollup_address: addr(SEQ),
            seq_da_address: MockAddress::new([0; 32]),
            seq_bond: Amount::new(1_000),
            minimum_bond: Amount::new(500),
            is_preferred_sequencer: true,
        },
        operator_incentives: OperatorIncentivesConfig {
            reward_address: addr(OP),
        },
        prover_incentives: ProverIncentivesConfig {
            proving_penalty: Amount::ZERO,
            minimum_bond: Amount::new(100),
            initial_provers: Vec::new(),
        },
        price_oracle: PriceOracleConfig { feeds: Vec::new() },
        fee_tokens: FeeTokensConfig {
            tokens: Vec::new(),
            treasury: addr(T),
        },
        fee_sponsor: (),
        test_chain_info: TestChainInfoConfig {
            base_fee: price(3, 5),
            timestamp: 1000,
            chain_id: evm.chain_id,
        },
        evm,
    }
}

fn runner(
    evm: EvmGenesisConfig,
    funds: &[(EthereumAddress, u128)],
    fee_params: FeeParams<GasUnit<2>>,
) -> Runner {
    let mut runner = TestRunner::new(Rt::default(), &genesis(evm, funds, fee_params)).unwrap();
    runner.set_gas(GasUnit::from([Runner::DEFAULT_GAS_LIMIT; 2]), price(3, 5));
    runner
}

/// What the authenticator made of a signed transaction, ready for the enforcer.
struct Prepared {
    call: Call,
    details: TxDetails<S>,
    target: CallTarget,
    context: Context<S>,
    /// The gas the authentication used: charged to the call's meter first.
    pre_exec: GasUnit<2>,
}

fn pre_exec_state(gas_price: GasPrice<2>) -> selendra_modules_api::PreExecWorkingSet<S> {
    use selendra_interface::common::VisibleSlotNumber;
    let storage = selendra_modules_api::test_utils::TestStorage::default().commit_with(|state| {
        MockKernel::write_versions(
            state,
            CheckpointVersions {
                true_slot_number: SlotNumber::new(5),
                visible_slot_number: VisibleSlotNumber::new_dangerous(5),
                rollup_height: RollupHeight::new(5),
            },
        );
    });
    let checkpoint = MockKernel::checkpoint(storage, ArrayWitness::default());
    selendra_modules_api::PreExecWorkingSet::new(
        TxScratchpad::new(checkpoint),
        BasicGasMeter::new_with_gas(GasUnit::from([u64::MAX; 2]), gas_price),
    )
}

fn prepare(raw: &[u8]) -> Prepared {
    let mut state = pre_exec_state(price(3, 5));
    let output = Auth::authenticate(&eth::baked(raw), CHAIN_ID, &mut state).unwrap();
    let TestCall::Evm(message) = output.call else {
        panic!("not an EVM call");
    };
    let CallMessage::Rlp(rlp) = &message else {
        panic!("not an Rlp call");
    };
    let credential = output.auth_data.credential().clone();
    let Credential::Secp256k1(signer) = &credential else {
        panic!("not a secp256k1 credential");
    };
    let context = context_with::<S>(vm(signer.ethereum_address()), credential, addr(SEQ))
        .with_uniqueness(UniquenessData::Nonce(rlp.nonce()))
        .with_tx_hash(next_tx_hash());
    Prepared {
        call: <Rt<S> as EncodeCall<EvmModule>>::to_decodable(message.clone()),
        target: message.call_target(),
        details: output.tx.0,
        context,
        pre_exec: state.gas_info().gas_used,
    }
}

/// Runs the transaction through the enforcer: the reservation, the authentication's gas, the call
/// and the settlement, in Operator mode with the tip to the sequencer.
fn run(runner: &mut Runner, raw: &[u8]) -> anyhow::Result<FeeCallResult<S>> {
    let prepared = prepare(raw);
    let sequencer = addr(SEQ);
    runner.call_with_fees_after_pre_exec(
        prepared.details,
        prepared.target,
        prepared.call,
        &prepared.context,
        TipTo::Sequencer(&sequencer),
        OperatingMode::Operator,
        prepared.pre_exec,
    )
}

fn sel_balance(runner: &mut Runner, address: EthereumAddress) -> u128 {
    runner.query(|rt, state| {
        rt.bank
            .balance_of(TokenHolder::User(vm(address)), &GAS_TOKEN_ID, state)
            .unwrap()
            .get()
    })
}

fn block_env(runner: &mut Runner) -> selendra_evm::EvmBlockEnv {
    runner.query(|rt, state| rt.evm.block_env(state)).unwrap()
}

/// What the sequence of transactions was, for a failure message.
#[derive(Debug, Clone)]
struct Sent {
    signer: u8,
    nonce: u64,
    kind: Kind,
    to: Option<EthereumAddress>,
    value: u128,
    gas_limit: u64,
    price: u128,
    priority: u128,
}

/// A signed transaction to send.
#[derive(Debug, Clone)]
struct Tx {
    signer: u8,
    kind: Kind,
    to: Option<EthereumAddress>,
    value: u128,
    data: Vec<u8>,
    gas_limit: u64,
    /// The gas price, or the maximum fee per gas.
    price: u128,
    /// The maximum priority fee per gas (an EIP-1559 transaction's; the price for the others).
    priority: u128,
    access: Vec<(EthereumAddress, Vec<u8>)>,
}

impl Tx {
    fn new(signer: u8, kind: Kind, to: Option<EthereumAddress>, gas_limit: u64) -> Self {
        Self {
            signer,
            kind,
            to,
            value: 0,
            data: Vec::new(),
            gas_limit,
            price: 30,
            priority: 2,
            access: Vec::new(),
        }
    }

    /// The price `GASPRICE` shows and the sender pays at most per gas: the gas price (legacy and
    /// EIP-2930), or `min(max fee, base fee + max priority fee)`.
    fn effective(&self) -> u128 {
        match self.kind {
            Kind::Legacy | Kind::Eip2930 => self.price,
            Kind::Eip1559 => self.price.min(BASE_FEE + self.priority),
        }
    }

    fn pricing(&self) -> Pricing {
        match self.kind {
            Kind::Legacy => Pricing::Legacy(self.price),
            Kind::Eip2930 => Pricing::Eip2930(self.price),
            Kind::Eip1559 => Pricing::Eip1559 {
                max_fee: self.price,
                priority: self.priority,
            },
        }
    }
}

/// The receipt a transaction that ran should leave.
struct Expected {
    kind: Kind,
    success: bool,
    cumulative: u64,
    logs: Vec<Log>,
}

/// The receipt leaf alloy makes for a transaction of this kind: the type byte of the kind (none
/// for legacy), then the receipt's RLP.
fn receipt_leaf(kind: Kind, success: bool, cumulative: u64, logs: &[Log]) -> Vec<u8> {
    let receipt = Receipt {
        status: success.into(),
        cumulative_gas_used: cumulative,
        logs: logs.to_vec(),
    };
    let with_bloom = receipt.with_bloom();
    match kind {
        Kind::Legacy => ReceiptEnvelope::Legacy(with_bloom),
        Kind::Eip2930 => ReceiptEnvelope::Eip2930(with_bloom),
        Kind::Eip1559 => ReceiptEnvelope::Eip1559(with_bloom),
    }
    .encoded_2718()
}

/// Selendra's fee runtime and plain revm side by side, for signed transactions.
struct RlpDuo {
    runner: Runner,
    plain: plain::Plain,
    nonces: BTreeMap<u8, u64>,
    known: BTreeSet<EthereumAddress>,
    /// The accounts whose SEL is not compared: the signers and the coinbase.
    fee_payers: BTreeSet<EthereumAddress>,
    cumulative: u64,
    expected: Vec<Expected>,
    sent: Vec<Sent>,
}

/// The EVM genesis with the contracts of `duo`'s world as accounts: their code, nonce and
/// non-zero storage, as plain revm holds them.
fn seeded(duo: &Duo, w: &World) -> EvmGenesisConfig {
    let plain = duo.plain.accounts();
    let mut config = common::evm_config();
    config.coinbase = eth_address(duo::COINBASE);
    for contract in [
        w.token_a, w.token_b, w.pair, w.router, w.factory, w.reverts, w.events, w.values,
    ] {
        let account = &plain[&Address::from(contract)];
        config.accounts.push(GenesisAccount {
            address: contract,
            nonce: account.nonce,
            code: selendra_evm::Code::new(account.code.to_vec()).unwrap(),
            storage: GenesisStorage(
                account
                    .storage
                    .iter()
                    .filter(|(_, value)| !value.is_zero())
                    .map(|(slot, value)| (Word::from(*slot), Word::from(*value)))
                    .collect(),
            ),
        });
    }
    config
}

/// The differential world as the genesis of a fee runtime, with plain revm in the same state.
fn rlp_world() -> (RlpDuo, World) {
    let (duo, w) = world();
    let config = seeded(&duo, &w);
    let accounts = duo.plain.accounts();
    let signers = [key_address(1), key_address(2), eoa3()];
    let funds: Vec<(EthereumAddress, u128)> = signers
        .iter()
        .map(|account| {
            let balance = accounts[&Address::from(*account)].balance;
            (*account, u128::try_from(balance).unwrap())
        })
        .collect();
    let mut runner = runner(config, &funds, common::fee_params());
    let mut plain = duo.plain;
    let block = block_env(&mut runner);
    plain.set_block(&block);
    let mut rlp = RlpDuo {
        runner,
        plain,
        nonces: BTreeMap::new(),
        known: signers.into_iter().collect(),
        fee_payers: [key_address(1), key_address(2), eth_address(duo::COINBASE)]
            .into_iter()
            .collect(),
        cumulative: 0,
        expected: Vec::new(),
        sent: Vec::new(),
    };
    rlp.known.extend([
        w.token_a, w.token_b, w.pair, w.router, w.factory, w.reverts, w.events, w.values,
    ]);
    rlp.sync_block_hashes();
    (rlp, w)
}

impl RlpDuo {
    fn sync_block_hashes(&mut self) {
        let number = block_env(&mut self.runner).number;
        for n in number.saturating_sub(256)..number {
            let hash = self
                .runner
                .query(|rt, state| rt.evm.block_hash(n, state))
                .unwrap()
                .map_or(B256::ZERO, Into::into);
            self.plain.set_block_hash(n, hash);
        }
    }

    fn fail(&self, what: String) -> String {
        let mut text = format!("{what}\nthe transactions so far:\n");
        for (i, s) in self.sent.iter().enumerate() {
            text += &format!("  #{i} {s:?}\n");
        }
        text
    }

    /// Sends a signed transaction to both sides and compares them (see the module docs).
    fn send(&mut self, tx: &Tx) -> Result<PlainOutcome, String> {
        let nonce = self.nonces.get(&tx.signer).copied().unwrap_or(0);
        self.nonces.insert(tx.signer, nonce + 1);
        let sender = key_address(usize::from(tx.signer));
        self.known.extend(tx.to);
        self.sent.push(Sent {
            signer: tx.signer,
            nonce,
            kind: tx.kind,
            to: tx.to,
            value: tx.value,
            gas_limit: tx.gas_limit,
            price: tx.price,
            priority: tx.priority,
        });

        let p = P {
            kind: tx.kind,
            nonce,
            gas_limit: tx.gas_limit,
            price: tx.price,
            priority: if tx.kind == Kind::Eip1559 {
                tx.priority
            } else {
                tx.price
            },
            to: tx.to.map(|to| *to.as_bytes()),
            value: tx.value,
            data: tx.data.clone(),
            access: tx
                .access
                .iter()
                .map(|(address, slots)| {
                    (
                        *address.as_bytes(),
                        slots.iter().map(|n| eth::word(*n)).collect(),
                    )
                })
                .collect(),
        };
        let raw = build(&p, CHAIN_ID, secret(tx.signer)).raw;

        let (plain_before, ours_before) = (
            self.plain.balance_of(Address::from(sender)),
            sel_balance(&mut self.runner, sender),
        );
        let plain_access: Vec<(Address, Vec<B256>)> = tx
            .access
            .iter()
            .map(|(address, slots)| {
                (
                    Address::from(*address),
                    slots.iter().map(|n| B256::from(eth::word(*n))).collect(),
                )
            })
            .collect();
        let outcome = self.plain.run_signed(
            Address::from(sender),
            nonce,
            tx.to.map(Address::from),
            tx.value,
            &tx.data,
            tx.gas_limit,
            tx.pricing(),
            &plain_access,
        );
        let PlainOutcome::Ran {
            status,
            gas_used,
            logs,
            created,
            ..
        } = &outcome
        else {
            return Err(self.fail(format!("plain revm refused the transaction: {outcome:?}")));
        };
        let result = match run(&mut self.runner, &raw) {
            Ok(result) if result.call.is_committed() => result,
            Ok(result) => {
                return Err(self.fail(format!(
                    "plain revm ran the transaction ({status:?}), Selendra's call did not \
                     commit: {:?}",
                    result.call.outcome
                )));
            }
            Err(error) => {
                return Err(self.fail(format!(
                    "plain revm ran the transaction ({status:?}), Selendra refused it: {error:?}"
                )));
            }
        };
        let status_here = match status {
            PlainStatus::Success => ExecutionStatus::Success,
            PlainStatus::Revert => ExecutionStatus::Revert,
            PlainStatus::Halt(_) => ExecutionStatus::Halt,
        };
        self.cumulative += gas_used;
        let created = (tx.to.is_none() && status_here == ExecutionStatus::Success)
            .then(|| created.map(EthereumAddress::from))
            .flatten();
        self.known.extend(created);

        // D1: the call pays exactly its EVM gas.
        if result.call.gas_used != charged(*gas_used) {
            return Err(self.fail(format!(
                "the gas charged is {:?}, but plain revm's {gas_used} EVM gas make {:?}",
                result.call.gas_used,
                charged(*gas_used)
            )));
        }
        #[cfg(feature = "native")]
        {
            let event = common::executed(sender, tx.to, created, status_here, *gas_used);
            let events = result.call.events_of::<selendra_evm::Event>();
            if events != [&event] {
                return Err(self.fail(format!(
                    "the Executed event is {events:?}, plain revm's make {event:?}"
                )));
            }
        }
        self.expected.push(Expected {
            kind: tx.kind,
            success: status_here == ExecutionStatus::Success,
            cumulative: self.cumulative,
            logs: logs.clone(),
        });

        // The sender: it paid the value, and the fee between the base share and the price.
        let (plain_after, ours_after) = (
            self.plain.balance_of(Address::from(sender)),
            sel_balance(&mut self.runner, sender),
        );
        let value = U256::from(tx.value);
        let plain_paid = plain_before - plain_after;
        let ours_paid = U256::from(ours_before - ours_after);
        let expected_plain = value + U256::from(*gas_used) * U256::from(tx.effective());
        if plain_paid != expected_plain {
            return Err(self.fail(format!(
                "plain revm's sender paid {plain_paid}, expected value + gas × effective price \
                 = {expected_plain}"
            )));
        }
        let (least, most) = (
            value + U256::from(*gas_used) * U256::from(BASE_FEE),
            expected_plain,
        );
        if ours_paid < least || ours_paid > most {
            return Err(self.fail(format!(
                "Selendra's sender paid {ours_paid}, not within [{least}, {most}] (value + gas \
                 × base fee, value + gas × effective price)"
            )));
        }
        self.compare_state().map_err(|d| self.fail(d))?;
        Ok(outcome)
    }

    /// Every account either side touched, but the SEL of the signers and the coinbase.
    fn compare_state(&mut self) -> Result<(), String> {
        let plain = self.plain.accounts();
        let hand: BTreeSet<EthereumAddress> = duo::hand_assembled()
            .into_iter()
            .map(|(address, _)| address)
            .collect();
        self.known.extend(
            plain
                .keys()
                .copied()
                .map(EthereumAddress::from)
                .filter(|address| !hand.contains(address)),
        );
        let known: Vec<EthereumAddress> = self.known.iter().copied().collect();
        for address in known {
            let theirs = plain
                .get(&Address::from(address))
                .cloned()
                .unwrap_or_default();
            if !self.fee_payers.contains(&address) {
                let ours = sel_balance(&mut self.runner, address);
                if U256::from(ours) != theirs.balance {
                    return Err(format!(
                        "the SEL balance of {address} is {ours} in Selendra, {} in plain revm",
                        theirs.balance
                    ));
                }
            }
            let record = self
                .runner
                .query(|rt, state| rt.evm.account(&address, state))
                .unwrap();
            let code = match &record {
                Some(record) if record.code_hash != selendra_evm::KECCAK_EMPTY => self
                    .runner
                    .query(|rt, state| rt.evm.code(&record.code_hash, state))
                    .unwrap()
                    .ok_or_else(|| format!("{address}: its code is not stored"))?
                    .as_bytes()
                    .to_vec(),
                _ => Vec::new(),
            };
            if code != theirs.code.to_vec() {
                return Err(format!(
                    "the code of {address} is 0x{} in Selendra, 0x{} in plain revm",
                    alloy_primitives::hex::encode(&code),
                    alloy_primitives::hex::encode(&theirs.code)
                ));
            }
            let our_nonce = record.map_or(0, |record| record.nonce);
            if our_nonce != theirs.nonce {
                return Err(format!(
                    "the nonce of {address} is {our_nonce} in Selendra, {} in plain revm",
                    theirs.nonce
                ));
            }
            for (slot, value) in &theirs.storage {
                let ours: U256 = self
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
        Ok(())
    }

    /// Ends the block and compares its receipts with plain revm's through the EVM header: the
    /// receipts root over the receipt leaves built from plain revm's status, cumulative gas and
    /// logs, the logs bloom and the gas used.
    fn end_block(&mut self) -> Result<(), String> {
        let number = block_env(&mut self.runner).number;
        self.runner.next_block();
        let header = self.runner.query(|rt, state| rt.evm.head(state)).unwrap();
        let leaves: Vec<Vec<u8>> = self
            .expected
            .iter()
            .map(|e| receipt_leaf(e.kind, e.success, e.cumulative, &e.logs))
            .collect();
        let logs = self.expected.iter().flat_map(|e| &e.logs);
        if header.number != number
            || header.receipts_root != block::root(&leaves)
            || header.logs_bloom != block::bloom_of(logs).0.0
            || header.gas_used != self.expected.last().map_or(0, |e| e.cumulative)
        {
            return Err(self.fail(format!(
                "block {number}: the header's receipts root is {:?}, gas used {}; plain \
                 revm's {} receipts make root {:?}",
                header.receipts_root,
                header.gas_used,
                self.expected.len(),
                block::root(&leaves),
            )));
        }
        self.expected.clear();
        Ok(())
    }

    fn storage(&mut self, address: EthereumAddress, slot: u8) -> U256 {
        self.runner
            .query(|rt, state| {
                rt.evm
                    .storage_at(&address, &Word::from(U256::from(slot)), state)
            })
            .unwrap()
            .into()
    }
}

/// A legacy transfer, an EIP-2930 token transfer with an access list, an EIP-1559 call with a tip
/// that stores `tx.gasprice`, an EIP-1559 swap, a creation, a revert, an out-of-gas halt and a
/// legacy transfer to a new account, through the authenticator and the fee enforcer: the same
/// outcome, EVM gas, logs and state as plain revm, and the fee the sender paid within its
/// bounds.
#[test]
fn signed_transactions_agree_with_plain_revm() {
    let (mut rlp, w) = rlp_world();
    let (k1, k2) = (key_address(1), key_address(2));
    let token = |amount: u128| {
        Token::transferCall {
            to: sol_address(k1),
            amount: U256::from(amount * UNIT),
        }
        .abi_encode()
    };
    let mut legacy = Tx::new(1, Kind::Legacy, Some(eoa3()), 21_000);
    legacy.value = 1_000;
    legacy.price = 20;

    let mut listed = Tx::new(2, Kind::Eip2930, Some(w.token_a), 150_000);
    listed.data = token(3);
    listed.price = 11;
    listed.access = vec![
        (w.token_a, vec![0, 1]),
        (w.token_a, vec![1]),
        (eoa3(), vec![]),
        (w.pair, vec![]),
    ];

    let mut recorded = Tx::new(1, Kind::Eip1559, Some(w.values), 400_000);
    recorded.data = sol::BlockValues::recordCall {}.abi_encode();
    recorded.price = 30;
    recorded.priority = 2;

    let mut swap = Tx::new(2, Kind::Eip1559, Some(w.router), 300_000);
    swap.data = Router::swapExactTokensForTokensCall {
        amountIn: U256::from(100 * UNIT),
        amountOutMin: U256::ZERO,
        path: vec![sol_address(w.token_a), sol_address(w.token_b)],
        to: sol_address(k2),
    }
    .abi_encode();
    swap.priority = 1;

    let mut create = Tx::new(1, Kind::Eip1559, None, 2_000_000);
    create.data = sol::creation(sol::EVENTS);

    let mut reverts = Tx::new(2, Kind::Eip1559, Some(w.reverts), 100_000);
    reverts.data = Reverts::reasonCall {}.abi_encode();

    let mut burns = Tx::new(1, Kind::Eip2930, Some(w.reverts), 100_000);
    burns.data = Reverts::burnCall {}.abi_encode();
    burns.price = 9;
    burns.access = vec![(w.reverts, vec![0])];

    let mut fresh = Tx::new(2, Kind::Legacy, Some(eth_address(0x91)), 21_000);
    fresh.value = 1;
    fresh.price = 8;

    let mut tally = Vec::new();
    for tx in [
        &legacy, &listed, &recorded, &swap, &create, &reverts, &burns, &fresh,
    ] {
        let outcome = rlp
            .send(tx)
            .unwrap_or_else(|difference| panic!("{tx:?}: {difference}"));
        let PlainOutcome::Ran { status, .. } = &outcome else {
            unreachable!()
        };
        tally.push(status.clone());
    }
    // It meets a success, a revert and a halt.
    assert!(tally.contains(&PlainStatus::Success));
    assert!(tally.contains(&PlainStatus::Revert));
    assert!(tally.iter().any(|s| matches!(s, PlainStatus::Halt(_))));

    // A contract that stores `tx.gasprice` stores the effective price: `min(30, 8 + 2)`.
    assert_eq!(recorded.effective(), 10);
    assert_eq!(rlp.storage(w.values, 4), U256::from(10));
    let theirs = rlp.plain.accounts()[&Address::from(w.values)].storage[&U256::from(4)];
    assert_eq!(theirs, U256::from(10));
    rlp.end_block().unwrap();
}

// -------------------------------------------------------------------------------------------
// P7-86: the per-transaction cap

/// A contract that burns a known amount of gas: reads a 32-byte word `n` from the call data and
/// loops `n` times, `27 + 40 n` gas in all (6 for the first two instructions, 40 an iteration, 21
/// to leave).
///
/// ```text
/// PUSH1 0 CALLDATALOAD
/// loop(3):  JUMPDEST DUP1 ISZERO PUSH1 end JUMPI PUSH1 1 SWAP1 SUB PUSH1 3 JUMP
/// end(16):  JUMPDEST STOP
/// ```
const BURNER: [u8; 18] =
    alloy_primitives::hex!("600035" "5b8015" "601057" "600190" "03" "600356" "5b00");

/// `max_tx_gas` in the P7-86 tests: the per-transaction cap, far below the block's limit and 2^24.
const CAP: u64 = 12_000_000;

/// A runtime where `burner` holds [`BURNER`] and the per-transaction cap is [`CAP`].
fn capped_runner(sender: EthereumAddress, burner: EthereumAddress) -> Runner {
    let mut config = common::evm_config();
    config.accounts = vec![common::predeploy(
        burner,
        selendra_evm::Code::new(BURNER.to_vec()).unwrap(),
    )];
    let fee_params = FeeParams::new(
        GasUnit::from([100_000_000_000; 2]),
        GasUnit::from([CAP; 2]),
        GasUnit::from([500_000; 2]),
        common::price(100_000_000, 100_000_000),
        48,
        2,
        Percent::new(10).unwrap(),
    )
    .unwrap();
    let mut runner = runner(config, &[(sender, duo::RICH)], fee_params);
    let block = block_env(&mut runner);
    // The cap is `max_tx_gas` through the ratio [1, 1]; the block's limit is far above it.
    assert_eq!(
        (block.gas_limit, block.tx_gas_cap),
        (100_000_000_000, 12_000_000)
    );
    assert!(block.tx_gas_cap < selendra_evm::MAX_EVM_TX_GAS);
    runner
}

/// An EIP-1559 call of [`BURNER`] looping `n` times (max fee 30, tip 2: effective price 10), signed
/// by key 1: its parameters, its bytes and the EVM gas it needs. The call data is the word `n` (3
/// non-zero bytes, 29 zero ones).
fn burn(burner: EthereumAddress, nonce: u64, n: u64, gas_limit: u64) -> (P, Vec<u8>, u64) {
    let mut data = vec![0u8; 32];
    data[24..].copy_from_slice(&n.to_be_bytes());
    let (nonzero, zero) = (3u64, 29u64);
    assert_eq!(data.iter().filter(|b| **b != 0).count(), 3);
    let intrinsic = 21_000 + 4 * zero + 16 * nonzero;
    let p = P {
        kind: Kind::Eip1559,
        nonce,
        gas_limit,
        price: 30,
        priority: 2,
        to: Some(*burner.as_bytes()),
        value: 0,
        data,
        access: Vec::new(),
    };
    let raw = build(&p, CHAIN_ID, secret(1)).raw;
    (p, raw, intrinsic + 27 + 40 * n)
}

/// P7-86: an `Rlp` call whose signed gas limit is above the per-transaction cap
/// `min(max_tx_gas[d] / ratio[d], 2^24)` is refused, not run with the cap. The binding limit is the
/// cap, not the block's: the fee parameters require `max_tx_gas ≤ block_gas_limit`, so with valid
/// parameters the block limit never binds. Here the block limit is 10^11, `max_tx_gas` is
/// 12,000,000 (valid), and the call signs 15,000,000 gas (accepted by the authenticator: at most
/// 2^24) for a contract that needs 13,021,191. Plain revm (any fork with the limit under 2^24)
/// runs it to success.
///
/// The refusal is a validation failure: nothing runs, the transaction is not in the EVM block, and
/// the sender pays 21,000 EVM gas × the effective price, 10 (`min(30, 8 + 2)`). **The uniqueness
/// nonce:** the call neither reads nor marks it (the context carries the transaction's). The
/// transaction processing marks it (the authorizer's `mark_tx_attempted`, Phase 8's state
/// transition function; upstream marks before the call, whatever its outcome), and this runtime
/// has no uniqueness module, so nothing here spends it.
#[test]
fn an_rlp_call_above_the_per_transaction_cap_is_refused() {
    let sender = key_address(1);
    let burner = eth_address(0xa1);
    let mut runner = capped_runner(sender, burner);
    let block = block_env(&mut runner);

    // 325,000 iterations: 27 + 40 × 325,000 = 13,000,027 gas, between the cap and the signed
    // limit.
    let signed: u64 = 15_000_000;
    let (p, raw, needs) = burn(burner, 0, 325_000, signed);
    assert_eq!(needs, 13_021_191);
    assert!(CAP < needs && needs < signed && signed <= selendra_evm::MAX_EVM_TX_GAS);
    let (max_fee, priority) = (p.price, p.priority);
    let effective = max_fee.min(BASE_FEE + priority);
    assert_eq!(effective, 10);

    // Plain revm, in the same block, with the gas the transaction signed: it succeeds.
    let mut plain = plain::Plain::new(&block, 1961, 0);
    plain.insert(Address::from(sender), duo::RICH, 0, &[], &[]);
    plain.insert(Address::from(burner), 0, 1, &BURNER, &[]);
    let before = plain.balance_of(Address::from(sender));
    let ran = plain.run_signed(
        Address::from(sender),
        0,
        Some(Address::from(burner)),
        0,
        &p.data,
        signed,
        Pricing::Eip1559 { max_fee, priority },
        &[],
    );
    assert!(
        matches!(
            &ran,
            PlainOutcome::Ran {
                status: PlainStatus::Success,
                gas_used,
                ..
            } if *gas_used == needs
        ),
        "{ran:?}"
    );
    assert_eq!(
        before - plain.balance_of(Address::from(sender)),
        U256::from(needs) * U256::from(effective)
    );

    // Selendra, through the authenticator and the fee enforcer.
    let sender_before = sel_balance(&mut runner, sender);
    let record_before = runner
        .query(|rt, state| rt.evm.account(&burner, state))
        .unwrap();
    let result = run(&mut runner, &raw).unwrap();
    common::assert_rejected(
        &result.call,
        EvmError::GasLimitAboveTxCap {
            gas_limit: signed,
            cap: CAP,
        },
    );
    assert_eq!(result.call.gas_used, charged(21_000));
    #[cfg(feature = "native")]
    assert!(result.call.events_of::<selendra_evm::Event>().is_empty());
    // Gas value 21,000 × 8 = 168,000, and the tip 2,500 bips of it: 210,000 = 21,000 × 10.
    let paid = sender_before - sel_balance(&mut runner, sender);
    assert_eq!(paid, 210_000);
    // Nothing ran: no record for the sender, the contract as it was, no entry in the EVM block.
    assert_eq!(
        runner
            .query(|rt, state| rt.evm.account(&sender, state))
            .unwrap(),
        None
    );
    assert_eq!(
        runner
            .query(|rt, state| rt.evm.account(&burner, state))
            .unwrap(),
        record_before
    );
    runner.next_block();
    let header = runner.query(|rt, state| rt.evm.head(state)).unwrap();
    assert_eq!(header.number, block.number);
    assert_eq!(header.gas_used, 0);
    assert_eq!(header.transactions_root, EMPTY_TRIE_ROOT);
    assert_eq!(header.receipts_root, EMPTY_TRIE_ROOT);
    assert_eq!(header.logs_bloom, [0; 256]);
}

/// P7-86 at the boundary: a signed gas limit equal to the cap runs; one above it is refused.
#[test]
fn an_rlp_call_at_the_per_transaction_cap_runs_and_one_above_is_refused() {
    let sender = key_address(1);
    let burner = eth_address(0xa1);
    let mut runner = capped_runner(sender, burner);

    // 299,000 iterations need 11,981,191 gas: under the cap.
    let (_, at_cap, needs) = burn(burner, 0, 299_000, CAP);
    assert_eq!(needs, 11_981_191);
    let result = run(&mut runner, &at_cap).unwrap();
    assert!(result.call.is_committed(), "{:?}", result.call.outcome);
    assert_eq!(result.call.gas_used, charged(needs));

    let (_, above, _) = burn(burner, 1, 299_000, CAP + 1);
    let result = run(&mut runner, &above).unwrap();
    common::assert_rejected(
        &result.call,
        EvmError::GasLimitAboveTxCap {
            gas_limit: CAP + 1,
            cap: CAP,
        },
    );
    assert_eq!(result.call.gas_used, charged(21_000));
}
