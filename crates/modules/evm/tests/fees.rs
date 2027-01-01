//! Fees for EVM transactions (Phase 7 S6), through the real `FeeEnforcer`: the sender pays, the
//! D6 tip, D1's promise (an Ethereum transaction pays exactly its EVM gas, its native overhead
//! being paid out of it), the base-fee checks, `GASPRICE`, and the explicit sponsorship of an
//! `Execute`.
//!
//! The runtime is the modules the enforcer touches (as `selendra-capabilities`' fee tests) plus
//! the test chain info and the EVM. Genesis (rollup height 1): `A` is the governance admin; `O`
//! owns the sponsorships; `SEQ` is the genesis sequencer; the operator's reward address is `OP`.
//! The burn is 10% and the mode Operator. The runner's gas price equals the chain info's base fee,
//! so the block environment's base fee and the meter's price agree: by default `[3, 5]`, an EVM
//! base fee of 8 (the ratio is `[1, 1]`).
//!
//! Every Ethereum transaction is authenticated by the real `RlpAuthenticator` through
//! `SelendraAuthenticator`, on a pre-execution state at the runner's price; the gas it used is
//! charged to the call's meter before the call (`call_with_fees_after_pre_exec`), as Phase 8's STF
//! will.
//!
//! The expected values are computed by hand from the rule, in each test's comment:
//! `gas_value = gas × base`; `tip = ⌊gas_value × bips / 10,000⌋` (capped by the funds left);
//! `charge = gas_value + tip`; `refund = max_fee − charge`; burn 10% of `gas_value`.
//!
//! **The meter's total of an `Rlp` call** (D1, P7-51) is `g_used × ratio + (u_end − (I × ratio +
//! L))⁺`: the native overhead `u_end` (authentication, hooks, pending entries, event) is absorbed
//! only into the intrinsic gas `I` and the log storage `L`. Each known answer below is derived by
//! hand from the schedule written out (see `hand_u0` and the helpers after it), and asserted
//! on the meter's totals, never only on an event (which only a node keeps).

mod common;
#[path = "common/eth.rs"]
mod eth;

use alloy_primitives::hex;
use common::bytecode::{self, BLOCK_VALUES, FACTORY, LOOP, REVERTER};
use common::{EvmModule, evm_config, execute_message, key, key_address, next_tx_hash, vm};
use eth::{CHAIN_ID, Kind, P, TestCall, VERSION, build, secret};
use proptest::prelude::*;
use selendra_bank::{Bank, BankConfig, GAS_TOKEN_ID, TokenHolder};
use selendra_capabilities::{FeeEnforcer, FeeEnforcerError};
use selendra_evm::test_utils::{TestChainInfo, TestChainInfoConfig};
use selendra_evm::{
    CallMessage, Code, CreationPolicy, EVM_GAS_RATIO, Evm, EvmError, EvmGenesisConfig,
    MAX_CALL_DATA_BYTES, MAX_EVM_TX_GAS, evm_gas_charge, executed_event_reserve, max_leaves_len,
    pending_cost, priority_fee_bips,
};
#[cfg(feature = "native")]
use selendra_evm::{OwnedSelendraTransaction, TxPosition};
use selendra_fee_params::{FeeParamsConfig, FeeParamsModule};
use selendra_fee_sponsor::{
    CallMessage as SponsorCall, FeeSponsor, FeeSponsorError, PayeeRule, Terms, TxPolicy,
    sponsorship_id,
};
use selendra_fee_tokens::{FeeTokens, FeeTokensConfig};
use selendra_governance::{Governance, GovernanceConfig};
use selendra_interface::common::{RollupHeight, SafeVec, SlotNumber};
use selendra_modules_api::authenticator::SelendraAuthenticator;
use selendra_modules_api::capabilities::{GasEnforcer, TipTo, TransactionAuthenticator};
use selendra_modules_api::test_utils::{
    CallResult, FeeCallResult, HasGasEnforcer, MockAddress, MockKernel, TestRunner, TestSpec,
    context_with, standard_address,
};
use selendra_modules_api::transaction::UniquenessData;
use selendra_modules_api::{
    Amount, BasicGasMeter, CallTarget, Context, Credential, DispatchCall, EncodeCall, GasArray,
    GasMeter, GasPrice, GasUnit, Genesis, Hooks, MessageCodec, ModuleInfo, OperatingMode,
    PreExecWorkingSet, PriorityFeeBips, Spec, SponsorshipId, TxDetails,
};
use selendra_operator_incentives::{OperatorIncentives, OperatorIncentivesConfig};
use selendra_price_oracle::{PriceOracle, PriceOracleConfig};
use selendra_primitives::EthereumAddress;
use selendra_prover_incentives::{ProverIncentives, ProverIncentivesConfig};
use selendra_sequencer_registry::{SequencerRegistry, SequencerRegistryConfig};
use selendra_state::{ArrayWitness, CheckpointVersions, TxScratchpad};

type S = TestSpec;
type Address = <S as Spec>::Address;

/// The authenticator the runtime's transactions go through, under the runtime's own spec (so the
/// gas it used is priced by the schedule the call's meter uses).
type Auth =
    SelendraAuthenticator<S, eth::TestRuntime, eth::Versions, selendra_evm::RlpAuthenticator>;

/// The modules the enforcer touches, then the chain info and the EVM (genesis runs in field
/// order).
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

/// The governance admin, the sponsorships' owner, the sequencer, the operator's reward address
/// and the fee token treasury.
const A: u8 = 1;
const O: u8 = 4;
const SEQ: u8 = 10;
const OP: u8 = 50;
const T: u8 = 90;

/// What the funded accounts hold, in SEL base units.
const RICH: u128 = 5_000_000_000_000_000_000_000;
const FUNDS: u128 = 1_000_000_000;

/// The contracts predeployed at genesis.
const BURNER_AT: u8 = 0xa1;
const REVERTER_AT: u8 = 0xa2;
const LOOP_AT: u8 = 0xa3;
const VALUES_AT: u8 = 0xa4;
const FACTORY_AT: u8 = 0xa5;
const LOGGER_AT: u8 = 0xa6;
const BIG_LOGGER_AT: u8 = 0xa7;
/// An account with no code and no balance: a recipient, and a sender who cannot pay.
const BOB: u8 = 0x22;
const BROKE: u8 = 0x99;

/// A contract that logs its call data: copies it to memory and emits `LOG1` with the topic
/// `0xaa`.
///
/// ```text
/// CALLDATASIZE PUSH1 0 PUSH1 0 CALLDATACOPY
/// PUSH1 0xaa CALLDATASIZE PUSH1 0 LOG1 STOP
/// ```
const LOGGER: [u8; 13] = hex!("366000600037" "60aa366000a100");

/// A contract that burns a known amount of gas: reads a 32-byte word `n` from the call data and
/// loops `n` times, `27 + 40 n` gas in all (6 for the first two instructions, 40 an iteration, 21
/// to leave). (An earlier version jumped to a byte that was not a `JUMPDEST` and burned all its
/// gas whenever `n` was not zero: P7-58. `LOOP` is the all-gas case now.)
///
/// ```text
/// PUSH1 0 CALLDATALOAD
/// loop(3):  JUMPDEST DUP1 ISZERO PUSH1 end JUMPI PUSH1 1 SWAP1 SUB PUSH1 3 JUMP
/// end(16):  JUMPDEST STOP
/// ```
const BURNER: [u8; 18] = hex!("600035" "5b8015" "601057" "600190" "03" "600356" "5b00");

/// A contract that logs 20,000 zero bytes: `PUSH2 20000 PUSH1 0 LOG0 STOP`. Its gas, by hand: the
/// pushes 3 + 3, `LOG0` `375 + 8 × 20,000 = 160,375` and the memory to 625 words `3 × 625 + 625² /
/// 512 = 1,875 + 762 = 2,637`: 163,018 in all.
const BIG_LOGGER: [u8; 7] = hex!("614e20" "6000" "a000");
const BIG_LOGGER_GAS: u64 = 6 + 160_375 + 2_637;

fn addr(byte: u8) -> Address {
    standard_address::<S>(byte)
}

fn eth(byte: u8) -> EthereumAddress {
    EthereumAddress::new([byte; 20])
}

fn da(byte: u8) -> MockAddress {
    MockAddress::new([byte; 32])
}

fn price(a: u128, b: u128) -> GasPrice<2> {
    GasPrice::from([Amount::new(a), Amount::new(b)])
}

/// The EVM base fee at `price`: `Σ price[d] × ratio[d]`, by hand for the ratio `[1, 1]`.
const fn base_of(a: u128, b: u128) -> u128 {
    a + b
}

fn charged(gas: u64) -> GasUnit<2> {
    GasUnit::from(evm_gas_charge(gas, EVM_GAS_RATIO).unwrap())
}

fn dims(gas: GasUnit<2>) -> [u64; 2] {
    gas.into()
}

fn contracts_config(policy: CreationPolicy) -> EvmGenesisConfig {
    let account =
        |at: u8, code: &[u8]| common::predeploy(eth(at), Code::new(code.to_vec()).unwrap());
    let mut config = evm_config();
    config.creation_policy = policy;
    config.accounts = vec![
        account(REVERTER_AT, &REVERTER),
        account(LOOP_AT, &LOOP),
        account(VALUES_AT, &BLOCK_VALUES),
        account(FACTORY_AT, &FACTORY),
        account(LOGGER_AT, &LOGGER),
        account(BIG_LOGGER_AT, &BIG_LOGGER),
        account(BURNER_AT, &BURNER),
    ];
    config
}

fn genesis(evm: EvmGenesisConfig, gas_price: GasPrice<2>) -> RtGenesisConfig<S> {
    let evm_funds = [
        (vm(key_address(1)), RICH),
        (vm(key_address(2)), RICH),
        (vm(eth(BOB)), RICH),
    ];
    let mut balances: Vec<(Address, Amount)> = evm_funds
        .into_iter()
        .map(|(address, amount)| (address, Amount::new(amount)))
        .collect();
    balances.extend([A, O].map(|byte| (addr(byte), Amount::new(FUNDS))));
    balances.push((addr(SEQ), Amount::new(1_500)));
    RtGenesisConfig {
        governance: GovernanceConfig { admin: addr(A) },
        bank: BankConfig {
            gas_token_balances: balances,
            tokens: Vec::new(),
        },
        fee_params: FeeParamsConfig {
            params: common::fee_params(),
            initial_base_fee_per_gas: price(1_000_000_000, 1_000_000_000),
        },
        sequencer_registry: SequencerRegistryConfig {
            seq_rollup_address: addr(SEQ),
            seq_da_address: da(0),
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
            base_fee: gas_price,
            timestamp: 1000,
            chain_id: evm.chain_id,
        },
        evm,
    }
}

/// A runner whose gas price is the chain info's base fee: `[a, b]`, an EVM base fee of `a + b`.
fn rig(policy: CreationPolicy, a: u128, b: u128) -> Runner {
    let mut runner = TestRunner::new(
        Rt::default(),
        &genesis(contracts_config(policy), price(a, b)),
    )
    .unwrap();
    runner.set_gas(GasUnit::from([Runner::DEFAULT_GAS_LIMIT; 2]), price(a, b));
    runner
}

/// The default: devnet creation policy, base fee 8 (`[3, 5]`).
fn runner() -> Runner {
    rig(CreationPolicy::Everyone, 3, 5)
}

/// Every holder the tests move SEL between.
fn holders() -> Vec<TokenHolder<S>> {
    let mut holders: Vec<_> = [A, O, SEQ, OP, T]
        .map(|byte| TokenHolder::User(addr(byte)))
        .to_vec();
    holders.extend(
        [key_address(1), key_address(2), eth(BOB), eth(BROKE)]
            .into_iter()
            .chain(
                [
                    BURNER_AT,
                    REVERTER_AT,
                    LOOP_AT,
                    VALUES_AT,
                    FACTORY_AT,
                    LOGGER_AT,
                    BIG_LOGGER_AT,
                ]
                .map(eth),
            )
            .map(|address| TokenHolder::User(vm(address))),
    );
    holders.push(TokenHolder::Module(*Bank::<S>::default().id()));
    holders.push(TokenHolder::Module(*SequencerRegistry::<S>::default().id()));
    holders.push(TokenHolder::Module(*ProverIncentives::<S>::default().id()));
    holders.push(ProverIncentives::<S>::default().reward_pool());
    holders.push(TokenHolder::Module(*FeeSponsor::<S>::default().id()));
    holders
}

fn bal_of(runner: &mut Runner, holder: TokenHolder<S>) -> u128 {
    runner.query(|rt, state| {
        rt.bank
            .balance_of(holder, &GAS_TOKEN_ID, state)
            .unwrap()
            .get()
    })
}

fn balance(runner: &mut Runner, address: EthereumAddress) -> u128 {
    bal_of(runner, TokenHolder::User(vm(address)))
}

fn sel(runner: &mut Runner, byte: u8) -> u128 {
    bal_of(runner, TokenHolder::User(addr(byte)))
}

fn bank_account(runner: &mut Runner) -> u128 {
    bal_of(runner, TokenHolder::Module(*Bank::<S>::default().id()))
}

fn supply(runner: &mut Runner) -> u128 {
    runner.query(|rt, state| {
        rt.bank
            .total_supply(&GAS_TOKEN_ID, state)
            .unwrap()
            .unwrap()
            .get()
    })
}

fn assert_supply_is_the_sum(runner: &mut Runner) {
    let sum: u128 = holders()
        .into_iter()
        .map(|holder| bal_of(runner, holder))
        .sum();
    assert_eq!(supply(runner), sum);
}

/// What the enforcer can write: every balance and the supply.
fn snapshot(runner: &mut Runner) -> (Vec<u128>, u128) {
    let balances = holders()
        .into_iter()
        .map(|holder| bal_of(runner, holder))
        .collect();
    (balances, supply(runner))
}

// -------------------------------------------------------------------------------------------
// Authenticating and running a transaction

/// The height-5 pre-execution state at `gas_price` (the authenticator reads the price).
fn pre_exec_state(gas_price: GasPrice<2>) -> PreExecWorkingSet<S> {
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
    PreExecWorkingSet::new(
        TxScratchpad::new(checkpoint),
        BasicGasMeter::new_with_gas(GasUnit::from([u64::MAX; 2]), gas_price),
    )
}

/// What the authenticator made of a signed Ethereum transaction, ready for the runner.
struct Prepared {
    /// The call (`Rlp`), as the runtime's call.
    call: Call,
    /// The details the authenticator made.
    details: TxDetails<S>,
    target: CallTarget,
    context: Context<S>,
    /// The gas the authentication used: charged to the call's meter first.
    pre_exec: GasUnit<2>,
    sender: EthereumAddress,
    raw: Vec<u8>,
}

fn evm_call(message: CallMessage) -> Call {
    <Rt<S> as EncodeCall<EvmModule>>::to_decodable(message)
}

/// Authenticates `raw` at the gas price `gas_price`, expecting the chain ID `chain_id`.
fn authenticate_on(raw: &[u8], chain_id: u64, gas_price: GasPrice<2>) -> Prepared {
    let mut state = pre_exec_state(gas_price);
    let output = Auth::authenticate(&eth::baked(raw), chain_id, &mut state).unwrap();
    let TestCall::Evm(message) = output.call else {
        panic!("not an EVM call");
    };
    let CallMessage::Rlp(tx) = &message else {
        panic!("not an Rlp call");
    };
    let credential = output.auth_data.credential().clone();
    let Credential::Secp256k1(signer) = &credential else {
        panic!("not a secp256k1 credential");
    };
    let sender = signer.ethereum_address();
    let context = context_with::<S>(vm(sender), credential, addr(SEQ))
        .with_uniqueness(UniquenessData::Nonce(tx.nonce()))
        .with_tx_hash(next_tx_hash());
    Prepared {
        call: evm_call(message.clone()),
        target: message.call_target(),
        details: output.tx.0,
        context,
        pre_exec: state.gas_info().gas_used,
        sender,
        raw: raw.to_vec(),
    }
}

/// Signs `p` with key `signer` and authenticates it at `gas_price`.
fn authenticate(p: &P, signer: u8, gas_price: GasPrice<2>) -> Prepared {
    authenticate_on(&build(p, CHAIN_ID, secret(signer)).raw, CHAIN_ID, gas_price)
}

/// Runs a prepared transaction through the enforcer: the reservation, the pre-execution gas, the
/// call and the settlement, in Operator mode with the tip to the sequencer.
fn run(runner: &mut Runner, tx: &Prepared) -> anyhow::Result<FeeCallResult<S>> {
    let sequencer = addr(SEQ);
    runner.call_with_fees_after_pre_exec(
        tx.details.clone(),
        tx.target,
        tx.call.clone(),
        &tx.context,
        TipTo::Sequencer(&sequencer),
        OperatingMode::Operator,
        tx.pre_exec,
    )
}

fn enforcer_error(error: &anyhow::Error) -> &FeeEnforcerError {
    error
        .downcast_ref::<FeeEnforcerError>()
        .unwrap_or_else(|| panic!("not a FeeEnforcerError: {error:?}"))
}

/// A signed transfer of `value` to `to` with the given fee fields.
fn transfer(kind: Kind, nonce: u64, to: u8, value: u128, price: u128, priority: u128) -> P {
    P {
        nonce,
        to: Some([to; 20]),
        value,
        price,
        priority,
        ..P::new(kind)
    }
}

/// The gas the EVM reported, from the `Executed` event (only a node keeps events).
fn executed_gas(result: &CallResult<S>) -> Option<u64> {
    #[cfg(feature = "native")]
    {
        result
            .events_of::<selendra_evm::Event>()
            .into_iter()
            .find_map(|event| match event {
                selendra_evm::Event::Executed { gas_used, .. } => Some(*gas_used),
                _ => None,
            })
    }
    #[cfg(not(feature = "native"))]
    {
        let _ = result;
        None
    }
}

/// What a settlement of a meter that used `total` gas at the price `[a, b]` pays, by hand: the
/// base fee's value `total[0] × a + total[1] × b`, the tip `⌊value × bips / 10,000⌋` capped by what
/// the reservation has left, and the charge (their sum).
fn charge_for(total: [u64; 2], a: u128, b: u128, bips: u64, max_fee: u128) -> (u128, u128, u128) {
    let value = u128::from(total[0]) * a + u128::from(total[1]) * b;
    let tip = (value * u128::from(bips) / 10_000).min(max_fee - value);
    (value, tip, value + tip)
}

// -------------------------------------------------------------------------------------------
// 1. The sender pays

/// A 21,000-gas transfer of each type, with gas limit exactly 21,000, at the base fee 8 (`[3,
/// 5]`), with the authentication's gas charged to the call's meter first. By hand:
///
/// ```text
/// gas_value = 21,000 × 8 = 168,000
///
/// legacy, gas price 20:   t = min(20, 20 − 8) = 12; bips = ⌊12 × 10,000 / 8⌋ = 15,000
///   tip = ⌊168,000 × 15,000 / 10,000⌋ = 252,000; charge = 420,000 = 21,000 × 20 (the price)
///   max_fee = 21,000 × 20 = 420,000; refund = 0
/// EIP-2930, gas price 11: t = 3; bips = ⌊3 × 10,000 / 8⌋ = 3,750
///   tip = ⌊168,000 × 3,750 / 10,000⌋ = 63,000; charge = 231,000 = 21,000 × 11; refund = 0
/// EIP-1559, max 30, priority 2: t = min(2, 22) = 2; bips = ⌊20,000 / 8⌋ = 2,500
///   tip = ⌊168,000 × 2,500 / 10,000⌋ = 42,000; charge = 210,000
///   max_fee = 21,000 × 30 = 630,000; refund = 420,000
///
/// burn = 10% of the base share (168,000): reward = 90% = 151,200 to OP, burned 16,800.
/// ```
///
/// The sender's balance falls by `value + charge`, the recipient's rises by `value`, the supply
/// falls by the burn, and the tip is the sequencer's reward: it stays in the bank's account.
#[test]
fn the_sender_pays_its_evm_gas_and_the_tip() {
    let value = 777u128;
    for (kind, fee, priority, bips, tip, signer) in [
        (Kind::Legacy, 20u128, 20u128, 15_000u64, 252_000u128, 1u8),
        (Kind::Eip2930, 11, 11, 3_750, 63_000, 2),
        (Kind::Eip1559, 30, 2, 2_500, 42_000, 1),
    ] {
        let mut runner = runner();
        let p = transfer(kind, 0, BOB, value, fee, priority);
        let tx = authenticate(&p, signer, price(3, 5));
        assert_eq!(tx.details.max_priority_fee_bips, PriorityFeeBips(bips));
        assert_eq!(tx.details.max_fee, Amount::new(21_000 * fee));
        assert!(
            tx.pre_exec != GasUnit::ZEROED,
            "the authentication used gas"
        );
        let (sender_before, bob_before) = (
            balance(&mut runner, tx.sender),
            balance(&mut runner, eth(BOB)),
        );
        let (supply_before, bank_before, op_before) = (
            supply(&mut runner),
            bank_account(&mut runner),
            sel(&mut runner, OP),
        );

        let result = run(&mut runner, &tx).unwrap();
        assert!(
            result.call.is_committed(),
            "{kind:?}: {:?}",
            result.call.outcome
        );

        // D1: it pays exactly its 21,000 EVM gas.
        assert_eq!(result.call.gas_used, charged(21_000), "{kind:?}");
        if let Some(gas) = executed_gas(&result.call) {
            assert_eq!(gas, 21_000);
        }
        assert_eq!(
            result.consumption.base_fee_value().amount(),
            Amount::new(168_000)
        );
        assert_eq!(result.consumption.priority_fee().amount(), Amount::new(tip));
        assert_eq!(result.outcome.sequencer_reward().amount(), Amount::new(tip));

        let charge = 168_000 + tip;
        assert_eq!(charge, 21_000 * fee.min(8 + priority.min(fee - 8)));
        let max_fee = 21_000 * fee;
        assert_eq!(
            balance(&mut runner, tx.sender),
            sender_before - value - charge,
            "{kind:?}"
        );
        assert_eq!(balance(&mut runner, eth(BOB)), bob_before + value);
        assert_eq!(sel(&mut runner, OP), op_before + 151_200);
        assert_eq!(supply(&mut runner), supply_before - 16_800);
        assert_eq!(bank_account(&mut runner), bank_before + tip);
        assert!(charge <= max_fee);
        assert_supply_is_the_sum(&mut runner);
    }
}

// -------------------------------------------------------------------------------------------
// 2. D1's promise

/// The reserve of the call's own work at an effective gas limit `gas_limit` for a transaction of
/// `len` signed bytes: the event and the pending entries, per dimension.
fn reserve(len: usize, gas_limit: u64) -> [u64; 2] {
    let leaves = max_leaves_len(u64::try_from(len).unwrap(), gas_limit);
    dims(
        executed_event_reserve::<S>()
            .checked_combine(pending_cost::<S>(leaves))
            .unwrap(),
    )
}

/// An Ethereum transaction pays exactly its EVM gas: a transfer with gas limit exactly 21,000,
/// after its authentication's gas was charged to the call's meter, succeeds with 21,000 EVM gas
/// and the meter's total is `21,000 × ratio` in each dimension, whatever the type.
///
/// The lemma: if `Y = u0 + R(gl) − m × ⌊gl / 8⌋ ≤ I × ratio` (`u0` the gas used at entry, `R` the
/// reserve, `I` the intrinsic gas, here 21,000, `m = min(cache_put_per_byte, 8 × ratio)`), the
/// effective gas limit is the signed one. It holds here, with the placeholder schedule: the overhead is about 7,000 against
/// 21,000. The test checks the premise by hand before it checks the outcome.
#[test]
fn a_transfer_with_gas_limit_exactly_21000_succeeds_for_each_type() {
    for (kind, fee, priority) in [
        (Kind::Legacy, 9, 9),
        (Kind::Eip2930, 9, 9),
        (Kind::Eip1559, 9, 1),
    ] {
        let mut runner = runner();
        let tx = authenticate(&transfer(kind, 0, BOB, 1, fee, priority), 1, price(3, 5));
        let u0 = dims(tx.pre_exec);
        assert!(u0[0] > 0 && u0[1] > 0);
        let overhead = reserve(tx.raw.len(), 21_000);
        for d in 0..2 {
            // `cache_put_per_byte` is 1: `⌊21,000 / 8⌋ = 2,625` of the reserve is for logs.
            assert!(
                u0[d] + overhead[d] - 2_625 <= 21_000,
                "the premise of the lemma, {d}"
            );
        }
        let result = run(&mut runner, &tx).unwrap();
        assert!(
            result.call.is_committed(),
            "{kind:?}: {:?}",
            result.call.outcome
        );
        assert_eq!(result.call.gas_used, charged(21_000), "{kind:?}");
        if let Some(gas) = executed_gas(&result.call) {
            assert_eq!(gas, 21_000, "{kind:?}");
        }
    }
}

// The schedule written out (`SELENDRA_GAS_SCHEDULE`, the same in both dimensions, the ratio
// `[1, 1]`): `hash_update` 30, `hash_per_byte` 10, `decode_per_byte` 1, `encode_per_byte` 1,
// `sig_verify.secp256k1` 100, `pubkey_decode.secp256k1` 50, `cache_put` 1, `cache_put_per_byte`
// 1, `event_base` 1, `event_per_byte` 1.

/// The gas the authentication used, by hand, for a transaction of `n` bytes with a signing
/// payload of `m` bytes:
/// - stage 1 (the envelope's 5 bytes more): `30 + 10 (n + 5)`;
/// - R2: `1 · n` and `30 + 10 n`;
/// - R4: `30 + 1 · m` and `10 m`;
/// - R5: `100 + 2 · 50`;
///
/// in all `340 + 21 n + 11 m`.
fn hand_u0(n: u64, m: u64) -> u64 {
    (30 + 10 * (n + 5)) + n + (30 + 10 * n) + (30 + m) + 10 * m + (100 + 2 * 50)
}

/// What the pending entries cost, by hand: `cache_put` (1) for each of the 3 puts (the block's
/// totals, the entry and one chunk) and 1 per byte of `3 + 288` (the block's key and value),
/// `11 + 16` (the entry's), `15 + 8 + leaves` (the chunk's: key, its length prefix and the
/// leaves): `3 + 291 + 27 + 23 + leaves = 344 + leaves`.
fn hand_pending(leaves: u64) -> u64 {
    3 + (3 + 288) + (11 + 16) + (15 + 8 + leaves)
}

/// The `Executed` event, by hand: `event_base` 1 and 1 per byte of its key (`evm/Executed`, 12)
/// and its borsh (tag 1, sender 20, `to` 21, `created` 1 or 21, status 1, gas 8: 52).
const HAND_EVENT: u64 = 1 + 12 + 52;

/// An RLP integer's encoded length.
fn rlp_int_len(value: u64) -> u64 {
    let bytes = u64::from(8 - value.leading_zeros() / 8);
    if value == 0 || (bytes == 1 && value < 0x80) {
        1
    } else {
        1 + bytes
    }
}

/// An RLP list's encoded length for a payload of `payload` bytes.
fn rlp_list_len(payload: u64) -> u64 {
    if payload <= 55 {
        1 + payload
    } else {
        1 + u64::from(8 - payload.leading_zeros() / 8) + payload
    }
}

/// A typed receipt's length, by hand: the type byte, the list of the status (1), the cumulative
/// gas, the bloom (3 + 256) and the logs' list of `logs` bytes of logs.
fn hand_receipt_len(cumulative: u64, logs: u64) -> u64 {
    1 + rlp_list_len(1 + rlp_int_len(cumulative) + 259 + rlp_list_len(logs))
}

/// The meter's total of an `Rlp` call, by hand: `g × 1 + (u_end − (I + L))⁺`, with
/// `u_end = u0 + pending(n + receipt) + event`, `L = (receipt − 280)⁺`.
fn hand_total(n: u64, m: u64, g: u64, intrinsic: u64, logs_rlp: u64) -> u64 {
    let receipt = hand_receipt_len(g, logs_rlp);
    let log_storage = receipt.saturating_sub(280);
    let u_end = hand_u0(n, m) + hand_pending(n + receipt) + HAND_EVENT;
    g + u_end.saturating_sub(intrinsic + log_storage)
}

/// A signed transaction's byte length and its signing payload's, from alloy.
fn lengths(built: &eth::Built) -> (u64, u64) {
    (
        u64::try_from(built.raw.len()).unwrap(),
        u64::try_from(built.payload_len).unwrap(),
    )
}

/// The meter's total, outside any native-only branch: equal in both dimensions here.
fn total_of(result: &CallResult<S>) -> u64 {
    let total = dims(result.gas_used);
    assert_eq!(total[0], total[1]);
    total[0]
}

/// A contract call with a log and 200 bytes of call data: the EVM gas is far above the overhead,
/// so the total is `g_used × ratio` exactly. By hand: the call data (200 bytes of `0x11`) costs
/// `I = 21,000 + 16 × 200 = 24,200` and the contract `2 + 3 + 3 + (3 + 3 × 7 + 21) + 3 + 2 + 3 +
/// (375 + 375 + 8 × 200) = 2,411` (7 words copied and expanded; a `LOG1` of the 200 bytes), 26,611
/// in all, below EIP-7623's floor `21,000 + 10 × (4 × 200) = 29,000`: the gas used is the floor.
/// The overhead is far below `I`, so nothing is paid on top.
#[test]
fn a_contract_call_with_logs_and_calldata_pays_exactly_its_evm_gas() {
    let mut runner = runner();
    let p = P {
        to: Some([LOGGER_AT; 20]),
        data: vec![0x11; 200],
        gas_limit: 60_000,
        price: 30,
        priority: 2,
        value: 0,
        ..P::new(Kind::Eip1559)
    };
    let tx = authenticate(&p, 1, price(3, 5));
    let result = run(&mut runner, &tx).unwrap();
    assert!(result.call.is_committed(), "{:?}", result.call.outcome);
    assert_eq!(total_of(&result.call), 29_000);
    assert_eq!(dims(result.call.gas_used), [29_000; 2]);
    // The EVM's own count, where events are kept.
    if let Some(gas) = executed_gas(&result.call) {
        assert_eq!(gas, 29_000);
    }
    assert_supply_is_the_sum(&mut runner);
}

/// The log storage is absorbed: a contract that logs 20,000 bytes, called with 400 bytes of call
/// data, pays exactly `g_used × ratio`, though its overhead (the authentication of the data and
/// the pending entries, which hold the 20,000 bytes of log) is far above the intrinsic gas.
///
/// By hand: `I = 21,000 + 16 × 400 = 27,400`; the EVM gas is `I + 163,018 = 190,418` (above the
/// floor `21,000 + 10 × 1,600`); the logs' RLP is `21 + 1 + (3 + 20,000) = 20,025` plus a 3-byte
/// header, so 20,028; the receipt is 20,299 bytes, so `L = 20,299 − 280 = 20,019`. The overhead
/// `u_end` is above `I` (so without `L` the transaction would pay the difference on top) and at
/// most `I + L`, so the total is `g × ratio` exactly.
///
/// **Fails if `L` is not absorbed** (the gas would be `190,418 + (u_end − I)`).
#[test]
fn log_storage_is_absorbed_into_the_evm_gas() {
    let mut runner = runner();
    let p = P {
        to: Some([BIG_LOGGER_AT; 20]),
        data: vec![0x11; 400],
        gas_limit: 300_000,
        price: 30,
        priority: 2,
        value: 0,
        ..P::new(Kind::Eip1559)
    };
    let built = build(&p, CHAIN_ID, secret(1));
    let (n, m) = lengths(&built);
    let tx = authenticate_on(&built.raw, CHAIN_ID, price(3, 5));
    assert_eq!(dims(tx.pre_exec), [hand_u0(n, m); 2]);

    let intrinsic = 21_000 + 16 * 400;
    let g = intrinsic + BIG_LOGGER_GAS;
    assert_eq!(g, 190_418);
    let logs_rlp = rlp_list_len(21 + 1 + (3 + 20_000));
    assert_eq!(logs_rlp, 20_028);
    let receipt = hand_receipt_len(g, logs_rlp);
    assert_eq!(receipt, 20_299);
    let u_end = hand_u0(n, m) + hand_pending(n + receipt) + HAND_EVENT;
    let log_storage = receipt - 280;
    assert!(
        u_end > intrinsic,
        "without `L` something would be paid on top"
    );
    assert!(u_end <= intrinsic + log_storage, "the logs absorb it");

    let result = run(&mut runner, &tx).unwrap();
    assert!(result.call.is_committed(), "{:?}", result.call.outcome);
    assert_eq!(dims(result.call.gas_used), [g; 2]);
    if let Some(gas) = executed_gas(&result.call) {
        assert_eq!(gas, g);
    }
}

/// When the overhead is above the intrinsic gas, the transaction pays its EVM gas plus the
/// overhead above the intrinsic gas (D1, P7-51: not `max(EVM gas, overhead)`). A transfer with
/// 2,000 zero bytes of call data. By hand:
///
/// ```text
/// I     = 21,000 + 4 × 2,000                = 29,000   (revm's initial gas)
/// g     = floor 21,000 + 10 × 2,000         = 41,000   (EIP-7623: above I)
/// u0    = 340 + 21 n + 11 m                            (the authentication)
/// pend  = 344 + n + 268                                (the receipt: 1 + 3 + (1 + 3 + 259 + 1) = 268)
/// event = 65
/// u_end = 1,017 + 22 n + 11 m
/// total = g + (u_end − I) = 12,000 + u_end                       (L = 0: no logs, 268 ≤ 280)
/// ```
///
/// With this transaction's `n` = 2,107 and `m` = 2,040: `u_end` = 69,811 and the total is
/// 81,811 (the old rule's `max(g, u_end)` gave 69,811).
///
/// **Fails on the old code** (it charged 69,811).
#[test]
fn an_overhead_above_the_intrinsic_gas_is_paid_on_top_of_the_evm_gas() {
    let mut runner = runner();
    let p = P {
        to: Some([BOB; 20]),
        data: vec![0; 2_000],
        gas_limit: 100_000,
        price: 20,
        priority: 2,
        value: 0,
        ..P::new(Kind::Eip1559)
    };
    let built = build(&p, CHAIN_ID, secret(1));
    let (n, m) = lengths(&built);
    let tx = authenticate_on(&built.raw, CHAIN_ID, price(3, 5));
    assert_eq!(dims(tx.pre_exec), [hand_u0(n, m); 2]);
    let u_end = 1_017 + 22 * n + 11 * m;
    assert_eq!(
        u_end,
        hand_u0(n, m) + hand_pending(n + hand_receipt_len(41_000, 0)) + HAND_EVENT
    );
    let expected = 41_000 + (u_end - 29_000);
    assert_eq!(expected, hand_total(n, m, 41_000, 29_000, 0));

    let result = run(&mut runner, &tx).unwrap();
    assert!(result.call.is_committed(), "{:?}", result.call.outcome);
    assert_eq!(dims(result.call.gas_used), [expected; 2]);
    assert_eq!(((n, m), expected), ((2_107, 2_040), 81_811));
    if let Some(gas) = executed_gas(&result.call) {
        assert_eq!(gas, 41_000);
    }
    assert_supply_is_the_sum(&mut runner);
}

/// The V1 scenario: the same call data (2,000 bytes, almost all zero) aimed at a contract that
/// burns extra gas pays that extra gas on top of the overhead (the old rule let it ride for free
/// below `u_end`). The burner loops `N = 1,000` times: `6 + 40 N + 21 = 40,027` gas. By hand, with
/// the first word of the call data `N` (2 non-zero bytes, 1,998 zero ones):
///
/// ```text
/// I     = 21,000 + 4 × 1,998 + 16 × 2   = 29,024
/// g     = I + 40,027                    = 69,051   (above the floor 21,000 + 10 × 2,006 = 41,060)
/// total = g + (u_end − I) = 40,027 + u_end
/// ```
///
/// The old rule charged `max(g, u_end)`, about 71,400.
///
/// **Fails on the old code.**
#[test]
fn call_data_plus_a_contract_that_burns_gas_pays_the_burned_gas_on_top() {
    let mut runner = runner();
    let mut data = bytecode::word_data_u16(1_000);
    data.extend(vec![0; 1_968]);
    assert_eq!(data.len(), 2_000);
    let p = P {
        to: Some([BURNER_AT; 20]),
        data,
        gas_limit: 200_000,
        price: 20,
        priority: 2,
        value: 0,
        ..P::new(Kind::Eip1559)
    };
    let built = build(&p, CHAIN_ID, secret(1));
    let (n, m) = lengths(&built);
    let tx = authenticate_on(&built.raw, CHAIN_ID, price(3, 5));
    let intrinsic = 21_000 + 4 * 1_998 + 16 * 2;
    assert_eq!(intrinsic, 29_024);
    let g = intrinsic + 27 + 40 * 1_000;
    assert_eq!(g, 69_051);
    assert!(g > 21_000 + 10 * (1_998 + 4 * 2), "above the floor");
    let u_end = hand_u0(n, m) + hand_pending(n + hand_receipt_len(g, 0)) + HAND_EVENT;
    assert!(u_end > g, "the old rule would have charged only u_end");
    let expected = 40_027 + u_end;
    assert_eq!(expected, hand_total(n, m, g, intrinsic, 0));

    let result = run(&mut runner, &tx).unwrap();
    assert!(result.call.is_committed(), "{:?}", result.call.outcome);
    assert_eq!(dims(result.call.gas_used), [expected; 2]);
    if let Some(gas) = executed_gas(&result.call) {
        assert_eq!(gas, g);
    }
}

/// If `Y = u0 + R(gl) − m × ⌊gl / 8⌋ > I × ratio` (`m = min(cache_put_per_byte, 8 × ratio)`) the EVM
/// runs with less gas than signed: the effective gas limit is the largest `g` with `W(g) = g +
/// (Y(g) − I)⁺ ≤ gl`. A call
/// that burns all its gas (the looping contract) shows it: its gas used is the effective limit.
/// 1,500 zero bytes of call data, gas limit 80,000. By hand:
///
/// ```text
/// I     = 21,000 + 4 × 1,500                 = 27,000
/// R(g)  = event (1 + 128) + pending(n + 280 + ⌊g/8⌋) = 129 + 344 + n + 280 + ⌊g/8⌋
/// Y     = u0 + R(g) − ⌊g/8⌋ = u0 + n + 753   (one chunk: the ⌊g/8⌋ cancels)
/// g     = 80,000 − (Y − I) = 107,000 − Y     (the largest with W(g) ≤ 80,000)
/// ```
///
/// The loop burns all of it (a halt): `g_used = g` and the receipt has 268 bytes (a failed status
/// is one byte too), so `u_end = u0 + n + 344 + 268 + 65` and the total is
/// `g + (u_end − I) = 80,000 − 753 + 409 + 268 = 79,924`: the signed limit less the 76 by which
/// the reserve (event 129, receipt 280) overshoots the real event (65) and receipt (268).
///
/// **Fails on the old code** (effective 53,175 and total 53,175 + 15,000-odd).
#[test]
fn the_effective_gas_limit_is_below_the_signed_one_when_the_overhead_does_not_fit() {
    let mut runner = runner();
    let p = P {
        to: Some([LOOP_AT; 20]),
        data: vec![0; 1_500],
        gas_limit: 80_000,
        price: 20,
        priority: 2,
        value: 0,
        ..P::new(Kind::Eip1559)
    };
    let built = build(&p, CHAIN_ID, secret(1));
    let (n, m) = lengths(&built);
    let tx = authenticate_on(&built.raw, CHAIN_ID, price(3, 5));
    let u0 = hand_u0(n, m);
    assert_eq!(dims(tx.pre_exec), [u0; 2]);
    let intrinsic = 21_000 + 4 * 1_500;
    let y = u0 + n + 753;
    assert!(
        y > intrinsic,
        "the premise: the overhead does not fit the intrinsic gas"
    );
    let effective = 107_000 - y;
    assert!(effective < 80_000);
    assert!(
        effective >= 21_000 + 10 * 1_500,
        "above the floor, so revm accepts it"
    );
    let expected = hand_total(n, m, effective, intrinsic, 0);
    assert_eq!(expected, 79_924);

    let result = run(&mut runner, &tx).unwrap();
    assert!(result.call.is_committed(), "{:?}", result.call.outcome);
    assert_eq!(dims(result.call.gas_used), [expected; 2]);
    if let Some(gas) = executed_gas(&result.call) {
        assert_eq!(gas, effective, "the loop ran until the effective limit");
    }
}

/// A creation under `Allowlist` by a non-creator is found after the run (step 9): a contract it
/// called created one. The error comes back, and the transaction still pays for the gas the EVM
/// used: the meter's total is the same as when the creation is allowed.
#[test]
fn a_creation_found_after_the_run_still_pays_its_gas() {
    let p = |nonce| P {
        nonce,
        to: Some([FACTORY_AT; 20]),
        gas_limit: 100_000,
        price: 20,
        priority: 2,
        value: 0,
        ..P::new(Kind::Eip1559)
    };
    // Allowed: the same transaction under the devnet policy.
    let mut open = rig(CreationPolicy::Everyone, 3, 5);
    let allowed = run(&mut open, &authenticate(&p(0), 2, price(3, 5))).unwrap();
    assert!(allowed.call.is_committed(), "{:?}", allowed.call.outcome);
    let gas = dims(allowed.call.gas_used);
    assert!(gas[0] >= 21_000 + 32_000);

    let mut runner = rig(CreationPolicy::Allowlist, 3, 5);
    let tx = authenticate(&p(0), 2, price(3, 5));
    let before = balance(&mut runner, tx.sender);
    let result = run(&mut runner, &tx).unwrap();
    common::assert_rejected(
        &result.call,
        EvmError::CreatorNotAllowed { address: tx.sender },
    );
    assert_eq!(result.call.gas_used, allowed.call.gas_used);
    // It paid for the gas, with the tip: the base fee's value, and the tip of priority 2 against
    // the base 8, `⌊2 × 10,000 / 8⌋ = 2,500` bips of it.
    let value = u128::from(gas[0]) * 3 + u128::from(gas[1]) * 5;
    assert_eq!(
        result.consumption.base_fee_value().amount(),
        Amount::new(value)
    );
    let tip = value * 2_500 / 10_000;
    assert_eq!(result.consumption.priority_fee().amount(), Amount::new(tip));
    assert_eq!(before - balance(&mut runner, tx.sender), value + tip);
    assert_supply_is_the_sum(&mut runner);
}

/// A validation failure tops up to `21,000 × ratio`: a transaction that signed another chain ID
/// than the state's is refused by the EVM, with the authentication's gas already on the meter. The
/// total is `21,000` in each dimension (not `u0 + 21,000`), and the sender pays it.
#[test]
fn a_validation_failure_pays_21000_in_total() {
    let mut runner = runner();
    // The authenticator accepts the chain ID it is given; the state's is 1961.
    let raw = build(&transfer(Kind::Eip1559, 0, BOB, 1, 30, 2), 1, secret(1)).raw;
    let tx = authenticate_on(&raw, 1, price(3, 5));
    assert!(dims(tx.pre_exec)[0] > 0);
    let before = balance(&mut runner, tx.sender);
    let result = run(&mut runner, &tx).unwrap();
    assert!(!result.call.is_committed());
    assert_eq!(
        common::rejected(&result.call)["error_code"],
        "invalid_transaction"
    );
    assert_eq!(
        result.call.gas_used,
        charged(selendra_evm::VALIDATION_FAILURE_GAS)
    );
    // 21,000 × 8 = 168,000, and the tip of 2,500 bips (priority 2 of the base 8) = 42,000.
    assert_eq!(before - balance(&mut runner, tx.sender), 168_000 + 42_000);
    assert_supply_is_the_sum(&mut runner);
}

/// A failure found after the run (step 9: a contract the call created, by a non-creator) is
/// charged with the same formula and no log storage: `g × ratio + (u0 − I × ratio)⁺`, where `u0`
/// is what the meter had used (nothing was written, so no pending entries or event): the
/// authentication of 900 zero bytes of call data exceeds the intrinsic gas, so the overhead above
/// it is paid on top of the EVM gas. By hand: the factory call is `I = 21,000 + 4 × 900 =
/// 24,600`, the factory spends `3 × 3 + 32,000 = 32,009` (`CREATE` of an empty init code), so
/// `g = 56,609` (above the floor 30,000), and the total is `56,609 + (u0 − 24,600)`. The same call
/// under the devnet policy succeeds and pays the pending entries and the event too:
/// `56,609 + (u_end − 24,600)`.
///
/// **Fails on the old code** (it charged `max(g, u0) = g`).
#[test]
fn a_creation_found_after_the_run_pays_the_overhead_above_the_intrinsic_gas() {
    let p = P {
        to: Some([FACTORY_AT; 20]),
        data: vec![0; 900],
        gas_limit: 200_000,
        price: 20,
        priority: 2,
        value: 0,
        ..P::new(Kind::Eip1559)
    };
    let built = build(&p, CHAIN_ID, secret(2));
    let (n, m) = lengths(&built);
    let intrinsic = 21_000 + 4 * 900;
    let g = intrinsic + 9 + 32_000;
    assert_eq!(g, 56_609);
    let u0 = hand_u0(n, m);
    assert!(
        u0 > intrinsic,
        "the premise: the authentication alone exceeds I"
    );

    let mut open = rig(CreationPolicy::Everyone, 3, 5);
    let allowed = run(
        &mut open,
        &authenticate_on(&built.raw, CHAIN_ID, price(3, 5)),
    )
    .unwrap();
    assert!(allowed.call.is_committed(), "{:?}", allowed.call.outcome);
    assert_eq!(total_of(&allowed.call), hand_total(n, m, g, intrinsic, 0));

    let mut runner = rig(CreationPolicy::Allowlist, 3, 5);
    let tx = authenticate_on(&built.raw, CHAIN_ID, price(3, 5));
    let result = run(&mut runner, &tx).unwrap();
    common::assert_rejected(
        &result.call,
        EvmError::CreatorNotAllowed { address: tx.sender },
    );
    assert_eq!(total_of(&result.call), g + (u0 - intrinsic));
}

/// The largest call data (`MAX_CALL_DATA_BYTES`) with the largest gas limit authenticates at the
/// real schedule: the authentication costs `340 + 21 n + 11 m`, a little above 8.4 million, below
/// `2^24`. (At the large primes of `DistinctCostSpec` it cannot: see `tests/rlp_auth.rs`.)
#[test]
fn the_largest_call_data_authenticates_at_the_real_schedule() {
    let p = P {
        to: Some([BOB; 20]),
        data: vec![0x11; MAX_CALL_DATA_BYTES],
        gas_limit: MAX_EVM_TX_GAS,
        price: 20,
        priority: 2,
        value: 0,
        ..P::new(Kind::Eip1559)
    };
    let built = build(&p, CHAIN_ID, secret(1));
    let (n, m) = lengths(&built);
    let tx = authenticate_on(&built.raw, CHAIN_ID, price(3, 5));
    assert_eq!(dims(tx.pre_exec), [hand_u0(n, m); 2]);
    assert!(hand_u0(n, m) < MAX_EVM_TX_GAS);
}

/// The gas of a call to the burner with the call data `word(n)` and nothing else, by hand: the
/// intrinsic gas `21,000 + 4 × zero bytes + 16 × non-zero bytes` plus `27 + 40 n`, or EIP-7623's
/// floor `21,000 + 10 × (zero bytes + 4 × non-zero bytes)` if that is more.
fn burner_gas(n: u64) -> u64 {
    let (nonzero, zero) = {
        let bytes = n.to_be_bytes();
        let nonzero = u64::try_from(bytes.iter().filter(|b| **b != 0).count()).unwrap();
        (nonzero, 32 - nonzero)
    };
    let intrinsic = 21_000 + 4 * zero + 16 * nonzero;
    let floor = 21_000 + 10 * (zero + 4 * nonzero);
    (intrinsic + 27 + 40 * n).max(floor)
}

/// The burner's known answer, burn amount to gas used (P7-58): `n` iterations cost `27 + 40 n`,
/// so with the word `n` as call data (`n` = 0: 32 zero bytes, `I` = 21,128; 1: 31 zero and 1
/// non-zero, `I` = 21,140; 1,000 = `0x03e8`: 30 zero and 2 non-zero, `I` = 21,152):
/// 0 → 21,320 (the floor `21,000 + 10 × 32` beats 21,155), 1 → 21,350 (the floor
/// `21,000 + 10 × (31 + 4)` beats 21,207), 10 → 21,567 (21,140 + 427 beats the floor 21,350), 1,000 → 61,179 (above its floor). The meter's
/// total is the hand formula, `g + (u_end − I)⁺`.
#[test]
fn the_burner_burns_what_its_call_data_says() {
    assert_eq!(burner_gas(0), 21_320);
    assert_eq!(burner_gas(1), 21_350);
    assert_eq!(burner_gas(10), 21_000 + 4 * 31 + 16 + 27 + 400);
    assert_eq!(burner_gas(10), 21_567);
    assert_eq!(burner_gas(1_000), 21_000 + 4 * 30 + 32 + 27 + 40_000);
    assert_eq!(burner_gas(1_000), 61_179);
    for n in [0u64, 1, 10, 1_000] {
        let mut runner = runner();
        let p = P {
            to: Some([BURNER_AT; 20]),
            data: bytecode::word_data_u16(u16::try_from(n).unwrap()),
            gas_limit: 200_000,
            price: 20,
            priority: 2,
            value: 0,
            ..P::new(Kind::Eip1559)
        };
        let built = build(&p, CHAIN_ID, secret(1));
        let (len, payload) = lengths(&built);
        let tx = authenticate_on(&built.raw, CHAIN_ID, price(3, 5));
        let result = run(&mut runner, &tx).unwrap();
        assert!(result.call.is_committed(), "{:?}", result.call.outcome);
        let g = burner_gas(n);
        let nonzero = if n == 0 {
            0
        } else if n < 256 {
            1
        } else {
            2
        };
        let intrinsic = 21_000 + 4 * (32 - nonzero) + 16 * nonzero;
        assert_eq!(
            total_of(&result.call),
            hand_total(len, payload, g, intrinsic, 0),
            "{n}"
        );
        if let Some(gas) = executed_gas(&result.call) {
            assert_eq!(gas, g, "{n}");
        }
    }
}

// -------------------------------------------------------------------------------------------
// 3. The base-fee check

/// `max_fee_per_gas` below the base fee is refused when the gas is reserved (`GasLimitAboveMaxFee`:
/// the gas limit costs `21,000 × 8 = 168,000`, the funds are `21,000 × 7 = 147,000`), with nothing
/// taken; equal to it is accepted, with no tip.
#[test]
fn a_max_fee_below_the_base_fee_is_refused_at_the_reservation() {
    let mut runner = runner();
    let below = authenticate(&transfer(Kind::Legacy, 0, BOB, 5, 7, 7), 1, price(3, 5));
    assert_eq!(below.details.max_priority_fee_bips, PriorityFeeBips::ZERO);
    let before = snapshot(&mut runner);
    let error = run(&mut runner, &below).unwrap_err();
    assert_eq!(
        enforcer_error(&error),
        &FeeEnforcerError::GasLimitAboveMaxFee {
            gas_value: Some(Amount::new(168_000)),
            funds: Amount::new(147_000),
        }
    );
    assert_eq!(snapshot(&mut runner), before, "nothing taken");

    // Exactly the base fee: accepted, and there is no room for a tip.
    let at = authenticate(&transfer(Kind::Legacy, 0, BOB, 5, 8, 8), 1, price(3, 5));
    assert_eq!(at.details.max_priority_fee_bips, PriorityFeeBips::ZERO);
    let balance_before = balance(&mut runner, at.sender);
    let result = run(&mut runner, &at).unwrap();
    assert!(result.call.is_committed(), "{:?}", result.call.outcome);
    assert_eq!(result.call.gas_used, charged(21_000));
    assert_eq!(result.consumption.priority_fee().amount(), Amount::ZERO);
    assert_eq!(result.outcome.sequencer_reward().amount(), Amount::ZERO);
    assert_eq!(
        balance_before - balance(&mut runner, at.sender),
        5 + 168_000
    );
}

/// A direct `Rlp` call below the base fee (no reservation: the runner's plain call) is a
/// validation failure of its own, `MaxFeePerGasBelowBaseFee`, which charges `21,000 × ratio`.
#[test]
fn a_direct_call_below_the_base_fee_is_a_validation_failure() {
    let mut runner = runner();
    // Authenticated at a zero price (no tip is derived), executed at the block's price 8.
    let tx = authenticate(&transfer(Kind::Eip1559, 0, BOB, 5, 7, 1), 1, price(0, 0));
    let result = runner.call(tx.call.clone(), &tx.context);
    common::assert_rejected(
        &result,
        EvmError::MaxFeePerGasBelowBaseFee {
            max_fee_per_gas: Amount::new(7),
            base_fee: 8,
        },
    );
    assert_eq!(
        result.gas_used,
        charged(selendra_evm::VALIDATION_FAILURE_GAS)
    );
    assert_eq!(balance(&mut runner, eth(BOB)), RICH);
}

/// The error's detail JSON, as `docs/serialization.md` documents: `max_fee_per_gas` a decimal
/// string (it is a `u128`), `base_fee` a number (a `u64`).
#[test]
fn the_max_fee_below_base_fee_error_has_its_documented_json() {
    let mut runner = runner();
    let tx = authenticate(&transfer(Kind::Eip1559, 0, BOB, 5, 7, 1), 1, price(0, 0));
    let result = runner.call(tx.call.clone(), &tx.context);
    let detail = common::rejected(&result);
    assert_eq!(detail["error_code"], "max_fee_per_gas_below_base_fee");
    assert_eq!(detail["max_fee_per_gas"], serde_json::json!("7"));
    assert_eq!(detail["base_fee"], serde_json::json!(8));
    assert!(detail["max_fee_per_gas"].is_string());
    assert!(detail["base_fee"].is_u64());
}

// -------------------------------------------------------------------------------------------
// 4. max_fee is never exceeded

proptest! {
    #![proptest_config(ProptestConfig::with_cases(40))]

    /// For small gas prices `[a, b]`, a gas limit in `[21,000, 200,000]`, a `max_fee_per_gas` at
    /// least the base fee, a priority fee and a contract that burns a drawn amount of gas, reverts
    /// or runs out of gas: the charge is at most `max_fee`, it is the base fee's value of what the
    /// meter used plus the tip (`⌊value × bips / 10,000⌋`, capped by the funds left), the
    /// transaction never pays less than its EVM gas, the burn is 10% of the base share, and the
    /// supply is the sum of the balances.
    #[test]
    fn the_charge_never_exceeds_max_fee(
        a in 0u128..5,
        b in 0u128..5,
        gas_limit in 21_000u64..=200_000,
        extra in 0u128..40,
        priority in 0u128..60,
        kind in 0u8..3,
        work in 0u8..3,
        iterations in 0u16..3_000,
    ) {
        // The burner's 32 bytes of call data cost 21,128 intrinsic gas (floor 21,320 or more):
        // a gas limit below that is revm's validation failure, which another test covers.
        let gas_limit = if work == 0 { gas_limit.max(25_000) } else { gas_limit };
        let base = base_of(a, b);
        let max_fee_per_gas = base + extra;
        let (kind, priority) = match kind {
            0 => (Kind::Legacy, max_fee_per_gas),
            1 => (Kind::Eip2930, max_fee_per_gas),
            _ => (Kind::Eip1559, priority.min(max_fee_per_gas)),
        };
        let (to, data) = match work {
            0 => (BURNER_AT, bytecode::word_data_u16(iterations)),
            1 => (REVERTER_AT, Vec::new()),
            _ => (LOOP_AT, Vec::new()),
        };
        let mut runner = rig(CreationPolicy::Everyone, a, b);
        let p = P {
            to: Some([to; 20]),
            data,
            gas_limit,
            price: max_fee_per_gas,
            priority,
            value: 0,
            ..P::new(kind)
        };
        let tx = authenticate(&p, 1, price(a, b));
        let max_fee = u128::from(gas_limit) * max_fee_per_gas;
        prop_assert_eq!(tx.details.max_fee, Amount::new(max_fee));
        let bips = priority_fee_bips(u64::try_from(base).unwrap(), max_fee_per_gas, priority).0;
        prop_assert_eq!(tx.details.max_priority_fee_bips, PriorityFeeBips(bips));
        let (sender_before, supply_before) = (balance(&mut runner, tx.sender), supply(&mut runner));

        let result = run(&mut runner, &tx).unwrap();
        // The worst-case bound `W(effective)` holds, so the charge is never refused (P7-51).
        prop_assert!(result.call.is_committed(), "{:?}", result.call.outcome);
        let paid = sender_before - balance(&mut runner, tx.sender);
        prop_assert!(paid <= max_fee);
        let total = dims(result.call.gas_used);
        prop_assert!(total[0] <= gas_limit && total[1] <= gas_limit, "{total:?} above the signed limit");
        let (value, tip, charge) = charge_for(total, a, b, bips, max_fee);
        prop_assert_eq!(paid, charge);
        prop_assert_eq!(result.consumption.base_fee_value().amount(), Amount::new(value));
        prop_assert_eq!(result.consumption.priority_fee().amount(), Amount::new(tip));
        // The burn: 10% of the base share, rounded against the operator.
        prop_assert_eq!(supply_before - supply(&mut runner), value - value * 90 / 100);
        // The burner's gas is what its call data says (P7-58): `27 + 40 n` above the intrinsic
        // gas (or EIP-7623's floor), whenever the gas limit leaves room for it and the overhead.
        if let (Some(gas), 0) = (executed_gas(&result.call), work) {
            let expected = burner_gas(u64::from(iterations));
            prop_assert!(gas <= expected);
            if gas_limit >= expected + 20_000 {
                prop_assert_eq!(gas, expected);
            }
        }
        // Never less than its EVM gas, and exactly it when the overhead is absorbed.
        if let Some(gas) = executed_gas(&result.call) {
            prop_assert!(total[0] >= gas && total[1] >= gas);
            if total == [gas, gas] {
                prop_assert_eq!(value, u128::from(gas) * base);
            }
        }
        let sum: u128 = holders().into_iter().map(|holder| bal_of(&mut runner, holder)).sum();
        prop_assert_eq!(supply(&mut runner), sum);
    }
}

// -------------------------------------------------------------------------------------------
// 5. Tip rounding

/// Base 7 (`[3, 4]`), priority 3, max fee 100: 4,285 bips. The paid tip is `⌊gas_value × 4,285 /
/// 10,000⌋ = ⌊147,000 × 4,285 / 10,000⌋ = ⌊62,989.5⌋ = 62,989` (Ethereum's would be `21,000 × 3 =
/// 63,000`: never more than it), and the charge `147,000 + 62,989 = 209,989`, of the max fee
/// `2,100,000`. A priority fee above the room under the max fee (max 10, priority 8: room 3) is
/// capped by it: the same bips.
#[test]
fn the_tip_is_rounded_down_and_capped_by_the_room_under_the_max_fee() {
    for (fee, priority) in [(100u128, 3u128), (10, 8)] {
        let mut runner = rig(CreationPolicy::Everyone, 3, 4);
        let tx = authenticate(
            &transfer(Kind::Eip1559, 0, BOB, 0, fee, priority),
            1,
            price(3, 4),
        );
        assert_eq!(tx.details.max_priority_fee_bips, PriorityFeeBips(4_285));
        let before = balance(&mut runner, tx.sender);
        let result = run(&mut runner, &tx).unwrap();
        assert_eq!(result.call.gas_used, charged(21_000));
        assert_eq!(
            result.consumption.base_fee_value().amount(),
            Amount::new(147_000)
        );
        assert_eq!(
            result.consumption.priority_fee().amount(),
            Amount::new(62_989)
        );
        assert_eq!(before - balance(&mut runner, tx.sender), 209_989);
        assert_eq!(
            result.outcome.sequencer_reward().amount(),
            Amount::new(62_989)
        );
    }
}

/// A zero gas price: base 0, no tip (bips 0), nothing is paid; the reservation is refunded whole.
#[test]
fn a_zero_price_pays_nothing() {
    let mut runner = rig(CreationPolicy::Everyone, 0, 0);
    let tx = authenticate(&transfer(Kind::Eip1559, 0, BOB, 9, 100, 3), 1, price(0, 0));
    assert_eq!(tx.details.max_priority_fee_bips, PriorityFeeBips::ZERO);
    let (before, supply_before) = (balance(&mut runner, tx.sender), supply(&mut runner));
    let result = run(&mut runner, &tx).unwrap();
    assert!(result.call.is_committed(), "{:?}", result.call.outcome);
    assert_eq!(result.call.gas_used, charged(21_000));
    assert_eq!(result.consumption.base_fee_value().amount(), Amount::ZERO);
    assert_eq!(result.consumption.priority_fee().amount(), Amount::ZERO);
    assert_eq!(before - balance(&mut runner, tx.sender), 9);
    assert_eq!(supply(&mut runner), supply_before);
}

// -------------------------------------------------------------------------------------------
// 6. GASPRICE

fn storage_slot(runner: &mut Runner, address: EthereumAddress, slot: u8) -> selendra_evm::Word {
    runner
        .query(|rt, state| rt.evm.storage_at(&address, &common::word(slot), state))
        .unwrap()
}

fn word_value(word: selendra_evm::Word) -> u128 {
    u128::from_be_bytes(word.to_be_bytes()[16..].try_into().unwrap())
}

/// `GASPRICE` (slot 4 of the block-values contract, `BASEFEE` in slot 3) is Ethereum's effective
/// gas price for an `Rlp` call: `base + min(max_priority_fee_per_gas, max_fee_per_gas − base)`
/// (P7-54: not the price the settlement's rounded tip stands for).
/// - base 8, EIP-1559 max 30, priority 2: `8 + min(2, 22)` = 10;
/// - base 8, legacy at 20: `8 + min(20, 12)` = 20;
/// - base 7, EIP-1559 max 100, priority 3: `7 + min(3, 93)` = 10 (the tip converts to 4,285 bips,
///   which the settlement turns into `⌊gas_value × 4,285 / 10,000⌋`, at most `3 × gas_used`).
///
/// For an `Execute` it is the base fee plus its transaction's tip per gas (Phase 8 S10).
///
/// **Fails on the old code** (base 7 gave 9).
#[test]
fn gasprice_is_the_effective_price_for_rlp_and_the_base_fee_for_execute() {
    for (a, b, kind, fee, priority, expected) in [
        (3u128, 5u128, Kind::Eip1559, 30u128, 2u128, 10u128),
        (3, 5, Kind::Legacy, 20, 20, 20),
        (3, 4, Kind::Eip1559, 100, 3, 10),
    ] {
        let mut runner = rig(CreationPolicy::Everyone, a, b);
        let p = P {
            to: Some([VALUES_AT; 20]),
            gas_limit: 400_000,
            price: fee,
            priority,
            value: 0,
            ..P::new(kind)
        };
        let tx = authenticate(&p, 1, price(a, b));
        let result = run(&mut runner, &tx).unwrap();
        assert!(result.call.is_committed(), "{:?}", result.call.outcome);
        assert_eq!(
            word_value(storage_slot(&mut runner, eth(VALUES_AT), 3)),
            a + b
        );
        assert_eq!(
            word_value(storage_slot(&mut runner, eth(VALUES_AT), 4)),
            expected,
            "{kind:?} base {}",
            a + b
        );
    }

    // An `Execute` sees base 8 plus the 50% tip its transaction offers.
    let mut runner = runner();
    let message = execute_message(Some(eth(VALUES_AT)), 0, Vec::new(), 400_000);
    let details = TxDetails {
        max_priority_fee_bips: PriorityFeeBips(5_000),
        ..native_details(4_000_000, 400_000, None)
    };
    let result = run_execute(
        &mut runner,
        key_address(1),
        Credential::Secp256k1(key(1)),
        0,
        &message,
        details,
    )
    .unwrap();
    assert!(result.call.is_committed(), "{:?}", result.call.outcome);
    assert_eq!(word_value(storage_slot(&mut runner, eth(VALUES_AT), 4)), 12);
    assert_eq!(word_value(storage_slot(&mut runner, eth(VALUES_AT), 3)), 8);
}

/// P8-64: an `Execute`'s recorded `effectiveGasPrice` is the price its call saw, the base fee
/// plus the tip; the `0x53` leaf keeps the base fee.
#[cfg(feature = "native")]
#[test]
fn an_executes_record_holds_the_price_with_the_tip() {
    let mut runner = runner();
    let message = execute_message(Some(eth(VALUES_AT)), 0, Vec::new(), 400_000);
    let details = TxDetails {
        max_priority_fee_bips: PriorityFeeBips(5_000),
        ..native_details(4_000_000, 400_000, None)
    };
    let result = run_execute(
        &mut runner,
        key_address(1),
        Credential::Secp256k1(key(1)),
        0,
        &message,
        details,
    )
    .unwrap();
    assert!(result.call.is_committed(), "{:?}", result.call.outcome);
    let position = TxPosition {
        block: runner.height().get(),
        index: 0,
    };
    runner.next_block();

    let tx = runner
        .query_accessory(|rt, state| rt.evm.transaction_at(position, state))
        .unwrap();
    assert_eq!(tx.record.effective_gas_price, 12);
    let leaf = OwnedSelendraTransaction::decode(&tx.tx).unwrap();
    assert_eq!(leaf.gas_price, 8);
}

// -------------------------------------------------------------------------------------------
// 7. Explicit sponsorship of an `Execute`

fn native_details(
    max_fee: u128,
    gas_limit: u64,
    sponsorship: Option<SponsorshipId>,
) -> TxDetails<S> {
    TxDetails {
        max_priority_fee_bips: PriorityFeeBips::ZERO,
        max_fee: Amount::new(max_fee),
        gas_limit: Some(GasUnit::from([gas_limit; 2])),
        fee_token: None,
        fee_sponsorship: sponsorship,
        runtime_version: VERSION,
    }
}

/// Runs the `Execute` `message` from `sender` (authenticated by `credential`) with `details`; the
/// target is the one its call names.
fn run_execute(
    runner: &mut Runner,
    sender: EthereumAddress,
    credential: Credential,
    nonce: u64,
    message: &CallMessage,
    details: TxDetails<S>,
) -> anyhow::Result<FeeCallResult<S>> {
    let context = context_with::<S>(vm(sender), credential, addr(SEQ))
        .with_uniqueness(UniquenessData::Nonce(nonce))
        .with_tx_hash(next_tx_hash());
    let sequencer = addr(SEQ);
    runner.call_with_fees(
        details,
        message.call_target(),
        evm_call(message.clone()),
        &context,
        TipTo::Sequencer(&sequencer),
        OperatingMode::Operator,
    )
}

fn sponsor_call(message: SponsorCall<S>) -> Call {
    <Rt<S> as EncodeCall<FeeSponsor<S>>>::to_decodable(message)
}

/// A sponsorship of `O` for any payee, listing `targets`, with `deposit` SEL; its id.
fn sponsorship(
    runner: &mut Runner,
    targets: &[CallTarget],
    deposit: u128,
    expires_at: Option<RollupHeight>,
) -> SponsorshipId {
    let index = runner
        .query(|rt, state| rt.fee_sponsor.next_index(&addr(O), state))
        .unwrap();
    let message = SponsorCall::CreateSponsorship {
        token: None,
        terms: Terms {
            payees: PayeeRule::All,
            policy: TxPolicy {
                max_fee: Amount::new(10_000_000),
                max_priority_fee_bips: PriorityFeeBips::ZERO,
                max_gas_price: None,
                gas_limit: None,
            },
            account_limits: None,
            expires_at,
        },
        targets: SafeVec::try_from(targets).unwrap(),
        managers: SafeVec::try_from(Vec::new()).unwrap(),
        deposit: Amount::new(deposit),
    };
    let context = context_with::<S>(
        addr(O),
        Credential::Multisig(selendra_interface::crypto::CredentialId::from_bytes(
            [0; 32],
        )),
        addr(SEQ),
    );
    runner
        .call(sponsor_call(message), &context)
        .expect_committed();
    sponsorship_id::<S>(&addr(O), index)
}

fn budget(runner: &mut Runner, id: SponsorshipId) -> u128 {
    runner
        .query(|rt, state| rt.fee_sponsor.budget(&id, state))
        .unwrap()
        .unwrap()
        .get()
}

fn multisig() -> Credential {
    Credential::Multisig(selendra_interface::crypto::CredentialId::from_bytes(
        [0; 32],
    ))
}

fn sponsorship_error(error: &anyhow::Error) -> &FeeSponsorError {
    match enforcer_error(error) {
        FeeEnforcerError::Sponsorship(error) => error,
        other => panic!("not a sponsorship error: {other:?}"),
    }
}

/// A sponsorship that lists `Contract(to)` pays for a call to `to` from an account with **no
/// balance**: the sender is never checked for gas. With value 0 the call succeeds; with value
/// above 0 the EVM refuses it at the value check (the account cannot pay the value), and the
/// sponsorship still pays the fee. The overhead of an `Execute` is on top of its EVM gas (the
/// native semantics): the call here uses at least 21,000.
#[test]
fn a_sponsorship_listing_the_contract_pays_for_a_sender_without_balance() {
    let mut runner = runner();
    let id = sponsorship(
        &mut runner,
        &[CallTarget::Contract(eth(BURNER_AT))],
        100_000_000,
        None,
    );
    assert_eq!(balance(&mut runner, eth(BROKE)), 0);
    let message = execute_message(Some(eth(BURNER_AT)), 0, Vec::new(), 100_000);
    assert_eq!(message.call_target(), CallTarget::Contract(eth(BURNER_AT)));
    let budget_before = budget(&mut runner, id);
    let result = run_execute(
        &mut runner,
        eth(BROKE),
        multisig(),
        0,
        &message,
        native_details(800_000, 100_000, Some(id)),
    )
    .unwrap();
    assert!(result.call.is_committed(), "{:?}", result.call.outcome);
    let value = result.consumption.base_fee_value().amount().get();
    assert!(value >= 21_000 * 8);
    assert_eq!(budget_before - budget(&mut runner, id), value);
    assert_eq!(balance(&mut runner, eth(BROKE)), 0);

    // With value: the EVM refuses at the value check (a validation failure, 21,000 EVM gas), and
    // the sponsorship still pays; the recipient got nothing.
    let burner_with_value = execute_message(Some(eth(BURNER_AT)), 1, Vec::new(), 100_000);
    let budget_before = budget(&mut runner, id);
    let result = run_execute(
        &mut runner,
        eth(BROKE),
        multisig(),
        1,
        &burner_with_value,
        native_details(800_000, 100_000, Some(id)),
    )
    .unwrap();
    assert!(!result.call.is_committed());
    assert_eq!(
        common::rejected(&result.call)["error_code"],
        "invalid_transaction"
    );
    assert_eq!(
        result.call.gas_used,
        charged(selendra_evm::VALIDATION_FAILURE_GAS)
    );
    assert_eq!(budget_before - budget(&mut runner, id), 168_000);
    assert_eq!(balance(&mut runner, eth(BROKE)), 0);
    assert_eq!(balance(&mut runner, eth(BURNER_AT)), 0);
    assert_supply_is_the_sum(&mut runner);
}

/// The same through an EIP-712 transaction (Phase 7 S7, tag 2): an `Execute` signed with
/// `eth_signTypedData_v4` by an account **with no balance**, naming a sponsorship that lists the
/// contract (`call_target` gives `Contract(to)`), is authenticated, then run with fees: the
/// sponsorship pays, and the sender's balance stays zero. (An Ethereum RLP transaction cannot
/// name a sponsorship, D7; an EIP-712 one signs `fee_sponsorship`.)
#[cfg(feature = "native")]
#[test]
fn an_eip712_execute_is_paid_by_the_sponsorship_for_a_signer_without_balance() {
    let mut runner = runner();
    let id = sponsorship(
        &mut runner,
        &[CallTarget::Contract(eth(BURNER_AT))],
        100_000_000,
        None,
    );
    let signer = EthereumAddress::new(eth::address_of(secret(9)));
    assert_eq!(balance(&mut runner, signer), 0);
    let message = execute_message(Some(eth(BURNER_AT)), 0, Vec::new(), 100_000);
    let details = native_details(800_000, 100_000, Some(id));
    let tx = eth::native::user(9)
        .sign_eip712::<eth::TestRuntime, S>(
            TestCall::Evm(message.clone()),
            UniquenessData::Nonce(0),
            details.clone(),
            CHAIN_ID,
            &eth::SCHEMA,
        )
        .unwrap();
    let envelope = selendra_modules_api::test_utils::TestUser::bake_eip712(&tx).unwrap();

    // Authenticated: the recovered key is the account, and the sponsorship is in the details as
    // signed.
    let mut state = pre_exec_state(price(3, 5));
    let output = Auth::authenticate(&envelope, CHAIN_ID, &mut state).unwrap();
    assert_eq!(output.call, TestCall::Evm(message.clone()));
    assert_eq!(output.tx.0, details);
    assert_eq!(output.tx.0.fee_sponsorship, Some(id));
    let credential = output.auth_data.credential().clone();
    let Credential::Secp256k1(key) = &credential else {
        panic!("not a secp256k1 credential");
    };
    assert_eq!(key.ethereum_address(), signer);
    assert_eq!(output.auth_data.default_address(), &vm(signer));

    // Run with fees: the sponsorship pays for the call (and the authentication's gas); the sender
    // is never charged.
    assert_eq!(message.call_target(), CallTarget::Contract(eth(BURNER_AT)));
    let context = context_with::<S>(vm(signer), credential, addr(SEQ))
        .with_uniqueness(output.auth_data.uniqueness())
        .with_tx_hash(next_tx_hash());
    let sequencer = addr(SEQ);
    let budget_before = budget(&mut runner, id);
    let result = runner
        .call_with_fees_after_pre_exec(
            output.tx.0,
            message.call_target(),
            evm_call(message),
            &context,
            TipTo::Sequencer(&sequencer),
            OperatingMode::Operator,
            state.gas_info().gas_used,
        )
        .unwrap();
    assert!(result.call.is_committed(), "{:?}", result.call.outcome);
    let value = result.consumption.base_fee_value().amount().get();
    assert!(value >= 21_000 * 8);
    assert_eq!(budget_before - budget(&mut runner, id), value);
    assert_eq!(balance(&mut runner, signer), 0);
    assert_supply_is_the_sum(&mut runner);
}

/// A sponsorship that lists another contract refuses a call to this one (`target_not_allowed`),
/// and `Module(15)` alone covers a creation but not a contract call.
#[test]
fn a_sponsorship_pays_only_for_the_targets_it_lists() {
    let mut runner = runner();
    let other = sponsorship(
        &mut runner,
        &[CallTarget::Contract(eth(REVERTER_AT))],
        100_000_000,
        None,
    );
    let module = sponsorship(&mut runner, &[CallTarget::Module(15)], 100_000_000, None);
    let call = execute_message(Some(eth(BURNER_AT)), 0, Vec::new(), 100_000);
    let before = snapshot(&mut runner);
    for id in [other, module] {
        let error = run_execute(
            &mut runner,
            key_address(2),
            Credential::Secp256k1(key(2)),
            0,
            &call,
            native_details(800_000, 100_000, Some(id)),
        )
        .unwrap_err();
        assert_eq!(
            sponsorship_error(&error),
            &FeeSponsorError::TargetNotAllowed
        );
    }
    assert_eq!(snapshot(&mut runner), before, "no fallback to the sender");

    // `Module(15)` pays for a creation (the sender's own key signs it).
    let creation = execute_message(None, 0, bytecode::DEPLOYS_STOP_INIT.to_vec(), 100_000);
    assert_eq!(creation.call_target(), CallTarget::Module(15));
    let budget_before = budget(&mut runner, module);
    let sender_before = balance(&mut runner, key_address(2));
    let result = run_execute(
        &mut runner,
        key_address(2),
        Credential::Secp256k1(key(2)),
        0,
        &creation,
        native_details(800_000, 100_000, Some(module)),
    )
    .unwrap();
    assert!(result.call.is_committed(), "{:?}", result.call.outcome);
    assert!(budget(&mut runner, module) < budget_before);
    assert_eq!(balance(&mut runner, key_address(2)), sender_before);
    // The listing of the other contract does not pay for it either.
    assert_eq!(budget(&mut runner, other), 100_000_000);
}

/// A paused, an expired and an exhausted sponsorship refuse, and the sender is not charged
/// instead.
#[test]
fn a_paused_an_expired_and_an_exhausted_sponsorship_refuse_without_a_fallback() {
    let mut runner = runner();
    let targets = [CallTarget::Contract(eth(BURNER_AT))];
    let paused = sponsorship(&mut runner, &targets, 100_000_000, None);
    let expired = sponsorship(
        &mut runner,
        &targets,
        100_000_000,
        Some(RollupHeight::new(3)),
    );
    let exhausted = sponsorship(&mut runner, &targets, 1, None);
    runner
        .call(
            sponsor_call(SponsorCall::Pause {
                sponsorship_id: paused,
            }),
            &context_with::<S>(addr(O), multisig(), addr(SEQ)),
        )
        .expect_committed();
    runner.advance_blocks(2);
    let call = execute_message(Some(eth(BURNER_AT)), 0, Vec::new(), 100_000);
    let before = snapshot(&mut runner);
    for (id, check) in [(paused, 0), (expired, 1), (exhausted, 2)] {
        let error = run_execute(
            &mut runner,
            key_address(2),
            Credential::Secp256k1(key(2)),
            0,
            &call,
            native_details(800_000, 100_000, Some(id)),
        )
        .unwrap_err();
        let refused = matches!(
            (check, sponsorship_error(&error)),
            (0, FeeSponsorError::Paused { .. })
                | (1, FeeSponsorError::Expired { .. })
                | (2, FeeSponsorError::BudgetExhausted { .. })
        );
        assert!(refused, "{check}: {error:?}");
    }
    assert_eq!(snapshot(&mut runner), before, "no fallback to the sender");
}

/// `Module(15)` is any EVM work (P7-52): a creation's init code can `CALL` any contract, so a
/// sponsorship that lists only `Module(15)` pays for a contract's code to run through
/// `Execute { to: None }`, though it refuses a direct call to that contract. This pins the
/// documented semantics: to limit a sponsorship to contracts, list only `Contract(..)` targets.
///
/// The init code calls the block-values contract (which writes the `BASEFEE` to its storage slot
/// 3) and deploys nothing: `PUSH1 0` five times (the return size and offset, the argument size
/// and offset, the value), `PUSH20 values`, `GAS CALL POP PUSH1 0 PUSH1 0 RETURN`.
#[test]
fn a_module_15_sponsorship_pays_for_init_code_that_calls_a_contract() {
    let mut runner = runner();
    let module = sponsorship(&mut runner, &[CallTarget::Module(15)], 100_000_000, None);
    let mut init = hex!("6000600060006000" "6000" "73").to_vec();
    init.extend([VALUES_AT; 20]);
    init.extend(hex!("5a" "f1" "50" "6000" "6000" "f3"));
    let creation = execute_message(None, 0, init, 600_000);
    assert_eq!(creation.call_target(), CallTarget::Module(15));
    // A direct call to the same contract is refused: `Module(15)` does not list it.
    let direct = execute_message(Some(eth(VALUES_AT)), 0, Vec::new(), 600_000);
    let before = snapshot(&mut runner);
    let error = run_execute(
        &mut runner,
        key_address(2),
        Credential::Secp256k1(key(2)),
        0,
        &direct,
        native_details(8_000_000, 600_000, Some(module)),
    )
    .unwrap_err();
    assert_eq!(
        sponsorship_error(&error),
        &FeeSponsorError::TargetNotAllowed
    );
    assert_eq!(snapshot(&mut runner), before);

    assert_eq!(word_value(storage_slot(&mut runner, eth(VALUES_AT), 3)), 0);
    let budget_before = budget(&mut runner, module);
    let sender_before = balance(&mut runner, key_address(2));
    let result = run_execute(
        &mut runner,
        key_address(2),
        Credential::Secp256k1(key(2)),
        0,
        &creation,
        native_details(8_000_000, 600_000, Some(module)),
    )
    .unwrap();
    assert!(result.call.is_committed(), "{:?}", result.call.outcome);
    // The contract ran, paid for by the sponsorship.
    assert_eq!(word_value(storage_slot(&mut runner, eth(VALUES_AT), 3)), 8);
    let paid = result.consumption.base_fee_value().amount().get();
    assert!(
        paid > 21_000 * 8 + 32_000 * 8,
        "a creation and a contract call"
    );
    assert_eq!(budget_before - budget(&mut runner, module), paid);
    assert_eq!(balance(&mut runner, key_address(2)), sender_before);
    assert_supply_is_the_sum(&mut runner);
}
