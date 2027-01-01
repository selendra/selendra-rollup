//! The Phase 12 benchmark fixtures (Phase 7 S10b, M7): four transactions whose cost Phase 12 will
//! measure in SP1 cycles, each built from a fixed genesis, fixed keys and fixed nonces, run
//! through the real path, with their gas pinned:
//!
//! | scenario | transaction | path |
//! |----------|-------------|------|
//! | native transfer | a bank `Transfer` of SEL between two native accounts | the bank module |
//! | ETH transfer | an EIP-1559 value transfer to an account | `Rlp` call, the RLP authenticator and the real `FeeEnforcer` |
//! | ERC-20 transfer | `Token.transfer` to an address that already holds tokens | the same |
//! | swap | `Router.swapExactTokensForTokens` on a seeded pair | the same |
//!
//! Each scenario is a function that builds its runtime's genesis and its transactions
//! (`native_transfer`, `eth_transfer`, `erc20_transfer`, `swap`); each test runs it and pins the
//! gas. Where there is a reference the number comes from it: the EVM gas of the three Ethereum
//! scenarios is plain revm's (the same transaction, on the same state, run by `common/duo.rs`'s
//! plain side), and the Selendra gas of an `Rlp` call is derived from D1 by hand (the call pays
//! its EVM gas exactly: its native overhead is absorbed into the intrinsic gas and the logs'
//! storage). The native transfer has no Ethereum reference: its gas is the schedule's, pinned as
//! a regression value (the schedule is a placeholder until Phase 12 calibrates it).
//!
//! The Solidity state (the tokens, the pair and the router, seeded with liquidity) is built by
//! transactions of the differential harness and then written as the genesis accounts of this
//! runtime, so the scenario starts from a fixed state without re-running the setup.

mod common;
#[path = "common/duo.rs"]
mod duo;
#[path = "common/eth.rs"]
mod eth;
#[path = "common/plain.rs"]
mod plain;
#[path = "common/sol.rs"]
mod sol;

use alloy_primitives::{Address, U256};
use alloy_sol_types::SolCall;
use common::{EvmModule, charged, eth as eth_address, key_address, next_tx_hash, vm};
use duo::{Duo, UNIT, World, eoa3, sol_address, world};
use eth::{CHAIN_ID, Kind, P, TestCall, build, secret};
use plain::PlainOutcome;
use selendra_bank::{Bank, BankConfig, CallMessage as BankCall, Coins, GAS_TOKEN_ID, TokenHolder};
use selendra_capabilities::FeeEnforcer;
use selendra_evm::test_utils::{TestChainInfo, TestChainInfoConfig};
use selendra_evm::{CallMessage, Evm, EvmGenesisConfig, GenesisAccount, GenesisStorage, Word};
use selendra_fee_params::{FeeParamsConfig, FeeParamsModule};
use selendra_fee_sponsor::FeeSponsor;
use selendra_fee_tokens::{FeeTokens, FeeTokensConfig};
use selendra_governance::{Governance, GovernanceConfig};
use selendra_interface::common::{RollupHeight, SlotNumber};
use selendra_modules_api::authenticator::SelendraAuthenticator;
use selendra_modules_api::capabilities::{GasEnforcer, TipTo, TransactionAuthenticator};
use selendra_modules_api::test_utils::{
    FeeCallResult, HasGasEnforcer, MockAddress, MockKernel, TestRunner, TestSpec, context,
    context_with, standard_address,
};
use selendra_modules_api::transaction::UniquenessData;
use selendra_modules_api::{
    Amount, BasicGasMeter, CallTarget, Context, Credential, DispatchCall, EncodeCall, GasMeter,
    GasPrice, GasUnit, Genesis, Hooks, MessageCodec, OperatingMode, Spec, TxDetails,
};
use selendra_operator_incentives::{OperatorIncentives, OperatorIncentivesConfig};
use selendra_price_oracle::{PriceOracle, PriceOracleConfig};
use selendra_primitives::EthereumAddress;
use selendra_prover_incentives::{ProverIncentives, ProverIncentivesConfig};
use selendra_sequencer_registry::{SequencerRegistry, SequencerRegistryConfig};
use selendra_state::{ArrayWitness, CheckpointVersions, TxScratchpad};
use sol::{Router, Token};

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

/// The governance admin, the native accounts, the sequencer and the operator's reward address.
const A: u8 = 1;
const ALICE: u8 = 2;
const BOB: u8 = 3;
const SEQ: u8 = 10;
const OP: u8 = 50;
const T: u8 = 90;
/// What each native account holds.
const NATIVE_FUNDS: u128 = 1_000_000_000;

fn addr(byte: u8) -> Address20 {
    standard_address::<S>(byte)
}

fn price(a: u128, b: u128) -> GasPrice<2> {
    GasPrice::from([Amount::new(a), Amount::new(b)])
}

/// The genesis of the fee runtime: the three Ethereum accounts and two native ones funded, the
/// EVM's accounts as given, the chain info at the price `[3, 5]` (an EVM base fee of 8).
fn genesis(evm: EvmGenesisConfig) -> RtGenesisConfig<S> {
    let mut balances: Vec<(Address20, Amount)> = [key_address(1), key_address(2), eoa3()]
        .map(|account| (vm(account), Amount::new(duo::RICH)))
        .to_vec();
    balances.extend([A, ALICE, BOB].map(|byte| (addr(byte), Amount::new(NATIVE_FUNDS))));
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

fn runner(evm: EvmGenesisConfig) -> Runner {
    let mut runner = TestRunner::new(Rt::default(), &genesis(evm)).unwrap();
    runner.set_gas(GasUnit::from([Runner::DEFAULT_GAS_LIMIT; 2]), price(3, 5));
    runner
}

fn balance(runner: &mut Runner, holder: TokenHolder<S>) -> u128 {
    runner.query(|rt, state| {
        rt.bank
            .balance_of(holder, &GAS_TOKEN_ID, state)
            .unwrap()
            .get()
    })
}

// -------------------------------------------------------------------------------------------
// The scenarios

/// The native transfer: Alice sends 1,000 SEL base units to Bob, in a genesis of the fee runtime
/// with no contracts. Returns the runner and the call.
fn native_transfer() -> (Runner, BankCall<S>) {
    let runner = runner(common::evm_config());
    let call = BankCall::Transfer {
        to: addr(BOB),
        coins: Coins {
            amount: Amount::new(1_000),
            token_id: GAS_TOKEN_ID,
        },
    };
    (runner, call)
}

/// A signed Ethereum transaction of a scenario: who signs it (the key's number), its fixed fee
/// fields (a legacy-priced EIP-1559: max fee 30, tip 2, against the base fee 8) and nonce 0.
struct Ethereum {
    signer: u8,
    p: P,
}

impl Ethereum {
    fn new(signer: u8, to: EthereumAddress, value: u128, data: Vec<u8>, gas_limit: u64) -> Self {
        Self {
            signer,
            p: P {
                nonce: 0,
                gas_limit,
                price: 30,
                priority: 2,
                to: Some(*to.as_bytes()),
                value,
                data,
                ..P::new(Kind::Eip1559)
            },
        }
    }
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

/// The EIP-1559 value transfer: key 1 sends 1,000 SEL base units to an account that holds SEL.
/// The runtime has no contracts.
fn eth_transfer() -> (Runner, Ethereum) {
    let tx = Ethereum::new(1, eoa3(), 1_000, Vec::new(), 21_000);
    (runner(common::evm_config()), tx)
}

/// The ERC-20 transfer: key 1 sends 5 units of the first token to an account that already holds
/// 10,000. The runtime is the world's state, as `duo` leaves it. Also returns the same
/// transaction run by the differential harness (as an `Execute`, from the same state), whose
/// plain revm side is the reference for the gas.
fn erc20_transfer() -> (Runner, Ethereum, u64) {
    let (mut duo, w) = world();
    let config = seeded(&duo, &w);
    let call = Token::transferCall {
        to: sol_address(eoa3()),
        amount: U256::from(5 * UNIT),
    };
    let reference = plain_gas(&mut duo, key_address(1), w.token_a, call.abi_encode());
    let tx = Ethereum::new(1, w.token_a, 0, call.abi_encode(), 100_000);
    (runner(config), tx, reference)
}

/// The swap: key 2 swaps 100 units of the first token for the second through the router, on the
/// pair seeded with 100,000 and 200,000 units. Same shape as [`erc20_transfer`].
fn swap() -> (Runner, Ethereum, u64) {
    let (mut duo, w) = world();
    let config = seeded(&duo, &w);
    let call = Router::swapExactTokensForTokensCall {
        amountIn: U256::from(100 * UNIT),
        amountOutMin: U256::ZERO,
        path: vec![sol_address(w.token_a), sol_address(w.token_b)],
        to: sol_address(key_address(2)),
    };
    let reference = plain_gas(&mut duo, key_address(2), w.router, call.abi_encode());
    let tx = Ethereum::new(2, w.router, 0, call.abi_encode(), 300_000);
    (runner(config), tx, reference)
}

/// The EVM gas plain revm reports for `data` sent to `to` from `sender` in `duo`'s state (the
/// differential harness has already checked that the module agrees, for the same transaction
/// as an `Execute`).
fn plain_gas(duo: &mut Duo, sender: EthereumAddress, to: EthereumAddress, data: Vec<u8>) -> u64 {
    match duo.send(sender, Some(to), 0, data, 1_000_000) {
        PlainOutcome::Ran {
            status: plain::PlainStatus::Success,
            gas_used,
            ..
        } => gas_used,
        other => panic!("{other:?}"),
    }
}

// -------------------------------------------------------------------------------------------
// Running them through the real path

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

/// What the authenticator made of a signed transaction, ready for the enforcer.
struct Prepared {
    call: Call,
    details: TxDetails<S>,
    target: CallTarget,
    context: Context<S>,
    /// The gas the authentication used: charged to the call's meter first.
    pre_exec: GasUnit<2>,
}

fn prepare(tx: &Ethereum) -> Prepared {
    let built = build(&tx.p, CHAIN_ID, secret(tx.signer));
    let mut state = pre_exec_state(price(3, 5));
    let output = Auth::authenticate(&eth::baked(&built.raw), CHAIN_ID, &mut state).unwrap();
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
fn run(runner: &mut Runner, tx: &Ethereum) -> FeeCallResult<S> {
    let prepared = prepare(tx);
    let sequencer = addr(SEQ);
    runner
        .call_with_fees_after_pre_exec(
            prepared.details,
            prepared.target,
            prepared.call,
            &prepared.context,
            TipTo::Sequencer(&sequencer),
            OperatingMode::Operator,
            prepared.pre_exec,
        )
        .unwrap()
}

// -------------------------------------------------------------------------------------------
// The gas, pinned

/// The native transfer's gas (both dimensions), pinned as a regression value: there is no
/// Ethereum reference for a native call, and the schedule is a placeholder until Phase 12
/// calibrates it. It is the state accesses of the transfer (two balance reads and two writes)
/// and its `TokenTransferred` event, at the schedule of `SELENDRA_GAS_SCHEDULE`.
const NATIVE_TRANSFER_GAS: [u64; 2] = [3_676, 3_676];

#[test]
fn the_native_transfer_gas_is_pinned() {
    let (mut runner, call) = native_transfer();
    let (alice, bob) = (
        balance(&mut runner, TokenHolder::User(addr(ALICE))),
        balance(&mut runner, TokenHolder::User(addr(BOB))),
    );
    let result = runner.call_module::<Bank<S>>(call, &context(addr(ALICE)));
    assert!(result.is_committed(), "{:?}", result.outcome);
    assert_eq!(
        balance(&mut runner, TokenHolder::User(addr(ALICE))),
        alice - 1_000
    );
    assert_eq!(
        balance(&mut runner, TokenHolder::User(addr(BOB))),
        bob + 1_000
    );
    assert_eq!(result.gas_used, GasUnit::from(NATIVE_TRANSFER_GAS));
}

/// The EVM gas of an ETH transfer is Ethereum's 21,000 (plain revm's, and the intrinsic gas of a
/// transfer), and D1 makes an `Rlp` call pay exactly it: the gas charged is `21,000 × ratio` in
/// each dimension.
#[test]
fn the_eth_transfer_gas_is_pinned() {
    let (mut runner, tx) = eth_transfer();
    // Plain revm's gas for the same transfer.
    let (mut duo, _) = world();
    let PlainOutcome::Ran { gas_used, .. } =
        duo.send(key_address(1), Some(eoa3()), 1_000, Vec::new(), 21_000)
    else {
        panic!("the transfer ran")
    };
    assert_eq!(gas_used, 21_000);

    let before = balance(&mut runner, TokenHolder::User(vm(eoa3())));
    let result = run(&mut runner, &tx);
    assert!(result.call.is_committed(), "{:?}", result.call.outcome);
    assert_eq!(result.call.gas_used, charged(21_000));
    assert_eq!(
        balance(&mut runner, TokenHolder::User(vm(eoa3()))),
        before + 1_000
    );
}

/// The EVM gas of the ERC-20 transfer, plain revm's (a transfer to a holder: its balance slot is
/// non-zero already, so no storage is created).
const ERC20_TRANSFER_EVM_GAS: u64 = 34_646;

#[test]
fn the_erc20_transfer_gas_is_pinned() {
    let (mut runner, tx, plain) = erc20_transfer();
    assert_eq!(plain, ERC20_TRANSFER_EVM_GAS, "plain revm's gas");
    let result = run(&mut runner, &tx);
    assert!(result.call.is_committed(), "{:?}", result.call.outcome);
    // D1: the call pays exactly its EVM gas, in each dimension.
    assert_eq!(result.call.gas_used, charged(ERC20_TRANSFER_EVM_GAS));
    #[cfg(feature = "native")]
    {
        let gas = result
            .call
            .events_of::<selendra_evm::Event>()
            .into_iter()
            .find_map(|event| match event {
                selendra_evm::Event::Executed { gas_used, .. } => Some(*gas_used),
                _ => None,
            });
        assert_eq!(gas, Some(ERC20_TRANSFER_EVM_GAS));
    }
}

/// The EVM gas of the swap, plain revm's.
const SWAP_EVM_GAS: u64 = 79_783;

#[test]
fn the_swap_gas_is_pinned() {
    let (mut runner, tx, plain) = swap();
    assert_eq!(plain, SWAP_EVM_GAS, "plain revm's gas");
    let result = run(&mut runner, &tx);
    assert!(result.call.is_committed(), "{:?}", result.call.outcome);
    assert_eq!(result.call.gas_used, charged(SWAP_EVM_GAS));
    #[cfg(feature = "native")]
    {
        let gas = result
            .call
            .events_of::<selendra_evm::Event>()
            .into_iter()
            .find_map(|event| match event {
                selendra_evm::Event::Executed { gas_used, .. } => Some(*gas_used),
                _ => None,
            });
        assert_eq!(gas, Some(SWAP_EVM_GAS));
    }
}
