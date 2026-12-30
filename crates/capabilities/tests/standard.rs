//! [`SelendraCapabilities`] as a runtime's capabilities, each reached through its
//! [`HasCapabilities`] accessor.
//!
//! Genesis (rollup height 1, DA time [`GENESIS_MILLIS`]): `U` holds SEL and the fee token `TOK`
//! (18 decimals, listed with no margin), `SEQ` is the genesis sequencer (preferred, bonding 1000
//! of its 1500, DA address `da(0)`), SEL costs `$3` and `TOK` `$2`, the burn is 10%, the
//! operator's reward address is `OP`, the treasury `T`, and the gas price is 1 per unit in both
//! dimensions.

use selendra_accounts::{Accounts, AccountsConfig, AccountsError};
use selendra_bank::{
    Bank, BankConfig, DerivedHolder, GAS_TOKEN_ID, TokenConfig, TokenHolder, TokenName, TokenSymbol,
};
use selendra_capabilities::{FeeEnforcer, FeeEnforcerError, SelendraCapabilities};
use selendra_chain_state::{ChainStateConfig, ChainStateModule};
use selendra_fee_params::{FeeParams, FeeParamsConfig, FeeParamsModule};
use selendra_fee_sponsor::FeeSponsor;
use selendra_fee_tokens::{FeeTokenGenesis, FeeTokens, FeeTokensConfig};
use selendra_governance::{Governance, GovernanceConfig};
use selendra_interface::common::HexHash;
use selendra_interface::crypto::CredentialId;
use selendra_interface::da::Time;
use selendra_interface::stf::InvalidProofError;
use selendra_interface::zk::aggregated_proof::SerializedAggregatedProof;
use selendra_mock_zkvm::MockCodeCommitment;
use selendra_modules_api::capabilities::{
    GasEnforcer, GasReservation, Guard, HasCapabilities, ProofProcessor, Rewards,
    SequencerAuthorization, SequencerRemuneration, TipTo, TransactionAuthorizer,
};
use selendra_modules_api::test_utils::{
    MockAddress, MockBlockHeader, TestRunner, TestSpec, context_with, standard_address,
};
use selendra_modules_api::transaction::{
    AuthenticatedTransactionData, AuthorizationData, TransactionConsumption, UniquenessData,
};
use selendra_modules_api::{
    Amount, CallTarget, Context, Credential, DispatchCall, EncodeCall, ExecutionContext, GasMeter,
    Genesis, Hooks, MessageCodec, ModuleInfo, OperatingMode, Percent, PriorityFeeBips,
    SequencerType, Spec, TokenId, TxDetails,
};
use selendra_operator_incentives::{OperatorIncentives, OperatorIncentivesConfig};
use selendra_price_oracle::{
    FeedConfig, FeedGenesis, FeedId, FeedSource, Price, PriceBand, PriceOracle, PriceOracleConfig,
    SEL_USD_FEED_ID,
};
use selendra_prover_incentives::{ProverIncentives, ProverIncentivesConfig};
use selendra_sequencer_registry::{
    CallMessage as RegistryCall, SequencerRegistry, SequencerRegistryConfig,
};
use selendra_uniqueness::Uniqueness;

type S = TestSpec;
type Address = <S as Spec>::Address;
type Gas = <S as Spec>::Gas;

/// The modules of the capabilities, in discriminant order (genesis runs in this order).
#[derive(Clone, Default, DispatchCall, MessageCodec, Genesis, Hooks)]
struct Rt<S: Spec> {
    governance: Governance<S>,
    bank: Bank<S>,
    accounts: Accounts<S>,
    uniqueness: Uniqueness<S>,
    fee_params: FeeParamsModule<S>,
    sequencer_registry: SequencerRegistry<S>,
    operator_incentives: OperatorIncentives<S>,
    prover_incentives: ProverIncentives<S>,
    price_oracle: PriceOracle<S>,
    fee_tokens: FeeTokens<S>,
    fee_sponsor: FeeSponsor<S>,
    chain_state: ChainStateModule<S>,
}

impl<S: Spec> HasCapabilities<S> for Rt<S> {
    type Capabilities<'a> = SelendraCapabilities<'a, S>;

    fn capabilities(&mut self) -> Guard<SelendraCapabilities<'_, S>> {
        Guard::new(SelendraCapabilities {
            bank: &mut self.bank,
            fee_tokens: &self.fee_tokens,
            fee_sponsor: &mut self.fee_sponsor,
            fee_params: &self.fee_params,
            operator_incentives: &self.operator_incentives,
            prover_incentives: &mut self.prover_incentives,
            chain_state: &self.chain_state,
            sequencer_registry: &mut self.sequencer_registry,
            accounts: &self.accounts,
            uniqueness: &mut self.uniqueness,
        })
    }
}

type Runner = TestRunner<S, Rt<S>>;

const U: u8 = 2;
const SEQ: u8 = 10;
const OP: u8 = 50;
const T: u8 = 90;
const GENESIS_MILLIS: i64 = 1_700_000_000_000;

fn addr(byte: u8) -> Address {
    standard_address::<S>(byte)
}

fn user(byte: u8) -> TokenHolder<S> {
    TokenHolder::User(addr(byte))
}

fn da(byte: u8) -> MockAddress {
    MockAddress::new([byte; 32])
}

fn amt(value: u128) -> Amount {
    Amount::new(value)
}

fn tok() -> TokenId {
    let mut bytes = [1; 32];
    bytes[31] = 18;
    TokenId::new(bytes)
}

fn bank_account() -> TokenHolder<S> {
    TokenHolder::Module(*Bank::<S>::default().id())
}

fn prices<const N: usize>(value: u128) -> [Amount; N] {
    [amt(value); N]
}

fn feed_genesis(feed_id: FeedId, price: u64) -> FeedGenesis<S> {
    FeedGenesis {
        feed_id,
        config: FeedConfig {
            source: FeedSource::Admin,
            band: PriceBand {
                min: 1,
                max: u64::MAX,
                expo: -18,
            },
            max_age_secs: 100,
            max_conf_bps: 500,
            max_change_bps: 1000,
        },
        price: Some(Price {
            price,
            conf: 0,
            expo: -8,
        }),
    }
}

fn genesis_config(is_preferred_sequencer: bool) -> RtGenesisConfig<S> {
    let funds = vec![(addr(U), amt(1_000_000_000))];
    let mut sel = funds.clone();
    sel.push((addr(SEQ), amt(1_500)));
    let feed = FeedId::new([1; 32]);
    RtGenesisConfig {
        governance: GovernanceConfig { admin: addr(1) },
        bank: BankConfig {
            gas_token_balances: sel,
            tokens: vec![TokenConfig {
                token_id: tok(),
                name: TokenName::try_from("Token").unwrap(),
                symbol: TokenSymbol::try_from("TKN").unwrap(),
                balances: funds,
                admins: Vec::new(),
                supply_cap: None,
            }],
        },
        accounts: AccountsConfig {
            accounts: Vec::new(),
            enable_custom_account_mappings: true,
        },
        uniqueness: (),
        fee_params: FeeParamsConfig {
            params: FeeParams::new(
                [100_000_000_000; 2].into(),
                [1_000_000_000; 2].into(),
                [500_000; 2].into(),
                prices(1).into(),
                48,
                2,
                Percent::new(10).unwrap(),
            )
            .unwrap(),
            initial_base_fee_per_gas: prices(1).into(),
        },
        sequencer_registry: SequencerRegistryConfig {
            seq_rollup_address: addr(SEQ),
            seq_da_address: da(0),
            seq_bond: amt(1_000),
            minimum_bond: amt(500),
            is_preferred_sequencer,
        },
        operator_incentives: OperatorIncentivesConfig {
            reward_address: addr(OP),
        },
        prover_incentives: ProverIncentivesConfig {
            proving_penalty: Amount::ZERO,
            minimum_bond: amt(100),
            initial_provers: Vec::new(),
        },
        price_oracle: PriceOracleConfig {
            feeds: vec![
                feed_genesis(SEL_USD_FEED_ID, 300_000_000),
                feed_genesis(feed, 200_000_000),
            ],
        },
        fee_tokens: FeeTokensConfig {
            tokens: vec![FeeTokenGenesis {
                token_id: tok(),
                feed_id: feed,
                fee_margin_bps: 0,
                enabled: true,
            }],
            treasury: addr(T),
        },
        fee_sponsor: (),
        chain_state: ChainStateConfig {
            chain_id: 1961,
            inner_code_commitment: MockCodeCommitment([1; 32]),
            outer_code_commitment: MockCodeCommitment([2; 32]),
        },
    }
}

fn runner_with(is_preferred_sequencer: bool) -> Runner {
    TestRunner::with_genesis_header(
        Rt::default(),
        &MockBlockHeader::new(0, Time::from_millis(GENESIS_MILLIS)),
        &genesis_config(is_preferred_sequencer),
    )
    .unwrap()
}

fn runner() -> Runner {
    runner_with(true)
}

fn bal(runner: &mut Runner, holder: TokenHolder<S>, token: Option<TokenId>) -> u128 {
    runner.query(|rt, state| {
        rt.bank
            .balance_of(holder, &token.unwrap_or(GAS_TOKEN_ID), state)
            .unwrap()
            .get()
    })
}

/// Every balance and supply of SEL and the fee token that fees and escrow can move.
fn snapshot(runner: &mut Runner) -> Vec<u128> {
    let holders = [
        user(U),
        user(SEQ),
        user(OP),
        user(T),
        bank_account(),
        TokenHolder::Module(*SequencerRegistry::<S>::default().id()),
        ProverIncentives::<S>::default().reward_pool(),
    ];
    let mut values = Vec::new();
    for token in [None, Some(tok())] {
        for holder in holders {
            values.push(bal(runner, holder, token));
        }
        values.push(runner.query(|rt, state| {
            rt.bank
                .total_supply(&token.unwrap_or(GAS_TOKEN_ID), state)
                .unwrap()
                .unwrap()
                .get()
        }));
    }
    values
}

fn details(fee_token: Option<TokenId>) -> TxDetails<S> {
    TxDetails {
        max_priority_fee_bips: PriorityFeeBips(1_000),
        max_fee: amt(10_000),
        gas_limit: None,
        fee_token,
        fee_sponsorship: None,
        runtime_version: 0,
    }
}

fn credential() -> Credential {
    Credential::Multisig(CredentialId::from_bytes([7; 32]))
}

fn context(runner: &Runner) -> Context<S> {
    context_with::<S>(addr(U), credential(), addr(SEQ))
        .with_block_timestamp(runner.block_timestamp())
}

/// The consumption of a meter built on `reservation`, charged 100 gas per dimension.
fn consume(details: &TxDetails<S>, reservation: &GasReservation<S>) -> TransactionConsumption<Gas> {
    let mut meter =
        AuthenticatedTransactionData(details.clone()).gas_meter(reservation, [u64::MAX; 2].into());
    meter.charge_gas([100; 2].into()).unwrap();
    TransactionConsumption::from_meter(&meter, details.max_priority_fee_bips)
}

/// The enforcer built directly, as `tests/fees.rs` does.
fn direct(rt: &mut Rt<S>) -> FeeEnforcer<'_, S> {
    FeeEnforcer::new(
        &mut rt.bank,
        &rt.fee_tokens,
        &mut rt.fee_sponsor,
        &rt.fee_params,
        &rt.operator_incentives,
        &mut rt.prover_incentives,
        &mut rt.sequencer_registry,
    )
}

/// Reserves and settles one transaction of `U`, through `gas_enforcer()` or with the enforcer
/// built directly; the balances after it.
fn reserve_and_settle(
    through_accessor: bool,
    fee_token: Option<TokenId>,
    mode: OperatingMode,
) -> Vec<u128> {
    let mut runner = runner();
    let details = details(fee_token);
    let tx = AuthenticatedTransactionData(details.clone());
    let context = context(&runner);
    let price = prices(1).into();
    let target = CallTarget::Module(2);
    let reservation = runner
        .transact(|rt, state| {
            if through_accessor {
                rt.gas_enforcer()
                    .try_reserve_gas(&tx, target, price, &context, state)
            } else {
                direct(rt).try_reserve_gas(&tx, target, price, &context, state)
            }
        })
        .unwrap();
    let consumption = consume(&details, &reservation);
    let sequencer = addr(SEQ);
    let tip_to = TipTo::Sequencer(&sequencer);
    runner
        .with_block_state(|rt, state| {
            if through_accessor {
                rt.gas_enforcer()
                    .settle(reservation, &consumption, tip_to, mode, state)
            } else {
                direct(rt).settle(reservation, &consumption, tip_to, mode, state)
            }
        })
        .unwrap();
    snapshot(&mut runner)
}

#[test]
fn gas_is_enforced_as_by_the_fee_enforcer() {
    let genesis = snapshot(&mut runner());
    for fee_token in [None, Some(tok())] {
        for mode in [OperatingMode::Operator, OperatingMode::Zk] {
            let expected = reserve_and_settle(false, fee_token, mode);
            assert_ne!(expected, genesis);
            let through_accessor = reserve_and_settle(true, fee_token, mode);
            assert_eq!(through_accessor, expected, "{fee_token:?} {mode:?}");
        }
    }
}

#[test]
fn a_proof_reserves_in_sel_only() {
    let mut runner = runner();
    let reserve = |runner: &mut Runner, fee_token| {
        let tx = AuthenticatedTransactionData(details(fee_token));
        runner.transact(|rt, state| {
            rt.gas_enforcer()
                .try_reserve_gas_for_proof(&tx, prices(1).into(), &addr(U), state)
        })
    };
    let error = reserve(&mut runner, Some(tok())).unwrap_err();
    assert_eq!(
        error.downcast_ref::<FeeEnforcerError>(),
        Some(&FeeEnforcerError::FeeFieldsOnProof)
    );

    let before = bal(&mut runner, user(U), None);
    let _reservation = reserve(&mut runner, None).unwrap();
    assert_eq!(bal(&mut runner, user(U), None), before - 10_000);
    assert_eq!(bal(&mut runner, bank_account(), None), 10_000);
}

#[test]
fn the_escrow_goes_to_the_stake_or_after_a_slash_to_the_owed_burn() {
    let mut runner = runner();
    // Puts 700 of the stake in the bank's account, as blob selection does.
    runner.with_block_state(|rt, state| {
        let entry = DerivedHolder::new([7; 32]);
        rt.sequencer_registry
            .reserve_part_of_the_stake(&da(0), amt(700), entry, state)
            .unwrap();
        rt.sequencer_registry
            .retrieve_funds_from_escrow(&entry, amt(0), bank_account(), user(SEQ), state)
            .unwrap();
    });
    let return_escrow = |runner: &mut Runner| {
        runner
            .with_block_state(|rt, state| {
                rt.gas_enforcer().return_escrowed_funds_to_sequencer(
                    amt(300),
                    Rewards::new(amt(50), amt(20)),
                    &da(0),
                    state,
                )
            })
            .unwrap();
    };
    let stake_and_owed = |runner: &mut Runner| {
        runner.query(|rt, state| {
            (
                rt.sequencer_registry
                    .sender_balance(&da(0), state)
                    .unwrap()
                    .map(Amount::get),
                rt.sequencer_registry.owed_burn(state).unwrap().get(),
            )
        })
    };

    assert_eq!(stake_and_owed(&mut runner), (Some(300), 0));
    return_escrow(&mut runner);
    assert_eq!(stake_and_owed(&mut runner), (Some(630), 0));

    runner.with_block_state(|rt, state| {
        rt.sequencer_registry
            .slash_sequencer(&da(0), state)
            .unwrap();
    });
    assert_eq!(stake_and_owed(&mut runner), (None, 630));
    return_escrow(&mut runner);
    assert_eq!(stake_and_owed(&mut runner), (None, 960));
}

/// The authorization of a transaction of [`credential`] that declared `address_override`.
fn auth(address_override: Option<Address>) -> AuthorizationData<S> {
    AuthorizationData::new(
        UniquenessData::Generation(1),
        HexHash::new([1; 32]),
        HexHash::new([2; 32]),
        credential(),
        address_override,
    )
}

#[test]
fn transactions_are_authorized_once() {
    let mut runner = runner();
    let resolve = |runner: &mut Runner, data: &AuthorizationData<S>| {
        runner.query(|rt, state| {
            rt.transaction_authorizer().resolve_context(
                data,
                &da(0),
                addr(SEQ),
                state,
                None,
                ExecutionContext::Node,
                SequencerType::Preferred,
                0,
            )
        })
    };
    let data = auth(None);
    let context = resolve(&mut runner, &data).unwrap();
    assert_eq!(context.sender(), data.default_address());

    let unregistered = runner
        .query(|rt, state| {
            rt.transaction_authorizer().resolve_unregistered_context(
                &data,
                &da(0),
                state,
                ExecutionContext::Node,
                0,
            )
        })
        .unwrap();
    assert_eq!(unregistered.sender(), data.default_address());

    let error = resolve(&mut runner, &auth(Some(addr(9)))).unwrap_err();
    assert!(matches!(
        error.downcast_ref::<AccountsError>(),
        Some(AccountsError::OverrideNotAuthorized { .. })
    ));

    let check = |runner: &mut Runner| {
        runner.query(|rt, state| {
            rt.transaction_authorizer().check_uniqueness(
                &data,
                &context,
                &ExecutionContext::Node,
                state,
            )
        })
    };
    check(&mut runner).unwrap();
    runner
        .transact(|rt, state| {
            rt.transaction_authorizer()
                .mark_tx_attempted(&data, &da(0), state)
        })
        .unwrap();
    check(&mut runner).unwrap_err();
}

/// `is_preferred_sequencer(da(byte))` and `preferred_sequencer()`.
fn preferred(runner: &mut Runner, byte: u8) -> (bool, Option<MockAddress>) {
    runner.with_kernel_state(|rt, state| {
        let is_preferred = rt
            .sequencer_authorization()
            .is_preferred_sequencer(&da(byte), state);
        let preferred = rt.sequencer_remuneration().preferred_sequencer(state);
        (is_preferred, preferred)
    })
}

#[test]
fn the_registry_names_the_preferred_sequencer() {
    let mut runner = runner();
    assert_eq!(preferred(&mut runner, 0), (true, Some(da(0))));

    // `U` registers `da(1)`: registered, not preferred.
    let call = <Rt<S> as EncodeCall<SequencerRegistry<S>>>::to_decodable(RegistryCall::Register {
        da_address: da(1),
        amount: amt(500),
    });
    let register = Context::new(
        addr(U),
        credential(),
        addr(SEQ),
        da(1),
        ExecutionContext::Node,
        SequencerType::NonPreferred,
        0,
    );
    runner.call(call, &register).expect_committed();
    assert_eq!(preferred(&mut runner, 1), (false, Some(da(0))));

    runner.with_block_state(|rt, state| {
        rt.sequencer_registry
            .slash_sequencer(&da(0), state)
            .unwrap();
    });
    assert_eq!(preferred(&mut runner, 0), (false, None));
}

#[test]
fn a_genesis_without_a_preferred_sequencer_has_none() {
    assert_eq!(preferred(&mut runner_with(false), 0), (false, None));
}

#[test]
fn a_proof_outside_zk_mode_is_refused_and_nothing_is_touched() {
    let mut untouched = runner();
    let mut runner = runner();
    let before = snapshot(&mut runner);
    runner
        .transact(|rt, state| {
            let gas = state.remaining_gas();
            let error = rt
                .proof_processor()
                .process_aggregated_proof(
                    SerializedAggregatedProof {
                        raw_aggregated_proof: vec![1, 2, 3],
                    },
                    &addr(U),
                    OperatingMode::Operator,
                    ExecutionContext::Node,
                    state,
                )
                .unwrap_err();
            assert!(matches!(error, InvalidProofError::PreconditionNotMet(_)));
            assert!(!error.is_not_revertable());
            assert_eq!(state.remaining_gas(), gas);
            Ok::<_, ()>(())
        })
        .unwrap();
    assert_eq!(snapshot(&mut runner), before);
    runner.next_block();
    untouched.next_block();
    assert_eq!(runner.root(), untouched.root());
}

/// P8-53: a penalty is paid out of the bank's account, as a transaction's base fee: 10% is
/// burned, the rest goes to the operator, or in Zk mode to the reward pool. More than the account
/// holds is an error that moves nothing.
#[test]
fn a_penalty_is_paid_from_the_bank_account() {
    let pool = ProverIncentives::<S>::default().reward_pool();
    for (mode, recipient) in [
        (OperatingMode::Operator, user(OP)),
        (OperatingMode::Zk, pool),
    ] {
        let mut runner = runner();
        // Puts 700 of the stake in the bank's account, as blob selection does.
        runner.with_block_state(|rt, state| {
            let entry = DerivedHolder::new([7; 32]);
            rt.sequencer_registry
                .reserve_part_of_the_stake(&da(0), amt(700), entry, state)
                .unwrap();
            rt.sequencer_registry
                .retrieve_funds_from_escrow(&entry, amt(0), bank_account(), user(SEQ), state)
                .unwrap();
        });
        let pay = |runner: &mut Runner, amount| {
            runner.with_block_state(|rt, state| {
                rt.gas_enforcer().reward_prover_from_sequencer_balance(
                    amt(amount),
                    &addr(SEQ),
                    mode,
                    state,
                )
            })
        };
        let balances = |runner: &mut Runner| {
            [
                bal(runner, bank_account(), None),
                bal(runner, recipient, None),
                bal(runner, user(SEQ), None),
            ]
        };

        let [bank, received, sequencer] = balances(&mut runner);
        assert_eq!(bank, 700);
        pay(&mut runner, 200).unwrap();
        assert_eq!(balances(&mut runner), [500, received + 180, sequencer]);

        let before = snapshot(&mut runner);
        let error = pay(&mut runner, 501).unwrap_err();
        assert!(
            error.downcast_ref::<FeeEnforcerError>().is_some(),
            "{error}"
        );
        assert_eq!(snapshot(&mut runner), before);
    }
}
