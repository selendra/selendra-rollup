//! [`FeeEnforcer`] over a runtime of every module it touches: reserving a transaction's fees in
//! SEL or a fee token, from the sender or a sponsorship, and settling them (the refund, the
//! burn, the operator's or the provers' share, the treasury, the tip), then the sequencer's
//! escrow.
//!
//! Genesis (rollup height 1): `A` is the governance admin; `A`, `U`, `V`, `O` (the sponsorships'
//! owner) and `SEQ` (the genesis sequencer, bonding 1000 of its 1500, DA address `da(0)`) hold
//! SEL, and `A`, `U` and `O` hold the fee token `TOK` (18 decimals, listed with no margin on
//! `feed(1)`). SEL costs `$3` and `TOK` `$2`: one SEL unit is worth `3 / 2` token units. The
//! burn is 10%, the operator's reward address is `OP`, the treasury `T`. The runner's gas price
//! is 1 per unit in both dimensions.
//!
//! The settlements that need exact gas use a consumption built from a meter charged a known
//! amount; the others run a real call (a bank transfer) through
//! `TestRunner::call_with_fees`.

use proptest::prelude::*;
use selendra_bank::{
    Bank, BankConfig, BankError, Coins, DerivedHolder, GAS_TOKEN_ID, TokenConfig, TokenHolder,
    TokenName, TokenSymbol,
};
use selendra_capabilities::{FeeEnforcer, FeeEnforcerError};
use selendra_fee_params::{FeeParams, FeeParamsConfig, FeeParamsModule};
use selendra_fee_sponsor::{
    CallMessage as SponsorCall, FeeSponsor, FeeSponsorError, PayeeRule, Terms, TxPolicy,
    sponsorship_id,
};
use selendra_fee_tokens::{
    CallMessage as TokensCall, FeeTokenError, FeeTokenGenesis, FeeTokens, FeeTokensConfig,
};
use selendra_governance::{Governance, GovernanceConfig};
use selendra_interface::common::SafeVec;
use selendra_modules_api::capabilities::{FeePayer, GasEnforcer, GasReservation, SettleOutcome};
use selendra_modules_api::capabilities::{Rewards, TipTo};
use selendra_modules_api::test_utils::{
    FeeCallResult, HasGasEnforcer, MockAddress, TestRunner, TestSpec, context_with,
    standard_address,
};
use selendra_modules_api::transaction::{AuthenticatedTransactionData, TransactionConsumption};
use selendra_modules_api::{
    Amount, CallTarget, ConversionRate, Credential, DispatchCall, EncodeCall, Genesis, Hooks,
    MessageCodec, ModuleInfo, OperatingMode, Percent, PriorityFeeBips, Spec, SponsorshipId,
    TokenId, TxDetails,
};
use selendra_operator_incentives::{OperatorIncentives, OperatorIncentivesConfig};
use selendra_price_oracle::{
    CallMessage as OracleCall, FeedConfig, FeedGenesis, FeedId, FeedSource, Price, PriceBand,
    PriceOracle, PriceOracleConfig, PriceOracleError, SEL_USD_FEED_ID,
};
use selendra_prover_incentives::{ProverIncentives, ProverIncentivesConfig};
use selendra_sequencer_registry::{SequencerRegistry, SequencerRegistryConfig};
use selendra_state::{BorshCodec, Prefix, StateValue};

type S = TestSpec;
type Address = <S as Spec>::Address;
type Gas = <S as Spec>::Gas;

/// The modules the enforcer touches, in discriminant order (genesis runs in this order).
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

const A: u8 = 1;
const U: u8 = 2;
const V: u8 = 3;
const O: u8 = 4;
const SEQ: u8 = 10;
const OP: u8 = 50;
const T: u8 = 90;
/// Nobody holds anything: a sender without an account.
const NOBODY: u8 = 99;

const BANK: CallTarget = CallTarget::Module(2);
const SPONSOR: CallTarget = CallTarget::Module(12);
const ORACLE: CallTarget = CallTarget::Module(10);
const FEE_TOKENS: CallTarget = CallTarget::Module(11);

/// SEL's genesis balance of each funded account, and the fee token's.
const FUNDS: u128 = 1_000_000_000;
const BOND: u128 = 1_000;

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

/// The fee token: 18 decimals (its id's last byte), listed.
fn tok() -> TokenId {
    token(1, 18)
}

/// A bank token that is not listed.
fn unlisted() -> TokenId {
    token(2, 18)
}

fn token(byte: u8, decimals: u8) -> TokenId {
    let mut bytes = [byte; 32];
    bytes[31] = decimals;
    TokenId::new(bytes)
}

fn feed(byte: u8) -> FeedId {
    FeedId::new([byte; 32])
}

fn module_account<M: ModuleInfo + Default>() -> TokenHolder<S> {
    TokenHolder::Module(*M::default().id())
}

fn bank_account() -> TokenHolder<S> {
    module_account::<Bank<S>>()
}

fn registry_account() -> TokenHolder<S> {
    module_account::<SequencerRegistry<S>>()
}

fn prover_account() -> TokenHolder<S> {
    module_account::<ProverIncentives<S>>()
}

/// The provers' reward pool: where Zk-mode settlement pays the provers' share.
fn prover_pool() -> TokenHolder<S> {
    ProverIncentives::<S>::default().reward_pool()
}

fn sponsor_account() -> TokenHolder<S> {
    module_account::<FeeSponsor<S>>()
}

/// Every holder the genesis and the tests can give a balance to.
fn holders() -> Vec<TokenHolder<S>> {
    let mut holders: Vec<_> = [A, U, V, O, SEQ, OP, T, NOBODY].map(user).to_vec();
    holders.extend([
        bank_account(),
        registry_account(),
        prover_account(),
        prover_pool(),
        sponsor_account(),
    ]);
    holders
}

fn bank_token(token_id: TokenId, balances: Vec<(Address, Amount)>) -> TokenConfig<S> {
    TokenConfig {
        token_id,
        name: TokenName::try_from("Token").unwrap(),
        symbol: TokenSymbol::try_from("TKN").unwrap(),
        balances,
        admins: Vec::new(),
        supply_cap: None,
    }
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

fn gas_units(value: u64) -> Gas {
    [value; 2].into()
}

fn price_of(value: u128) -> <Gas as selendra_modules_api::Gas>::Price {
    [amt(value); 2].into()
}

/// The devnet fee parameters, with a burn of `burn` percent.
fn fee_params(burn: u8) -> FeeParams<Gas> {
    FeeParams::new(
        gas_units(100_000_000_000),
        gas_units(1_000_000_000),
        gas_units(500_000),
        price_of(1),
        48,
        2,
        Percent::new(burn).unwrap(),
    )
    .unwrap()
}

/// The genesis, with SEL and the fee token priced at `sel_price` and `tok_price` (in $10^-8:
/// `300_000_000` is `$3`).
fn genesis_config(sel_price: u64, tok_price: u64) -> RtGenesisConfig<S> {
    genesis_config_with_burn(sel_price, tok_price, 10)
}

/// The same, with a burn of `burn` percent.
fn genesis_config_with_burn(sel_price: u64, tok_price: u64, burn: u8) -> RtGenesisConfig<S> {
    let balances = |byte: &[u8]| {
        byte.iter()
            .map(|b| (addr(*b), amt(FUNDS)))
            .collect::<Vec<_>>()
    };
    let mut sel = balances(&[A, U, V, O]);
    sel.push((addr(SEQ), amt(1_500)));
    RtGenesisConfig {
        governance: GovernanceConfig { admin: addr(A) },
        bank: BankConfig {
            gas_token_balances: sel,
            tokens: vec![
                bank_token(tok(), balances(&[A, U, O])),
                bank_token(unlisted(), balances(&[U])),
            ],
        },
        fee_params: FeeParamsConfig {
            params: fee_params(burn),
            initial_base_fee_per_gas: price_of(1),
        },
        sequencer_registry: SequencerRegistryConfig {
            seq_rollup_address: addr(SEQ),
            seq_da_address: da(0),
            seq_bond: amt(BOND),
            minimum_bond: amt(500),
            is_preferred_sequencer: true,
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
                feed_genesis(SEL_USD_FEED_ID, sel_price),
                feed_genesis(feed(1), tok_price),
            ],
        },
        fee_tokens: FeeTokensConfig {
            tokens: vec![FeeTokenGenesis {
                token_id: tok(),
                feed_id: feed(1),
                fee_margin_bps: 0,
                enabled: true,
            }],
            treasury: addr(T),
        },
        fee_sponsor: (),
    }
}

/// A runner at the default prices: one SEL unit is `3 / 2` token units.
fn runner() -> Runner {
    runner_at(300_000_000, 200_000_000)
}

/// A runner at the default prices, with a burn of `burn` percent.
fn runner_with_burn(burn: u8) -> Runner {
    TestRunner::new(
        Rt::default(),
        &genesis_config_with_burn(300_000_000, 200_000_000, burn),
    )
    .unwrap()
}

fn runner_at(sel_price: u64, tok_price: u64) -> Runner {
    TestRunner::new(Rt::default(), &genesis_config(sel_price, tok_price)).unwrap()
}

/// `holder`'s balance of `token` (`None`: SEL).
fn bal(runner: &mut Runner, holder: TokenHolder<S>, token: Option<TokenId>) -> u128 {
    runner.query(|rt, state| {
        rt.bank
            .balance_of(holder, &token.unwrap_or(GAS_TOKEN_ID), state)
            .unwrap()
            .get()
    })
}

fn sel(runner: &mut Runner, byte: u8) -> u128 {
    bal(runner, user(byte), None)
}

fn tokens(runner: &mut Runner, byte: u8) -> u128 {
    bal(runner, user(byte), Some(tok()))
}

fn supply(runner: &mut Runner, token: Option<TokenId>) -> u128 {
    runner.query(|rt, state| {
        rt.bank
            .total_supply(&token.unwrap_or(GAS_TOKEN_ID), state)
            .unwrap()
            .unwrap()
            .get()
    })
}

fn sum_of_balances(runner: &mut Runner, token: Option<TokenId>) -> u128 {
    holders()
        .into_iter()
        .map(|holder| bal(runner, holder, token))
        .sum()
}

/// Per token, the supply is the sum of the balances.
fn assert_supply_is_the_sum(runner: &mut Runner) {
    for token in [None, Some(tok()), Some(unlisted())] {
        assert_eq!(
            supply(runner, token),
            sum_of_balances(runner, token),
            "{token:?}"
        );
    }
}

/// What the enforcer can write: every balance of SEL and the fee tokens, the supplies, and the
/// budget and usage of `sponsorships`.
#[derive(Debug, PartialEq, Eq)]
struct Snapshot {
    balances: Vec<u128>,
    supplies: Vec<u128>,
    budgets: Vec<Option<Amount>>,
    usage: Vec<Option<selendra_fee_sponsor::Usage>>,
    /// `None` once a test removed it.
    treasury_of_fee_tokens: Option<Address>,
}

fn snapshot(runner: &mut Runner, sponsorships: &[SponsorshipId]) -> Snapshot {
    let mut balances = Vec::new();
    for token in [None, Some(tok()), Some(unlisted())] {
        for holder in holders() {
            balances.push(bal(runner, holder, token));
        }
    }
    let supplies = [None, Some(tok()), Some(unlisted())]
        .map(|token| supply(runner, token))
        .to_vec();
    let budgets = sponsorships
        .iter()
        .map(|id| {
            runner
                .query(|rt, state| rt.fee_sponsor.budget(id, state))
                .unwrap()
        })
        .collect();
    let usage = sponsorships
        .iter()
        .map(|id| {
            runner
                .query(|rt, state| rt.fee_sponsor.usage(id, &addr(U), state))
                .unwrap()
        })
        .collect();
    let treasury_of_fee_tokens = runner.query(|rt, state| rt.fee_tokens.treasury(state).ok());
    Snapshot {
        balances,
        supplies,
        budgets,
        usage,
        treasury_of_fee_tokens,
    }
}

/// SEL transaction details: `max_fee`, a tip of `tip_bips`, no gas limit, the sender pays.
fn details(max_fee: u128, tip_bips: u64) -> TxDetails<S> {
    TxDetails {
        max_priority_fee_bips: PriorityFeeBips(tip_bips),
        max_fee: amt(max_fee),
        gas_limit: None,
        fee_token: None,
        fee_sponsorship: None,
        runtime_version: 0,
    }
}

/// The same, paid in `token`.
fn details_in(token: TokenId, max_fee: u128, tip_bips: u64) -> TxDetails<S> {
    TxDetails {
        fee_token: Some(token),
        ..details(max_fee, tip_bips)
    }
}

/// The same, paid in `token` (`None`: SEL) by the sponsorship `id`.
fn sponsored(
    id: SponsorshipId,
    token: Option<TokenId>,
    max_fee: u128,
    tip_bips: u64,
) -> TxDetails<S> {
    TxDetails {
        fee_token: token,
        fee_sponsorship: Some(id),
        ..details(max_fee, tip_bips)
    }
}

type Call = <Rt<S> as DispatchCall>::Decodable;

fn bank_call(message: selendra_bank::CallMessage<S>) -> Call {
    <Rt<S> as EncodeCall<Bank<S>>>::to_decodable(message)
}

/// `amount` SEL to `to`.
fn transfer(to: u8, amount: u128) -> Call {
    bank_call(selendra_bank::CallMessage::Transfer {
        to: addr(to),
        coins: Coins {
            amount: amt(amount),
            token_id: GAS_TOKEN_ID,
        },
    })
}

/// `amount` of the unlisted token to `to` (a call that moves no SEL).
fn transfer_token(to: u8, amount: u128) -> Call {
    bank_call(selendra_bank::CallMessage::Transfer {
        to: addr(to),
        coins: Coins {
            amount: amt(amount),
            token_id: unlisted(),
        },
    })
}

fn sponsor_call(message: SponsorCall<S>) -> Call {
    <Rt<S> as EncodeCall<FeeSponsor<S>>>::to_decodable(message)
}

fn tokens_call(message: TokensCall<S>) -> Call {
    <Rt<S> as EncodeCall<FeeTokens<S>>>::to_decodable(message)
}

fn oracle_call(message: OracleCall<S>) -> Call {
    <Rt<S> as EncodeCall<PriceOracle<S>>>::to_decodable(message)
}

/// Runs `call` from `sender`, paying with `details`, the tip to the sequencer `SEQ` or, with
/// `tip_to_payer`, back to the payer.
fn pay(
    runner: &mut Runner,
    sender: u8,
    details: TxDetails<S>,
    target: CallTarget,
    call: Call,
    tip_to_payer: bool,
    mode: OperatingMode,
) -> anyhow::Result<FeeCallResult<S>> {
    let context = context_with::<S>(
        addr(sender),
        Credential::Multisig(selendra_interface::crypto::CredentialId::from_bytes(
            [0; 32],
        )),
        addr(SEQ),
    );
    let sequencer = addr(SEQ);
    let tip_to = if tip_to_payer {
        TipTo::Payer
    } else {
        TipTo::Sequencer(&sequencer)
    };
    runner.call_with_fees(details, target, call, &context, tip_to, mode)
}

/// A SEL transfer of 1 unit from `sender` to `V`, paid with `details` in Operator mode, the tip
/// to the sequencer.
fn pay_transfer(
    runner: &mut Runner,
    sender: u8,
    details: TxDetails<S>,
) -> anyhow::Result<FeeCallResult<S>> {
    pay(
        runner,
        sender,
        details,
        BANK,
        transfer(V, 1),
        false,
        OperatingMode::Operator,
    )
}

/// What the call did to the bank: the downcast error of a refused reservation.
fn enforcer_error(error: &anyhow::Error) -> &FeeEnforcerError {
    error
        .downcast_ref::<FeeEnforcerError>()
        .unwrap_or_else(|| panic!("not a FeeEnforcerError: {error:?}"))
}

fn the_context(sender: u8) -> selendra_modules_api::Context<S> {
    context_with::<S>(
        addr(sender),
        Credential::Multisig(selendra_interface::crypto::CredentialId::from_bytes(
            [0; 32],
        )),
        addr(SEQ),
    )
}

/// Reserves `details` for `sender` at gas price `price`, kept when it succeeds.
fn reserve(
    runner: &mut Runner,
    sender: u8,
    details: &TxDetails<S>,
    target: CallTarget,
    price: u128,
) -> anyhow::Result<GasReservation<S>> {
    let context = the_context(sender).with_block_timestamp(runner.block_timestamp());
    let tx = AuthenticatedTransactionData(details.clone());
    runner.transact(|rt, state| {
        HasGasEnforcer::gas_enforcer(rt).try_reserve_gas(
            &tx,
            target,
            price_of(price),
            &context,
            state,
        )
    })
}

/// The consumption of a meter built on `reservation`, charged `gas`: a transaction that used
/// exactly that.
fn consume(
    details: &TxDetails<S>,
    reservation: &GasReservation<S>,
    gas: [u64; 2],
) -> TransactionConsumption<Gas> {
    let mut meter =
        AuthenticatedTransactionData(details.clone()).gas_meter(reservation, gas_units(u64::MAX));
    let _ = meter.charge_gas(gas.into());
    TransactionConsumption::from_meter(&meter, details.max_priority_fee_bips)
}

/// Settles `reservation` on the block's state, the tip to the sequencer `SEQ` or the payer.
fn settle(
    runner: &mut Runner,
    reservation: GasReservation<S>,
    consumption: &TransactionConsumption<Gas>,
    tip_to_payer: bool,
    mode: OperatingMode,
) -> anyhow::Result<SettleOutcome> {
    let sequencer = addr(SEQ);
    let tip_to = if tip_to_payer {
        TipTo::Payer
    } else {
        TipTo::Sequencer(&sequencer)
    };
    runner.with_block_state(|rt, state| {
        HasGasEnforcer::gas_enforcer(rt).settle(reservation, consumption, tip_to, mode, state)
    })
}

/// Creates a sponsorship owned by `O` (any payee, `max_fee` and tip cap generous, the targets
/// the bank and the sponsorship module), with `deposit`, in `token`; its id.
fn sponsorship(runner: &mut Runner, token: Option<TokenId>, deposit: u128) -> SponsorshipId {
    let index = runner
        .query(|rt, state| rt.fee_sponsor.next_index(&addr(O), state))
        .unwrap();
    let message = SponsorCall::CreateSponsorship {
        token,
        terms: Terms {
            payees: PayeeRule::All,
            policy: TxPolicy {
                max_fee: amt(1_000_000),
                max_priority_fee_bips: PriorityFeeBips(5_000),
                max_gas_price: None,
                gas_limit: None,
            },
            account_limits: None,
            expires_at: None,
        },
        targets: SafeVec::try_from([BANK, SPONSOR].as_slice()).unwrap(),
        managers: SafeVec::try_from(Vec::new()).unwrap(),
        deposit: amt(deposit),
    };
    let context = the_context(O);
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

/// A call the admin makes with `call` (a plain call, no fees).
fn admin_call(runner: &mut Runner, call: Call) {
    runner.call(call, &the_context(A)).expect_committed();
}

fn rate_now(runner: &mut Runner, token: Option<TokenId>) -> Result<ConversionRate, FeeTokenError> {
    let now = runner.block_timestamp();
    runner.query(|rt, state| rt.fee_tokens.rate_for(token, now, state))
}

/// Puts `amount` of the sequencer's stake in the bank's account, as the blob selection does (the
/// registry's account pays the bank's).
fn bond_in_the_bank(runner: &mut Runner, amount: u128) {
    runner.with_block_state(|rt, state| {
        rt.sequencer_registry
            .reserve_part_of_the_stake(&da(0), amt(amount), DerivedHolder::new([7; 32]), state)
            .unwrap();
        rt.sequencer_registry
            .retrieve_funds_from_escrow(
                &DerivedHolder::new([7; 32]),
                amt(0),
                bank_account(),
                user(SEQ),
                state,
            )
            .unwrap();
    });
}

/// Test-only write: deletes the `Address` item `item` of the module `module` (its discriminant),
/// as corrupt state would lack it.
fn remove_address_item(runner: &mut Runner, module: u8, item: u8) {
    runner
        .transact(|_, state| {
            StateValue::<Address>::with_codec(Prefix::new(module, item), BorshCodec).delete(state)
        })
        .unwrap();
}

/// What is owed to a burn: the registry's `owed_burn`.
fn owed_burn(runner: &mut Runner) -> u128 {
    runner
        .query(|rt, state| rt.sequencer_registry.owed_burn(state))
        .unwrap()
        .get()
}

/// The stake of the genesis sequencer.
fn stake(runner: &mut Runner) -> u128 {
    runner
        .query(|rt, state| rt.sequencer_registry.sender_balance(&da(0), state))
        .unwrap()
        .unwrap()
        .get()
}

fn return_escrow(
    runner: &mut Runner,
    escrow: u128,
    reward: u128,
    penalty: u128,
) -> anyhow::Result<()> {
    runner.with_block_state(|rt, state| {
        HasGasEnforcer::gas_enforcer(rt).return_escrowed_funds_to_sequencer(
            amt(escrow),
            Rewards::new(amt(reward), amt(penalty)),
            &da(0),
            state,
        )
    })
}

/// A proof's reservation for `U` at gas price 1, kept when it succeeds.
fn reserve_for_proof(
    runner: &mut Runner,
    details: TxDetails<S>,
) -> anyhow::Result<GasReservation<S>> {
    let tx = AuthenticatedTransactionData(details);
    runner.transact(|rt, state| {
        HasGasEnforcer::gas_enforcer(rt).try_reserve_gas_for_proof(
            &tx,
            price_of(1),
            &addr(U),
            state,
        )
    })
}

/// Reserves `details` for `sender` (gas price 1), consumes exactly `gas` and settles.
fn run(
    runner: &mut Runner,
    sender: u8,
    details: &TxDetails<S>,
    gas: [u64; 2],
    tip_to_payer: bool,
    mode: OperatingMode,
) -> (SettleOutcome, TransactionConsumption<Gas>) {
    let reservation = reserve(runner, sender, details, BANK, 1).unwrap();
    let consumption = consume(details, &reservation, gas);
    let outcome = settle(runner, reservation, &consumption, tip_to_payer, mode).unwrap();
    (outcome, consumption)
}

fn ninety() -> Percent {
    Percent::new(90).unwrap()
}

fn operator() -> OperatingMode {
    OperatingMode::Operator
}

fn zk() -> OperatingMode {
    OperatingMode::Zk
}

// ---- SEL: upstream's numbers, the split, the modes ----

/// A SEL transfer paid by the sender with a 10% tip, against upstream's formulas
/// (`sov-bank/src/capability.rs` and `sov-capabilities`):
///
/// - reserve: `max_fee` leaves the sender for the bank's account;
/// - the tip is `min(bips * base / 10_000, max_fee - base)` and the sender pays `base + tip`;
/// - upstream moves the whole base fee to the operator's address and burns nothing; here the
///   burn (10%) happens at settlement.
///
/// The transfer uses 3 676 units of gas in each dimension (a known answer: it pins the gas
/// schedule), at the runner's price 1, so:
///
/// ```text
/// base      = 3 676 + 3 676                       = 7 352
/// tip       = min(1 000 * 7 352 / 10 000, 1 000 000 - 7 352) = min(735 (735.2 rounded down), 992 648) = 735
/// paid      = 7 352 + 735                          = 8 087  (+ the 1 unit transferred)
/// refund    = 1 000 000 - 8 087                    = 991 913
/// sender    = 1 000 000 000 - 1 - 8 087            = 999 991 912
/// reward    = 90% of 7 352 = 73 * 90 + 52 * 90 / 100 = 6 570 + 46 = 6 616   (upstream: 7 352)
/// burned    = 7 352 - 6 616                        = 736                    (upstream: 0)
/// bank acct = the tip, 735 (it joins the batch's rewards)
/// ```
#[test]
fn sel_transaction_matches_upstream() {
    let mut runner = runner();
    let supply0 = supply(&mut runner, None);
    let result = pay_transfer(&mut runner, U, details(1_000_000, 1_000)).unwrap();
    assert!(result.call.is_committed());
    assert_eq!(result.call.gas_used, gas_units(3_676));
    assert_eq!(result.consumption.base_fee_value().amount(), amt(7_352));
    assert_eq!(result.consumption.priority_fee().amount(), amt(735));
    assert_eq!(result.outcome.sequencer_reward().amount(), amt(735));

    assert_eq!(sel(&mut runner, U), 999_991_912);
    assert_eq!(sel(&mut runner, V), FUNDS + 1);
    assert_eq!(sel(&mut runner, OP), 6_616);
    assert_eq!(supply(&mut runner, None), supply0 - 736);
    assert_eq!(bal(&mut runner, bank_account(), None), 735);
    assert_supply_is_the_sum(&mut runner);
}

/// `TestRunner::call_with_fees_after_pre_exec` (Phase 7 S6): the pre-execution gas is charged to
/// the call's meter before the call, so the call's gas used is the pre-execution gas plus its own
/// (the transfer's 3 676 per dimension, a known answer of the test above) and the settlement is
/// computed from the sum; with `pre_exec = ZEROED` it is `call_with_fees`.
#[test]
fn the_pre_execution_gas_is_charged_to_the_calls_meter() {
    let mut first = runner();
    let sender = the_context(U);
    let seq = addr(SEQ);
    let result = first
        .call_with_fees_after_pre_exec(
            details(1_000_000, 1_000),
            BANK,
            transfer(V, 1),
            &sender,
            TipTo::Sequencer(&seq),
            operator(),
            gas_units(1_000),
        )
        .unwrap();
    assert!(result.call.is_committed());
    assert_eq!(result.call.gas_used, gas_units(1_000 + 3_676));
    // base = 2 × 4 676 = 9 352; tip = 1 000 bips of it, rounded down: 935.
    assert_eq!(result.consumption.base_fee_value().amount(), amt(9_352));
    assert_eq!(result.consumption.priority_fee().amount(), amt(935));
    assert_eq!(sel(&mut first, U), FUNDS - 1 - 9_352 - 935);
    assert_supply_is_the_sum(&mut first);

    // Zero pre-execution gas is the plain method: the same numbers as the test above.
    let mut plain = runner();
    let same = plain
        .call_with_fees_after_pre_exec(
            details(1_000_000, 1_000),
            BANK,
            transfer(V, 1),
            &sender,
            TipTo::Sequencer(&seq),
            operator(),
            gas_units(0),
        )
        .unwrap();
    assert_eq!(same.call.gas_used, gas_units(3_676));
    assert_eq!(same.consumption.base_fee_value().amount(), amt(7_352));
}

/// A pre-execution gas the meter cannot pay ends the call's phase as a failure: the call and its
/// hooks do not run, nothing is charged (a refused charge changes nothing), the call's writes are
/// gone, and the reservation is settled as usual: all of it comes back.
#[test]
fn a_refused_pre_execution_gas_reverts_the_call_and_refunds_the_reservation() {
    let mut runner = runner();
    let sender = the_context(U);
    let seq = addr(SEQ);
    let mut limited = details(1_000_000, 1_000);
    limited.gas_limit = Some(gas_units(100));
    let supply0 = supply(&mut runner, None);
    let before = (sel(&mut runner, U), sel(&mut runner, V));
    let result = runner
        .call_with_fees_after_pre_exec(
            limited,
            BANK,
            transfer(V, 1),
            &sender,
            TipTo::Sequencer(&seq),
            operator(),
            gas_units(101),
        )
        .unwrap();
    assert!(!result.call.is_committed(), "{:?}", result.call.outcome);
    assert_eq!(result.call.gas_used, gas_units(0));
    assert_eq!(result.consumption.base_fee_value().amount(), amt(0));
    assert_eq!(result.outcome.sequencer_reward().amount(), amt(0));
    assert_eq!((sel(&mut runner, U), sel(&mut runner, V)), before);
    assert_eq!(supply(&mut runner, None), supply0);
    assert_supply_is_the_sum(&mut runner);
}

/// Upstream's `test_honest_reserve_gas_capability_without_priority_fee`: no tip, `max_fee` the
/// sender's whole balance; the balance falls by the gas value used.
#[test]
fn no_tip_charges_only_the_gas_used() {
    let mut runner = runner();
    let result = pay(
        &mut runner,
        U,
        details(FUNDS, 0),
        BANK,
        transfer_token(V, 10),
        false,
        operator(),
    )
    .unwrap();
    assert!(result.call.is_committed());
    let used = result.consumption.base_fee_value().amount().get();
    assert!(0 < used && used < FUNDS);
    assert_eq!(sel(&mut runner, U), FUNDS - used);
    assert_eq!(result.outcome.sequencer_reward().amount(), Amount::ZERO);
    assert_eq!(bal(&mut runner, bank_account(), None), 0);
}

/// Upstream's `..._does_not_charge_priority_fee`: a `max_fee` that the gas used exhausts leaves
/// nothing to tip, whatever the tip.
#[test]
fn the_tip_is_not_charged_when_max_fee_is_used_up() {
    let mut runner = runner();
    // Warm up, then measure the same transfer: the gas it uses is the same each time.
    pay_transfer(&mut runner, U, details(1_000_000, 0)).unwrap();
    let measured = pay_transfer(&mut runner, U, details(1_000_000, 0)).unwrap();
    let used = measured.consumption.base_fee_value().amount().get();
    let before = sel(&mut runner, U);
    let result = pay_transfer(&mut runner, U, details(used, 1_000)).unwrap();
    assert!(result.call.is_committed());
    assert_eq!(result.consumption.base_fee_value().amount().get(), used);
    assert_eq!(result.consumption.priority_fee().amount(), Amount::ZERO);
    assert_eq!(sel(&mut runner, U), before - used - 1);
}

/// Upstream's `..._with_priority_fee`: with room, the sender pays the gas and 10% of it.
#[test]
fn a_ten_percent_tip_is_charged_on_top() {
    let mut runner = runner();
    let before = sel(&mut runner, U);
    let result = pay_transfer(&mut runner, U, details(FUNDS - 1, 1_000)).unwrap();
    let base = result.consumption.base_fee_value().amount();
    let tip = PriorityFeeBips(1_000).apply(base).unwrap();
    assert!(base > Amount::ZERO && tip > Amount::ZERO);
    assert_eq!(result.consumption.priority_fee().amount(), tip);
    assert_eq!(sel(&mut runner, U), before - 1 - base.get() - tip.get());
}

/// Upstream's `test_reserve_gas_no_account`: a sender without SEL cannot reserve, and keeps what
/// it has of other tokens.
#[test]
fn a_sender_without_an_account_is_refused() {
    let mut runner = runner();
    runner
        .call(
            bank_call(selendra_bank::CallMessage::Transfer {
                to: addr(NOBODY),
                coins: Coins {
                    amount: amt(10),
                    token_id: unlisted(),
                },
            }),
            &the_context(U),
        )
        .expect_committed();
    let before = snapshot(&mut runner, &[]);
    let error = pay_transfer(&mut runner, NOBODY, details(1_000, 0)).unwrap_err();
    assert!(matches!(
        enforcer_error(&error),
        FeeEnforcerError::Bank(BankError::InsufficientBalance { .. })
    ));
    assert!(error.to_string().contains("less than"));
    assert_eq!(snapshot(&mut runner, &[]), before);
    assert_eq!(bal(&mut runner, user(NOBODY), Some(unlisted())), 10);
}

/// Upstream's `test_reserve_gas_not_enough_balance`.
#[test]
fn insufficient_balance_is_refused() {
    // In SEL.
    let mut runner = runner();
    let before = snapshot(&mut runner, &[]);
    let error = pay_transfer(&mut runner, U, details(u128::MAX, 0)).unwrap_err();
    assert!(matches!(
        enforcer_error(&error),
        FeeEnforcerError::Bank(BankError::InsufficientBalance { .. })
    ));
    assert_eq!(snapshot(&mut runner, &[]), before);

    // In a token: the balance is `FUNDS`, `FUNDS + 1` is short (the credit fits).
    let error = pay_transfer(&mut runner, U, details_in(tok(), FUNDS + 1, 0)).unwrap_err();
    assert!(matches!(
        enforcer_error(&error),
        FeeEnforcerError::Bank(BankError::InsufficientBalance { .. })
    ));
    assert_eq!(snapshot(&mut runner, &[]), before);
    // The exact balance is accepted.
    pay_transfer(&mut runner, U, details_in(tok(), FUNDS, 0)).unwrap();
}

/// Upstream's `test_reserve_gas_price_too_high`: the gas limit at the price costs more than the
/// funds. The limit is checked against `max_fee` in SEL (a token's funds are its credit).
#[test]
fn a_gas_price_too_high_for_the_gas_limit_is_refused() {
    let mut runner = runner();
    let before = snapshot(&mut runner, &[]);
    let limit = |value: u64| TxDetails {
        gas_limit: Some(gas_units(value)),
        ..details(1_000_000, 0)
    };
    // 2 dimensions x 500 001 x price 1 is 1 000 002 > 1 000 000.
    let error = reserve(&mut runner, U, &limit(500_001), BANK, 1).unwrap_err();
    assert_eq!(
        enforcer_error(&error),
        &FeeEnforcerError::GasLimitAboveMaxFee {
            gas_value: Some(amt(1_000_002)),
            funds: amt(1_000_000)
        }
    );
    // The price counts too.
    assert!(reserve(&mut runner, U, &limit(250_000), BANK, 3).is_err());
    // An overflowing product is refused as well, without a value.
    let error = reserve(&mut runner, U, &limit(u64::MAX), BANK, u128::MAX).unwrap_err();
    assert_eq!(
        enforcer_error(&error),
        &FeeEnforcerError::GasLimitAboveMaxFee {
            gas_value: None,
            funds: amt(1_000_000)
        }
    );
    assert_eq!(snapshot(&mut runner, &[]), before);
    // The limit's value equal to the funds is accepted.
    let _ = reserve(&mut runner, U, &limit(500_000), BANK, 1).unwrap();
    // In a token the funds are the credit: `1_000_000` tokens credit `666_666` SEL.
    let in_token = TxDetails {
        gas_limit: Some(gas_units(333_334)),
        ..details_in(tok(), 1_000_000, 0)
    };
    assert!(reserve(&mut runner, U, &in_token, BANK, 1).is_err());
    let in_token = TxDetails {
        gas_limit: Some(gas_units(333_333)),
        ..in_token
    };
    let _ = reserve(&mut runner, U, &in_token, BANK, 1).unwrap();
}

/// A transaction whose call reverts still pays for the gas it used and its tip.
#[test]
fn reverted_transaction_pays_for_its_gas_and_tip() {
    let mut runner = runner();
    let before_v = sel(&mut runner, V);
    // More than the sender has: the bank refuses, and the call is reverted.
    let result = pay(
        &mut runner,
        U,
        details(1_000_000, 1_000),
        BANK,
        transfer(V, u128::MAX),
        false,
        operator(),
    )
    .unwrap();
    assert!(!result.call.is_committed());
    let base = result.consumption.base_fee_value().amount().get();
    let tip = result.consumption.priority_fee().amount().get();
    assert!(base > 0 && tip > 0);
    assert_eq!(result.outcome.sequencer_reward().amount().get(), tip);
    assert_eq!(sel(&mut runner, U), FUNDS - base - tip);
    assert_eq!(sel(&mut runner, V), before_v);
    assert_eq!(sel(&mut runner, OP), ninety().apply(amt(base)).get());
    assert_eq!(bal(&mut runner, bank_account(), None), tip);
    assert_supply_is_the_sum(&mut runner);
}

// ---- The split and its destinations ----

/// SEL base share `base`, burned 10%: `reward = 90% base`, `burned = base - reward`, the unit of
/// rounding burned.
#[test]
fn the_base_share_is_split_by_the_burn_percentage() {
    let mut runner = runner();
    let supply0 = supply(&mut runner, None);
    let d = details(100_000, 0);
    // base 7 (gas 3 + 4): 90% is 6 (6.3 rounded down), the burn takes 1.
    let (_, consumption) = run(&mut runner, U, &d, [3, 4], false, operator());
    assert_eq!(consumption.base_fee_value().amount(), amt(7));
    assert_eq!(sel(&mut runner, OP), 6);
    assert_eq!(supply(&mut runner, None), supply0 - 1);
    // base 5 (gas 1 + 4): the reward is 4 (4.5), the burn takes 1.
    run(&mut runner, U, &d, [1, 4], false, operator());
    assert_eq!(sel(&mut runner, OP), 10);
    assert_eq!(supply(&mut runner, None), supply0 - 2);
    // A zero consumption moves and burns nothing.
    run(&mut runner, U, &d, [0, 0], false, operator());
    assert_eq!(sel(&mut runner, OP), 10);
    assert_eq!(supply(&mut runner, None), supply0 - 2);
    assert_eq!(sel(&mut runner, U), FUNDS - 12);
    assert_eq!(bal(&mut runner, bank_account(), None), 0);
}

#[test]
fn operator_mode_pays_the_reward_address() {
    let mut runner = runner();
    let (_, consumption) = run(
        &mut runner,
        U,
        &details(100_000, 0),
        [100, 100],
        false,
        operator(),
    );
    assert_eq!(consumption.base_fee_value().amount(), amt(200));
    assert_eq!(sel(&mut runner, OP), 180);
    assert_eq!(bal(&mut runner, prover_pool(), None), 0);
}

/// Wrap-up B R1: in Zk mode the provers' share goes to the reward pool, never to the bonds'
/// account, whose balance stays the sum of the bonds.
#[test]
fn zk_mode_pays_the_prover_reward_pool() {
    let mut runner = runner();
    let bonds = bal(&mut runner, prover_account(), None);
    run(
        &mut runner,
        U,
        &details(100_000, 0),
        [100, 100],
        false,
        zk(),
    );
    assert_eq!(bal(&mut runner, prover_pool(), None), 180);
    assert_eq!(bal(&mut runner, prover_account(), None), bonds);
    assert_eq!(sel(&mut runner, OP), 0);
    assert_supply_is_the_sum(&mut runner);
}

/// Fee-token fees go to the treasury and the sequencer, in the token; no SEL balance, supply or
/// reward moves.
#[test]
fn fee_token_goes_to_the_treasury_and_the_sequencer() {
    let mut runner = runner();
    let before = snapshot(&mut runner, &[]);
    let result = pay(
        &mut runner,
        U,
        details_in(tok(), 100_000, 1_000),
        BANK,
        transfer(V, 1),
        false,
        zk(),
    )
    .unwrap();
    assert!(result.call.is_committed());
    let rate = ConversionRate::new(3_000_000_000_000, 2_000_000_000_000).unwrap();
    let base_sel = result.consumption.base_fee_value().amount().get();
    let tip_sel = result.consumption.priority_fee().amount().get();
    let cost = rate.sel_to_token_ceil(base_sel + tip_sel).unwrap();
    let tip = rate.sel_to_token_floor(tip_sel).unwrap();
    assert!(tip > 0 && cost > tip);
    assert_eq!(tokens(&mut runner, U), FUNDS - cost);
    assert_eq!(tokens(&mut runner, T), cost - tip);
    assert_eq!(bal(&mut runner, user(SEQ), Some(tok())), tip);
    assert_eq!(bal(&mut runner, bank_account(), Some(tok())), 0);
    // A SEL tip is not in the outcome: it was paid in the token.
    assert_eq!(result.outcome.sequencer_reward().amount(), Amount::ZERO);
    // SEL: only the transfer of 1 unit moved.
    let after = snapshot(&mut runner, &[]);
    let n = holders().len();
    let sel_before = &before.balances[..n];
    let sel_after = &after.balances[..n];
    let moved: Vec<_> = (0..n).filter(|i| sel_before[*i] != sel_after[*i]).collect();
    assert_eq!(moved.len(), 2, "{moved:?}");
    assert_eq!(before.supplies, after.supplies);
    assert_supply_is_the_sum(&mut runner);
}

/// The refund goes back in the token the fees were paid in, and nothing moves in SEL.
#[test]
fn refund_is_in_the_same_token() {
    let mut runner = runner();
    let d = details_in(tok(), 10_000, 1_000);
    let reservation = reserve(&mut runner, U, &d, BANK, 1).unwrap();
    assert_eq!(tokens(&mut runner, U), FUNDS - 10_000);
    assert_eq!(bal(&mut runner, bank_account(), Some(tok())), 10_000);
    assert_eq!(reservation.reserved(), amt(10_000));
    // 3 / 2: 10 000 tokens credit 6 666 SEL units.
    assert_eq!(reservation.funds(), amt(6_666));
    let consumption = consume(&d, &reservation, [100, 100]);
    settle(&mut runner, reservation, &consumption, false, operator()).unwrap();
    // 200 of gas and a tip of 20 are 220 SEL units, which cost 330 tokens (ceil(220 * 3 / 2));
    // the tip is floor(20 * 3 / 2) = 30 of them.
    assert_eq!(tokens(&mut runner, U), FUNDS - 330);
    assert_eq!(tokens(&mut runner, T), 300);
    assert_eq!(bal(&mut runner, user(SEQ), Some(tok())), 30);
    assert_eq!(bal(&mut runner, bank_account(), Some(tok())), 0);
    assert_eq!(sel(&mut runner, U), FUNDS);
}

/// Every conversion rounds against the payer: the charge up, the tip and the credit down.
#[test]
fn rounding_is_against_the_payer() {
    // SEL `$7`, the token `$3`: 7 / 3 token units per SEL unit.
    let mut runner = runner_at(700_000_000, 300_000_000);
    let d = details_in(tok(), 1_000, 1_000);
    let reservation = reserve(&mut runner, U, &d, BANK, 1).unwrap();
    // 1 000 tokens are worth 428.57 SEL units: the credit is 428.
    assert_eq!(reservation.funds(), amt(428));
    // Gas 50 + 52 is 102 SEL units, the tip 10 (10.2 rounded down): 112 used, worth 261.33
    // tokens: the payer pays 262. The tip is floor(23.33) = 23, the base share 262 - 23 = 239.
    let consumption = consume(&d, &reservation, [50, 52]);
    assert_eq!(consumption.base_fee_value().amount(), amt(102));
    assert_eq!(consumption.priority_fee().amount(), amt(10));
    settle(&mut runner, reservation, &consumption, false, operator()).unwrap();
    assert_eq!(tokens(&mut runner, U), FUNDS - 262);
    assert_eq!(tokens(&mut runner, T), 239);
    assert_eq!(bal(&mut runner, user(SEQ), Some(tok())), 23);
    assert_eq!(bal(&mut runner, bank_account(), Some(tok())), 0);
}

/// The funds in the bank's account are only the tip in SEL after a settlement (with or without
/// the batch's bond there) and nothing in a token; after the escrow is returned it is empty.
#[test]
fn settlement_leaves_only_the_sel_tip_in_the_bank_account() {
    for bond in [0, 700] {
        let mut runner = runner();
        if bond > 0 {
            bond_in_the_bank(&mut runner, bond);
        }
        assert_eq!(bal(&mut runner, bank_account(), None), bond);
        let mut tips = 0;
        for (token, to_payer) in [
            (None, false),
            (Some(tok()), false),
            (None, true),
            (Some(tok()), true),
        ] {
            let d = TxDetails {
                fee_token: token,
                ..details(50_000, 2_000)
            };
            let (outcome, _) = run(&mut runner, U, &d, [300, 200], to_payer, operator());
            tips += outcome.sequencer_reward().amount().get();
            assert_eq!(bal(&mut runner, bank_account(), None), bond + tips);
            assert_eq!(bal(&mut runner, bank_account(), Some(tok())), 0);
        }
        // Only the SEL tip with the sequencer: 20% of 500.
        assert_eq!(tips, 100);
        // The batch ends: the escrow and the tips go back to the sequencer's stake.
        let stake_before = stake(&mut runner);
        return_escrow(&mut runner, bond, tips, 0).unwrap();
        assert_eq!(bal(&mut runner, bank_account(), None), 0);
        assert_eq!(stake(&mut runner), stake_before + bond + tips);
        assert_supply_is_the_sum(&mut runner);
    }
}

/// The forced path and proofs: the tip goes back to whoever paid.
#[test]
fn forced_path_refunds_the_tip_to_the_payer() {
    let mut runner = runner();
    let d = details(50_000, 1_000);
    let (outcome, consumption) = run(&mut runner, U, &d, [500, 500], true, operator());
    assert_eq!(consumption.priority_fee().amount(), amt(100));
    assert_eq!(outcome.sequencer_reward().amount(), Amount::ZERO);
    // Only the base share (1 000) is charged, and the bank's account keeps nothing.
    assert_eq!(sel(&mut runner, U), FUNDS - 1_000);
    assert_eq!(bal(&mut runner, bank_account(), None), 0);
    assert_eq!(sel(&mut runner, OP), 900);

    // A fee token, the same.
    let d = details_in(tok(), 50_000, 1_000);
    run(&mut runner, U, &d, [500, 500], true, operator());
    assert_eq!(tokens(&mut runner, U), FUNDS - 1_500);
    assert_eq!(tokens(&mut runner, T), 1_500);
    assert_eq!(bal(&mut runner, user(SEQ), Some(tok())), 0);
    assert_supply_is_the_sum(&mut runner);
}

#[test]
fn forced_path_refunds_a_sponsored_tip_to_the_budget() {
    let mut runner = runner();
    let id = sponsorship(&mut runner, None, 100_000);
    let d = sponsored(id, None, 50_000, 1_000);
    let (_, consumption) = run(&mut runner, U, &d, [500, 500], true, operator());
    assert_eq!(consumption.priority_fee().amount(), amt(100));
    assert_eq!(budget(&mut runner, id), 100_000 - 1_000);
    assert_eq!(bal(&mut runner, bank_account(), None), 0);
    assert_eq!(sel(&mut runner, U), FUNDS);
    assert_supply_is_the_sum(&mut runner);
}

/// A proof pays in SEL from its sender, with no fee fields; the tip goes back to the payer.
#[test]
fn proofs_pay_in_sel_and_settle_with_the_tip_to_the_payer() {
    let mut runner = runner();
    let before = snapshot(&mut runner, &[]);
    for d in [
        details_in(tok(), 1_000, 0),
        sponsored(SponsorshipId::new([4; 32]), None, 1_000, 0),
    ] {
        let error = reserve_for_proof(&mut runner, d).unwrap_err();
        assert_eq!(enforcer_error(&error), &FeeEnforcerError::FeeFieldsOnProof);
    }
    assert_eq!(snapshot(&mut runner, &[]), before);

    let d = details(1_000, 1_000);
    let reservation = reserve_for_proof(&mut runner, d.clone()).unwrap();
    assert_eq!(reservation.payer(), &FeePayer::Account(addr(U)));
    assert_eq!(sel(&mut runner, U), FUNDS - 1_000);
    let consumption = consume(&d, &reservation, [100, 100]);
    let outcome = settle(&mut runner, reservation, &consumption, true, operator()).unwrap();
    assert_eq!(outcome.sequencer_reward().amount(), Amount::ZERO);
    assert_eq!(sel(&mut runner, U), FUNDS - 200);
    assert_eq!(bal(&mut runner, bank_account(), None), 0);
}

/// S13 review B4: the burn percentage's two ends. At 0 nothing is burned and the whole base share
/// is paid; at 100 the whole of it is burned and nothing is paid (a zero payment moves nothing).
#[test]
fn burn_percentages_zero_and_one_hundred() {
    for mode in [operator(), zk()] {
        let recipient = if mode == operator() {
            user(OP)
        } else {
            prover_pool()
        };
        for (burn, paid, burned) in [(0u8, 200u128, 0u128), (100, 0, 200)] {
            let mut runner = runner_with_burn(burn);
            let supply0 = supply(&mut runner, None);
            let (_, consumption) = run(
                &mut runner,
                U,
                &details(100_000, 0),
                [100, 100],
                false,
                mode,
            );
            assert_eq!(consumption.base_fee_value().amount(), amt(200));
            assert_eq!(bal(&mut runner, recipient, None), paid, "{burn} {mode:?}");
            assert_eq!(
                supply(&mut runner, None),
                supply0 - burned,
                "{burn} {mode:?}"
            );
            assert_eq!(sel(&mut runner, U), FUNDS - 200);
            assert_eq!(bal(&mut runner, bank_account(), None), 0);
            assert_supply_is_the_sum(&mut runner);
            // A fee token ignores the percentage: the treasury gets it all, nothing burns.
            let d = details_in(tok(), 100_000, 0);
            run(&mut runner, U, &d, [100, 100], false, mode);
            assert_eq!(tokens(&mut runner, T), 300);
            assert_eq!(supply(&mut runner, None), supply0 - burned);
        }
    }
}

/// S13 review B4: a scheduled change of the burn takes effect at its height, read at the height
/// of the settlement: 10% before, 50% from the activation height on.
#[test]
fn a_fee_parameter_change_takes_effect_at_its_height() {
    let mut runner = runner();
    let lead = selendra_fee_params::MIN_ACTIVATION_LEAD;
    let activate_at = runner.height().saturating_add(lead + 1);
    let params = fee_params(50);
    admin_call(
        &mut runner,
        <Rt<S> as EncodeCall<FeeParamsModule<S>>>::to_decodable(
            selendra_fee_params::CallMessage::SetFeeParams {
                params,
                activate_at,
            },
        ),
    );
    let d = details(100_000, 0);
    let paid = |runner: &mut Runner| {
        let before = sel(runner, OP);
        let supply0 = supply(runner, None);
        run(runner, U, &d, [100, 100], false, operator());
        (sel(runner, OP) - before, supply0 - supply(runner, None))
    };
    // The change is scheduled, not in effect: 10% of 200 is burned.
    assert_eq!(paid(&mut runner), (180, 20));
    while runner.height().get() + 1 < activate_at.get() {
        runner.next_block();
    }
    assert_eq!(runner.height().get() + 1, activate_at.get());
    assert_eq!(paid(&mut runner), (180, 20));
    runner.next_block();
    assert_eq!(runner.height(), activate_at);
    assert_eq!(paid(&mut runner), (100, 100));
    runner.next_block();
    assert_eq!(paid(&mut runner), (100, 100));
}

/// S13 review B6: a sponsored fee-token transaction whose call reverts still costs its gas and
/// its tip, charged to the budget in the token: the treasury and the sequencer are paid, the
/// sender is not charged, and nothing is left in the bank's account.
#[test]
fn a_reverted_sponsored_fee_token_transaction_is_charged_to_the_budget() {
    let mut runner = runner();
    let id = sponsorship(&mut runner, Some(tok()), 100_000);
    let sender_before = (sel(&mut runner, U), tokens(&mut runner, U));
    let result = pay(
        &mut runner,
        U,
        sponsored(id, Some(tok()), 50_000, 1_000),
        BANK,
        transfer(V, u128::MAX),
        false,
        operator(),
    )
    .unwrap();
    assert!(!result.call.is_committed());
    let rate = ConversionRate::new(3_000_000_000_000, 2_000_000_000_000).unwrap();
    let base_sel = result.consumption.base_fee_value().amount().get();
    let tip_sel = result.consumption.priority_fee().amount().get();
    assert!(base_sel > 0 && tip_sel > 0);
    let cost = rate.sel_to_token_ceil(base_sel + tip_sel).unwrap();
    let tip = rate.sel_to_token_floor(tip_sel).unwrap();
    assert!(tip > 0 && cost > tip);
    assert_eq!(budget(&mut runner, id), 100_000 - cost);
    assert_eq!(tokens(&mut runner, T), cost - tip);
    assert_eq!(bal(&mut runner, user(SEQ), Some(tok())), tip);
    assert_eq!((sel(&mut runner, U), tokens(&mut runner, U)), sender_before);
    assert_eq!(bal(&mut runner, bank_account(), Some(tok())), 0);
    assert_eq!(bal(&mut runner, bank_account(), None), 0);
    assert_eq!(result.outcome.sequencer_reward().amount(), Amount::ZERO);
    assert_supply_is_the_sum(&mut runner);
}

/// S13 review B6: a sponsored fee-token transaction with `TipTo::Payer`: the tip goes back to the
/// budget with the refund, the treasury gets the base share, the sequencer nothing.
#[test]
fn a_sponsored_fee_token_transaction_with_the_tip_to_the_payer() {
    let mut runner = runner();
    let id = sponsorship(&mut runner, Some(tok()), 100_000);
    let sender_before = (sel(&mut runner, U), tokens(&mut runner, U));
    let result = pay(
        &mut runner,
        U,
        sponsored(id, Some(tok()), 50_000, 1_000),
        BANK,
        transfer(V, 1),
        true,
        operator(),
    )
    .unwrap();
    assert!(result.call.is_committed());
    let rate = ConversionRate::new(3_000_000_000_000, 2_000_000_000_000).unwrap();
    let base_sel = result.consumption.base_fee_value().amount().get();
    let tip_sel = result.consumption.priority_fee().amount().get();
    assert!(tip_sel > 0);
    // The base share is what the whole use costs, rounded up, less the tip's own (rounded down)
    // share: the tip is refunded in full, and the rounding stays with the payer.
    let cost = rate.sel_to_token_ceil(base_sel + tip_sel).unwrap()
        - rate.sel_to_token_floor(tip_sel).unwrap();
    assert_eq!(budget(&mut runner, id), 100_000 - cost);
    assert_eq!(tokens(&mut runner, T), cost);
    assert_eq!(bal(&mut runner, user(SEQ), Some(tok())), 0);
    // Only the transfer of 1 unit moved the sender's SEL.
    assert_eq!(
        (sel(&mut runner, U), tokens(&mut runner, U)),
        (sender_before.0 - 1, sender_before.1)
    );
    assert_eq!(bal(&mut runner, bank_account(), Some(tok())), 0);
    assert_eq!(bal(&mut runner, bank_account(), None), 0);
    assert_supply_is_the_sum(&mut runner);
}

/// S13 review B6: `SetTreasury` changes where the next settlement pays, and only the next.
#[test]
fn set_treasury_changes_where_the_next_settlement_pays() {
    let mut runner = runner();
    let d = details_in(tok(), 100_000, 0);
    let rate = ConversionRate::new(3_000_000_000_000, 2_000_000_000_000).unwrap();
    let cost = |result: &FeeCallResult<S>| {
        rate.sel_to_token_ceil(result.consumption.base_fee_value().amount().get())
            .unwrap()
    };
    let first = pay_transfer(&mut runner, U, d.clone()).unwrap();
    assert!(cost(&first) > 0);
    assert_eq!(tokens(&mut runner, T), cost(&first));
    assert_eq!(tokens(&mut runner, OP), 0);
    admin_call(
        &mut runner,
        tokens_call(TokensCall::SetTreasury { treasury: addr(OP) }),
    );
    let second = pay_transfer(&mut runner, U, d).unwrap();
    // The old treasury keeps what it was paid; the new one gets the next.
    assert_eq!(tokens(&mut runner, T), cost(&first));
    assert_eq!(tokens(&mut runner, OP), cost(&second));
    assert_supply_is_the_sum(&mut runner);
}

// ---- Locked rates ----

/// The transaction itself changes its fee token's price, disables it, and removes it: each is
/// settled at the rate locked when the gas was reserved, in the same token.
#[test]
fn rate_change_mid_block_uses_the_locked_rate() {
    let mut runner = runner();
    let locked = rate_now(&mut runner, Some(tok())).unwrap();
    let transactions = [
        (
            ORACLE,
            oracle_call(OracleCall::SetPrice {
                feed_id: feed(1),
                price: Price {
                    price: 210_000_000,
                    conf: 0,
                    expo: -8,
                },
            }),
        ),
        (
            FEE_TOKENS,
            tokens_call(TokensCall::DisableFeeToken { token_id: tok() }),
        ),
        (
            FEE_TOKENS,
            tokens_call(TokensCall::RemoveFeeToken { token_id: tok() }),
        ),
    ];
    for (index, (target, call)) in transactions.into_iter().enumerate() {
        if index == 2 {
            // The disabled token is listed again for the next one.
            admin_call(
                &mut runner,
                tokens_call(TokensCall::EnableFeeToken { token_id: tok() }),
            );
        }
        let before_a = tokens(&mut runner, A);
        let before_t = tokens(&mut runner, T);
        let before_seq = bal(&mut runner, user(SEQ), Some(tok()));
        let rate_before = rate_now(&mut runner, Some(tok())).unwrap_or(locked);
        let result = pay(
            &mut runner,
            A,
            details_in(tok(), 100_000, 1_000),
            target,
            call,
            false,
            operator(),
        )
        .unwrap();
        assert!(result.call.is_committed(), "{index}");
        // The call did what it says: the rate is not the locked one any more, or the token is
        // refused.
        match index {
            0 => assert_ne!(rate_now(&mut runner, Some(tok())).unwrap(), locked),
            1 => assert!(matches!(
                rate_now(&mut runner, Some(tok())),
                Err(FeeTokenError::Disabled { .. })
            )),
            _ => assert!(matches!(
                rate_now(&mut runner, Some(tok())),
                Err(FeeTokenError::NotAFeeToken { .. })
            )),
        }
        let base_sel = result.consumption.base_fee_value().amount().get();
        let tip_sel = result.consumption.priority_fee().amount().get();
        let cost = rate_before.sel_to_token_ceil(base_sel + tip_sel).unwrap();
        let tip = rate_before.sel_to_token_floor(tip_sel).unwrap();
        assert_eq!(before_a - tokens(&mut runner, A), cost, "{index}");
        assert_eq!(tokens(&mut runner, T) - before_t, cost - tip, "{index}");
        assert_eq!(bal(&mut runner, user(SEQ), Some(tok())) - before_seq, tip);
        assert_eq!(bal(&mut runner, bank_account(), Some(tok())), 0);
        if index == 0 {
            assert_eq!(rate_before, locked);
        }
    }
    // Once it is removed, a new transaction cannot pay in it.
    let error = pay_transfer(&mut runner, A, details_in(tok(), 100_000, 0)).unwrap_err();
    assert!(matches!(
        enforcer_error(&error),
        FeeEnforcerError::FeeToken(FeeTokenError::NotAFeeToken { .. })
    ));
}

#[test]
fn disabled_token_is_refused() {
    let mut runner = runner();
    admin_call(
        &mut runner,
        tokens_call(TokensCall::DisableFeeToken { token_id: tok() }),
    );
    let before = snapshot(&mut runner, &[]);
    let error = pay_transfer(&mut runner, U, details_in(tok(), 100_000, 0)).unwrap_err();
    assert_eq!(
        enforcer_error(&error),
        &FeeEnforcerError::FeeToken(FeeTokenError::Disabled { token_id: tok() })
    );
    assert_eq!(snapshot(&mut runner, &[]), before);
    // SEL still pays.
    pay_transfer(&mut runner, U, details(100_000, 0)).unwrap();
}

#[test]
fn sel_by_id_is_refused() {
    let mut runner = runner();
    let before = snapshot(&mut runner, &[]);
    let error = pay_transfer(&mut runner, U, details_in(GAS_TOKEN_ID, 100_000, 0)).unwrap_err();
    assert_eq!(
        enforcer_error(&error),
        &FeeEnforcerError::FeeToken(FeeTokenError::NotAFeeToken {
            token_id: GAS_TOKEN_ID
        })
    );
    // A token the bank has but nobody listed, the same.
    let error = pay_transfer(&mut runner, U, details_in(unlisted(), 100_000, 0)).unwrap_err();
    assert!(matches!(
        enforcer_error(&error),
        FeeEnforcerError::FeeToken(FeeTokenError::NotAFeeToken { .. })
    ));
    assert_eq!(snapshot(&mut runner, &[]), before);
}

/// A price the oracle cannot vouch for (here a tripped breaker) refuses the token, and SEL
/// still pays.
#[test]
fn an_unusable_price_refuses_the_token() {
    let mut runner = runner();
    // A 50% move trips the breaker (the limit is 10%).
    admin_call(
        &mut runner,
        oracle_call(OracleCall::SetPrice {
            feed_id: feed(1),
            price: Price {
                price: 300_000_000,
                conf: 0,
                expo: -8,
            },
        }),
    );
    let before = snapshot(&mut runner, &[]);
    let error = pay_transfer(&mut runner, U, details_in(tok(), 100_000, 0)).unwrap_err();
    assert!(matches!(
        enforcer_error(&error),
        FeeEnforcerError::FeeToken(FeeTokenError::TokenPrice { .. })
    ));
    assert_eq!(snapshot(&mut runner, &[]), before);
    pay_transfer(&mut runner, U, details(100_000, 0)).unwrap();
}

/// The reservation reads the price at the context's block time: one second past the feed's
/// `max_age_secs` (100) the token is refused as stale, and at exactly that age it pays.
#[test]
fn a_price_stale_at_the_contexts_time_refuses_the_token() {
    let mut runner = runner();
    let priced_at = runner.block_timestamp();
    let details = details_in(tok(), 100_000, 0);
    runner.set_block_timestamp(priced_at + 101);
    let before = snapshot(&mut runner, &[]);
    let error = pay_transfer(&mut runner, U, details.clone()).unwrap_err();
    assert_eq!(
        enforcer_error(&error),
        &FeeEnforcerError::FeeToken(FeeTokenError::TokenPrice {
            feed_id: feed(1),
            cause: PriceOracleError::Stale {
                updated_at: priced_at,
                max_age_secs: 100
            }
        })
    );
    assert_eq!(snapshot(&mut runner, &[]), before);
    runner.set_block_timestamp(priced_at + 100);
    pay_transfer(&mut runner, U, details).unwrap();
}

// ---- Sponsorships ----

/// A sponsorship pays: its budget is reserved and refunded to the budget, in its token; the
/// sender is not charged.
#[test]
fn sponsored_refund_goes_to_the_budget() {
    for token in [None, Some(tok())] {
        let mut runner = runner();
        let id = sponsorship(&mut runner, token, 100_000);
        let sender_before = (sel(&mut runner, U), tokens(&mut runner, U));
        let d = sponsored(id, token, 10_000, 1_000);
        let reservation = reserve(&mut runner, U, &d, BANK, 1).unwrap();
        assert_eq!(
            reservation.payer(),
            &FeePayer::Sponsorship {
                id,
                sender: addr(U)
            }
        );
        assert_eq!(budget(&mut runner, id), 90_000);
        assert_eq!(bal(&mut runner, bank_account(), token), 10_000);
        let consumption = consume(&d, &reservation, [100, 100]);
        settle(&mut runner, reservation, &consumption, false, operator()).unwrap();
        // 220 SEL units: 220 SEL, or 330 tokens at 3 / 2.
        let charge = if token.is_none() { 220 } else { 330 };
        assert_eq!(budget(&mut runner, id), 100_000 - charge);
        assert_eq!(bal(&mut runner, sponsor_account(), token), 100_000 - charge);
        assert_eq!((sel(&mut runner, U), tokens(&mut runner, U)), sender_before);
        assert_supply_is_the_sum(&mut runner);
    }
}

/// A sponsorship that does not cover the transaction is refused, and the sender is not charged
/// instead.
#[test]
fn a_sponsorship_that_does_not_cover_is_refused() {
    let mut runner = runner();
    let id = sponsorship(&mut runner, None, 5_000);
    let other = sponsorship(&mut runner, Some(tok()), 5_000);
    let ids = [id, other];
    let before = snapshot(&mut runner, &ids);
    let cases = [
        // The budget is 5 000.
        sponsored(id, None, 5_001, 0),
        // The policy's `max_fee`.
        sponsored(id, None, 1_000_001, 0),
        // The tip cap (50%).
        sponsored(id, None, 1_000, 5_001),
        // The sponsorship pays in SEL, not in the token.
        sponsored(id, Some(tok()), 1_000, 0),
        // The sponsorship does not exist.
        sponsored(SponsorshipId::new([9; 32]), None, 1_000, 0),
        // A fee token that cannot pay: refused before the sponsorship is asked.
        sponsored(other, Some(unlisted()), 1_000, 0),
    ];
    let errors: Vec<_> = cases
        .iter()
        .map(|d| reserve(&mut runner, U, d, BANK, 1).unwrap_err())
        .collect();
    assert!(matches!(
        enforcer_error(&errors[0]),
        FeeEnforcerError::Sponsorship(FeeSponsorError::BudgetExhausted { .. })
    ));
    assert!(matches!(
        enforcer_error(&errors[1]),
        FeeEnforcerError::Sponsorship(FeeSponsorError::MaxFeeAbovePolicy { .. })
    ));
    assert!(matches!(
        enforcer_error(&errors[2]),
        FeeEnforcerError::Sponsorship(FeeSponsorError::TipAboveCap { .. })
    ));
    assert!(matches!(
        enforcer_error(&errors[3]),
        FeeEnforcerError::Sponsorship(FeeSponsorError::TokenMismatch { .. })
    ));
    assert!(matches!(
        enforcer_error(&errors[4]),
        FeeEnforcerError::Sponsorship(FeeSponsorError::UnknownSponsorship { .. })
    ));
    assert!(matches!(
        enforcer_error(&errors[5]),
        FeeEnforcerError::FeeToken(FeeTokenError::NotAFeeToken { .. })
    ));
    // The sender was not charged instead, and nothing else changed.
    assert_eq!(snapshot(&mut runner, &ids), before);
}

/// A sponsored call that closes its own sponsorship: the owner gets the rest of the budget from
/// the call, and the refund from the settlement (the sponsorship has no budget any more).
#[test]
fn sponsorship_closed_by_its_own_transaction() {
    let mut runner = runner();
    let id = sponsorship(&mut runner, None, 100_000);
    let owner_before = sel(&mut runner, O);
    let result = pay(
        &mut runner,
        O,
        sponsored(id, None, 20_000, 0),
        SPONSOR,
        sponsor_call(SponsorCall::Close { sponsorship_id: id }),
        false,
        operator(),
    )
    .unwrap();
    assert!(result.call.is_committed());
    let base = result.consumption.base_fee_value().amount().get();
    assert!(base > 0);
    // The owner got the budget the reservation left (80 000) and the refund (20 000 - base);
    // the sponsorship holds nothing.
    assert_eq!(sel(&mut runner, O), owner_before + 100_000 - base);
    assert_eq!(bal(&mut runner, sponsor_account(), None), 0);
    assert_eq!(bal(&mut runner, bank_account(), None), 0);
    assert_supply_is_the_sum(&mut runner);
}

// ---- Failures write nothing ----

/// Moves everything the bank's account holds of `token` to `V`: the reserved funds are gone.
fn drain_the_bank_account(runner: &mut Runner, token: Option<TokenId>) {
    let token_id = token.unwrap_or(GAS_TOKEN_ID);
    runner.with_block_state(|rt, state| {
        let held = rt
            .bank
            .balance_of(bank_account(), &token_id, state)
            .unwrap();
        rt.bank
            .release_to(
                user(V),
                Coins {
                    amount: held,
                    token_id,
                },
                state,
            )
            .unwrap();
    });
}

#[test]
fn a_failed_settle_writes_nothing() {
    let mut runner = runner();
    let id = sponsorship(&mut runner, None, 100_000);
    let ids = [id];

    // A consumption of another reservation.
    let d = details_in(tok(), 10_000, 1_000);
    let reservation = reserve(&mut runner, U, &d, BANK, 1).unwrap();
    let other = details_in(tok(), 20_000, 1_000);
    let other_reservation = reserve(&mut runner, A, &other, BANK, 1).unwrap();
    let foreign = consume(&other, &other_reservation, [100, 100]);
    let before = snapshot(&mut runner, &ids);
    let error = settle(&mut runner, reservation, &foreign, false, operator()).unwrap_err();
    assert_eq!(
        enforcer_error(&error),
        &FeeEnforcerError::ForeignConsumption
    );
    assert_eq!(snapshot(&mut runner, &ids), before);

    // A short bank account: the reserved fee tokens are not there.
    let d = details_in(tok(), 10_000, 1_000);
    let reservation = reserve(&mut runner, U, &d, BANK, 1).unwrap();
    drain_the_bank_account(&mut runner, Some(tok()));
    let consumption = consume(&d, &reservation, [100, 100]);
    let before = snapshot(&mut runner, &ids);
    let error = settle(&mut runner, reservation, &consumption, false, operator()).unwrap_err();
    assert!(matches!(
        enforcer_error(&error),
        FeeEnforcerError::BankAccountShort { .. }
    ));
    assert_eq!(snapshot(&mut runner, &ids), before);

    // The same in SEL, sponsored: the check of the bank's account fails before the refund, so
    // the sponsorship's budget is not refunded either.
    let d = sponsored(id, None, 10_000, 0);
    let reservation = reserve(&mut runner, U, &d, BANK, 1).unwrap();
    drain_the_bank_account(&mut runner, None);
    let consumption = consume(&d, &reservation, [100, 100]);
    let before = snapshot(&mut runner, &ids);
    let error = settle(&mut runner, reservation, &consumption, false, operator()).unwrap_err();
    assert!(matches!(
        enforcer_error(&error),
        FeeEnforcerError::BankAccountShort { token: None, .. }
    ));
    assert_eq!(snapshot(&mut runner, &ids), before);
}

/// S13 review B3: a value genesis must have set is missing (removed by a test-only write): the
/// fee-token treasury, the operator's reward address. The settlement fails in its checks, which
/// come before the refund, so the refund (to the payer, or to a sponsorship's budget) and every
/// balance are untouched.
#[test]
fn a_settle_with_a_missing_recipient_writes_nothing() {
    // The treasury (item 2 of `fee_tokens`, discriminant 11), for a fee token, sponsored or not.
    let mut runner = runner();
    let id = sponsorship(&mut runner, Some(tok()), 100_000);
    let ids = [id];
    let cases = [
        details_in(tok(), 10_000, 1_000),
        sponsored(id, Some(tok()), 10_000, 1_000),
    ];
    let mut reserved = Vec::new();
    for d in &cases {
        reserved.push((d, reserve(&mut runner, U, d, BANK, 1).unwrap()));
    }
    remove_address_item(&mut runner, 11, 2);
    for (d, reservation) in reserved {
        let consumption = consume(d, &reservation, [100, 100]);
        let before = snapshot(&mut runner, &ids);
        assert_eq!(before.treasury_of_fee_tokens, None);
        let error = settle(&mut runner, reservation, &consumption, false, operator()).unwrap_err();
        assert!(matches!(
            enforcer_error(&error),
            FeeEnforcerError::FeeToken(FeeTokenError::TreasuryUnset)
        ));
        assert_eq!(snapshot(&mut runner, &ids), before);
    }

    // The operator's reward address (item 0 of `operator_incentives`, discriminant 7), in
    // Operator mode, for SEL, sponsored or not; Zk mode does not need it.
    let mut runner = runner_with_burn(10);
    let id = sponsorship(&mut runner, None, 100_000);
    let ids = [id];
    let cases = [details(10_000, 1_000), sponsored(id, None, 10_000, 1_000)];
    let mut reserved = Vec::new();
    for d in &cases {
        reserved.push((d, reserve(&mut runner, U, d, BANK, 1).unwrap()));
    }
    remove_address_item(&mut runner, 7, 0);
    for (d, reservation) in reserved {
        let consumption = consume(d, &reservation, [100, 100]);
        let before = snapshot(&mut runner, &ids);
        let error = settle(&mut runner, reservation, &consumption, false, operator()).unwrap_err();
        assert!(matches!(
            enforcer_error(&error),
            FeeEnforcerError::OperatorIncentives(_)
        ));
        assert_eq!(snapshot(&mut runner, &ids), before);
        // The same reservation could not be settled twice, but a new one settles in Zk mode.
        let again = reserve(&mut runner, U, d, BANK, 1).unwrap();
        let consumption = consume(d, &again, [100, 100]);
        settle(&mut runner, again, &consumption, false, zk()).unwrap();
    }
}

// ---- Rewarding the prover from the sequencer's balance ----

#[test]
fn the_prover_is_paid_from_the_bank_account() {
    for (mode, recipient) in [(operator(), user(OP)), (zk(), prover_pool())] {
        let mut runner = runner();
        bond_in_the_bank(&mut runner, 700);
        let supply0 = supply(&mut runner, None);
        let before = bal(&mut runner, recipient, None);
        runner
            .with_block_state(|rt, state| {
                HasGasEnforcer::gas_enforcer(rt).reward_prover_from_sequencer_balance(
                    amt(55),
                    &addr(SEQ),
                    mode,
                    state,
                )
            })
            .unwrap();
        // 90% of 55 is 49 (49.5 rounded down); 6 are burned.
        assert_eq!(bal(&mut runner, recipient, None), before + 49);
        assert_eq!(supply(&mut runner, None), supply0 - 6);
        assert_eq!(bal(&mut runner, bank_account(), None), 700 - 55);

        // Not more than the account holds.
        let snapshot_before = snapshot(&mut runner, &[]);
        let error = runner
            .with_block_state(|rt, state| {
                HasGasEnforcer::gas_enforcer(rt).reward_prover_from_sequencer_balance(
                    amt(646),
                    &addr(SEQ),
                    mode,
                    state,
                )
            })
            .unwrap_err();
        assert!(matches!(
            enforcer_error(&error),
            FeeEnforcerError::BankAccountShort { .. }
        ));
        assert_eq!(snapshot(&mut runner, &[]), snapshot_before);
        assert_supply_is_the_sum(&mut runner);
    }
}

// ---- The escrow ----

#[test]
fn the_escrow_returns_with_rewards_above_and_below_penalties() {
    let mut runner = runner();
    bond_in_the_bank(&mut runner, 700);
    let stake0 = stake(&mut runner);
    // Rewards above the penalties: 700 + 50 - 20.
    return_escrow(&mut runner, 300, 50, 20).unwrap();
    assert_eq!(stake(&mut runner), stake0 + 330);
    assert_eq!(bal(&mut runner, bank_account(), None), 700 - 330);
    // Below: 400 + 10 - 50.
    return_escrow(&mut runner, 400, 10, 50).unwrap();
    assert_eq!(stake(&mut runner), stake0 + 330 + 360);
    assert_eq!(bal(&mut runner, bank_account(), None), 700 - 690);
    // Nothing left to return: no-op.
    return_escrow(&mut runner, 5, 0, 5).unwrap();
    assert_eq!(stake(&mut runner), stake0 + 690);
    assert_supply_is_the_sum(&mut runner);
}

#[test]
fn penalties_above_the_escrow_return_nothing() {
    let mut runner = runner();
    bond_in_the_bank(&mut runner, 700);
    let before = snapshot(&mut runner, &[]);
    let stake0 = stake(&mut runner);
    let error = return_escrow(&mut runner, 100, 10, 111).unwrap_err();
    assert_eq!(
        enforcer_error(&error),
        &FeeEnforcerError::PenaltiesAboveEscrow {
            escrow: amt(100),
            reward: amt(10),
            penalty: amt(111)
        }
    );
    // The same amounts that would overflow.
    let error = return_escrow(&mut runner, u128::MAX, 1, 0).unwrap_err();
    assert!(matches!(
        enforcer_error(&error),
        FeeEnforcerError::EscrowOverflow { .. }
    ));
    assert_eq!(snapshot(&mut runner, &[]), before);
    assert_eq!(stake(&mut runner), stake0);
    // A bank account that cannot pay: the registry's error comes back, and nothing is written.
    let error = return_escrow(&mut runner, 701, 0, 0).unwrap_err();
    assert!(matches!(
        enforcer_error(&error),
        FeeEnforcerError::SequencerRegistry(_)
    ));
    assert_eq!(snapshot(&mut runner, &[]), before);
}

/// S13 review V1: a sequencer slashed since its batch was queued has no stake to add to: the rest
/// of its escrow goes to the registry's account (into `owed_burn`) and nothing is burned at once.
/// The bank's account that cannot pay is an error that writes nothing.
#[test]
fn a_slashed_sequencers_escrow_is_owed_to_a_burn() {
    let mut runner = runner();
    bond_in_the_bank(&mut runner, 700);
    runner.with_block_state(|rt, state| {
        rt.sequencer_registry
            .slash_sequencer(&da(0), state)
            .unwrap();
    });
    let supply0 = supply(&mut runner, None);
    let registry0 = bal(&mut runner, registry_account(), None);
    // The slashed stake (the genesis 1000 less the 700 bonded) is owed to a burn already.
    let slashed = owed_burn(&mut runner);
    assert_eq!(slashed, 300);
    // 700 and no reward, less 10 of penalties: 690 are taken in, 10 stay.
    return_escrow(&mut runner, 700, 0, 10).unwrap();
    assert_eq!(supply(&mut runner, None), supply0);
    assert_eq!(bal(&mut runner, bank_account(), None), 10);
    assert_eq!(bal(&mut runner, registry_account(), None), registry0 + 690);
    assert_eq!(owed_burn(&mut runner), slashed + 690);
    assert_supply_is_the_sum(&mut runner);
    // It adds up.
    return_escrow(&mut runner, 10, 0, 0).unwrap();
    assert_eq!(owed_burn(&mut runner), slashed + 700);
    assert_eq!(bal(&mut runner, registry_account(), None), registry0 + 700);

    // The bank's account cannot pay either: an error, nothing written.
    let before = snapshot(&mut runner, &[]);
    let error = return_escrow(&mut runner, 11, 0, 0).unwrap_err();
    assert!(matches!(
        enforcer_error(&error),
        FeeEnforcerError::SequencerRegistry(_)
    ));
    assert_eq!(snapshot(&mut runner, &[]), before);
    assert_eq!(owed_burn(&mut runner), slashed + 700);
}

/// S13 review V1: the end of a batch writes the same user state whether its sequencer is
/// registered or was slashed meanwhile: every bank balance and every supply (SEL, the fee token,
/// the unlisted token) changes alike, so a preferred sequencer that has not seen the slash yet
/// computes the nodes' user state. (The test storage's root only exists after a block and covers
/// kernel state, where `owed_burn` and the stake differ by design, so the balances and the
/// supplies are compared.) Fails if the unregistered path burned: its SEL supply would fall.
#[test]
fn both_escrow_paths_write_the_same_user_state() {
    let end_of_batch = |registered: bool, escrow: u128, reward: u128, penalty: u128| {
        let mut runner = runner();
        bond_in_the_bank(&mut runner, 700);
        if !registered {
            runner.with_block_state(|rt, state| {
                rt.sequencer_registry
                    .slash_sequencer(&da(0), state)
                    .unwrap();
            });
        }
        // The batch's tips are in the bank's account too.
        runner
            .with_block_state(|rt, state| {
                rt.bank.reserve_from(
                    user(V),
                    Coins {
                        amount: amt(reward),
                        token_id: GAS_TOKEN_ID,
                    },
                    state,
                )
            })
            .unwrap();
        let before = snapshot(&mut runner, &[]);
        let (stake0, owed0) = (stake_if_registered(&mut runner), owed_burn(&mut runner));
        return_escrow(&mut runner, escrow, reward, penalty).unwrap();
        let after = snapshot(&mut runner, &[]);
        let delta = |a: &[u128], b: &[u128]| -> Vec<i128> {
            a.iter()
                .zip(b)
                .map(|(a, b)| i128::try_from(*a).unwrap() - i128::try_from(*b).unwrap())
                .collect()
        };
        let stake_gain = match (registered, stake_if_registered(&mut runner), stake0) {
            (true, Some(now), Some(then)) => now - then,
            (false, None, None) => 0,
            other => panic!("{other:?}"),
        };
        let owed_gain = owed_burn(&mut runner) - owed0;
        (
            delta(&after.balances, &before.balances),
            delta(&after.supplies, &before.supplies),
            stake_gain,
            owed_gain,
        )
    };
    for (escrow, reward, penalty) in [(700, 0, 0), (700, 50, 20), (300, 0, 10), (100, 40, 140)] {
        let registered = end_of_batch(true, escrow, reward, penalty);
        let slashed = end_of_batch(false, escrow, reward, penalty);
        let net = escrow + reward - penalty;
        assert_eq!(
            registered.0, slashed.0,
            "balances: {escrow} {reward} {penalty}"
        );
        assert_eq!(
            registered.1, slashed.1,
            "supplies: {escrow} {reward} {penalty}"
        );
        // The registered one's stake grew by the net, the other's `owed_burn` did.
        assert_eq!((registered.2, registered.3), (net, 0));
        assert_eq!((slashed.2, slashed.3), (0, net));
        assert!(registered.1.iter().all(|change| *change == 0));
    }
}

/// The stake of the genesis sequencer, if it is registered.
fn stake_if_registered(runner: &mut Runner) -> Option<u128> {
    runner
        .query(|rt, state| rt.sequencer_registry.sender_balance(&da(0), state))
        .unwrap()
        .map(Amount::get)
}

// ---- Accounting over many transactions ----

fn burn_accounting(mode: OperatingMode) {
    let mut runner = runner();
    let id = sponsorship(&mut runner, None, 5_000_000);
    let supply0 = supply(&mut runner, None);
    let (mut burned, mut tips, mut rewards) = (0u128, 0u128, 0u128);
    for i in 0..16u64 {
        let tip_bips = (i % 4) * 700;
        let d = if i % 3 == 0 {
            sponsored(id, None, 1_000_000, tip_bips)
        } else {
            details(1_000_000 + u128::from(i), tip_bips)
        };
        let result = pay(
            &mut runner,
            U,
            d,
            BANK,
            transfer(V, 1 + u128::from(i)),
            i % 5 == 4,
            mode,
        )
        .unwrap();
        let base = result.consumption.base_fee_value().amount();
        let reward = ninety().apply(base);
        burned += base.get() - reward.get();
        rewards += reward.get();
        tips += result.outcome.sequencer_reward().amount().get();
        assert_eq!(supply(&mut runner, None), supply0 - burned);
        assert_supply_is_the_sum(&mut runner);
    }
    assert!(burned > 0 && tips > 0);
    let recipient = if mode == operator() {
        user(OP)
    } else {
        prover_pool()
    };
    assert_eq!(bal(&mut runner, recipient, None), rewards);
    assert_eq!(bal(&mut runner, bank_account(), None), tips);
    return_escrow(&mut runner, 0, tips, 0).unwrap();
    assert_eq!(bal(&mut runner, bank_account(), None), 0);
    assert_eq!(supply(&mut runner, None), supply0 - burned);
    assert_supply_is_the_sum(&mut runner);
}

#[test]
fn burn_accounting_over_many_transactions() {
    burn_accounting(operator());
    burn_accounting(zk());
}

// ---- Random transactions ----

proptest! {
    #![proptest_config(ProptestConfig { cases: 24, failure_persistence: None, ..ProptestConfig::default() })]

    /// Random SEL and fee-token transactions, sponsored or not, reverted or not, to the
    /// sequencer or the payer, in either mode (the kinds cycle: SEL, token, sponsored SEL,
    /// sponsored token): per token the supply is the sum of the balances; only SEL's supply
    /// changes, and only by the burned shares. After each step the bank's account holds exactly
    /// the SEL tips and no token, and the treasury, the sequencer, the reward address and the
    /// prover module hold what the settlements paid them. Each kind must succeed at least once.
    #[test]
    fn supply_is_conserved_and_only_burns_change_it(
        steps in proptest::collection::vec(
            (0u8..3, 5_000u128..1_000_000, 0u64..5_000, any::<bool>(), any::<bool>(), any::<bool>()),
            8..12,
        )
    ) {
        let rate = ConversionRate::new(3_000_000_000_000, 2_000_000_000_000).unwrap();
        let mut runner = runner();
        let sel_sponsorship = sponsorship(&mut runner, None, 20_000_000);
        let token_sponsorship = sponsorship(&mut runner, Some(tok()), 20_000_000);
        let supplies0 = [None, Some(tok()), Some(unlisted())].map(|token| supply(&mut runner, token));
        let mut burned = 0u128;
        let (mut sel_tips, mut operator_paid, mut prover_paid) = (0u128, 0u128, 0u128);
        let (mut treasury_paid, mut sequencer_paid) = (0u128, 0u128);
        let mut succeeded = [0u32; 4];
        for (index, (sender, max_fee, tip_bips, reverts, to_payer, in_zk)) in steps.into_iter().enumerate() {
            let sender = [U, A, O][usize::from(sender)];
            let kind = index % 4;
            let d = match kind {
                0 => details(max_fee, tip_bips),
                1 => details_in(tok(), max_fee, tip_bips),
                2 => sponsored(sel_sponsorship, None, max_fee, tip_bips),
                _ => sponsored(token_sponsorship, Some(tok()), max_fee, tip_bips),
            };
            let amount = if reverts { u128::MAX } else { 1 };
            let mode = if in_zk { zk() } else { operator() };
            let Ok(result) = pay(&mut runner, sender, d.clone(), BANK, transfer(V, amount), to_payer, mode) else {
                continue;
            };
            succeeded[kind] += 1;
            let base = result.consumption.base_fee_value().amount();
            let tip = result.consumption.priority_fee().amount().get();
            if d.fee_token.is_none() {
                let reward = ninety().apply(base).get();
                burned += base.get() - reward;
                if in_zk { prover_paid += reward } else { operator_paid += reward }
                sel_tips += result.outcome.sequencer_reward().amount().get();
            } else {
                let total = rate.sel_to_token_ceil(base.get() + tip).unwrap();
                let tip_in_token = rate.sel_to_token_floor(tip).unwrap();
                treasury_paid += total - tip_in_token;
                if !to_payer {
                    sequencer_paid += tip_in_token;
                }
            }
            // A call that must fail does; one that may run can still run out of gas.
            prop_assert!(!reverts || !result.call.is_committed());
            for token in [None, Some(tok()), Some(unlisted())] {
                prop_assert_eq!(supply(&mut runner, token), sum_of_balances(&mut runner, token));
            }
            prop_assert_eq!(bal(&mut runner, bank_account(), None), sel_tips);
            prop_assert_eq!(bal(&mut runner, bank_account(), Some(tok())), 0);
            prop_assert_eq!(bal(&mut runner, user(T), Some(tok())), treasury_paid);
            prop_assert_eq!(bal(&mut runner, user(SEQ), Some(tok())), sequencer_paid);
            prop_assert_eq!(bal(&mut runner, user(OP), None), operator_paid);
            prop_assert_eq!(bal(&mut runner, prover_pool(), None), prover_paid);
        }
        prop_assert_eq!(supply(&mut runner, None), supplies0[0] - burned);
        prop_assert_eq!(supply(&mut runner, Some(tok())), supplies0[1]);
        prop_assert_eq!(supply(&mut runner, Some(unlisted())), supplies0[2]);
        // Every kind has at least two steps, and each of them can pay.
        for (kind, count) in succeeded.into_iter().enumerate() {
            prop_assert!(count >= 1, "kind {kind} never settled");
        }
    }
}
