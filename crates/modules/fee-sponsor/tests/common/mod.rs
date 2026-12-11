//! Shared by the test files: the test runtime (governance, bank, the price oracle, fee tokens and
//! the fee-sponsor module), its genesis and small helpers.
//!
//! Genesis: `A` is the governance admin. `A`, `O` (the owner), `M` (a manager), `P` and `Q`
//! (payees) and `X` (a stranger) have 100 000 SEL each. `O`, `P` and `X` have 100 000 of
//! `tok(1)` (6 decimals, listed as a fee token on `feed(1)`) and `O` has 1 000 of `tok(2)`
//! (a bank token that is not listed). The oracle has SEL's feed and `feed(1)`, both priced.
//! Blocks start at rollup height 1.
#![allow(dead_code)]

use selendra_bank::{
    Bank, BankConfig, GAS_TOKEN_ID, TokenConfig, TokenHolder, TokenName, TokenSymbol,
};
use selendra_fee_sponsor::{
    AccountLimits, CallMessage, FeeSponsor, FeeSponsorError, PayeeRule, SponsoredTx, Sponsorship,
    Terms, TxPolicy, Usage, sponsorship_id,
};
use selendra_fee_tokens::{FeeTokenGenesis, FeeTokens, FeeTokensConfig};
use selendra_governance::{Governance, GovernanceConfig};
use selendra_interface::common::{RollupHeight, SafeVec};
use selendra_modules_api::test_utils::{
    CallResult, TestRunner, TestSpec, context, standard_address,
};
use selendra_modules_api::{
    Amount, CallTarget, DispatchCall, ErrorDetail, Genesis, Hooks, MessageCodec, PriorityFeeBips,
    Spec, SponsorshipId, TokenId, TxDetails, WorkingSet,
};
use selendra_price_oracle::{
    FeedConfig, FeedGenesis, FeedId, FeedSource, Price, PriceBand, PriceOracle, PriceOracleConfig,
    SEL_USD_FEED_ID,
};
use selendra_state::metered::{PhaseOutcome, RevertReason};

pub type S = TestSpec;
pub type Address = <S as Spec>::Address;

#[derive(Clone, Default, DispatchCall, MessageCodec, Genesis, Hooks)]
pub struct Rt<S: Spec> {
    pub governance: Governance<S>,
    pub bank: Bank<S>,
    pub price_oracle: PriceOracle<S>,
    pub fee_tokens: FeeTokens<S>,
    pub fee_sponsor: FeeSponsor<S>,
}

pub type Runner = TestRunner<S, Rt<S>>;

/// The governance admin, the owner, a manager, two payees and a stranger.
pub const A: u8 = 1;
pub const O: u8 = 2;
pub const M: u8 = 3;
pub const P: u8 = 4;
pub const Q: u8 = 5;
pub const X: u8 = 6;
/// The fee tokens' treasury (no balance: the sponsorship tests never pay it).
pub const TREASURY: u8 = 90;

/// The target every helper transaction calls, and another.
pub const TARGET: CallTarget = CallTarget::Module(5);
pub const OTHER_TARGET: CallTarget = CallTarget::Module(6);

pub fn addr(byte: u8) -> Address {
    standard_address::<S>(byte)
}

pub fn user(byte: u8) -> TokenHolder<S> {
    TokenHolder::User(addr(byte))
}

pub fn amount(value: u128) -> Amount {
    Amount::new(value)
}

pub fn at(height: u64) -> RollupHeight {
    RollupHeight::new(height)
}

pub fn feed(byte: u8) -> FeedId {
    FeedId::new([byte; 32])
}

/// A bank token of 6 decimals.
pub fn tok(byte: u8) -> TokenId {
    let mut bytes = [byte; 32];
    bytes[31] = 6;
    TokenId::new(bytes)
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

fn feed_genesis(feed_id: FeedId, price: Price) -> FeedGenesis<S> {
    FeedGenesis {
        feed_id,
        config: FeedConfig {
            source: FeedSource::Admin,
            band: PriceBand {
                min: 1,
                max: u64::MAX,
                expo: -18,
            },
            max_age_heights: 100,
            max_conf_bps: 500,
            max_change_bps: 1000,
        },
        price: Some(price),
    }
}

pub fn genesis_config() -> RtGenesisConfig<S> {
    let sel = amount(100_000);
    RtGenesisConfig {
        governance: GovernanceConfig { admin: addr(A) },
        bank: BankConfig {
            gas_token_balances: [A, O, M, P, Q, X].map(|byte| (addr(byte), sel)).to_vec(),
            tokens: vec![
                bank_token(tok(1), [O, P, X].map(|byte| (addr(byte), sel)).to_vec()),
                bank_token(tok(2), vec![(addr(O), amount(1_000))]),
            ],
        },
        price_oracle: PriceOracleConfig {
            feeds: vec![
                feed_genesis(
                    SEL_USD_FEED_ID,
                    Price {
                        price: 1_234_567,
                        conf: 1_000,
                        expo: -8,
                    },
                ),
                feed_genesis(
                    feed(1),
                    Price {
                        price: 99_990_000,
                        conf: 50_000,
                        expo: -8,
                    },
                ),
            ],
        },
        fee_tokens: FeeTokensConfig {
            tokens: vec![FeeTokenGenesis {
                token_id: tok(1),
                feed_id: feed(1),
                fee_margin_bps: 100,
                enabled: true,
            }],
            treasury: addr(TREASURY),
        },
        fee_sponsor: (),
    }
}

pub fn runner() -> Runner {
    TestRunner::new(Rt::default(), &genesis_config()).unwrap()
}

pub fn call(runner: &mut Runner, sender: u8, message: CallMessage<S>) -> CallResult<S> {
    runner.call_module::<FeeSponsor<S>>(message, &context(addr(sender)))
}

/// The id of the `index`-th sponsorship of the owner `byte`.
pub fn id_of(byte: u8, index: u64) -> SponsorshipId {
    sponsorship_id::<S>(&addr(byte), index)
}

pub fn safe<T: Clone, const N: usize>(items: &[T]) -> SafeVec<T, N> {
    SafeVec::try_from(items).unwrap()
}

/// Terms for `payees`: a policy of `max_fee` 100, tips capped at `tip`, no gas caps, no account
/// limits, no expiry.
pub fn terms(payees: PayeeRule) -> Terms<S> {
    Terms {
        payees,
        policy: TxPolicy {
            max_fee: amount(100),
            max_priority_fee_bips: PriorityFeeBips(0),
            max_gas_price: None,
            gas_limit: None,
        },
        account_limits: None,
        expires_at: None,
    }
}

pub fn limits(max_txs: u32, max_fee: u128, period_heights: u64) -> Option<AccountLimits> {
    Some(AccountLimits {
        max_txs,
        max_fee: amount(max_fee),
        period_heights,
    })
}

pub fn create_message(token: Option<TokenId>, terms: Terms<S>, deposit: u128) -> CallMessage<S> {
    CallMessage::CreateSponsorship {
        token,
        terms,
        targets: safe(&[TARGET]),
        managers: safe(&[addr(M)]),
        deposit: amount(deposit),
    }
}

/// `O` creates a SEL sponsorship (target `TARGET`, manager `M`) with `deposit`, and returns its
/// id (the owner's next one).
pub fn create(runner: &mut Runner, terms: Terms<S>, deposit: u128) -> SponsorshipId {
    let index = next_index(runner, O);
    call(runner, O, create_message(None, terms, deposit)).expect_committed();
    id_of(O, index)
}

pub fn next_index(runner: &mut Runner, owner: u8) -> u64 {
    runner
        .query(|rt, state| rt.fee_sponsor.next_index(&addr(owner), state))
        .unwrap()
}

pub fn sponsorship(runner: &mut Runner, id: SponsorshipId) -> Option<Sponsorship<S>> {
    runner
        .query(|rt, state| rt.fee_sponsor.sponsorship(&id, state))
        .unwrap()
}

pub fn budget(runner: &mut Runner, id: SponsorshipId) -> Option<u128> {
    runner
        .query(|rt, state| rt.fee_sponsor.budget(&id, state))
        .unwrap()
        .map(Amount::get)
}

pub fn usage(runner: &mut Runner, id: SponsorshipId, account: u8) -> Option<Usage> {
    runner
        .query(|rt, state| rt.fee_sponsor.usage(&id, &addr(account), state))
        .unwrap()
}

/// `holder`'s balance of `token` (`None`: SEL).
pub fn balance(runner: &mut Runner, holder: TokenHolder<S>, token: Option<TokenId>) -> u128 {
    runner.query(|rt, state| {
        rt.bank
            .balance_of(holder, &token.unwrap_or(GAS_TOKEN_ID), state)
            .unwrap()
            .get()
    })
}

/// The module's own bank account.
pub fn module_account() -> TokenHolder<S> {
    TokenHolder::Module(*selendra_modules_api::ModuleInfo::id(
        &FeeSponsor::<S>::default(),
    ))
}

/// The bank's own account, where reserved fees sit.
pub fn bank_account() -> TokenHolder<S> {
    Bank::<S>::default().module_account()
}

/// The transaction details of `max_fee` and the tip `tip_bips`, paid by `id` in SEL, with no gas
/// limit.
pub fn details(id: SponsorshipId, max_fee: u128, tip_bips: u64) -> TxDetails<S> {
    TxDetails {
        max_priority_fee_bips: PriorityFeeBips(tip_bips),
        max_fee: amount(max_fee),
        gas_limit: None,
        fee_token: None,
        fee_sponsorship: Some(id),
        runtime_version: 0,
    }
}

pub fn gas_price(value: u128) -> <<S as Spec>::Gas as selendra_modules_api::Gas>::Price {
    [amount(value); 2].into()
}

pub fn gas(value: u64) -> <S as Spec>::Gas {
    [value; 2].into()
}

/// `reserve` for `sender` at `height` with `details`, calling `TARGET`, at gas price 1, inside
/// `state`.
pub fn reserve_in(
    rt: &mut Rt<S>,
    state: &mut WorkingSet<S>,
    id: SponsorshipId,
    sender: u8,
    details: &TxDetails<S>,
    height: u64,
) -> Result<(), FeeSponsorError> {
    reserve_full(rt, state, id, sender, TARGET, details, gas_price(1), height)
}

/// `reserve` with every input explicit.
#[allow(clippy::too_many_arguments)]
pub fn reserve_full(
    rt: &mut Rt<S>,
    state: &mut WorkingSet<S>,
    id: SponsorshipId,
    sender: u8,
    target: CallTarget,
    details: &TxDetails<S>,
    price: <<S as Spec>::Gas as selendra_modules_api::Gas>::Price,
    height: u64,
) -> Result<(), FeeSponsorError> {
    let sender = addr(sender);
    rt.fee_sponsor.reserve(
        &SponsoredTx {
            sponsorship: id,
            sender: &sender,
            target,
            details,
            gas_price: &price,
            height: at(height),
        },
        state,
    )
}

/// `reserve` at `height`, kept when it succeeds.
pub fn reserve_at(
    runner: &mut Runner,
    id: SponsorshipId,
    sender: u8,
    details: &TxDetails<S>,
    height: u64,
) -> Result<(), FeeSponsorError> {
    runner.transact(|rt, state| reserve_in(rt, state, id, sender, details, height))
}

/// `reserve` at `height` on a copy of the state: the result, and nothing kept.
pub fn try_reserve_at(
    runner: &mut Runner,
    id: SponsorshipId,
    sender: u8,
    details: &TxDetails<S>,
    height: u64,
) -> Result<(), FeeSponsorError> {
    runner.query(|rt, state| reserve_in(rt, state, id, sender, details, height))
}

/// `reserve`, kept when it succeeds, at the runner's height.
pub fn reserve(
    runner: &mut Runner,
    id: SponsorshipId,
    sender: u8,
    details: &TxDetails<S>,
) -> Result<(), FeeSponsorError> {
    let height = runner.height().get();
    runner.transact(|rt, state| reserve_in(rt, state, id, sender, details, height))
}

/// `refund`, kept when it succeeds.
pub fn refund(
    runner: &mut Runner,
    id: SponsorshipId,
    sender: u8,
    refund: u128,
) -> Result<(), FeeSponsorError> {
    runner.transact(|rt, state| {
        rt.fee_sponsor
            .refund(id, &addr(sender), amount(refund), state)
    })
}

/// Everything `reserve` and `refund` may change, for one sponsorship and one account.
#[derive(Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub sponsorship: Option<Sponsorship<S>>,
    pub budget: Option<u128>,
    pub usage: Option<Usage>,
    pub module_sel: u128,
    pub bank_sel: u128,
    pub owner_sel: u128,
    pub supply: u128,
}

pub fn snapshot(rt: &Rt<S>, state: &mut WorkingSet<S>, id: SponsorshipId, account: u8) -> Snapshot {
    let sel = |holder: TokenHolder<S>, state: &mut WorkingSet<S>| {
        rt.bank
            .balance_of(holder, &GAS_TOKEN_ID, state)
            .unwrap()
            .get()
    };
    Snapshot {
        sponsorship: rt.fee_sponsor.sponsorship(&id, state).unwrap(),
        budget: rt.fee_sponsor.budget(&id, state).unwrap().map(Amount::get),
        usage: rt.fee_sponsor.usage(&id, &addr(account), state).unwrap(),
        module_sel: sel(module_account(), state),
        bank_sel: sel(bank_account(), state),
        owner_sel: sel(user(O), state),
        supply: rt
            .bank
            .total_supply(&GAS_TOKEN_ID, state)
            .unwrap()
            .unwrap()
            .get(),
    }
}

/// The module error that reverted `result`, as its detail (`{"error_code": …}`).
pub fn rejected(result: &CallResult<S>) -> serde_json::Map<String, serde_json::Value> {
    let PhaseOutcome::Reverted(RevertReason::Module(error)) = &result.outcome else {
        panic!("not reverted by the module: {:?}", result.outcome)
    };
    error.error_detail().unwrap()
}

/// Asserts that `result` was reverted by exactly `error`.
#[track_caller]
pub fn assert_rejected(result: &CallResult<S>, error: FeeSponsorError) {
    assert_eq!(rejected(result), error.error_detail().unwrap());
}

/// The `error_code` of a rejected call.
pub fn code(result: &CallResult<S>) -> String {
    rejected(result)["error_code"].as_str().unwrap().to_owned()
}

/// The `error_code` of an error.
pub fn code_of(error: &FeeSponsorError) -> String {
    error.error_detail().unwrap()["error_code"]
        .as_str()
        .unwrap()
        .to_owned()
}
