//! Shared by the test files: the test runtime (governance, bank, the price oracle and the
//! fee-tokens module), its genesis and small helpers.
//!
//! Genesis: `A` is the governance admin. The bank has 40 tokens with 6 decimals (`tok(1)` to
//! `tok(40)`, no balances) `tok18` with 18 decimals and `tok0` with none. The oracle has the SEL
//! feed (price 1 234 567, conf 1 000, expo -8, set at the genesis header's time), `feed(1)`
//! (99 990 000, 50 000, -8, the USDC-like token's), and `feed(2)` with no price. Every feed
//! accepts a price up to 100 seconds old, 5% of confidence and a 10% move. No token is listed.
#![allow(dead_code)]

use selendra_bank::{Bank, BankConfig, TokenConfig, TokenName, TokenSymbol};
use selendra_fee_tokens::{CallMessage, FeeTokenConfig, FeeTokenError, FeeTokens, FeeTokensConfig};
use selendra_governance::{Governance, GovernanceConfig};
use selendra_modules_api::test_utils::{
    CallResult, TestRunner, TestSpec, context, standard_address,
};
use selendra_modules_api::{
    Amount, ConversionRate, DispatchCall, ErrorDetail, Genesis, Hooks, MessageCodec, Spec, TokenId,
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
}

pub type Runner = TestRunner<S, Rt<S>>;

/// The governance admin and a stranger.
pub const A: u8 = 1;
pub const X: u8 = 3;

/// The USDC-like token's price, and SEL's.
pub const USDC_PRICE: Price = Price {
    price: 99_990_000,
    conf: 50_000,
    expo: -8,
};
pub const SEL_PRICE: Price = Price {
    price: 1_234_567,
    conf: 1_000,
    expo: -8,
};

pub fn addr(byte: u8) -> Address {
    standard_address::<S>(byte)
}

pub fn feed(byte: u8) -> FeedId {
    FeedId::new([byte; 32])
}

pub fn px(price: u64, conf: u64, expo: i32) -> Price {
    Price { price, conf, expo }
}

/// A token id of `byte` repeated, its last byte the decimals.
pub fn token_with(byte: u8, decimals: u8) -> TokenId {
    let mut bytes = [byte; 32];
    bytes[31] = decimals;
    TokenId::new(bytes)
}

/// A bank token of 6 decimals (`byte` in `1..=40`).
pub fn tok(byte: u8) -> TokenId {
    token_with(byte, 6)
}

/// The bank token of 0 decimals.
pub fn tok0() -> TokenId {
    token_with(101, 0)
}

/// The bank token of 18 decimals.
pub fn tok18() -> TokenId {
    token_with(100, 18)
}

fn bank_token(token_id: TokenId) -> TokenConfig<S> {
    TokenConfig {
        token_id,
        name: TokenName::try_from("Token").unwrap(),
        symbol: TokenSymbol::try_from("TKN").unwrap(),
        balances: Vec::new(),
        admins: Vec::new(),
        supply_cap: None,
    }
}

pub fn feed_config() -> FeedConfig<S> {
    FeedConfig {
        source: FeedSource::Admin,
        band: PriceBand {
            min: 1,
            max: u64::MAX,
            expo: -18,
        },
        max_age_secs: 100,
        max_conf_bps: 500,
        max_change_bps: 1000,
    }
}

pub fn feed_genesis(id: FeedId, price: Option<Price>) -> FeedGenesis<S> {
    FeedGenesis {
        feed_id: id,
        config: feed_config(),
        price,
    }
}

/// The default feeds: SEL's, the USDC-like token's and one without a price.
pub fn feeds() -> Vec<FeedGenesis<S>> {
    vec![
        feed_genesis(SEL_USD_FEED_ID, Some(SEL_PRICE)),
        feed_genesis(feed(1), Some(USDC_PRICE)),
        feed_genesis(feed(2), None),
    ]
}

/// The treasury of the genesis configurations.
pub const TREASURY: u8 = 90;

/// A configuration with no listed token, and the treasury `addr(TREASURY)`.
pub fn no_tokens() -> FeeTokensConfig<S> {
    FeeTokensConfig {
        tokens: Vec::new(),
        treasury: addr(TREASURY),
    }
}

pub fn genesis_with(
    feeds: Vec<FeedGenesis<S>>,
    fee_tokens: FeeTokensConfig<S>,
) -> RtGenesisConfig<S> {
    let mut tokens: Vec<_> = (1..=40).map(|byte| bank_token(tok(byte))).collect();
    tokens.push(bank_token(tok18()));
    tokens.push(bank_token(tok0()));
    RtGenesisConfig {
        governance: GovernanceConfig { admin: addr(A) },
        bank: BankConfig {
            gas_token_balances: Vec::new(),
            tokens,
        },
        price_oracle: PriceOracleConfig { feeds },
        fee_tokens,
    }
}

pub fn genesis_config() -> RtGenesisConfig<S> {
    genesis_with(feeds(), no_tokens())
}

pub fn runner() -> Runner {
    TestRunner::new(Rt::default(), &genesis_config()).unwrap()
}

pub fn call(runner: &mut Runner, sender: u8, message: CallMessage<S>) -> CallResult<S> {
    runner.call_module::<FeeTokens<S>>(message, &context(addr(sender)))
}

pub fn add(
    runner: &mut Runner,
    sender: u8,
    token_id: TokenId,
    feed_id: FeedId,
    fee_margin_bps: u16,
) -> CallResult<S> {
    call(
        runner,
        sender,
        CallMessage::AddFeeToken {
            token_id,
            feed_id,
            fee_margin_bps,
        },
    )
}

/// The admin lists `token_id` on `feed(1)` with a margin of 100 bps.
pub fn list(runner: &mut Runner, token_id: TokenId) {
    add(runner, A, token_id, feed(1), 100).expect_committed();
}

pub fn set_enabled(
    runner: &mut Runner,
    sender: u8,
    token_id: TokenId,
    enabled: bool,
) -> CallResult<S> {
    call(
        runner,
        sender,
        if enabled {
            CallMessage::EnableFeeToken { token_id }
        } else {
            CallMessage::DisableFeeToken { token_id }
        },
    )
}

/// The admin sets `feed_id`'s price (the oracle's call).
pub fn set_price(runner: &mut Runner, feed_id: FeedId, price: Price) {
    runner
        .call_module::<PriceOracle<S>>(
            selendra_price_oracle::CallMessage::SetPrice { feed_id, price },
            &context(addr(A)),
        )
        .expect_committed();
}

pub fn oracle_call(
    runner: &mut Runner,
    message: selendra_price_oracle::CallMessage<S>,
) -> CallResult<S> {
    runner.call_module::<PriceOracle<S>>(message, &context(addr(A)))
}

pub fn config_of(runner: &mut Runner, token_id: TokenId) -> Option<FeeTokenConfig> {
    runner
        .query(|rt, state| rt.fee_tokens.fee_token(&token_id, state))
        .unwrap()
}

pub fn count(runner: &mut Runner) -> u32 {
    runner
        .query(|rt, state| rt.fee_tokens.count(state))
        .unwrap()
}

pub fn treasury(runner: &mut Runner) -> Address {
    runner
        .query(|rt, state| rt.fee_tokens.treasury(state))
        .unwrap()
}

pub fn rate_at(
    runner: &mut Runner,
    token: Option<TokenId>,
    now_secs: u64,
) -> Result<ConversionRate, FeeTokenError> {
    runner.query(|rt, state| rt.fee_tokens.rate_for(token, now_secs, state))
}

/// [`rate_at`] the block clock's time.
pub fn rate_now(
    runner: &mut Runner,
    token: Option<TokenId>,
) -> Result<ConversionRate, FeeTokenError> {
    let now = runner.block_timestamp();
    rate_at(runner, token, now)
}

pub fn amount(value: u128) -> Amount {
    Amount::new(value)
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
pub fn assert_rejected(result: &CallResult<S>, error: FeeTokenError) {
    assert_eq!(rejected(result), error.error_detail().unwrap());
}

pub fn not_admin(byte: u8) -> FeeTokenError {
    FeeTokenError::NotAdmin {
        sender: addr(byte).to_string(),
    }
}
