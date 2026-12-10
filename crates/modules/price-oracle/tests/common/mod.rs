//! Shared by the test files: the test runtime (governance and the price oracle), its genesis and
//! small helpers.
//!
//! Genesis: `A` is the governance admin, no feeds; the block height starts at 1.
#![allow(dead_code)]

use selendra_governance::{Governance, GovernanceConfig};
use selendra_interface::common::RollupHeight;
use selendra_modules_api::test_utils::{
    CallResult, TestRunner, TestSpec, context, standard_address,
};
use selendra_modules_api::{DispatchCall, ErrorDetail, Genesis, Hooks, MessageCodec, Spec};
use selendra_price_oracle::{
    CallMessage, FeedConfig, FeedId, FeedSource, Price, PriceBand, PriceOracle, PriceOracleConfig,
    PriceOracleError, PriceRecord,
};
use selendra_state::metered::{PhaseOutcome, RevertReason};

pub type S = TestSpec;
pub type Address = <S as Spec>::Address;

#[derive(Clone, Default, DispatchCall, MessageCodec, Genesis, Hooks)]
pub struct Rt<S: Spec> {
    pub governance: Governance<S>,
    pub price_oracle: PriceOracle<S>,
}

pub type Runner = TestRunner<S, Rt<S>>;

/// The governance admin, the updater and a stranger.
pub const A: u8 = 1;
pub const UPD: u8 = 2;
pub const X: u8 = 3;

pub fn addr(byte: u8) -> Address {
    standard_address::<S>(byte)
}

pub fn feed(byte: u8) -> FeedId {
    FeedId::new([byte; 32])
}

pub fn at(height: u64) -> RollupHeight {
    RollupHeight::new(height)
}

pub fn px(price: u64, conf: u64, expo: i32) -> Price {
    Price { price, conf, expo }
}

/// An `Admin` feed: ages up to 100 heights, confidence up to 5%, moves up to 10%, and a band
/// from `10^-18` to about 18.4 USD (`u64::MAX` at `-18`).
pub fn admin_config() -> FeedConfig<S> {
    FeedConfig {
        source: FeedSource::Admin,
        band: wide_band(),
        max_age_heights: 100,
        max_conf_bps: 500,
        max_change_bps: 1000,
    }
}

pub fn wide_band() -> PriceBand {
    PriceBand {
        min: 1,
        max: u64::MAX,
        expo: -18,
    }
}

pub fn updater_config() -> FeedConfig<S> {
    FeedConfig {
        source: FeedSource::Updater { address: addr(UPD) },
        ..admin_config()
    }
}

pub fn genesis_config(feeds: Vec<selendra_price_oracle::FeedGenesis<S>>) -> RtGenesisConfig<S> {
    RtGenesisConfig {
        governance: GovernanceConfig { admin: addr(A) },
        price_oracle: PriceOracleConfig { feeds },
    }
}

pub fn runner() -> Runner {
    TestRunner::new(Rt::default(), &genesis_config(Vec::new())).unwrap()
}

pub fn call(runner: &mut Runner, sender: u8, message: CallMessage<S>) -> CallResult<S> {
    runner.call_module::<PriceOracle<S>>(message, &context(addr(sender)))
}

pub fn register(
    runner: &mut Runner,
    sender: u8,
    id: FeedId,
    config: FeedConfig<S>,
) -> CallResult<S> {
    call(
        runner,
        sender,
        CallMessage::RegisterFeed {
            feed_id: id,
            config,
        },
    )
}

pub fn set_price(runner: &mut Runner, sender: u8, id: FeedId, price: Price) -> CallResult<S> {
    call(runner, sender, CallMessage::SetPrice { feed_id: id, price })
}

pub fn reset(runner: &mut Runner, sender: u8, id: FeedId, expected: Price) -> CallResult<S> {
    call(
        runner,
        sender,
        CallMessage::ResetCircuitBreaker {
            feed_id: id,
            expected,
        },
    )
}

pub fn config_of(runner: &mut Runner, id: FeedId) -> Option<FeedConfig<S>> {
    runner
        .query(|rt, state| rt.price_oracle.config(id, state))
        .unwrap()
}

pub fn record(runner: &mut Runner, id: FeedId) -> Option<PriceRecord> {
    runner
        .query(|rt, state| rt.price_oracle.price_record(id, state))
        .unwrap()
}

pub fn usable_at(runner: &mut Runner, id: FeedId, height: u64) -> Result<Price, PriceOracleError> {
    runner.query(|rt, state| rt.price_oracle.usable_price(id, at(height), state))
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
pub fn assert_rejected(result: &CallResult<S>, error: PriceOracleError) {
    assert_eq!(rejected(result), error.error_detail().unwrap());
}

pub fn not_admin(byte: u8) -> PriceOracleError {
    PriceOracleError::NotAdmin {
        sender: addr(byte).to_string(),
    }
}

pub fn not_source(byte: u8) -> PriceOracleError {
    PriceOracleError::NotFeedSource {
        sender: addr(byte).to_string(),
    }
}
