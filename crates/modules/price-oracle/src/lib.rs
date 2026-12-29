//! Selendra's price oracle module (discriminant 10, `price_oracle`, holds `governance`): price
//! feeds set by the governance admin or by one named updater, with the safety checks a
//! consumer needs before it trusts a price.
//!
//! - **Feeds** ([`FeedId`], [`FeedConfig`]): the governance admin registers a feed and
//!   configures it ([`CallMessage::RegisterFeed`], [`CallMessage::SetFeedConfig`]): its source,
//!   how old a price may be, how wide its confidence, how far one update may move it, and the band
//!   of prices that are usable. SEL/USD ([`SEL_USD_FEED_ID`]) is an ordinary feed.
//! - **Sources** ([`FeedSource`]): `Admin` (the governance admin sets the price) or `Updater`
//!   (only that address does). A multisig or timelock admin cannot push a price every few hours;
//!   an updater can, and its power is bounded by the circuit breaker, and by each payer's signed
//!   `max_fee`. The admin cannot set an updater feed's price: to override it, it changes the
//!   source.
//! - **The circuit breaker**: a price that moves more than `max_change_bps` from the stored one
//!   is stored but trips the feed ([`PriceRecord::tripped`]): it is unusable until the admin
//!   resets it ([`CallMessage::ResetCircuitBreaker`], naming the price it reviewed). A feed's
//!   first price never trips.
//! - **Reading** ([`PriceOracle::usable_price`]): a price is usable if the feed is configured, has
//!   a price, is not tripped, is not stale, is not too uncertain and is inside the feed's band.
//!   The reads never panic.
//!
//! # Accepted risks
//!
//! - **The bands bound the chain; `max_fee` bounds each payer.** A payer never loses more than
//!   their signed `max_fee`. The chain is bounded by each feed's [`PriceBand`]: a compromised
//!   source moves a usable price only within `[min, max]`, so a token's rate is off by at most
//!   the band's width. That holds for each of the two feeds a rate uses; SEL/USD's band bounds
//!   every token at once. Governance keeps the bands plausible ([`CallMessage::SetFeedConfig`])
//!   as markets move. A price outside its band is stored but unusable until an in-band one
//!   arrives.
//! - **The band does not bound `conf`.** A source can also widen a price's `conf` up to the
//!   feed's `max_conf_bps` (a wider one is unusable). `conf` moves the rate against the payer
//!   only, never in the payer's favour, so it is bounded by each payer's `max_fee`, not by the
//!   band.
//! - **The max change is per update.** A source that updates repeatedly can walk the price by
//!   `max_change_bps` each time, many times in a block. The breaker guards against typos and
//!   sudden jumps, not against a walk inside the band. A drop is never more than 100%, so
//!   `max_change_bps = 10_000` never trips on a drop.
//! - **Staleness counts seconds of block time**: a price's age is the block's time minus the
//!   time of the block (or the genesis header) that set it. The time is chain-state's
//!   `block_time`, which reaches the module in [`Context::block_timestamp`] (the fee reservation
//!   cannot read kernel state). It is when the price was posted, not when it was observed: the
//!   Pyth sub-phase adds Pyth's `publish_time`. A price stamped after the block time is stale.
//!
//! Selendra's own module: nothing in upstream corresponds to it (`docs/provenance.md`).

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

mod call;
mod error;
mod event;
mod genesis;
mod types;

pub use call::CallMessage;
pub use error::PriceOracleError;
pub use event::Event;
pub use genesis::{FeedGenesis, PriceOracleConfig};
use selendra_governance::Governance;
use selendra_interface::da::{BlockHeaderTrait, DaSpec};
use selendra_modules_api::{Context, GenesisState, Module, ModuleId, ModuleInfo, Spec, TxState};
use selendra_state::{StateMap, StateReader, User};
pub use types::{
    FeedConfig, FeedId, FeedSource, MAX_CHANGE_BPS, MAX_CONF_BPS, MAX_FEED_AGE_SECS,
    MAX_PRICE_EXPO, MIN_PRICE_EXPO, Price, PriceBand, PriceRecord, SEL_USD_FEED_DOMAIN,
    SEL_USD_FEED_ID,
};

/// The price oracle module: the feeds' configurations and their last prices.
#[derive(Clone, ModuleInfo)]
#[module_info(discriminant = 10, name = "price_oracle")]
pub struct PriceOracle<S: Spec> {
    #[id]
    id: ModuleId,
    /// Registering, configuring and resetting are the admin's (`ensure_admin`).
    #[module]
    governance: Governance<S>,
    /// The registered feeds.
    #[state(item = 0)]
    configs: StateMap<FeedId, FeedConfig<S>>,
    /// The last price of each feed that has one.
    #[state(item = 1)]
    prices: StateMap<FeedId, PriceRecord>,
}

impl<S: Spec> Module for PriceOracle<S> {
    type Config = PriceOracleConfig<S>;
    type CallMessage = CallMessage<S>;
    type Event = Event<S>;
    type Error = PriceOracleError;

    fn genesis(
        &mut self,
        genesis_rollup_header: &<S::Da as DaSpec>::BlockHeader,
        config: &PriceOracleConfig<S>,
        state: &mut impl GenesisState<S>,
    ) -> anyhow::Result<()> {
        self.init_module(genesis_rollup_header.time().unix_secs(), config, state)
    }

    fn call(
        &mut self,
        message: CallMessage<S>,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), PriceOracleError> {
        match message {
            CallMessage::RegisterFeed { feed_id, config } => {
                self.register_feed(feed_id, config, context, state)
            }
            CallMessage::SetFeedConfig { feed_id, config } => {
                self.set_feed_config(feed_id, config, context, state)
            }
            CallMessage::SetPrice { feed_id, price } => {
                self.set_price(feed_id, price, context, state)
            }
            CallMessage::ResetCircuitBreaker { feed_id, expected } => {
                self.reset_circuit_breaker(feed_id, expected, context, state)
            }
        }
    }
}

/// The reads. They fail only on a failed state access or a missing or unusable price; none
/// panics, and none relies on the configuration's bounds (every step is checked).
impl<S: Spec> PriceOracle<S> {
    /// The feed's configuration, if it is registered.
    ///
    /// # Errors
    /// The read failed.
    pub fn config<A: StateReader<User>>(
        &self,
        feed_id: FeedId,
        state: &mut A,
    ) -> Result<Option<FeedConfig<S>>, PriceOracleError> {
        self.configs
            .get(&feed_id, state)
            .map_err(PriceOracleError::state)
    }

    /// The feed's last price, with its update time and breaker, if it has one.
    ///
    /// # Errors
    /// The read failed.
    pub fn price_record<A: StateReader<User>>(
        &self,
        feed_id: FeedId,
        state: &mut A,
    ) -> Result<Option<PriceRecord>, PriceOracleError> {
        self.prices
            .get(&feed_id, state)
            .map_err(PriceOracleError::state)
    }

    /// The feed's price, if it is usable at the block time `now_secs` (seconds since the Unix
    /// epoch). In order:
    ///
    /// 1. the feed is registered, else [`PriceOracleError::UnknownFeed`];
    /// 2. it has a price, else [`PriceOracleError::NoPrice`];
    /// 3. its breaker is not tripped, else [`PriceOracleError::BreakerTripped`];
    /// 4. the price is not stamped after `now_secs` and is at most `max_age_secs` old
    ///    (`updated_at <= now_secs` and `now_secs - updated_at <= max_age_secs`), else
    ///    [`PriceOracleError::Stale`]. A monotone block clock never gives a future stamp: it is
    ///    refused, not taken as fresh;
    /// 5. `conf × 10 000 ≤ max_conf_bps × price`, else [`PriceOracleError::ConfidenceTooWide`];
    /// 6. the price is inside the feed's band, bounds included, else
    ///    [`PriceOracleError::OutsideBand`].
    ///
    /// # Errors
    /// One of the above, or the read failed ([`PriceOracleError::State`]).
    pub fn usable_price<A: StateReader<User>>(
        &self,
        feed_id: FeedId,
        now_secs: u64,
        state: &mut A,
    ) -> Result<Price, PriceOracleError> {
        let config = self
            .config(feed_id, state)?
            .ok_or(PriceOracleError::UnknownFeed { feed_id })?;
        let record = self
            .price_record(feed_id, state)?
            .ok_or(PriceOracleError::NoPrice { feed_id })?;
        if record.tripped {
            return Err(PriceOracleError::BreakerTripped { feed_id });
        }
        if now_secs
            .checked_sub(record.updated_at)
            .is_none_or(|age| age > config.max_age_secs)
        {
            return Err(PriceOracleError::Stale {
                updated_at: record.updated_at,
                max_age_secs: config.max_age_secs,
            });
        }
        let too_wide = PriceOracleError::ConfidenceTooWide {
            price: record.price.price,
            conf: record.price.conf,
            max_conf_bps: config.max_conf_bps,
        };
        let lhs = u128::from(record.price.conf)
            .checked_mul(10_000)
            .ok_or_else(|| too_wide.clone())?;
        let rhs = u128::from(config.max_conf_bps)
            .checked_mul(u128::from(record.price.price))
            .ok_or_else(|| too_wide.clone())?;
        if lhs > rhs {
            return Err(too_wide);
        }
        if !config.band.contains(&record.price) {
            return Err(PriceOracleError::OutsideBand {
                price: record.price,
                band: config.band,
            });
        }
        Ok(record.price)
    }
}
