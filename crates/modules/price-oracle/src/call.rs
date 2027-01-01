//! [`CallMessage`]: the module's calls, and what they do.

use alloy_primitives::U256;
use borsh::{BorshDeserialize, BorshSerialize};
use selendra_governance::GovernanceError;
use selendra_modules_api::{ConsensusType, Context, EventEmitter, Spec, TxState};
use serde::{Deserialize, Serialize};

use crate::types::scale_to;
use crate::{
    Event, FeedConfig, FeedId, FeedSource, Price, PriceOracle, PriceOracleError, PriceRecord,
};

/// The module's calls. Tags are explicit (pinned by a known-answer test): `0` `RegisterFeed`,
/// `1` `SetFeedConfig`, `2` `SetPrice`, `3` `ResetCircuitBreaker`.
#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    BorshSerialize,
    BorshDeserialize,
    Serialize,
    Deserialize,
    schemars::JsonSchema,
    ConsensusType,
)]
#[cfg_attr(
    feature = "arbitrary",
    derive(arbitrary::Arbitrary),
    arbitrary(bound = "S: Spec")
)]
#[serde(bound = "", rename_all = "snake_case", deny_unknown_fields)]
#[schemars(bound = "S: Spec", rename = "PriceOracleCallMessage")]
#[borsh(use_discriminant = true)]
#[repr(u8)]
#[cfg_attr(feature = "borsh-schema", derive(borsh::BorshSchema))]
pub enum CallMessage<S: Spec> {
    /// Registers a feed (the governance admin only). The feed must not exist, and the
    /// configuration must be valid.
    RegisterFeed {
        /// The new feed's id.
        feed_id: FeedId,
        /// Its configuration.
        #[cfg_attr(
            feature = "borsh-schema",
            borsh(schema(params = "S => <S as Spec>::Address"))
        )]
        config: FeedConfig<S>,
    } = 0,
    /// Replaces a feed's configuration (the governance admin only). The price and the breaker
    /// are kept.
    SetFeedConfig {
        /// The feed.
        feed_id: FeedId,
        /// Its new configuration.
        #[cfg_attr(
            feature = "borsh-schema",
            borsh(schema(params = "S => <S as Spec>::Address"))
        )]
        config: FeedConfig<S>,
    } = 1,
    /// Sets a feed's price (its source only: the governance admin for `Admin`, the address for
    /// `Updater`). A move beyond `max_change_bps` is stored but trips the breaker.
    SetPrice {
        /// The feed.
        feed_id: FeedId,
        /// The price: above zero, with an exponent in `[-18, 0]`.
        price: Price,
    } = 2,
    /// Clears a tripped breaker (the governance admin only), for the stored price `expected`:
    /// refused if another price was set since the admin reviewed it.
    ResetCircuitBreaker {
        /// The feed.
        feed_id: FeedId,
        /// The price the admin reviewed: it must be the stored one.
        expected: Price,
    } = 3,
}

impl<S: Spec> PriceOracle<S> {
    fn ensure_admin(
        &self,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), PriceOracleError> {
        self.governance
            .ensure_admin(context.sender(), state)
            .map(|_| ())
            .map_err(PriceOracleError::from_governance)
    }

    pub(crate) fn register_feed(
        &mut self,
        feed_id: FeedId,
        config: FeedConfig<S>,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), PriceOracleError> {
        self.ensure_admin(context, state)?;
        if self.config(feed_id, state)?.is_some() {
            return Err(PriceOracleError::FeedExists { feed_id });
        }
        config.validate()?;
        self.configs
            .set(&feed_id, &config, state)
            .map_err(PriceOracleError::state)?;
        self.emit_event(state, Event::FeedRegistered { feed_id, config })
            .map_err(PriceOracleError::state)
    }

    pub(crate) fn set_feed_config(
        &mut self,
        feed_id: FeedId,
        config: FeedConfig<S>,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), PriceOracleError> {
        self.ensure_admin(context, state)?;
        if self.config(feed_id, state)?.is_none() {
            return Err(PriceOracleError::UnknownFeed { feed_id });
        }
        config.validate()?;
        self.configs
            .set(&feed_id, &config, state)
            .map_err(PriceOracleError::state)?;
        self.emit_event(state, Event::FeedConfigUpdated { feed_id, config })
            .map_err(PriceOracleError::state)
    }

    pub(crate) fn set_price(
        &mut self,
        feed_id: FeedId,
        price: Price,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), PriceOracleError> {
        let config = self
            .config(feed_id, state)?
            .ok_or(PriceOracleError::UnknownFeed { feed_id })?;
        let sender = context.sender();
        match &config.source {
            FeedSource::Admin => match self.governance.ensure_admin(sender, state) {
                Ok(_) => {}
                Err(GovernanceError::NotAdmin { sender }) => {
                    return Err(PriceOracleError::NotFeedSource { sender });
                }
                Err(other) => return Err(PriceOracleError::from_governance(other)),
            },
            FeedSource::Updater { address } => {
                if sender != address {
                    return Err(PriceOracleError::NotFeedSource {
                        sender: sender.to_string(),
                    });
                }
            }
        }
        price.validate()?;
        let previous = self.price_record(feed_id, state)?;
        let exceeded = previous
            .as_ref()
            .is_some_and(|old| exceeds_max_change(&old.price, &price, config.max_change_bps));
        let record = PriceRecord {
            price,
            updated_at: context.block_timestamp(),
            tripped: exceeded || previous.is_some_and(|old| old.tripped),
        };
        self.prices
            .set(&feed_id, &record, state)
            .map_err(PriceOracleError::state)?;
        self.emit_event(state, Event::PriceUpdated { feed_id, price })
            .map_err(PriceOracleError::state)?;
        if let (true, Some(old)) = (exceeded, previous) {
            self.emit_event(
                state,
                Event::CircuitBreakerTripped {
                    feed_id,
                    previous: old.price,
                    new: price,
                },
            )
            .map_err(PriceOracleError::state)?;
        }
        Ok(())
    }

    pub(crate) fn reset_circuit_breaker(
        &mut self,
        feed_id: FeedId,
        expected: Price,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), PriceOracleError> {
        self.ensure_admin(context, state)?;
        let mut record = self
            .price_record(feed_id, state)?
            .ok_or(PriceOracleError::NoPrice { feed_id })?;
        if !record.tripped {
            return Err(PriceOracleError::BreakerNotTripped { feed_id });
        }
        if record.price != expected {
            return Err(PriceOracleError::UnexpectedPrice {
                feed_id,
                stored: record.price,
            });
        }
        record.tripped = false;
        self.prices
            .set(&feed_id, &record, state)
            .map_err(PriceOracleError::state)?;
        self.emit_event(
            state,
            Event::CircuitBreakerReset {
                feed_id,
                price: record.price,
            },
        )
        .map_err(PriceOracleError::state)
    }
}

/// Whether `new` moved from `old` by more than `max_change_bps` basis points of `old`:
/// `|new − old| × 10 000 > max_change_bps × old`, with both values brought to the smaller
/// exponent in 256 bits. Exactly the bound does not exceed it.
///
/// Every step is checked; the stored prices have exponents in `[-18, 0]`, so none can overflow,
/// but a value beyond that (corrupt state) counts as exceeded rather than panicking.
pub(crate) fn exceeds_max_change(old: &Price, new: &Price, max_change_bps: u16) -> bool {
    within_bound(old, new, max_change_bps).is_none_or(|within| !within)
}

fn within_bound(old: &Price, new: &Price, max_change_bps: u16) -> Option<bool> {
    let floor = old.expo.min(new.expo);
    let (old, new) = (
        scale_to(old.price, old.expo, floor)?,
        scale_to(new.price, new.expo, floor)?,
    );
    let delta = if new >= old { new - old } else { old - new };
    let lhs = delta.checked_mul(U256::from(10_000u16))?;
    let rhs = U256::from(max_change_bps).checked_mul(old)?;
    Some(lhs <= rhs)
}
