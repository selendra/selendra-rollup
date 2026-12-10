//! [`Event`]: what the module's calls did.

use borsh::{BorshDeserialize, BorshSerialize};
use selendra_modules_api::{ConsensusType, ModuleEvent, Spec};
use serde::{Deserialize, Serialize};

use crate::{FeedConfig, FeedId, Price};

/// The module's events (keys `price_oracle/FeedRegistered` and so on).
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
    ModuleEvent,
)]
#[cfg_attr(
    feature = "arbitrary",
    derive(arbitrary::Arbitrary),
    arbitrary(bound = "S: Spec")
)]
#[serde(bound = "", rename_all = "snake_case", deny_unknown_fields)]
#[schemars(bound = "S: Spec", rename = "PriceOracleEvent")]
pub enum Event<S: Spec> {
    /// The admin registered a feed.
    FeedRegistered {
        /// The feed.
        feed_id: FeedId,
        /// Its configuration.
        config: FeedConfig<S>,
    },
    /// The admin replaced a feed's configuration.
    FeedConfigUpdated {
        /// The feed.
        feed_id: FeedId,
        /// Its new configuration.
        config: FeedConfig<S>,
    },
    /// The feed's source set a price.
    PriceUpdated {
        /// The feed.
        feed_id: FeedId,
        /// The new price.
        price: Price,
    },
    /// A price moved more than the feed's `max_change_bps` (emitted with `PriceUpdated`, also
    /// when the breaker was tripped already). The price was stored.
    CircuitBreakerTripped {
        /// The feed.
        feed_id: FeedId,
        /// The price before.
        previous: Price,
        /// The price now.
        new: Price,
    },
    /// The admin reset the feed's circuit breaker.
    CircuitBreakerReset {
        /// The feed.
        feed_id: FeedId,
        /// The price the admin reviewed: the stored one, now usable.
        price: Price,
    },
}
