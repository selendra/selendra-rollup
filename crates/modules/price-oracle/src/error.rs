//! [`PriceOracleError`]: why a call, genesis, or a read failed.

use std::fmt::Display;

use selendra_governance::GovernanceError;
use selendra_interface::common::RollupHeight;
use selendra_modules_api::{ErrorContext, ErrorDetail, to_json_object};
use serde::Serialize;

use crate::{FeedId, Price, PriceBand};

/// Why a price oracle call, genesis, or a read failed. A failed call changes nothing: every
/// check comes before the first write.
///
/// JSON: `{"error_code": "<variant in snake_case>", …fields}`; ids in their string form.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize)]
#[serde(tag = "error_code", rename_all = "snake_case")]
pub enum PriceOracleError {
    /// Only the governance admin may register or configure a feed, or reset a breaker.
    #[error("`{sender}` is not the admin")]
    NotAdmin {
        /// Who asked.
        sender: String,
    },
    /// The governance module failed (reading the admin; not "not the admin", which is
    /// [`PriceOracleError::NotAdmin`]).
    #[error("governance: {message}")]
    Governance {
        /// The governance error.
        message: String,
    },
    /// The sender is not the feed's source: the admin for an `Admin` feed, the address for an
    /// `Updater` one.
    #[error("`{sender}` is not the source of the feed")]
    NotFeedSource {
        /// Who asked.
        sender: String,
    },
    /// The feed is registered already (a call, or genesis naming it twice).
    #[error("the feed {feed_id} exists")]
    FeedExists {
        /// The feed.
        feed_id: FeedId,
    },
    /// The feed is not registered.
    #[error("the feed {feed_id} is unknown")]
    UnknownFeed {
        /// The feed.
        feed_id: FeedId,
    },
    /// The feed has no price yet.
    #[error("the feed {feed_id} has no price")]
    NoPrice {
        /// The feed.
        feed_id: FeedId,
    },
    /// The feed's circuit breaker is tripped: the admin must reset it.
    #[error("the circuit breaker of the feed {feed_id} is tripped")]
    BreakerTripped {
        /// The feed.
        feed_id: FeedId,
    },
    /// The feed's circuit breaker is not tripped, so there is nothing to reset.
    #[error("the circuit breaker of the feed {feed_id} is not tripped")]
    BreakerNotTripped {
        /// The feed.
        feed_id: FeedId,
    },
    /// The price is older than the feed allows.
    #[error("the price was set at {updated_at}, more than {max_age_heights} heights ago")]
    Stale {
        /// The height the price was set at.
        updated_at: RollupHeight,
        /// How old the feed allows a price to be.
        max_age_heights: u64,
    },
    /// The price's confidence is wider than the feed allows.
    #[error("the confidence {conf} of the price {price} exceeds {max_conf_bps} bps")]
    ConfidenceTooWide {
        /// The price.
        price: u64,
        /// Its confidence.
        conf: u64,
        /// The widest the feed allows, in basis points of the price.
        max_conf_bps: u16,
    },
    /// The price is outside the feed's band: unusable until an in-band price arrives.
    #[error("the price {} (x 10^{}) is outside the feed's band", .price.price, .price.expo)]
    OutsideBand {
        /// The stored price.
        price: Price,
        /// The feed's band.
        band: PriceBand,
    },
    /// A reset named a price other than the stored one.
    #[error("the stored price of the feed {feed_id} is not the one the reset names")]
    UnexpectedPrice {
        /// The feed.
        feed_id: FeedId,
        /// The price stored now.
        stored: Price,
    },
    /// A band needs `0 < min ≤ max`.
    #[error("the band {min}..={max} is invalid")]
    BandInvalid {
        /// The lower bound.
        min: u64,
        /// The upper bound.
        max: u64,
    },
    /// A price must be above zero.
    #[error("the price is zero")]
    ZeroPrice,
    /// The price's exponent is outside `[-18, 0]`.
    #[error("the exponent {expo} is outside [-18, 0]")]
    ExpoOutOfRange {
        /// The exponent.
        expo: i32,
    },
    /// `max_age_heights` is zero or above `MAX_FEED_AGE_HEIGHTS`.
    #[error("max_age_heights {max_age_heights} is outside 1..=604800")]
    MaxAgeOutOfRange {
        /// The value.
        max_age_heights: u64,
    },
    /// `max_conf_bps` is above `MAX_CONF_BPS`.
    #[error("max_conf_bps {max_conf_bps} is above 5000")]
    MaxConfOutOfRange {
        /// The value.
        max_conf_bps: u16,
    },
    /// `max_change_bps` is zero or above `MAX_CHANGE_BPS`.
    #[error("max_change_bps {max_change_bps} is outside 1..=10000")]
    MaxChangeOutOfRange {
        /// The value.
        max_change_bps: u16,
    },
    /// A state access failed (e.g. out of gas). The call is reverted whatever it returns.
    #[error("state access failed: {message}")]
    State {
        /// The access error.
        message: String,
    },
}

impl PriceOracleError {
    pub(crate) fn state(error: impl Display) -> Self {
        Self::State {
            message: error.to_string(),
        }
    }

    /// A governance error met while checking the admin.
    pub(crate) fn from_governance(error: GovernanceError) -> Self {
        match error {
            GovernanceError::NotAdmin { sender } => Self::NotAdmin { sender },
            GovernanceError::State { message } => Self::State { message },
            other => Self::Governance {
                message: other.to_string(),
            },
        }
    }
}

/// `{"error_code": "not_admin", "sender": …}` and so on: the variant's name in `snake_case`,
/// then its fields.
impl ErrorDetail for PriceOracleError {
    fn error_detail(&self) -> Result<ErrorContext, Box<dyn std::error::Error + Send + Sync>> {
        Ok(to_json_object(self)?)
    }
}
