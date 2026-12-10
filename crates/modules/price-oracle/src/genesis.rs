//! The module's genesis: the first feeds, and their first prices ([`PriceOracleConfig`]).

use std::collections::BTreeSet;

use selendra_modules_api::{GenesisState, Spec, required_option};
use serde::{Deserialize, Serialize};

use crate::{FeedConfig, FeedId, Price, PriceOracle, PriceOracleError, PriceRecord};

/// A feed at genesis: its id, its configuration and, optionally, its first price.
///
/// Not a consensus type: genesis writes the state it describes (like the bank's configuration).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(bound = "", deny_unknown_fields)]
#[schemars(bound = "S: Spec", rename = "PriceOracleFeedGenesis")]
pub struct FeedGenesis<S: Spec> {
    /// The feed's id (each once).
    pub feed_id: FeedId,
    /// Its configuration (valid, as for `RegisterFeed`).
    pub config: FeedConfig<S>,
    /// Its first price, or `None` (the field is required, `null` for none). Stored with the
    /// genesis height as `updated_at`, not tripped.
    #[serde(deserialize_with = "required_option")]
    pub price: Option<Price>,
}

/// The module's genesis configuration (strict JSON: unknown fields are rejected).
///
/// Genesis refuses a feed named twice, an invalid configuration, an invalid price and a price outside its feed's band. The list
/// may be empty.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(bound = "", deny_unknown_fields)]
#[schemars(bound = "S: Spec", rename = "PriceOracleConfig")]
pub struct PriceOracleConfig<S: Spec> {
    /// The feeds registered from the start.
    pub feeds: Vec<FeedGenesis<S>>,
}

impl<S: Spec> PriceOracle<S> {
    pub(crate) fn init_module(
        &mut self,
        config: &PriceOracleConfig<S>,
        state: &mut impl GenesisState<S>,
    ) -> anyhow::Result<()> {
        // Every rule first, before any write.
        let mut seen = BTreeSet::new();
        for feed in &config.feeds {
            if !seen.insert(feed.feed_id) {
                Err(PriceOracleError::FeedExists {
                    feed_id: feed.feed_id,
                })?;
            }
            feed.config.validate()?;
            if let Some(price) = &feed.price {
                price.validate()?;
                if !feed.config.band.contains(price) {
                    Err(PriceOracleError::OutsideBand {
                        price: *price,
                        band: feed.config.band,
                    })?;
                }
            }
        }
        let height = state.rollup_height_to_access();
        for feed in &config.feeds {
            self.configs.set(&feed.feed_id, &feed.config, state)?;
            if let Some(price) = feed.price {
                let record = PriceRecord {
                    price,
                    updated_at: height,
                    tripped: false,
                };
                self.prices.set(&feed.feed_id, &record, state)?;
            }
        }
        Ok(())
    }
}
