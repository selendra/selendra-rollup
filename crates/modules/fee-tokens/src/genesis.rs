//! The module's genesis: the first listed tokens ([`FeeTokensConfig`]).

use selendra_modules_api::{GenesisState, Spec, TokenId};
use selendra_price_oracle::FeedId;
use serde::{Deserialize, Serialize};

use crate::{FeeTokenConfig, FeeTokenError, FeeTokens};

/// A token listed at genesis.
///
/// Not a consensus type: genesis writes the state it describes (like the bank's configuration).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "FeeTokenGenesis")]
pub struct FeeTokenGenesis {
    /// The token (a bank token, not SEL; each once).
    pub token_id: TokenId,
    /// Its price feed (registered in the price oracle).
    pub feed_id: FeedId,
    /// Its margin, in basis points (at most `MAX_FEE_MARGIN_BPS`).
    pub fee_margin_bps: u16,
    /// Whether it is accepted from the start.
    pub enabled: bool,
}

/// The module's genesis configuration (strict JSON: unknown fields are rejected).
///
/// Genesis applies the checks of `AddFeeToken` to each entry, refuses a token listed twice, and
/// sets the count and the treasury. The list may be empty; the treasury is required. It reads
/// the bank and the oracle, so their genesis must run first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(bound = "", deny_unknown_fields)]
#[schemars(bound = "S: Spec", rename = "FeeTokensConfig")]
pub struct FeeTokensConfig<S: Spec> {
    /// The tokens listed from the start (at most `MAX_FEE_TOKENS`).
    pub tokens: Vec<FeeTokenGenesis>,
    /// The treasury: the address that receives the fees paid in fee tokens (the admin changes
    /// it with `SetTreasury`).
    pub treasury: S::Address,
}

impl<S: Spec> FeeTokens<S> {
    pub(crate) fn init_module(
        &mut self,
        config: &FeeTokensConfig<S>,
        state: &mut impl GenesisState<S>,
    ) -> anyhow::Result<()> {
        // Every rule first, before any write: `check_new_token` sees the earlier entries only
        // through `seen`, since nothing is written yet.
        let mut seen: Vec<TokenId> = Vec::with_capacity(config.tokens.len());
        for entry in &config.tokens {
            let listed = u32::try_from(seen.len()).unwrap_or(u32::MAX);
            if seen.contains(&entry.token_id) {
                Err(FeeTokenError::AlreadyListed {
                    token_id: entry.token_id,
                })?;
            }
            self.check_new_token(
                entry.token_id,
                entry.feed_id,
                entry.fee_margin_bps,
                listed,
                state,
            )?;
            seen.push(entry.token_id);
        }
        for entry in &config.tokens {
            let token = FeeTokenConfig {
                feed_id: entry.feed_id,
                enabled: entry.enabled,
                fee_margin_bps: entry.fee_margin_bps,
            };
            self.tokens.set(&entry.token_id, &token, state)?;
        }
        let count = u32::try_from(config.tokens.len()).unwrap_or(u32::MAX);
        self.count.set(&count, state)?;
        self.treasury.set(&config.treasury, state)?;
        Ok(())
    }
}
