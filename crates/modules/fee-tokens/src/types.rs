//! The module's types: a listed token's configuration, and the bounds.

use borsh::{BorshDeserialize, BorshSerialize};
use selendra_modules_api::ConsensusType;
use selendra_price_oracle::FeedId;
use serde::{Deserialize, Serialize};

use crate::FeeTokenError;

/// The most tokens that may be listed at once (enabled or not): the list is a per-transaction
/// concern of wallets and the admin, not a market. `RemoveFeeToken` frees a place. A placeholder.
pub const MAX_FEE_TOKENS: u32 = 32;

/// The largest margin over the fair rate a token may carry, in basis points (5 000 is 50%). A
/// placeholder, like the fee parameters' bounds.
pub const MAX_FEE_MARGIN_BPS: u16 = 5_000;

/// How a listed token is priced and whether it is accepted.
///
/// borsh: `feed_id` (32 bytes), `enabled` (one byte), `fee_margin_bps` (`u16` LE).
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    BorshSerialize,
    BorshDeserialize,
    Serialize,
    Deserialize,
    schemars::JsonSchema,
    ConsensusType,
)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[serde(deny_unknown_fields)]
pub struct FeeTokenConfig {
    /// The price feed of the token (USD per whole token), registered in the price oracle.
    pub feed_id: FeedId,
    /// Whether the token is accepted for gas now.
    pub enabled: bool,
    /// The margin the payer pays over the fair rate, in basis points: at most
    /// [`MAX_FEE_MARGIN_BPS`].
    pub fee_margin_bps: u16,
}

/// Checks a margin against [`MAX_FEE_MARGIN_BPS`].
///
/// # Errors
/// [`FeeTokenError::MarginOutOfRange`].
pub(crate) fn check_margin(fee_margin_bps: u16) -> Result<(), FeeTokenError> {
    if fee_margin_bps > MAX_FEE_MARGIN_BPS {
        return Err(FeeTokenError::MarginOutOfRange { fee_margin_bps });
    }
    Ok(())
}
