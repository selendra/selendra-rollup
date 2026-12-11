//! [`FeeTokenError`]: why a call, genesis, or a read failed.

use std::fmt::Display;

use selendra_bank::BankError;
use selendra_governance::GovernanceError;
use selendra_modules_api::{ErrorContext, ErrorDetail, TokenId, to_json_object};
use selendra_price_oracle::{FeedId, PriceOracleError};
use serde::Serialize;

/// Why a fee-tokens call, genesis, or `rate_for` failed. A failed call changes nothing: every
/// check comes before the first write.
///
/// JSON: `{"error_code": "<variant in snake_case>", …fields}`; ids in their string form.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize)]
#[serde(tag = "error_code", rename_all = "snake_case")]
pub enum FeeTokenError {
    /// Only the governance admin may manage the list.
    #[error("`{sender}` is not the admin")]
    NotAdmin {
        /// Who asked.
        sender: String,
    },
    /// The governance module failed (reading the admin; not "not the admin", which is
    /// [`FeeTokenError::NotAdmin`]).
    #[error("governance: {message}")]
    Governance {
        /// The governance error.
        message: String,
    },
    /// SEL is the gas token itself and is never listed: it has one encoding, `fee_token: None`.
    #[error("SEL is the gas token and cannot be listed")]
    SelIsImplicit,
    /// The token does not exist in the bank.
    #[error("the token {token_id} does not exist")]
    UnknownToken {
        /// The token.
        token_id: TokenId,
    },
    /// The token is listed already (a call, or genesis naming it twice).
    #[error("the token {token_id} is listed")]
    AlreadyListed {
        /// The token.
        token_id: TokenId,
    },
    /// The token is not listed.
    #[error("the token {token_id} is not listed")]
    NotListed {
        /// The token.
        token_id: TokenId,
    },
    /// The feed is not registered in the price oracle.
    #[error("the feed {feed_id} is unknown")]
    UnknownFeed {
        /// The feed.
        feed_id: FeedId,
    },
    /// `fee_margin_bps` is above `MAX_FEE_MARGIN_BPS`.
    #[error("fee_margin_bps {fee_margin_bps} is above 5000")]
    MarginOutOfRange {
        /// The value.
        fee_margin_bps: u16,
    },
    /// `MAX_FEE_TOKENS` tokens are listed already.
    #[error("32 fee tokens are listed already")]
    TooManyFeeTokens,
    /// The token is enabled already.
    #[error("the token {token_id} is enabled already")]
    AlreadyEnabled {
        /// The token.
        token_id: TokenId,
    },
    /// The token is disabled already.
    #[error("the token {token_id} is disabled already")]
    AlreadyDisabled {
        /// The token.
        token_id: TokenId,
    },
    /// The count of listed tokens was never set (genesis sets it): corrupt state.
    #[error("the count of fee tokens is unset")]
    CountUnset,
    /// The count of listed tokens disagrees with the list (it would go below zero or overflow):
    /// corrupt state.
    #[error("the count of fee tokens is inconsistent")]
    CountCorrupt,
    /// The treasury was never set (genesis sets it): corrupt state.
    #[error("the treasury is unset")]
    TreasuryUnset,
    /// The token is not listed, so it cannot pay fees (this covers SEL's own id).
    #[error("the token {token_id} is not a fee token")]
    NotAFeeToken {
        /// The token.
        token_id: TokenId,
    },
    /// The token is listed but disabled.
    #[error("the token {token_id} is disabled")]
    Disabled {
        /// The token.
        token_id: TokenId,
    },
    /// The token's price is not usable (see the cause).
    #[error("the price of the feed {feed_id} is unusable: {cause}")]
    TokenPrice {
        /// The token's feed.
        feed_id: FeedId,
        /// Why the price is unusable.
        cause: PriceOracleError,
    },
    /// SEL's price is not usable (see the cause).
    #[error("the SEL price is unusable: {cause}")]
    SelPrice {
        /// Why the price is unusable.
        cause: PriceOracleError,
    },
    /// The rate does not fit: a price pair too extreme, a non-positive token price after its
    /// confidence, or decimals above the maximum.
    #[error("the rate is out of range")]
    RateOutOfRange,
    /// The bank failed (reading a token; not a failed state access, which is
    /// [`State`](Self::State)).
    #[error("bank: {message}")]
    Bank {
        /// The bank error.
        message: String,
    },
    /// The price oracle failed in a way that is not an unusable price (reading a feed's
    /// configuration).
    #[error("price oracle: {message}")]
    Oracle {
        /// The oracle error.
        message: String,
    },
    /// A state access failed (e.g. out of gas). The call is reverted whatever it returns.
    #[error("state access failed: {message}")]
    State {
        /// The access error.
        message: String,
    },
}

impl FeeTokenError {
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

    /// A bank error met while reading a token: a failed access stays one.
    pub(crate) fn from_bank(error: BankError) -> Self {
        match error {
            BankError::State { message } => Self::State { message },
            other => Self::Bank {
                message: other.to_string(),
            },
        }
    }

    /// An oracle error met while reading a feed's configuration: a failed access stays one.
    pub(crate) fn from_oracle(error: PriceOracleError) -> Self {
        match error {
            PriceOracleError::State { message } => Self::State { message },
            other => Self::Oracle {
                message: other.to_string(),
            },
        }
    }

    /// An oracle error met while reading a price in `rate_for`: a failed access stays one,
    /// anything else is wrapped by `wrap`.
    pub(crate) fn from_price(
        error: PriceOracleError,
        wrap: impl FnOnce(PriceOracleError) -> Self,
    ) -> Self {
        match error {
            PriceOracleError::State { message } => Self::State { message },
            other => wrap(other),
        }
    }
}

/// `{"error_code": "not_admin", "sender": …}` and so on: the variant's name in `snake_case`,
/// then its fields.
impl ErrorDetail for FeeTokenError {
    fn error_detail(&self) -> Result<ErrorContext, Box<dyn std::error::Error + Send + Sync>> {
        Ok(to_json_object(self)?)
    }
}
