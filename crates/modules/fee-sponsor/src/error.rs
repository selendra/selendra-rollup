//! [`FeeSponsorError`]: why a call, `reserve`, `refund` or a read failed.

use std::fmt::Display;

use selendra_bank::BankError;
use selendra_fee_tokens::FeeTokenError;
use selendra_interface::common::RollupHeight;
use selendra_modules_api::{
    Amount, ErrorContext, ErrorDetail, SponsorshipId, TokenId, to_json_object,
};
use serde::Serialize;

/// Why a fee-sponsor call, `reserve`, `refund` or a read failed. A failed call, `reserve` or
/// `refund` changes nothing: every check comes before the first write.
///
/// JSON: `{"error_code": "<variant in snake_case>", …fields}`; ids in their string form.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize)]
#[serde(tag = "error_code", rename_all = "snake_case")]
pub enum FeeSponsorError {
    /// Only the sponsorship's owner may do this.
    #[error("`{sender}` is not the owner of the sponsorship")]
    NotOwner {
        /// Who asked.
        sender: String,
    },
    /// Only the owner or a manager may do this.
    #[error("`{sender}` is neither the owner nor a manager of the sponsorship")]
    NotOwnerOrManager {
        /// Who asked.
        sender: String,
    },
    /// No such sponsorship. In `refund`, corrupt state: a reservation was made against it.
    #[error("the sponsorship {sponsorship_id} does not exist")]
    UnknownSponsorship {
        /// The id.
        sponsorship_id: SponsorshipId,
    },
    /// The owner closed the sponsorship: it takes no more calls.
    #[error("the sponsorship {sponsorship_id} is closed")]
    Closed {
        /// The id.
        sponsorship_id: SponsorshipId,
    },
    /// The sponsorship is paused: it pays nothing.
    #[error("the sponsorship {sponsorship_id} is paused")]
    Paused {
        /// The id.
        sponsorship_id: SponsorshipId,
    },
    /// `Pause` of a sponsorship that is paused already.
    #[error("the sponsorship {sponsorship_id} is paused already")]
    AlreadyPaused {
        /// The id.
        sponsorship_id: SponsorshipId,
    },
    /// `Resume` of a sponsorship that is not paused.
    #[error("the sponsorship {sponsorship_id} is not paused")]
    NotPaused {
        /// The id.
        sponsorship_id: SponsorshipId,
    },
    /// The sponsorship expired: `height >= expires_at`.
    #[error("the sponsorship {sponsorship_id} expired at height {expires_at} (now {height})")]
    Expired {
        /// The id.
        sponsorship_id: SponsorshipId,
        /// The first height at which it no longer pays.
        expires_at: RollupHeight,
        /// The current height.
        height: RollupHeight,
    },
    /// `expires_at` is not above the current height.
    #[error("expires_at {expires_at} is not above the current height {height}")]
    ExpiryInPast {
        /// The value.
        expires_at: RollupHeight,
        /// The current height.
        height: RollupHeight,
    },
    /// SEL is the gas token and is never named: it is `token: null`.
    #[error("SEL is the gas token: the token is null, not its id")]
    SelIsImplicit,
    /// The token is not listed in the fee-tokens module.
    #[error("the token {token_id} is not a fee token")]
    NotAFeeToken {
        /// The token.
        token_id: TokenId,
    },
    /// The transaction's `fee_token` is not the sponsorship's token.
    #[error("the transaction pays in another token than the sponsorship's")]
    TokenMismatch {
        /// The sponsorship's token (`null`: SEL).
        expected: Option<TokenId>,
        /// The transaction's `fee_token`.
        actual: Option<TokenId>,
    },
    /// The policy's `max_fee` is zero.
    #[error("the policy's max_fee must be at least 1")]
    ZeroPolicyMaxFee,
    /// The policy's tip cap is above `MAX_SPONSORED_TIP_BIPS`.
    #[error("the tip cap {max_priority_fee_bips} is above 10000")]
    TipCapTooHigh {
        /// The value.
        max_priority_fee_bips: u64,
    },
    /// The account limits' `max_txs` is zero.
    #[error("the account limits' max_txs must be at least 1")]
    ZeroMaxTxs,
    /// The account limits' `max_fee` is zero.
    #[error("the account limits' max_fee must be at least 1")]
    ZeroAccountMaxFee,
    /// The account limits' `period_heights` is zero.
    #[error("the account limits' period_heights must be at least 1")]
    ZeroPeriod,
    /// The list of managers names an address twice.
    #[error("the manager `{manager}` is listed twice")]
    DuplicateManager {
        /// The address.
        manager: String,
    },
    /// An amount of zero where one is needed (`Deposit`, `Withdraw`).
    #[error("the amount must be at least 1")]
    ZeroAmount,
    /// `Withdraw` of more than the unreserved budget.
    #[error("the budget {budget} is below the amount {amount}")]
    InsufficientBudget {
        /// The budget.
        budget: Amount,
        /// The amount asked.
        amount: Amount,
    },
    /// The transaction's `max_fee` is above the policy's.
    #[error("max_fee {max_fee} is above the policy's {limit}")]
    MaxFeeAbovePolicy {
        /// The transaction's.
        max_fee: Amount,
        /// The policy's.
        limit: Amount,
    },
    /// The transaction's tip is above the policy's cap.
    #[error("max_priority_fee_bips {max_priority_fee_bips} is above the policy's {cap}")]
    TipAboveCap {
        /// The transaction's.
        max_priority_fee_bips: u64,
        /// The policy's.
        cap: u64,
    },
    /// The gas price is above the policy's in some dimension.
    #[error("the gas price is above the policy's")]
    GasPriceAbovePolicy,
    /// The policy has a gas limit and the transaction has none.
    #[error("the policy has a gas limit and the transaction declares none")]
    GasLimitRequired,
    /// The transaction's gas limit is above the policy's in some dimension.
    #[error("the gas limit is above the policy's")]
    GasLimitAbovePolicy,
    /// The transaction's target is not listed.
    #[error("the target is not listed")]
    TargetNotAllowed,
    /// The sender is not a listed payee.
    #[error("`{account}` is not a payee")]
    NotAPayee {
        /// The sender.
        account: String,
    },
    /// The account used its transactions of the period.
    #[error("the account used its {max_txs} transactions of the period")]
    TxLimitReached {
        /// The limit.
        max_txs: u32,
    },
    /// The reservation would take the account's fees of the period above its limit.
    #[error("the account's fees of the period would pass {limit}")]
    AccountFeeLimitReached {
        /// The limit.
        limit: Amount,
    },
    /// The budget is below the transaction's `max_fee`.
    #[error("the budget {budget} is below the max_fee {max_fee}")]
    BudgetExhausted {
        /// The budget.
        budget: Amount,
        /// The transaction's `max_fee`.
        max_fee: Amount,
    },
    /// The budget would overflow: a deposit of the supply of a token, or corrupt state.
    #[error("the budget would overflow")]
    BudgetOverflow,
    /// A sponsorship has no budget entry: corrupt state.
    #[error("the sponsorship {sponsorship_id} has no budget")]
    BudgetMissing {
        /// The id.
        sponsorship_id: SponsorshipId,
    },
    /// The owner's counter would overflow `u64`.
    #[error("the owner's sponsorship counter overflowed")]
    IndexOverflow,
    /// The new sponsorship's id is taken: corrupt state (the id has the owner's counter in it).
    #[error("the sponsorship {sponsorship_id} exists already")]
    IdTaken {
        /// The id.
        sponsorship_id: SponsorshipId,
    },
    /// The bank failed (not a failed state access, which is [`State`](Self::State)).
    #[error("bank: {message}")]
    Bank {
        /// The bank error.
        message: String,
    },
    /// The fee-tokens module failed (not a failed state access).
    #[error("fee tokens: {message}")]
    FeeTokens {
        /// The fee-tokens error.
        message: String,
    },
    /// A state access failed (e.g. out of gas). The call is reverted whatever it returns.
    #[error("state access failed: {message}")]
    State {
        /// The access error.
        message: String,
    },
}

impl FeeSponsorError {
    pub(crate) fn state(error: impl Display) -> Self {
        Self::State {
            message: error.to_string(),
        }
    }

    /// A bank error: a failed state access stays one.
    pub(crate) fn from_bank(error: BankError) -> Self {
        match error {
            BankError::State { message } => Self::State { message },
            other => Self::Bank {
                message: other.to_string(),
            },
        }
    }

    /// A fee-tokens error met while reading the list: a failed state access stays one.
    pub(crate) fn from_fee_tokens(error: FeeTokenError) -> Self {
        match error {
            FeeTokenError::State { message } => Self::State { message },
            other => Self::FeeTokens {
                message: other.to_string(),
            },
        }
    }
}

/// `{"error_code": "not_owner", "sender": …}` and so on: the variant's name in `snake_case`,
/// then its fields.
impl ErrorDetail for FeeSponsorError {
    fn error_detail(&self) -> Result<ErrorContext, Box<dyn std::error::Error + Send + Sync>> {
        Ok(to_json_object(self)?)
    }
}
