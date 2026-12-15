//! [`BankError`]: why a bank call, or a bank function another module called, failed.

use std::fmt::Display;

use selendra_governance::GovernanceError;
use selendra_modules_api::{Amount, ErrorContext, ErrorDetail, TokenId, to_json_object};
use serde::Serialize;

/// Why a bank call, or a bank function another module called, failed. A failed call changes
/// nothing: every check comes before the first write, also in the functions other modules call
/// (upstream's `burn` and `mint` wrote the token before checking the balance, so a caller that
/// handled the error kept a supply that no longer matched the balances).
///
/// Holders and token ids are in their string form. JSON: `{"error_code": "<variant in
/// snake_case>", …fields}`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize)]
#[serde(tag = "error_code", rename_all = "snake_case")]
pub enum BankError {
    /// No token has this id.
    #[error("no token {token_id}")]
    TokenNotFound {
        /// The token.
        token_id: String,
    },
    /// A token with this id exists already (the same creator, name, symbol and decimals).
    #[error("the token {token_id} exists already")]
    TokenAlreadyExists {
        /// The token.
        token_id: String,
    },
    /// More decimals than a token may have.
    #[error("{decimals} decimals: at most {max} are allowed")]
    TooManyDecimals {
        /// The decimals asked for.
        decimals: u8,
        /// The most allowed.
        max: u8,
    },
    /// A token's name or symbol is empty.
    #[error("a token's name and symbol must not be empty")]
    EmptyNameOrSymbol,
    /// The bank's module account was named as the payer of `reserve_from` or the holder of
    /// `release_to`: reserving from or releasing to itself would move nothing.
    #[error("the bank's module account cannot reserve from or release to itself")]
    ModuleAccountAsHolder,
    /// A holder appears twice in the changes of
    /// [`apply_balance_changes`](crate::Bank::apply_balance_changes).
    #[error("{holder} appears twice in the balance changes")]
    DuplicateHolder {
        /// The holder.
        holder: String,
    },
    /// The credits of the changes exceed their debits (or a sum overflows): applying them would
    /// mint. A sum that overflows is shown as `Amount::MAX`.
    #[error("the balance changes credit {credits} and debit {debits}: they would mint")]
    ChangesMint {
        /// The sum of the credits.
        credits: Amount,
        /// The sum of the debits.
        debits: Amount,
    },
    /// The same admin is listed twice.
    #[error("{admin} is listed twice as an admin")]
    DuplicateAdmin {
        /// The admin.
        admin: String,
    },
    /// More admins than a token may have.
    #[error("{count} admins: at most {max} are allowed")]
    TooManyAdmins {
        /// The admins listed.
        count: u64,
        /// The most allowed.
        max: u64,
    },
    /// The initial balance is more than the supply cap.
    #[error("the initial balance {initial_balance} exceeds the supply cap {supply_cap}")]
    InitialBalanceExceedsSupplyCap {
        /// The initial balance.
        initial_balance: Amount,
        /// The supply cap.
        supply_cap: Amount,
    },
    /// The token is frozen: nobody mints it.
    #[error("the token {token_id} is frozen")]
    TokenFrozen {
        /// The token.
        token_id: String,
    },
    /// The sender is not an admin of the token (for SEL: not the governance admin).
    #[error("{sender} is not an admin of the token {token_id}")]
    NotTokenAdmin {
        /// Who asked.
        sender: String,
        /// The token.
        token_id: String,
    },
    /// The address is an admin of the token already.
    #[error("{admin} is an admin of the token {token_id} already")]
    AdminAlreadyExists {
        /// The address.
        admin: String,
        /// The token.
        token_id: String,
    },
    /// SEL has no token admins: it cannot be frozen, and its admin is governance's.
    #[error("SEL has no token admins: it is minted by the governance admin and cannot be frozen")]
    GasTokenHasNoAdmins,
    /// The holder has less than the amount.
    #[error("{holder} has {balance} of {token_id}, less than {amount}")]
    InsufficientBalance {
        /// The holder.
        holder: String,
        /// The token.
        token_id: String,
        /// The holder's balance.
        balance: Amount,
        /// The amount asked for.
        amount: Amount,
    },
    /// The holder's balance would exceed `Amount::MAX`.
    #[error("the balance of {holder} in {token_id} would overflow")]
    BalanceOverflow {
        /// The holder.
        holder: String,
        /// The token.
        token_id: String,
    },
    /// The total supply would exceed `Amount::MAX`.
    #[error("the total supply of {token_id} would overflow")]
    SupplyOverflow {
        /// The token.
        token_id: String,
    },
    /// The total supply would exceed the token's cap.
    #[error("minting would bring {token_id}'s supply to {new_supply}, above its cap {supply_cap}")]
    SupplyCapExceeded {
        /// The token.
        token_id: String,
        /// The supply after minting.
        new_supply: Amount,
        /// The cap.
        supply_cap: Amount,
    },
    /// Burning more than the total supply: a balance above the supply, so the state is corrupt.
    #[error("burning more than the total supply of {token_id}: the state is corrupt")]
    SupplyUnderflow {
        /// The token.
        token_id: String,
    },
    /// The governance module failed (reading the admin; not "not the admin", which is
    /// [`BankError::NotTokenAdmin`]).
    #[error("governance: {message}")]
    Governance {
        /// The governance error.
        message: String,
    },
    /// A state access failed (e.g. out of gas). The call is reverted whatever it returns.
    #[error("state access failed: {message}")]
    State {
        /// The access error.
        message: String,
    },
}

impl BankError {
    pub(crate) fn state(error: impl Display) -> Self {
        Self::State {
            message: error.to_string(),
        }
    }

    pub(crate) fn token_not_found(token_id: &TokenId) -> Self {
        Self::TokenNotFound {
            token_id: token_id.to_string(),
        }
    }

    pub(crate) fn not_token_admin(sender: &impl Display, token_id: &TokenId) -> Self {
        Self::NotTokenAdmin {
            sender: sender.to_string(),
            token_id: token_id.to_string(),
        }
    }

    /// A governance error met while minting SEL.
    pub(crate) fn from_governance(error: GovernanceError, token_id: &TokenId) -> Self {
        match error {
            GovernanceError::NotAdmin { sender } => Self::NotTokenAdmin {
                sender,
                token_id: token_id.to_string(),
            },
            GovernanceError::State { message } => Self::State { message },
            other => Self::Governance {
                message: other.to_string(),
            },
        }
    }
}

/// `{"error_code": "insufficient_balance", "holder": …, …}` and so on.
impl ErrorDetail for BankError {
    fn error_detail(&self) -> Result<ErrorContext, Box<dyn std::error::Error + Send + Sync>> {
        Ok(to_json_object(self)?)
    }
}
