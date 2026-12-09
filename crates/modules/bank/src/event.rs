//! [`Event`]: what the bank's calls did.

use borsh::{BorshDeserialize, BorshSerialize};
use selendra_interface::common::SafeVec;
use selendra_modules_api::{Amount, ConsensusType, ModuleEvent, Spec, TokenId};
use serde::{Deserialize, Serialize};

use crate::{Coins, MAX_ADMINS, Memo, TokenHolder, TokenName, TokenSymbol};

/// The bank's events (keys `bank/TokenCreated` and so on). Functions other modules call
/// (`transfer_from`, …) emit none: the calling module emits its own.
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
#[schemars(bound = "S: Spec", rename = "BankEvent")]
pub enum Event<S: Spec> {
    /// A token was created.
    TokenCreated {
        /// The new token.
        token_id: TokenId,
        /// Its name.
        name: TokenName,
        /// Its symbol.
        symbol: TokenSymbol,
        /// Who created it.
        creator: TokenHolder<S>,
        /// Who got the initial balance.
        mint_to: TokenHolder<S>,
        /// The initial balance (the initial supply).
        initial_balance: Amount,
        /// The supply cap.
        supply_cap: Amount,
        /// Who may mint it.
        admins: SafeVec<TokenHolder<S>, MAX_ADMINS>,
    },
    /// Coins were transferred.
    TokenTransferred {
        /// From.
        from: TokenHolder<S>,
        /// To.
        to: TokenHolder<S>,
        /// What.
        coins: Coins,
        /// The memo, if any.
        memo: Option<Memo>,
    },
    /// Coins were burned (the supply fell).
    TokenBurned {
        /// Whose.
        owner: TokenHolder<S>,
        /// What.
        coins: Coins,
    },
    /// Coins were minted (the supply rose).
    TokenMinted {
        /// Who minted them (a token admin; for SEL, the governance admin).
        authorizer: TokenHolder<S>,
        /// Who got them.
        mint_to: TokenHolder<S>,
        /// What.
        coins: Coins,
    },
    /// A token was frozen: nobody mints it any more.
    TokenFrozen {
        /// The admin who froze it.
        freezer: TokenHolder<S>,
        /// The token.
        token_id: TokenId,
    },
    /// An admin of a token replaced themselves, or left (upstream emitted no event). The last
    /// admin leaving (`added` is `None`) freezes the token, as `Freeze` does, with this event and
    /// not `TokenFrozen`.
    TokenAdminUpdated {
        /// The token.
        token_id: TokenId,
        /// The admin who left.
        removed: TokenHolder<S>,
        /// The admin who replaced them, if any.
        added: Option<TokenHolder<S>>,
    },
}
