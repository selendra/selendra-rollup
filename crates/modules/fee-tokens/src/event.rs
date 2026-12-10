//! [`Event`]: what the module's calls did.

use borsh::{BorshDeserialize, BorshSerialize};
use selendra_modules_api::{ConsensusType, ModuleEvent, TokenId};
use serde::{Deserialize, Serialize};

use crate::FeeTokenConfig;

/// The module's events (keys `fee_tokens/FeeTokenAdded` and so on).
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
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
#[schemars(rename = "FeeTokensEvent")]
pub enum Event {
    /// The admin listed a token (enabled).
    FeeTokenAdded {
        /// The token.
        token_id: TokenId,
        /// Its configuration.
        config: FeeTokenConfig,
    },
    /// The admin changed a listed token's feed and margin.
    FeeTokenUpdated {
        /// The token.
        token_id: TokenId,
        /// Its configuration now.
        config: FeeTokenConfig,
    },
    /// The admin enabled a listed token.
    FeeTokenEnabled {
        /// The token.
        token_id: TokenId,
    },
    /// The admin disabled a listed token.
    FeeTokenDisabled {
        /// The token.
        token_id: TokenId,
    },
    /// The admin removed a token from the list.
    FeeTokenRemoved {
        /// The token.
        token_id: TokenId,
    },
}
