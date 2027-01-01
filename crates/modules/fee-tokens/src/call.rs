//! [`CallMessage`]: the module's calls, and what they do.

use borsh::{BorshDeserialize, BorshSerialize};
use selendra_bank::GAS_TOKEN_ID;
use selendra_modules_api::{ConsensusType, Context, EventEmitter, Spec, TokenId, TxState};
use selendra_price_oracle::FeedId;
use serde::{Deserialize, Serialize};

use crate::types::check_margin;
use crate::{Event, FeeTokenConfig, FeeTokenError, FeeTokens, MAX_FEE_TOKENS};
use selendra_state::{StateReader, User};

/// The module's calls, all the governance admin's. Tags are explicit (pinned by a known-answer
/// test): `0` `AddFeeToken`, `1` `UpdateFeeToken`, `2` `EnableFeeToken`, `3` `DisableFeeToken`,
/// `4` `RemoveFeeToken`, `5` `SetTreasury`.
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
)]
#[cfg_attr(
    feature = "arbitrary",
    derive(arbitrary::Arbitrary),
    arbitrary(bound = "S: Spec")
)]
#[serde(bound = "", rename_all = "snake_case", deny_unknown_fields)]
#[schemars(bound = "S: Spec", rename = "FeeTokensCallMessage")]
#[borsh(use_discriminant = true)]
#[repr(u8)]
#[cfg_attr(feature = "borsh-schema", derive(borsh::BorshSchema))]
pub enum CallMessage<S: Spec> {
    /// Lists a bank token, enabled. Refused for SEL, a token the bank does not have, a token
    /// already listed, an unregistered feed, a margin above `MAX_FEE_MARGIN_BPS`, and when
    /// `MAX_FEE_TOKENS` are listed.
    AddFeeToken {
        /// The token.
        token_id: TokenId,
        /// Its price feed.
        feed_id: FeedId,
        /// Its margin, in basis points.
        fee_margin_bps: u16,
    } = 0,
    /// Changes a listed token's feed and margin (the same checks). It keeps `enabled`.
    UpdateFeeToken {
        /// The token.
        token_id: TokenId,
        /// Its new price feed.
        feed_id: FeedId,
        /// Its new margin, in basis points.
        fee_margin_bps: u16,
    } = 1,
    /// Enables a disabled token. An error if it is enabled already.
    EnableFeeToken {
        /// The token.
        token_id: TokenId,
    } = 2,
    /// Disables an enabled token. An error if it is disabled already.
    DisableFeeToken {
        /// The token.
        token_id: TokenId,
    } = 3,
    /// Removes a token from the list (a place is freed under `MAX_FEE_TOKENS`).
    RemoveFeeToken {
        /// The token.
        token_id: TokenId,
    } = 4,
    /// Sets the treasury: the address that receives the fees paid in fee tokens. The new address
    /// is not checked (it may be the same one): that it can receive and spend, a multisig for
    /// instance, is the admin's responsibility.
    SetTreasury {
        /// The treasury from now on.
        #[cfg_attr(
            feature = "borsh-schema",
            borsh(schema(params = "S => <S as Spec>::Address"))
        )]
        treasury: <S as Spec>::Address,
    } = 5,
}

impl<S: Spec> FeeTokens<S> {
    fn ensure_admin(
        &self,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), FeeTokenError> {
        self.governance
            .ensure_admin(context.sender(), state)
            .map(|_| ())
            .map_err(FeeTokenError::from_governance)
    }

    /// The checks `AddFeeToken` and genesis share, in order: SEL, a bank token, not listed, a
    /// registered feed, a margin in range, and a place under the cap (`count` is the number
    /// listed so far). Nothing is written.
    pub(crate) fn check_new_token<A: StateReader<User>>(
        &self,
        token_id: TokenId,
        feed_id: FeedId,
        fee_margin_bps: u16,
        count: u32,
        state: &mut A,
    ) -> Result<(), FeeTokenError> {
        if token_id == GAS_TOKEN_ID {
            return Err(FeeTokenError::SelIsImplicit);
        }
        if self
            .bank
            .token(&token_id, state)
            .map_err(FeeTokenError::from_bank)?
            .is_none()
        {
            return Err(FeeTokenError::UnknownToken { token_id });
        }
        if self.fee_token(&token_id, state)?.is_some() {
            return Err(FeeTokenError::AlreadyListed { token_id });
        }
        self.check_feed_and_margin(feed_id, fee_margin_bps, state)?;
        if count >= MAX_FEE_TOKENS {
            return Err(FeeTokenError::TooManyFeeTokens);
        }
        Ok(())
    }

    /// The feed is registered and the margin is in range.
    pub(crate) fn check_feed_and_margin<A: StateReader<User>>(
        &self,
        feed_id: FeedId,
        fee_margin_bps: u16,
        state: &mut A,
    ) -> Result<(), FeeTokenError> {
        if self
            .price_oracle
            .config(feed_id, state)
            .map_err(FeeTokenError::from_oracle)?
            .is_none()
        {
            return Err(FeeTokenError::UnknownFeed { feed_id });
        }
        check_margin(fee_margin_bps)
    }

    pub(crate) fn add_fee_token(
        &mut self,
        token_id: TokenId,
        feed_id: FeedId,
        fee_margin_bps: u16,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), FeeTokenError> {
        self.ensure_admin(context, state)?;
        let count = self.count(state)?;
        self.check_new_token(token_id, feed_id, fee_margin_bps, count, state)?;
        let new_count = count.checked_add(1).ok_or(FeeTokenError::CountCorrupt)?;
        let config = FeeTokenConfig {
            feed_id,
            enabled: true,
            fee_margin_bps,
        };
        self.tokens
            .set(&token_id, &config, state)
            .map_err(FeeTokenError::state)?;
        self.count
            .set(&new_count, state)
            .map_err(FeeTokenError::state)?;
        self.emit_event(state, Event::FeeTokenAdded { token_id, config })
            .map_err(FeeTokenError::state)
    }

    pub(crate) fn update_fee_token(
        &mut self,
        token_id: TokenId,
        feed_id: FeedId,
        fee_margin_bps: u16,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), FeeTokenError> {
        self.ensure_admin(context, state)?;
        let old = self
            .fee_token(&token_id, state)?
            .ok_or(FeeTokenError::NotListed { token_id })?;
        self.check_feed_and_margin(feed_id, fee_margin_bps, state)?;
        let config = FeeTokenConfig {
            feed_id,
            enabled: old.enabled,
            fee_margin_bps,
        };
        self.tokens
            .set(&token_id, &config, state)
            .map_err(FeeTokenError::state)?;
        self.emit_event(state, Event::FeeTokenUpdated { token_id, config })
            .map_err(FeeTokenError::state)
    }

    pub(crate) fn set_enabled(
        &mut self,
        token_id: TokenId,
        enabled: bool,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), FeeTokenError> {
        self.ensure_admin(context, state)?;
        let mut config = self
            .fee_token(&token_id, state)?
            .ok_or(FeeTokenError::NotListed { token_id })?;
        if config.enabled == enabled {
            return Err(if enabled {
                FeeTokenError::AlreadyEnabled { token_id }
            } else {
                FeeTokenError::AlreadyDisabled { token_id }
            });
        }
        config.enabled = enabled;
        self.tokens
            .set(&token_id, &config, state)
            .map_err(FeeTokenError::state)?;
        let event = if enabled {
            Event::FeeTokenEnabled { token_id }
        } else {
            Event::FeeTokenDisabled { token_id }
        };
        self.emit_event(state, event).map_err(FeeTokenError::state)
    }

    pub(crate) fn remove_fee_token(
        &mut self,
        token_id: TokenId,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), FeeTokenError> {
        self.ensure_admin(context, state)?;
        if self.fee_token(&token_id, state)?.is_none() {
            return Err(FeeTokenError::NotListed { token_id });
        }
        let new_count = self
            .count(state)?
            .checked_sub(1)
            .ok_or(FeeTokenError::CountCorrupt)?;
        self.tokens
            .remove(&token_id, state)
            .map_err(FeeTokenError::state)?;
        self.count
            .set(&new_count, state)
            .map_err(FeeTokenError::state)?;
        self.emit_event(state, Event::FeeTokenRemoved { token_id })
            .map_err(FeeTokenError::state)
    }
}

impl<S: Spec> FeeTokens<S> {
    pub(crate) fn set_treasury(
        &mut self,
        treasury: S::Address,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), FeeTokenError> {
        self.ensure_admin(context, state)?;
        let previous = self.treasury(state)?;
        self.treasury
            .set(&treasury, state)
            .map_err(FeeTokenError::state)?;
        self.emit_event(
            state,
            Event::TreasuryUpdated {
                previous,
                new: treasury,
            },
        )
        .map_err(FeeTokenError::state)
    }
}
