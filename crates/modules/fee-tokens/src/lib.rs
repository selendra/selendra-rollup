//! Selendra's fee-tokens module (discriminant 11, `fee_tokens`, holds `governance`, `bank` and
//! `price_oracle`): the admin's list of tokens accepted for gas, and the rate of each in SEL.
//!
//! - **The list** ([`FeeTokenConfig`]): the governance admin lists a bank token with a price
//!   feed of the price oracle and a margin ([`CallMessage::AddFeeToken`]), changes them
//!   ([`CallMessage::UpdateFeeToken`]), enables and disables it
//!   ([`CallMessage::EnableFeeToken`], [`CallMessage::DisableFeeToken`]) and removes it
//!   ([`CallMessage::RemoveFeeToken`]). At most [`MAX_FEE_TOKENS`] are listed, enabled or not
//!   (a removal frees a place). SEL is never listed: it is the gas token, `fee_token: None`.
//! - **The rate** ([`FeeTokens::rate_for`]): a token's [`ConversionRate`] (token base units per
//!   SEL base unit) at a rollup height, from the token's price and SEL's
//!   ([`SEL_USD_FEED_ID`]), both usable
//!   ([`PriceOracle::usable_price`]), the token's decimals and its margin ([`fee_rate`]). A
//!   token whose price, or SEL's, is unusable cannot pay: the transaction is refused when its
//!   gas is reserved, and the sender resends it in SEL. SEL itself (`None`) has rate one, with
//!   no read at all, so it works with no oracle.
//! - **Against the payer** (plan D11): SEL is priced at its price plus its confidence, the token
//!   at its price minus its confidence, and the margin is added; every rounding after that is
//!   the reservation's. A bad price never costs a payer more than the `max_fee` they signed.
//!
//! - **The treasury** ([`FeeTokens::treasury`]): the address that receives the fees paid in fee
//!   tokens (nothing is burned, and no SEL moves). Set at genesis, changed by the governance
//!   admin ([`CallMessage::SetTreasury`]). An address, not a module account, so that a multisig
//!   can spend it without a withdrawal call of this module (like the operator's reward
//!   address).
//!
//! Nothing here moves tokens: the gas enforcer (`selendra-capabilities`) calls
//! [`FeeTokens::rate_for`] when it reserves the gas and locks the rate in the reservation, and
//! pays the treasury when it settles.
//!
//! Genesis reads the bank and the oracle: their genesis must run first (the runtime lists the
//! modules in discriminant order, and this module's discriminant, 11, is above theirs, 2 and
//! 10).
//!
//! Selendra's own module: nothing in upstream corresponds to it (`docs/provenance.md`).

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

mod call;
mod error;
mod event;
mod genesis;
mod rate;
mod types;

pub use call::CallMessage;
pub use error::FeeTokenError;
pub use event::Event;
pub use genesis::{FeeTokenGenesis, FeeTokensConfig};
pub use rate::fee_rate;
use selendra_bank::{Bank, GAS_TOKEN_ID, MAX_TOKEN_DECIMALS, token_decimals};
use selendra_governance::Governance;
use selendra_interface::common::RollupHeight;
use selendra_interface::da::DaSpec;
use selendra_modules_api::{
    Context, ConversionRate, GenesisState, Module, ModuleId, ModuleInfo, Spec, TokenId, TxState,
};
use selendra_price_oracle::{PriceOracle, SEL_USD_FEED_ID};
use selendra_state::{StateMap, StateReader, StateValue, User};
pub use types::{FeeTokenConfig, MAX_FEE_MARGIN_BPS, MAX_FEE_TOKENS};

/// The fee-tokens module: the listed tokens and their count.
#[derive(Clone, ModuleInfo)]
#[module_info(discriminant = 11, name = "fee_tokens")]
pub struct FeeTokens<S: Spec> {
    #[id]
    id: ModuleId,
    /// Managing the list is the admin's (`ensure_admin`).
    #[module]
    governance: Governance<S>,
    /// Only a token that exists in the bank may be listed.
    #[module]
    bank: Bank<S>,
    /// The price feeds a token's rate is computed from.
    #[module]
    price_oracle: PriceOracle<S>,
    /// The listed tokens.
    #[state(item = 0)]
    tokens: StateMap<TokenId, FeeTokenConfig>,
    /// How many tokens are listed (enabled or not): at most [`MAX_FEE_TOKENS`]. Genesis sets
    /// it.
    #[state(item = 1)]
    count: StateValue<u32>,
    /// The treasury: the address that receives the fees paid in fee tokens. Genesis sets it, the
    /// admin changes it ([`CallMessage::SetTreasury`]).
    #[state(item = 2)]
    treasury: StateValue<S::Address>,
}

impl<S: Spec> Module for FeeTokens<S> {
    type Config = FeeTokensConfig<S>;
    type CallMessage = CallMessage<S>;
    type Event = Event<S>;
    type Error = FeeTokenError;

    fn genesis(
        &mut self,
        _genesis_rollup_header: &<S::Da as DaSpec>::BlockHeader,
        config: &FeeTokensConfig<S>,
        state: &mut impl GenesisState<S>,
    ) -> anyhow::Result<()> {
        self.init_module(config, state)
    }

    fn call(
        &mut self,
        message: CallMessage<S>,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), FeeTokenError> {
        match message {
            CallMessage::AddFeeToken {
                token_id,
                feed_id,
                fee_margin_bps,
            } => self.add_fee_token(token_id, feed_id, fee_margin_bps, context, state),
            CallMessage::UpdateFeeToken {
                token_id,
                feed_id,
                fee_margin_bps,
            } => self.update_fee_token(token_id, feed_id, fee_margin_bps, context, state),
            CallMessage::EnableFeeToken { token_id } => {
                self.set_enabled(token_id, true, context, state)
            }
            CallMessage::DisableFeeToken { token_id } => {
                self.set_enabled(token_id, false, context, state)
            }
            CallMessage::RemoveFeeToken { token_id } => {
                self.remove_fee_token(token_id, context, state)
            }
            CallMessage::SetTreasury { treasury } => self.set_treasury(treasury, context, state),
        }
    }
}

/// The reads. They fail only on a failed state access, an unlisted, disabled or unpriceable
/// token; none panics.
impl<S: Spec> FeeTokens<S> {
    /// The token's configuration, if it is listed.
    ///
    /// # Errors
    /// The read failed.
    pub fn fee_token<A: StateReader<User>>(
        &self,
        token_id: &TokenId,
        state: &mut A,
    ) -> Result<Option<FeeTokenConfig>, FeeTokenError> {
        self.tokens
            .get(token_id, state)
            .map_err(FeeTokenError::state)
    }

    /// How many tokens are listed.
    ///
    /// # Errors
    /// The read failed, or the count was never set ([`FeeTokenError::CountUnset`]).
    pub fn count<A: StateReader<User>>(&self, state: &mut A) -> Result<u32, FeeTokenError> {
        self.count
            .get(state)
            .map_err(FeeTokenError::state)?
            .ok_or(FeeTokenError::CountUnset)
    }

    /// The treasury: the address that receives the fees paid in fee tokens.
    ///
    /// # Errors
    /// The read failed, or the treasury was never set ([`FeeTokenError::TreasuryUnset`]).
    pub fn treasury<A: StateReader<User>>(
        &self,
        state: &mut A,
    ) -> Result<S::Address, FeeTokenError> {
        self.treasury
            .get(state)
            .map_err(FeeTokenError::state)?
            .ok_or(FeeTokenError::TreasuryUnset)
    }

    /// The rate of `token` at rollup height `height`: token base units per SEL base unit, for
    /// the gas enforcer to lock in a reservation. The height is explicit (the price's age is
    /// checked against it). In order:
    ///
    /// - `None` (SEL) is [`ConversionRate::ONE`], with no read.
    /// - `Some(t)`:
    ///   1. `t` is listed, else [`FeeTokenError::NotAFeeToken`] (SEL's own id is never listed,
    ///      so `Some(GAS_TOKEN_ID)` is refused here);
    ///   2. it is enabled, else [`FeeTokenError::Disabled`];
    ///   3. its feed's price is usable, else [`FeeTokenError::TokenPrice`];
    ///   4. SEL's price is usable, else [`FeeTokenError::SelPrice`];
    ///   5. [`fee_rate`] of both, with the token's decimals (its id's last byte, no read) and
    ///      its margin, else [`FeeTokenError::RateOutOfRange`] (also for decimals above
    ///      `MAX_TOKEN_DECIMALS`).
    ///
    /// A failed state access is [`FeeTokenError::State`] at every step. The work after the
    /// reads is a fixed number of 256-bit operations.
    ///
    /// # Errors
    /// One of the above.
    pub fn rate_for(
        &self,
        token: Option<TokenId>,
        height: RollupHeight,
        state: &mut impl StateReader<User>,
    ) -> Result<ConversionRate, FeeTokenError> {
        let Some(token_id) = token else {
            return Ok(ConversionRate::ONE);
        };
        if token_id == GAS_TOKEN_ID {
            return Err(FeeTokenError::NotAFeeToken { token_id });
        }
        let config = self
            .fee_token(&token_id, state)?
            .ok_or(FeeTokenError::NotAFeeToken { token_id })?;
        if !config.enabled {
            return Err(FeeTokenError::Disabled { token_id });
        }
        let token_price = self
            .price_oracle
            .usable_price(config.feed_id, height, state)
            .map_err(|cause| {
                FeeTokenError::from_price(cause, |cause| FeeTokenError::TokenPrice {
                    feed_id: config.feed_id,
                    cause,
                })
            })?;
        let sel_price = self
            .price_oracle
            .usable_price(SEL_USD_FEED_ID, height, state)
            .map_err(|cause| {
                FeeTokenError::from_price(cause, |cause| FeeTokenError::SelPrice { cause })
            })?;
        let decimals = token_decimals(&token_id);
        if decimals > MAX_TOKEN_DECIMALS {
            return Err(FeeTokenError::RateOutOfRange);
        }
        fee_rate(&sel_price, &token_price, decimals, config.fee_margin_bps)
            .ok_or(FeeTokenError::RateOutOfRange)
    }
}
