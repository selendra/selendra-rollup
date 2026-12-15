//! Selendra's bank module (discriminant 2, `bank`): tokens and balances.
//!
//! - **Tokens.** Anyone creates a token ([`CallMessage::CreateToken`]: a name, a symbol, up to
//!   [`MAX_TOKEN_DECIMALS`] decimals, an optional supply cap, admins who may mint). Its id is
//!   derived from the creator and the metadata, and ends in its decimals ([`token_id`],
//!   [`token_decimals`]). Holders transfer, burn their own coins, and the admins mint, freeze
//!   (no more minting) and replace themselves.
//! - **SEL**, the gas token ([`GAS_TOKEN_ID`]): `Selendra`, `SEL`, 18 decimals, created at
//!   genesis with the configured balances ([`BankConfig`]). It has no supply cap and no token
//!   admins: only the governance admin mints it (through the held `governance` module, so
//!   handing over the admin hands over minting), and it cannot be frozen. Anyone burns their
//!   own SEL.
//! - **Holders** ([`TokenHolder`]): users, modules (their own accounts) and accounts modules
//!   derive ([`DerivedHolder`]).
//!
//! - **Fees.** The bank's own module account ([`Bank::module_account`]) holds reserved fees:
//!   [`Bank::reserve_from`] moves coins into it, [`Bank::release_to`] moves them out (refunds,
//!   rewards) and [`Bank::burn_from_module`] burns them, lowering the token's total supply
//!   (upstream's "burn" left the coins in the module account, so the supply never fell). They
//!   emit no events (the fee enforcer decides what it emits) and work on any
//!   [`StateAccessor`](selendra_modules_api::StateAccessor), infallible ones included.
//!
//! - **Balance changes** ([`Bank::apply_balance_changes`]): the one way the EVM moves value
//!   (Phase 7, D5): a set of credits and debits to distinct holders that never mints, and burns
//!   what is not credited.
//!
//! Every operation checks everything before it writes, also the functions other modules call
//! ([`Bank::transfer_from`], [`Bank::burn`], [`Bank::mint`], [`Bank::create_token`], the fee
//! functions above): a failed
//! one changes nothing, so a caller that handles the error keeps a consistent state. No
//! operation panics.
//!
//! Ported from upstream `sov-bank` (c7046e2): `docs/provenance.md` lists what changed.

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

mod call;
mod changes;
mod error;
mod event;
mod gas;
mod genesis;
mod holder;
mod token;

pub use call::CallMessage;
pub use changes::{BalanceChange, BalanceDelta};
pub use error::BankError;
pub use event::Event;
pub use genesis::{BankConfig, TokenConfig};
pub use holder::{
    BalanceKey, DerivedHolder, ParseBalanceKeyError, ParseTokenHolderError, TokenHolder,
};
use selendra_governance::Governance;
use selendra_interface::common::SafeVec;
use selendra_interface::da::DaSpec;
use selendra_modules_api::{
    Amount, Context, GenesisState, Module, ModuleId, ModuleInfo, Spec, StateReader, TokenId,
    TxState,
};
use selendra_state::{StateMap, User};
pub use token::{
    Coins, MAX_MEMO_LEN, MAX_TOKEN_NAME_LEN, MAX_TOKEN_SYMBOL_LEN, Memo, TOKEN_ID_DOMAIN, Token,
    TokenName, TokenSymbol, token_decimals, token_id,
};

/// SEL's id: `SHA-256("SELENDRA/gas-token/v1")` with its last byte replaced by SEL's decimals
/// (18), like every token id (pinned by a known-answer test; `token_1e60n8…wgh0q`).
pub const GAS_TOKEN_ID: TokenId = TokenId::new([
    0xce, 0x9f, 0x33, 0xae, 0x44, 0xac, 0x39, 0xcd, 0xd7, 0xc2, 0xa8, 0xdb, 0xa0, 0x25, 0x4b, 0x64,
    0x69, 0x43, 0x3d, 0x5f, 0x62, 0xbf, 0x73, 0xa5, 0xf3, 0x0e, 0xb9, 0xd6, 0x90, 0xd5, 0x27, 0x12,
]);
/// The domain of [`GAS_TOKEN_ID`]'s hash.
pub const GAS_TOKEN_ID_DOMAIN: &[u8] = b"SELENDRA/gas-token/v1";
/// SEL's decimals: 18, as the EVM's native currency (one SEL is `10^18` base units, as one
/// ether is `10^18` wei), so EVM balances and bank balances are the same numbers.
pub const GAS_TOKEN_DECIMALS: u8 = 18;
/// SEL's name.
pub const GAS_TOKEN_NAME: &str = "Selendra";
/// SEL's symbol.
pub const GAS_TOKEN_SYMBOL: &str = "SEL";
/// The most decimals a token may have (plan O5): SEL's. One whole token is then at most
/// `10^18` base units, far below `Amount::MAX` (`≈ 3.4 × 10^38`), which bounds the scaling of
/// fee-token conversions. Upstream allowed 39, at which one whole token does not fit a `u128`.
pub const MAX_TOKEN_DECIMALS: u8 = 18;
/// The most admins a token may have (upstream's).
pub const MAX_ADMINS: usize = 20;

const _: () = assert!(token_decimals(&GAS_TOKEN_ID) == GAS_TOKEN_DECIMALS);
const _: () = assert!(GAS_TOKEN_DECIMALS <= MAX_TOKEN_DECIMALS);

/// The bank module.
#[derive(Clone, ModuleInfo)]
#[module_info(discriminant = 2, name = "bank")]
pub struct Bank<S: Spec> {
    #[id]
    id: ModuleId,
    /// SEL's minting authority.
    #[module]
    governance: Governance<S>,
    /// Every token's record.
    #[state(item = 0)]
    tokens: StateMap<TokenId, Token<S>>,
    /// Every non-zero balance (a missing entry is zero).
    #[state(item = 1)]
    balances: StateMap<BalanceKey<S>, Amount>,
}

impl<S: Spec> Module for Bank<S> {
    type Config = BankConfig<S>;
    type CallMessage = CallMessage<S>;
    type Event = Event<S>;
    type Error = BankError;

    fn genesis(
        &mut self,
        _genesis_rollup_header: &<S::Da as DaSpec>::BlockHeader,
        config: &BankConfig<S>,
        state: &mut impl GenesisState<S>,
    ) -> anyhow::Result<()> {
        self.init_module(config, state)
    }

    fn call(
        &mut self,
        message: CallMessage<S>,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), BankError> {
        let sender = TokenHolder::User(*context.sender());
        match message {
            CallMessage::CreateToken {
                name,
                symbol,
                decimals,
                initial_balance,
                mint_to_address,
                admins,
                supply_cap,
            } => {
                let count = admins.len();
                let admins: SafeVec<TokenHolder<S>, MAX_ADMINS> = admins
                    .iter()
                    .map(|admin| TokenHolder::User(*admin))
                    .collect::<Vec<_>>()
                    .try_into()
                    .map_err(|_| BankError::TooManyAdmins {
                        count: u64::try_from(count).unwrap_or(u64::MAX),
                        max: u64::try_from(MAX_ADMINS).unwrap_or(u64::MAX),
                    })?;
                self.create_token(
                    sender,
                    name,
                    symbol,
                    decimals,
                    initial_balance,
                    TokenHolder::User(mint_to_address),
                    admins,
                    supply_cap,
                    state,
                )
                .map(|_| ())
            }
            CallMessage::Transfer { to, coins } => self.transfer(to, coins, None, context, state),
            CallMessage::TransferWithMemo { to, coins, memo } => {
                self.transfer(to, coins, Some(memo), context, state)
            }
            CallMessage::Burn { coins } => self.burn(sender, coins, state),
            CallMessage::Mint {
                coins,
                mint_to_address,
            } => self.mint(sender, coins, TokenHolder::User(mint_to_address), state),
            CallMessage::Freeze { token_id } => self.freeze(sender, token_id, state),
            CallMessage::UpdateAdmin {
                new_admin,
                token_id,
            } => self.update_admin(sender, token_id, new_admin.map(TokenHolder::User), state),
        }
    }
}

impl<S: Spec> Bank<S> {
    /// The token `token_id`'s record, if it exists.
    ///
    /// # Errors
    /// The read failed.
    pub fn token<A: StateReader<User>>(
        &self,
        token_id: &TokenId,
        state: &mut A,
    ) -> Result<Option<Token<S>>, BankError> {
        self.tokens.get(token_id, state).map_err(BankError::state)
    }

    /// `holder`'s balance of `token_id` (zero if it has none, or the token does not exist).
    ///
    /// For an address's SEL balance, the EVM's native balance (Phase 7):
    /// `balance_of(TokenHolder::User(address), &GAS_TOKEN_ID, state)`.
    ///
    /// # Errors
    /// The read failed.
    pub fn balance_of<A: StateReader<User>>(
        &self,
        holder: TokenHolder<S>,
        token_id: &TokenId,
        state: &mut A,
    ) -> Result<Amount, BankError> {
        Ok(self
            .balances
            .get(&BalanceKey::new(holder, *token_id), state)
            .map_err(BankError::state)?
            .unwrap_or(Amount::ZERO))
    }

    /// The total supply of `token_id`, if it exists.
    ///
    /// # Errors
    /// The read failed.
    pub fn total_supply<A: StateReader<User>>(
        &self,
        token_id: &TokenId,
        state: &mut A,
    ) -> Result<Option<Amount>, BankError> {
        Ok(self.token(token_id, state)?.map(|token| token.total_supply))
    }
}
