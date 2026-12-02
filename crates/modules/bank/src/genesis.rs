//! The bank's genesis: SEL's balances ([`BankConfig::gas_token_balances`]) and the other tokens
//! that exist from the start ([`TokenConfig`]).

use std::collections::BTreeSet;

use selendra_interface::common::SafeVec;
use selendra_modules_api::{Amount, GenesisState, Spec, TokenId};
use serde::{Deserialize, Serialize};

use crate::call::check_unique_admins;
use crate::{
    BalanceKey, Bank, BankError, GAS_TOKEN_ID, GAS_TOKEN_NAME, GAS_TOKEN_SYMBOL, MAX_ADMINS,
    MAX_TOKEN_DECIMALS, Token, TokenHolder, TokenName, TokenSymbol, token_decimals,
};

/// The bank's genesis configuration (strict JSON: unknown fields are rejected).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(bound = "", deny_unknown_fields)]
#[schemars(bound = "S: Spec", rename = "BankConfig")]
pub struct BankConfig<S: Spec> {
    /// SEL's balances at genesis: its supply is their sum. SEL's name, symbol and decimals are
    /// constants (`Selendra`, `SEL`, 18), and it has no supply cap and no token admins.
    pub gas_token_balances: Vec<(S::Address, Amount)>,
    /// The other tokens that exist at genesis.
    pub tokens: Vec<TokenConfig<S>>,
}

/// A token that exists at genesis (strict JSON).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(bound = "", deny_unknown_fields)]
#[schemars(bound = "S: Spec", rename = "TokenConfig")]
pub struct TokenConfig<S: Spec> {
    /// The token's id, chosen in advance (a bridged token's, say). Its last byte is its number
    /// of decimals, at most 18 (`token_decimals`), like every token's.
    pub token_id: TokenId,
    /// The name (not empty).
    pub name: TokenName,
    /// The symbol (not empty).
    pub symbol: TokenSymbol,
    /// The balances at genesis (each address once): the supply is their sum.
    pub balances: Vec<(S::Address, Amount)>,
    /// Who may mint it (each once, at most `MAX_ADMINS`; none: a fixed supply).
    pub admins: Vec<S::Address>,
    /// The supply cap (`null`: none).
    #[serde(deserialize_with = "selendra_modules_api::required_option")]
    pub supply_cap: Option<Amount>,
}

impl<S: Spec> Bank<S> {
    pub(crate) fn init_module(
        &mut self,
        config: &BankConfig<S>,
        state: &mut impl GenesisState<S>,
    ) -> anyhow::Result<()> {
        let sel = TokenConfig {
            token_id: GAS_TOKEN_ID,
            name: TokenName::try_from(GAS_TOKEN_NAME)?,
            symbol: TokenSymbol::try_from(GAS_TOKEN_SYMBOL)?,
            balances: config.gas_token_balances.clone(),
            admins: Vec::new(),
            supply_cap: None,
        };
        let mut created: Vec<TokenId> = Vec::with_capacity(config.tokens.len() + 1);
        for (index, token) in std::iter::once(&sel).chain(&config.tokens).enumerate() {
            let is_sel = index == 0;
            if !is_sel && token.token_id == GAS_TOKEN_ID {
                anyhow::bail!("genesis token {}: SEL's id is reserved", token.token_id);
            }
            if created.contains(&token.token_id) {
                anyhow::bail!("genesis token {} is listed twice", token.token_id);
            }
            self.create_genesis_token(token, state)
                .map_err(|error| anyhow::anyhow!("genesis token {}: {error}", token.token_id))?;
            created.push(token.token_id);
        }
        Ok(())
    }

    fn create_genesis_token(
        &mut self,
        config: &TokenConfig<S>,
        state: &mut impl GenesisState<S>,
    ) -> anyhow::Result<()> {
        let decimals = token_decimals(&config.token_id);
        if decimals > MAX_TOKEN_DECIMALS {
            Err(BankError::TooManyDecimals {
                decimals,
                max: MAX_TOKEN_DECIMALS,
            })?;
        }
        if config.name.is_empty() || config.symbol.is_empty() {
            Err(BankError::EmptyNameOrSymbol)?;
        }
        let admins: Vec<TokenHolder<S>> = config
            .admins
            .iter()
            .map(|admin| TokenHolder::User(*admin))
            .collect();
        check_unique_admins(&admins)?;
        let count = admins.len();
        let admins =
            SafeVec::<_, MAX_ADMINS>::try_from(admins).map_err(|_| BankError::TooManyAdmins {
                count: u64::try_from(count).unwrap_or(u64::MAX),
                max: u64::try_from(MAX_ADMINS).unwrap_or(u64::MAX),
            })?;

        // Each address once: upstream let a repeated address overwrite its first balance while
        // both counted in the supply, so the supply exceeded the sum of the balances.
        let mut total_supply = Amount::ZERO;
        let mut seen = BTreeSet::new();
        for (address, amount) in &config.balances {
            if !seen.insert(*address) {
                anyhow::bail!("{address} has two balances");
            }
            total_supply = total_supply
                .checked_add(*amount)
                .ok_or(anyhow::anyhow!("the supply overflows"))?;
        }
        let supply_cap = config.supply_cap.unwrap_or(Amount::MAX);
        if total_supply > supply_cap {
            Err(BankError::InitialBalanceExceedsSupplyCap {
                initial_balance: total_supply,
                supply_cap,
            })?;
        }
        if self.tokens.get(&config.token_id, state)?.is_some() {
            anyhow::bail!("the token exists already");
        }

        for (address, amount) in &config.balances {
            if *amount != Amount::ZERO {
                let key = BalanceKey::new(TokenHolder::User(*address), config.token_id);
                self.balances.set(&key, amount, state)?;
            }
        }
        let token = Token {
            name: config.name.clone(),
            symbol: config.symbol.clone(),
            total_supply,
            supply_cap,
            admins,
        };
        self.tokens.set(&config.token_id, &token, state)?;
        Ok(())
    }
}
