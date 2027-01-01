//! [`CallMessage`]: the bank's calls, and the token operations behind them (also callable by
//! other modules).

use borsh::{BorshDeserialize, BorshSerialize};
use selendra_interface::common::SafeVec;
use selendra_modules_api::{
    Amount, ConsensusType, Context, EventEmitter, Spec, StateAccessor, TokenId, TxState,
    required_option,
};
use serde::{Deserialize, Serialize};

use crate::token::token_id_metered;
use crate::{
    BalanceKey, Bank, BankError, Coins, Event, GAS_TOKEN_ID, MAX_ADMINS, MAX_TOKEN_DECIMALS, Memo,
    Token, TokenHolder, TokenName, TokenSymbol,
};

/// The bank's calls. Tags are explicit (pinned by a known-answer test), in upstream's order:
/// `0` `CreateToken`, `1` `Transfer`, `2` `Burn`, `3` `Mint`, `4` `Freeze`, `5` `UpdateAdmin`,
/// `6` `TransferWithMemo`.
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
#[schemars(bound = "S: Spec", rename = "BankCallMessage")]
#[borsh(use_discriminant = true)]
#[repr(u8)]
#[cfg_attr(feature = "borsh-schema", derive(borsh::BorshSchema))]
pub enum CallMessage<S: Spec> {
    /// Creates a token: its id is derived from the sender, the name, the symbol and the decimals
    /// ([`token_id`](crate::token_id)). `initial_balance` goes to `mint_to_address`; `admins` (none:
    /// a fixed supply) may mint it.
    CreateToken {
        /// The name (not empty).
        name: TokenName,
        /// The symbol (not empty).
        symbol: TokenSymbol,
        /// The number of decimals, at most [`MAX_TOKEN_DECIMALS`]. Required (upstream defaulted
        /// to 8).
        decimals: u8,
        /// The initial supply.
        initial_balance: Amount,
        /// Who gets the initial supply.
        #[cfg_attr(
            feature = "borsh-schema",
            borsh(schema(params = "S => <S as Spec>::Address"))
        )]
        mint_to_address: <S as Spec>::Address,
        /// Who may mint (no duplicates).
        #[cfg_attr(
            feature = "borsh-schema",
            borsh(schema(params = "S => <S as Spec>::Address"))
        )]
        admins: SafeVec<<S as Spec>::Address, MAX_ADMINS>,
        /// The supply cap (`null`: none).
        #[serde(deserialize_with = "required_option")]
        supply_cap: Option<Amount>,
    } = 0,
    /// Transfers `coins` from the sender to `to`.
    Transfer {
        /// The recipient.
        #[cfg_attr(
            feature = "borsh-schema",
            borsh(schema(params = "S => <S as Spec>::Address"))
        )]
        to: <S as Spec>::Address,
        /// What.
        coins: Coins,
    } = 1,
    /// Burns `coins` of the sender's (any token, SEL included).
    Burn {
        /// What.
        coins: Coins,
    } = 2,
    /// Mints `coins` to `mint_to_address` (a token admin; for SEL, the governance admin).
    Mint {
        /// What.
        coins: Coins,
        /// Who gets them.
        #[cfg_attr(
            feature = "borsh-schema",
            borsh(schema(params = "S => <S as Spec>::Address"))
        )]
        mint_to_address: <S as Spec>::Address,
    } = 3,
    /// Freezes a token (an admin): its admins are removed, so nobody mints it any more.
    Freeze {
        /// The token.
        token_id: TokenId,
    } = 4,
    /// Replaces the sender (an admin of the token) with `new_admin`, or (`null`) removes the
    /// sender from the admins. Removing the last admin freezes the token, as
    /// [`Freeze`](Self::Freeze) does; the event is `TokenAdminUpdated { added: None }`, not
    /// `TokenFrozen` (upstream emitted no event at all).
    UpdateAdmin {
        /// The new admin (`null`: none).
        #[serde(deserialize_with = "required_option")]
        #[cfg_attr(
            feature = "borsh-schema",
            borsh(schema(params = "S => <S as Spec>::Address"))
        )]
        new_admin: Option<<S as Spec>::Address>,
        /// The token.
        token_id: TokenId,
    } = 5,
    /// [`Transfer`](Self::Transfer) with a memo, which the event carries.
    TransferWithMemo {
        /// The recipient.
        #[cfg_attr(
            feature = "borsh-schema",
            borsh(schema(params = "S => <S as Spec>::Address"))
        )]
        to: <S as Spec>::Address,
        /// What.
        coins: Coins,
        /// The memo.
        memo: Memo,
    } = 6,
}

impl<S: Spec> Bank<S> {
    /// Creates a token for `creator` (see [`CallMessage::CreateToken`]) and returns its id.
    /// Emits `TokenCreated`.
    ///
    /// # Errors
    /// Invalid parameters, an existing token with the same id, or a failed state access; nothing
    /// is written then.
    #[allow(clippy::too_many_arguments)]
    pub fn create_token(
        &mut self,
        creator: TokenHolder<S>,
        name: TokenName,
        symbol: TokenSymbol,
        decimals: u8,
        initial_balance: Amount,
        mint_to: TokenHolder<S>,
        admins: SafeVec<TokenHolder<S>, MAX_ADMINS>,
        supply_cap: Option<Amount>,
        state: &mut impl TxState<S>,
    ) -> Result<TokenId, BankError> {
        if decimals > MAX_TOKEN_DECIMALS {
            return Err(BankError::TooManyDecimals {
                decimals,
                max: MAX_TOKEN_DECIMALS,
            });
        }
        if name.is_empty() || symbol.is_empty() {
            return Err(BankError::EmptyNameOrSymbol);
        }
        check_unique_admins(&admins)?;
        let supply_cap = supply_cap.unwrap_or(Amount::MAX);
        if initial_balance > supply_cap {
            return Err(BankError::InitialBalanceExceedsSupplyCap {
                initial_balance,
                supply_cap,
            });
        }
        let token_id = token_id_metered(&creator, &name, &symbol, decimals, state)
            .map_err(BankError::state)?;
        if self
            .tokens
            .get(&token_id, state)
            .map_err(BankError::state)?
            .is_some()
        {
            return Err(BankError::TokenAlreadyExists {
                token_id: token_id.to_string(),
            });
        }

        let token = Token {
            name: name.clone(),
            symbol: symbol.clone(),
            total_supply: initial_balance,
            supply_cap,
            admins: admins.clone(),
        };
        self.tokens
            .set(&token_id, &token, state)
            .map_err(BankError::state)?;
        if initial_balance != Amount::ZERO {
            self.balances
                .set(&BalanceKey::new(mint_to, token_id), &initial_balance, state)
                .map_err(BankError::state)?;
        }
        self.emit_event(
            state,
            Event::TokenCreated {
                token_id,
                name,
                symbol,
                creator,
                mint_to,
                initial_balance,
                supply_cap,
                admins,
            },
        )
        .map_err(BankError::state)?;
        Ok(token_id)
    }

    /// Moves `coins` from `from` to `to`. Emits nothing (the caller does). A transfer to oneself
    /// or of zero coins checks the balance and writes nothing; a transfer of a token that does not
    /// exist fails unless it is of zero coins (no balance holds it).
    ///
    /// For other modules (escrows, fees), as well as the bank's own calls.
    ///
    /// # Errors
    /// `from` has less than the amount, `to`'s balance would overflow, or a state access failed;
    /// nothing is written then.
    pub fn transfer_from(
        &mut self,
        from: TokenHolder<S>,
        to: TokenHolder<S>,
        coins: Coins,
        state: &mut impl StateAccessor,
    ) -> Result<(), BankError> {
        let from_key = BalanceKey::new(from, coins.token_id);
        let from_balance = self.read_balance(&from_key, state)?;
        let new_from_balance = from_balance.checked_sub(coins.amount).ok_or_else(|| {
            BankError::InsufficientBalance {
                holder: from.to_string(),
                token_id: coins.token_id.to_string(),
                balance: from_balance,
                amount: coins.amount,
            }
        })?;
        if from == to || coins.amount == Amount::ZERO {
            return Ok(());
        }
        let to_key = BalanceKey::new(to, coins.token_id);
        let new_to_balance = self
            .read_balance(&to_key, state)?
            .checked_add(coins.amount)
            .ok_or_else(|| BankError::BalanceOverflow {
                holder: to.to_string(),
                token_id: coins.token_id.to_string(),
            })?;
        self.write_balance(&from_key, new_from_balance, state)?;
        self.write_balance(&to_key, new_to_balance, state)
    }

    /// Burns `coins` of `owner`'s: the balance and the total supply fall. Emits `TokenBurned`.
    ///
    /// # Errors
    /// No such token, `owner` has less than the amount, or a state access failed; nothing is
    /// written then.
    pub fn burn(
        &mut self,
        owner: TokenHolder<S>,
        coins: Coins,
        state: &mut impl TxState<S>,
    ) -> Result<(), BankError> {
        self.burn_coins(owner, coins, state)?;
        self.emit_event(state, Event::TokenBurned { owner, coins })
            .map_err(BankError::state)
    }

    /// Lowers `holder`'s balance of `coins.token_id` and the token's total supply by
    /// `coins.amount`: every check, then the token write, then the balance write. No event
    /// (shared by [`burn`](Self::burn) and [`burn_from_module`](Self::burn_from_module)).
    pub(crate) fn burn_coins(
        &mut self,
        holder: TokenHolder<S>,
        coins: Coins,
        state: &mut impl StateAccessor,
    ) -> Result<(), BankError> {
        let mut token = self.read_token(&coins.token_id, state)?;
        let key = BalanceKey::new(holder, coins.token_id);
        let balance = self.read_balance(&key, state)?;
        let new_balance =
            balance
                .checked_sub(coins.amount)
                .ok_or_else(|| BankError::InsufficientBalance {
                    holder: holder.to_string(),
                    token_id: coins.token_id.to_string(),
                    balance,
                    amount: coins.amount,
                })?;
        token.total_supply = token
            .total_supply
            .checked_sub(coins.amount)
            .ok_or_else(|| BankError::SupplyUnderflow {
                token_id: coins.token_id.to_string(),
            })?;
        self.tokens
            .set(&coins.token_id, &token, state)
            .map_err(BankError::state)?;
        self.write_balance(&key, new_balance, state)
    }

    /// Mints `coins` to `mint_to`, authorized by `authorizer`: an admin of the token, or for SEL
    /// the governance admin (a user). Emits `TokenMinted`.
    ///
    /// # Errors
    /// No such token, it is frozen, `authorizer` may not mint it, the supply would exceed its cap
    /// or `Amount::MAX`, `mint_to`'s balance would overflow, or a state access failed; nothing is
    /// written then.
    pub fn mint(
        &mut self,
        authorizer: TokenHolder<S>,
        coins: Coins,
        mint_to: TokenHolder<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), BankError> {
        let mut token = self.read_token(&coins.token_id, state)?;
        if coins.token_id == GAS_TOKEN_ID {
            let TokenHolder::User(sender) = authorizer else {
                return Err(BankError::not_token_admin(&authorizer, &coins.token_id));
            };
            self.governance
                .ensure_admin(&sender, state)
                .map_err(|error| BankError::from_governance(error, &coins.token_id))?;
        } else {
            if token.is_frozen() {
                return Err(BankError::TokenFrozen {
                    token_id: coins.token_id.to_string(),
                });
            }
            if !token.is_admin(&authorizer) {
                return Err(BankError::not_token_admin(&authorizer, &coins.token_id));
            }
        }
        let new_supply = token
            .total_supply
            .checked_add(coins.amount)
            .ok_or_else(|| BankError::SupplyOverflow {
                token_id: coins.token_id.to_string(),
            })?;
        if new_supply > token.supply_cap {
            return Err(BankError::SupplyCapExceeded {
                token_id: coins.token_id.to_string(),
                new_supply,
                supply_cap: token.supply_cap,
            });
        }
        let key = BalanceKey::new(mint_to, coins.token_id);
        let new_balance = self
            .read_balance(&key, state)?
            .checked_add(coins.amount)
            .ok_or_else(|| BankError::BalanceOverflow {
                holder: mint_to.to_string(),
                token_id: coins.token_id.to_string(),
            })?;
        token.total_supply = new_supply;
        self.tokens
            .set(&coins.token_id, &token, state)
            .map_err(BankError::state)?;
        self.write_balance(&key, new_balance, state)?;
        self.emit_event(
            state,
            Event::TokenMinted {
                authorizer,
                mint_to,
                coins,
            },
        )
        .map_err(BankError::state)
    }

    /// Freezes `token_id` (see [`CallMessage::Freeze`]). Emits `TokenFrozen`.
    ///
    /// # Errors
    /// SEL, no such token, already frozen, `sender` is not an admin, or a state access failed.
    pub(crate) fn freeze(
        &mut self,
        sender: TokenHolder<S>,
        token_id: TokenId,
        state: &mut impl TxState<S>,
    ) -> Result<(), BankError> {
        if token_id == GAS_TOKEN_ID {
            return Err(BankError::GasTokenHasNoAdmins);
        }
        let mut token = self.read_token(&token_id, state)?;
        if token.is_frozen() {
            return Err(BankError::TokenFrozen {
                token_id: token_id.to_string(),
            });
        }
        if !token.is_admin(&sender) {
            return Err(BankError::not_token_admin(&sender, &token_id));
        }
        token.admins.clear();
        self.tokens
            .set(&token_id, &token, state)
            .map_err(BankError::state)?;
        self.emit_event(
            state,
            Event::TokenFrozen {
                freezer: sender,
                token_id,
            },
        )
        .map_err(BankError::state)
    }

    /// Replaces `sender` among `token_id`'s admins with `new_admin`, or removes it (see
    /// [`CallMessage::UpdateAdmin`]). Emits `TokenAdminUpdated`.
    ///
    /// # Errors
    /// SEL, no such token, `sender` is not an admin, `new_admin` is one already, or a state access
    /// failed.
    pub(crate) fn update_admin(
        &mut self,
        sender: TokenHolder<S>,
        token_id: TokenId,
        new_admin: Option<TokenHolder<S>>,
        state: &mut impl TxState<S>,
    ) -> Result<(), BankError> {
        if token_id == GAS_TOKEN_ID {
            return Err(BankError::GasTokenHasNoAdmins);
        }
        let mut token = self.read_token(&token_id, state)?;
        let Some(position) = token.admins.iter().position(|admin| *admin == sender) else {
            return Err(BankError::not_token_admin(&sender, &token_id));
        };
        match new_admin {
            Some(new_admin) => {
                if token.is_admin(&new_admin) {
                    return Err(BankError::AdminAlreadyExists {
                        admin: new_admin.to_string(),
                        token_id: token_id.to_string(),
                    });
                }
                token.admins[position] = new_admin;
            }
            None => {
                token.admins.remove(position);
            }
        }
        self.tokens
            .set(&token_id, &token, state)
            .map_err(BankError::state)?;
        self.emit_event(
            state,
            Event::TokenAdminUpdated {
                token_id,
                removed: sender,
                added: new_admin,
            },
        )
        .map_err(BankError::state)
    }

    /// [`transfer_from`](Self::transfer_from) from the sender, emitting `TokenTransferred`.
    pub(crate) fn transfer(
        &mut self,
        to: S::Address,
        coins: Coins,
        memo: Option<Memo>,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), BankError> {
        let from = TokenHolder::User(*context.sender());
        let to = TokenHolder::User(to);
        self.transfer_from(from, to, coins, state)?;
        self.emit_event(
            state,
            Event::TokenTransferred {
                from,
                to,
                coins,
                memo,
            },
        )
        .map_err(BankError::state)
    }

    pub(crate) fn read_token(
        &self,
        token_id: &TokenId,
        state: &mut impl StateAccessor,
    ) -> Result<Token<S>, BankError> {
        self.tokens
            .get(token_id, state)
            .map_err(BankError::state)?
            .ok_or_else(|| BankError::token_not_found(token_id))
    }

    pub(crate) fn read_balance(
        &self,
        key: &BalanceKey<S>,
        state: &mut impl StateAccessor,
    ) -> Result<Amount, BankError> {
        Ok(self
            .balances
            .get(key, state)
            .map_err(BankError::state)?
            .unwrap_or(Amount::ZERO))
    }

    /// Writes a balance; a zero balance is deleted (no zero entries in state).
    pub(crate) fn write_balance(
        &mut self,
        key: &BalanceKey<S>,
        balance: Amount,
        state: &mut impl StateAccessor,
    ) -> Result<(), BankError> {
        if balance == Amount::ZERO {
            self.balances.delete(key, state)
        } else {
            self.balances.set(key, &balance, state)
        }
        .map_err(BankError::state)
    }
}

/// Fails if an admin is listed twice (upstream dropped duplicates silently).
pub(crate) fn check_unique_admins<S: Spec>(admins: &[TokenHolder<S>]) -> Result<(), BankError> {
    for (index, admin) in admins.iter().enumerate() {
        if admins[..index].contains(admin) {
            return Err(BankError::DuplicateAdmin {
                admin: admin.to_string(),
            });
        }
    }
    Ok(())
}

/// The balance-overflow checks, which the bank alone never reaches (the balances of a token sum
/// to its supply, at most `u128::MAX`): the state is seeded inconsistently, directly.
#[cfg(test)]
mod tests {
    use selendra_governance::Governance;
    use selendra_modules_api::test_utils::{TestRunner, TestSpec, standard_address};
    use selendra_modules_api::{DispatchCall, Genesis, Hooks, MessageCodec};

    use super::*;

    type S = TestSpec;

    #[derive(Clone, Default, DispatchCall, MessageCodec, Genesis, Hooks)]
    struct Rt<S: Spec> {
        governance: Governance<S>,
        bank: Bank<S>,
    }

    fn user(byte: u8) -> TokenHolder<S> {
        TokenHolder::User(standard_address::<S>(byte))
    }

    fn sel(amount: u128) -> Coins {
        Coins {
            amount: Amount::new(amount),
            token_id: GAS_TOKEN_ID,
        }
    }

    #[test]
    fn balance_overflow_is_rejected() {
        let config = RtGenesisConfig {
            governance: selendra_governance::GovernanceConfig {
                admin: standard_address::<S>(1),
            },
            bank: crate::BankConfig {
                gas_token_balances: vec![(standard_address::<S>(1), Amount::new(1000))],
                tokens: Vec::new(),
            },
        };
        let mut runner = TestRunner::<S, Rt<S>>::new(Rt::default(), &config).unwrap();
        runner.query(|rt, state| {
            // Seed: user 3 holds `u128::MAX` SEL although the supply is 1000.
            let seeded = BalanceKey::new(user(3), GAS_TOKEN_ID);
            rt.bank.balances.set(&seeded, &Amount::MAX, state).unwrap();
            let sender = BalanceKey::new(user(1), GAS_TOKEN_ID);
            let state_of = |rt: &Rt<S>, state: &mut _| {
                (
                    rt.bank.balances.get(&sender, state).unwrap(),
                    rt.bank.balances.get(&seeded, state).unwrap(),
                    rt.bank
                        .read_token(&GAS_TOKEN_ID, state)
                        .unwrap()
                        .total_supply,
                )
            };
            let before = state_of(rt, state);
            // transfer_from (and so reserve_from / release_to).
            let error = rt
                .bank
                .transfer_from(user(1), user(3), sel(1), state)
                .unwrap_err();
            assert!(matches!(error, BankError::BalanceOverflow { .. }));
            assert_eq!(state_of(rt, state), before);
            // mint, by the governance admin.
            let error = rt.bank.mint(user(1), sel(1), user(3), state).unwrap_err();
            assert!(matches!(error, BankError::BalanceOverflow { .. }));
            assert_eq!(state_of(rt, state), before);
        });
    }
}
