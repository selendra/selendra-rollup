//! The bank's gas paths: how the fee enforcer (and any module that holds fees) moves coins
//! through the bank's module account. No events; every function checks before its first write.

use selendra_modules_api::{Amount, ModuleInfo, Spec, StateAccessor};

use crate::{Bank, BankError, Coins, TokenHolder};

impl<S: Spec> Bank<S> {
    /// The bank's own account, `TokenHolder::Module(<the bank's module id>)`: where reserved fees
    /// sit between reservation and settlement.
    #[must_use]
    pub fn module_account(&self) -> TokenHolder<S> {
        TokenHolder::Module(*self.id())
    }

    /// Moves `coins` from `payer` into the module account. Emits nothing.
    ///
    /// # Errors
    /// `payer` is the module account ([`BankError::ModuleAccountAsHolder`]; checked first),
    /// `payer` has less than the amount ([`BankError::InsufficientBalance`], holder = `payer`),
    /// the module account's balance would overflow, or a state access failed; nothing is written
    /// then.
    pub fn reserve_from(
        &mut self,
        payer: TokenHolder<S>,
        coins: Coins,
        state: &mut impl StateAccessor,
    ) -> Result<(), BankError> {
        let module_account = self.module_account();
        if payer == module_account {
            return Err(BankError::ModuleAccountAsHolder);
        }
        self.transfer_from(payer, module_account, coins, state)
    }

    /// Moves `coins` from the module account to `holder` (a refund, a reward). Emits nothing.
    ///
    /// # Errors
    /// `holder` is the module account ([`BankError::ModuleAccountAsHolder`]; checked first), the
    /// module account has less than the amount ([`BankError::InsufficientBalance`], holder =
    /// the module account: more released than reserved), `holder`'s balance would overflow, or a
    /// state access failed; nothing is written then.
    pub fn release_to(
        &mut self,
        holder: TokenHolder<S>,
        coins: Coins,
        state: &mut impl StateAccessor,
    ) -> Result<(), BankError> {
        let module_account = self.module_account();
        if holder == module_account {
            return Err(BankError::ModuleAccountAsHolder);
        }
        self.transfer_from(module_account, holder, coins, state)
    }

    /// Burns `coins` of the module account's: its balance and the token's total supply fall by
    /// the amount. Emits nothing. A zero amount checks that the token exists and writes nothing.
    ///
    /// # Errors
    /// No such token, the module account has less than the amount, or a state access failed;
    /// nothing is written then.
    pub fn burn_from_module(
        &mut self,
        coins: Coins,
        state: &mut impl StateAccessor,
    ) -> Result<(), BankError> {
        if coins.amount == Amount::ZERO {
            return self.read_token(&coins.token_id, state).map(|_| ());
        }
        let module_account = self.module_account();
        self.burn_coins(module_account, coins, state)
    }

    /// Burns `coins` of `holder`'s for another module that holds funds in an account of its own
    /// (the sequencer registry's owed burn): like [`burn`](Self::burn), but emits nothing, so it
    /// runs on any accessor (a block's state). The caller must have the right to the funds.
    ///
    /// # Errors
    /// No such token, `holder` has less than the amount, or a state access failed; nothing is
    /// written then.
    pub fn burn_from(
        &mut self,
        holder: TokenHolder<S>,
        coins: Coins,
        state: &mut impl StateAccessor,
    ) -> Result<(), BankError> {
        self.burn_coins(holder, coins, state)
    }
}
