//! [`Bank::apply_balance_changes`]: a set of credits and debits applied together, the one way
//! the EVM moves value (Phase 7, D5).

use std::collections::BTreeSet;

use selendra_modules_api::{Amount, Spec, StateAccessor, TokenId};

use crate::{BalanceKey, Bank, BankError, TokenHolder};

/// One holder's change: credited or debited by an amount.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BalanceDelta {
    /// The balance rises by the amount.
    Credit(Amount),
    /// The balance falls by the amount.
    Debit(Amount),
}

/// A change to one holder's balance of the token passed to
/// [`apply_balance_changes`](Bank::apply_balance_changes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BalanceChange<S: Spec> {
    /// Whose balance changes.
    pub holder: TokenHolder<S>,
    /// By how much, and which way.
    pub delta: BalanceDelta,
}

impl<S: Spec> Bank<S> {
    /// Applies `changes` to `token_id`'s balances, and returns the amount **burned**: the
    /// debits' sum less the credits'.
    ///
    /// It is the only way EVM value moves (Phase 7, D5): the EVM runs on a copy of the balances
    /// it read, and hands the differences here. The changes can never mint: the credits' sum
    /// must not exceed the debits', and what is debited and not credited (a contract that
    /// self-destructs to itself, EIP-6780) is burned, lowering the token's total supply by the
    /// same amount. Emits no event (the EVM emits its own).
    ///
    /// Works on any [`StateAccessor`]. The EVM passes its uncharged accessor, so this function
    /// is **priced by EVM gas**, not by state gas (P7-11): the caller charges for it.
    ///
    /// # Errors
    /// Checked in this order, all before the first write (a failed call changes nothing):
    /// - no such token ([`BankError::TokenNotFound`]);
    /// - a holder is the bank's module account ([`BankError::ModuleAccountAsHolder`]: reserved
    ///   fees are never an EVM balance);
    /// - a holder appears twice ([`BankError::DuplicateHolder`]);
    /// - the credits' sum exceeds the debits' ([`BankError::ChangesMint`]; also when a sum
    ///   overflows `u128`);
    /// - a debit exceeds the holder's balance ([`BankError::InsufficientBalance`]);
    /// - a credit overflows the holder's balance ([`BankError::BalanceOverflow`]);
    /// - the burned amount exceeds the total supply ([`BankError::SupplyUnderflow`]: corrupt
    ///   state);
    /// - a state access failed.
    pub fn apply_balance_changes(
        &mut self,
        token_id: &TokenId,
        changes: &[BalanceChange<S>],
        state: &mut impl StateAccessor,
    ) -> Result<Amount, BankError> {
        let mut token = self.read_token(token_id, state)?;
        let module_account = self.module_account();
        if changes.iter().any(|change| change.holder == module_account) {
            return Err(BankError::ModuleAccountAsHolder);
        }
        let mut seen = BTreeSet::new();
        for change in changes {
            let key = borsh::to_vec(&BalanceKey::new(change.holder, *token_id))
                .map_err(BankError::state)?;
            if !seen.insert(key) {
                return Err(BankError::DuplicateHolder {
                    holder: change.holder.to_string(),
                });
            }
        }

        let mut credits: u128 = 0;
        let mut debits: u128 = 0;
        let mut overflowed = false;
        for change in changes {
            let (sum, amount) = match change.delta {
                BalanceDelta::Credit(amount) => (&mut credits, amount),
                BalanceDelta::Debit(amount) => (&mut debits, amount),
            };
            match sum.checked_add(amount.get()) {
                Some(total) => *sum = total,
                None => {
                    *sum = u128::MAX;
                    overflowed = true;
                }
            }
        }
        if overflowed || credits > debits {
            return Err(BankError::ChangesMint {
                credits: Amount::new(credits),
                debits: Amount::new(debits),
            });
        }

        // Debits first, then credits, each in the order given; the new balances are kept for the
        // writes.
        let mut writes = Vec::with_capacity(changes.len());
        for change in changes {
            let BalanceDelta::Debit(amount) = change.delta else {
                continue;
            };
            let key = BalanceKey::new(change.holder, *token_id);
            let balance = self.read_balance(&key, state)?;
            let new_balance =
                balance
                    .checked_sub(amount)
                    .ok_or_else(|| BankError::InsufficientBalance {
                        holder: change.holder.to_string(),
                        token_id: token_id.to_string(),
                        balance,
                        amount,
                    })?;
            writes.push((key, balance != new_balance, new_balance));
        }
        for change in changes {
            let BalanceDelta::Credit(amount) = change.delta else {
                continue;
            };
            let key = BalanceKey::new(change.holder, *token_id);
            let new_balance = self
                .read_balance(&key, state)?
                .checked_add(amount)
                .ok_or_else(|| BankError::BalanceOverflow {
                    holder: change.holder.to_string(),
                    token_id: token_id.to_string(),
                })?;
            writes.push((key, amount != Amount::ZERO, new_balance));
        }

        // `credits <= debits` was checked, so this cannot underflow.
        let burned = Amount::new(debits.saturating_sub(credits));
        token.total_supply =
            token
                .total_supply
                .checked_sub(burned)
                .ok_or_else(|| BankError::SupplyUnderflow {
                    token_id: token_id.to_string(),
                })?;

        for (key, changed, balance) in writes {
            if changed {
                self.write_balance(&key, balance, state)?;
            }
        }
        if burned != Amount::ZERO {
            self.tokens
                .set(token_id, &token, state)
                .map_err(BankError::state)?;
        }
        Ok(burned)
    }
}

#[cfg(test)]
mod tests {
    use selendra_governance::{Governance, GovernanceConfig};
    use selendra_modules_api::test_utils::{TestRunner, TestSpec, standard_address};
    use selendra_modules_api::{DispatchCall, Genesis, Hooks, MessageCodec};

    use super::*;
    use crate::{BankConfig, GAS_TOKEN_ID};

    type S = TestSpec;

    #[derive(Clone, Default, DispatchCall, MessageCodec, Genesis, Hooks)]
    struct Rt<S: Spec> {
        governance: Governance<S>,
        bank: Bank<S>,
    }

    fn user(byte: u8) -> TokenHolder<S> {
        TokenHolder::User(standard_address::<S>(byte))
    }

    fn runner() -> TestRunner<S, Rt<S>> {
        let config = RtGenesisConfig {
            governance: GovernanceConfig {
                admin: standard_address::<S>(1),
            },
            bank: BankConfig {
                gas_token_balances: vec![(standard_address::<S>(1), Amount::new(1000))],
                tokens: Vec::new(),
            },
        };
        TestRunner::<S, Rt<S>>::new(Rt::default(), &config).unwrap()
    }

    fn change(holder: TokenHolder<S>, delta: BalanceDelta) -> BalanceChange<S> {
        BalanceChange { holder, delta }
    }

    /// A credit and a zero delta write nothing that is not a balance change: no entry for a
    /// zero credit, none for a zero balance.
    #[test]
    fn zero_deltas_create_no_entries() {
        let mut runner = runner();
        runner.query(|rt, state| {
            let key = |byte| BalanceKey::new(user(byte), GAS_TOKEN_ID);
            rt.bank
                .apply_balance_changes(
                    &GAS_TOKEN_ID,
                    &[
                        change(user(3), BalanceDelta::Credit(Amount::ZERO)),
                        change(user(4), BalanceDelta::Debit(Amount::ZERO)),
                    ],
                    state,
                )
                .unwrap();
            assert_eq!(rt.bank.balances.get(&key(3), state).unwrap(), None);
            assert_eq!(rt.bank.balances.get(&key(4), state).unwrap(), None);
            // A balance debited to zero is deleted, not stored as zero.
            rt.bank
                .apply_balance_changes(
                    &GAS_TOKEN_ID,
                    &[change(user(1), BalanceDelta::Debit(Amount::new(1000)))],
                    state,
                )
                .unwrap();
            assert_eq!(rt.bank.balances.get(&key(1), state).unwrap(), None);
            assert_eq!(
                rt.bank.total_supply(&GAS_TOKEN_ID, state).unwrap(),
                Some(Amount::ZERO)
            );
        });
    }

    /// Corrupt state (a balance above the supply, which the bank's functions never make): a
    /// credit that overflows the holder's balance, and a burn above the supply, are errors that
    /// write nothing.
    #[test]
    fn corrupt_state_is_an_error_not_a_write() {
        let mut runner = runner();
        runner.query(|rt, state| {
            // User 3 holds `u128::MAX` SEL although the supply is 1000.
            let seeded = BalanceKey::new(user(3), GAS_TOKEN_ID);
            rt.bank.balances.set(&seeded, &Amount::MAX, state).unwrap();
            let sender = BalanceKey::new(user(1), GAS_TOKEN_ID);
            let observe = |rt: &Rt<S>, state: &mut _| {
                (
                    rt.bank.balances.get(&sender, state).unwrap(),
                    rt.bank.balances.get(&seeded, state).unwrap(),
                    rt.bank
                        .read_token(&GAS_TOKEN_ID, state)
                        .unwrap()
                        .total_supply,
                )
            };
            let before = observe(rt, state);
            let error = rt
                .bank
                .apply_balance_changes(
                    &GAS_TOKEN_ID,
                    &[
                        change(user(1), BalanceDelta::Debit(Amount::new(10))),
                        change(user(3), BalanceDelta::Credit(Amount::new(10))),
                    ],
                    state,
                )
                .unwrap_err();
            assert!(matches!(error, BankError::BalanceOverflow { .. }));
            assert_eq!(observe(rt, state), before);

            // Debiting more than the supply: the balance covers it, the supply does not.
            let error = rt
                .bank
                .apply_balance_changes(
                    &GAS_TOKEN_ID,
                    &[change(user(3), BalanceDelta::Debit(Amount::new(2000)))],
                    state,
                )
                .unwrap_err();
            assert!(matches!(error, BankError::SupplyUnderflow { .. }));
            assert_eq!(observe(rt, state), before);
        });
    }
}
