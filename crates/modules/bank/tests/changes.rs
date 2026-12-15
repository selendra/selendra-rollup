//! `Bank::apply_balance_changes` (Phase 7, D5): every error with nothing written, the burn, a
//! credit and debit pair, zero deltas, the empty slice and the supply invariant.

mod common;

use common::*;
use proptest::prelude::*;
use selendra_bank::{BalanceChange, BalanceDelta, Bank, DerivedHolder, GAS_TOKEN_ID, TokenHolder};
use selendra_modules_api::{Amount, StateAccessor, TokenId};

fn credit(holder: TokenHolder<S>, amount: u128) -> BalanceChange<S> {
    BalanceChange {
        holder,
        delta: BalanceDelta::Credit(Amount::new(amount)),
    }
}

fn debit(holder: TokenHolder<S>, amount: u128) -> BalanceChange<S> {
    BalanceChange {
        holder,
        delta: BalanceDelta::Debit(Amount::new(amount)),
    }
}

fn derived() -> TokenHolder<S> {
    TokenHolder::Derived(DerivedHolder::new([9; 32]))
}

/// The SEL balances of `A`, `B`, `C`, the derived account and the module account, and the supply.
fn snapshot(bank: &Bank<S>, state: &mut impl StateAccessor) -> ([u128; 5], u128) {
    let holders = [user(A), user(B), user(C), derived(), bank.module_account()];
    let balances = holders.map(|h| bank.balance_of(h, &GAS_TOKEN_ID, state).unwrap().get());
    let supply = bank
        .total_supply(&GAS_TOKEN_ID, state)
        .unwrap()
        .unwrap()
        .get();
    (balances, supply)
}

#[test]
fn a_credit_and_a_debit_conserve_the_supply() {
    let mut runner = runner();
    runner.query(|rt, state| {
        let burned = rt
            .bank
            .apply_balance_changes(
                &GAS_TOKEN_ID,
                &[debit(user(A), 300), credit(user(C), 300)],
                state,
            )
            .unwrap();
        assert_eq!(burned, Amount::ZERO);
        assert_eq!(snapshot(&rt.bank, state), ([700, 500, 300, 0, 0], 1500));
    });
}

#[test]
fn what_is_not_credited_is_burned() {
    let mut runner = runner();
    runner.query(|rt, state| {
        let burned = rt
            .bank
            .apply_balance_changes(
                &GAS_TOKEN_ID,
                &[
                    debit(user(A), 300),
                    credit(user(C), 100),
                    debit(user(B), 500),
                    credit(derived(), 150),
                ],
                state,
            )
            .unwrap();
        assert_eq!(burned, Amount::new(550));
        // B's balance went to zero (its entry is deleted); the supply fell by exactly 550.
        assert_eq!(snapshot(&rt.bank, state), ([700, 0, 100, 150, 0], 950));
    });
}

#[test]
fn zero_deltas_and_the_empty_slice_change_nothing() {
    let mut runner = runner();
    runner.query(|rt, state| {
        let before = snapshot(&rt.bank, state);
        assert_eq!(
            rt.bank
                .apply_balance_changes(&GAS_TOKEN_ID, &[], state)
                .unwrap(),
            Amount::ZERO
        );
        let burned = rt
            .bank
            .apply_balance_changes(
                &GAS_TOKEN_ID,
                &[credit(user(C), 0), debit(user(A), 0), debit(user(B), 0)],
                state,
            )
            .unwrap();
        assert_eq!(burned, Amount::ZERO);
        assert_eq!(snapshot(&rt.bank, state), before);
    });
}

/// Every error leaves every balance and the supply as they were.
#[test]
fn every_error_writes_nothing() {
    let mut runner = runner();
    let other = create(&mut runner, B, "Other", 6, 10, &[]);
    runner.query(|rt, state| {
        let before = snapshot(&rt.bank, state);
        let module = rt.bank.module_account();
        let unknown = TokenId::new([7; 32]);
        // `(token, changes, error code)`, in the order the checks run.
        let cases: Vec<(TokenId, Vec<BalanceChange<S>>, &str)> = vec![
            (
                unknown,
                vec![debit(user(A), 1), credit(user(C), 1)],
                "token_not_found",
            ),
            (
                GAS_TOKEN_ID,
                vec![debit(user(A), 5), credit(module, 5)],
                "module_account_as_holder",
            ),
            (
                GAS_TOKEN_ID,
                vec![debit(module, 5)],
                "module_account_as_holder",
            ),
            (
                GAS_TOKEN_ID,
                vec![debit(user(A), 5), credit(user(A), 5)],
                "duplicate_holder",
            ),
            (
                GAS_TOKEN_ID,
                vec![credit(user(C), 1), credit(user(C), 1), debit(user(A), 9)],
                "duplicate_holder",
            ),
            (
                GAS_TOKEN_ID,
                vec![debit(user(A), 5), credit(user(C), 6)],
                "changes_mint",
            ),
            (GAS_TOKEN_ID, vec![credit(user(C), 1)], "changes_mint"),
            (
                GAS_TOKEN_ID,
                vec![
                    credit(user(A), u128::MAX),
                    credit(user(C), 1),
                    debit(user(B), 1),
                ],
                "changes_mint",
            ),
            (
                GAS_TOKEN_ID,
                vec![
                    debit(user(A), u128::MAX),
                    debit(user(B), 1),
                    credit(user(C), 1),
                ],
                "changes_mint",
            ),
            (
                GAS_TOKEN_ID,
                vec![debit(user(A), 1001), credit(user(C), 1001)],
                "insufficient_balance",
            ),
            (
                GAS_TOKEN_ID,
                vec![debit(user(C), 1), credit(user(A), 1)],
                "insufficient_balance",
            ),
            // The token exists but nobody holds it: the debit is more than the balance.
            (
                other,
                vec![debit(user(A), 1), credit(user(C), 1)],
                "insufficient_balance",
            ),
        ];
        for (token, changes, expected) in cases {
            let error = rt
                .bank
                .apply_balance_changes(&token, &changes, state)
                .unwrap_err();
            assert_eq!(code(&error), expected, "{changes:?}");
            assert_eq!(snapshot(&rt.bank, state), before, "{changes:?}");
        }
        assert_eq!(
            rt.bank.total_supply(&other, state).unwrap(),
            Some(Amount::new(10))
        );
    });
}

proptest! {
    /// After any applied changes the SEL balances still sum to the supply, and the supply fell by
    /// exactly what was burned.
    #[test]
    fn supply_matches_balances(
        moves in proptest::collection::vec((0usize..4, 0usize..4, 0u128..400, 0u128..400), 1..8)
    ) {
        let mut runner = runner();
        let holders = [user(A), user(B), user(C), derived()];
        runner.query(|rt, state| {
            for (from, to, take, give) in moves {
                let before = snapshot(&rt.bank, state);
                let mut changes = vec![debit(holders[from], take)];
                if to != from {
                    changes.push(credit(holders[to], give));
                }
                match rt.bank.apply_balance_changes(&GAS_TOKEN_ID, &changes, state) {
                    Ok(burned) => {
                        let after = snapshot(&rt.bank, state);
                        prop_assert_eq!(after.1, before.1 - burned.get());
                        prop_assert_eq!(after.0.iter().sum::<u128>(), after.1);
                    }
                    Err(_) => prop_assert_eq!(snapshot(&rt.bank, state), before),
                }
            }
            Ok(())
        })?;
    }
}
