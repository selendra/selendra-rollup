//! The bank's gas paths (`module_account`, `reserve_from`, `release_to`, `burn_from_module`): the
//! fee enforcer's way to move fees. A failed call writes nothing; no events.
//!
//! Upstream `capability_test.rs` (`sov-bank/tests/integration/capability_test.rs`:15, :64, :157,
//! :208, :292, :336) is S13's: all six go through the real gas enforcer (gas price, priority
//! fee, `max_fee` against `gas_limit * price`). Their bank-level part, a payer with too little or
//! no balance cannot reserve (:208, :292), is `reserve_needs_the_balance`, which covers a payer
//! with no balance entry at all too.

mod common;

use common::*;
use selendra_bank::{Bank, DerivedHolder, GAS_TOKEN_ID, TokenHolder};
use selendra_modules_api::{Amount, InfallibleStateAccessor, ModuleId, StateAccessor};

/// Every holder the tests use, with the module account.
fn holders(bank: &Bank<S>) -> [TokenHolder<S>; 4] {
    [user(A), user(B), user(C), bank.module_account()]
}

/// `(balances of holders(), supply)` of SEL.
fn snapshot(bank: &Bank<S>, state: &mut impl StateAccessor) -> ([u128; 4], u128) {
    let balances = holders(bank).map(|h| bank.balance_of(h, &GAS_TOKEN_ID, state).unwrap().get());
    let supply = bank
        .total_supply(&GAS_TOKEN_ID, state)
        .unwrap()
        .unwrap()
        .get();
    (balances, supply)
}

#[test]
fn module_account_is_the_banks_id() {
    let bank = Bank::<S>::default();
    assert_eq!(
        bank.module_account(),
        TokenHolder::Module(ModuleId::from_name("bank"))
    );
    assert_eq!(
        bank.module_account().to_string(),
        "module_1hudzpucnkw7pzx8eye8am5g00y7xtduwfr5dcuepvnkhwrkwa07shpzs2t"
    );
}

#[test]
fn reserve_and_release_move_coins_through_the_module_account() {
    let mut runner = runner();
    runner.query(|rt, state| {
        let module = rt.bank.module_account();
        rt.bank
            .reserve_from(user(A), coins(300, GAS_TOKEN_ID), state)
            .unwrap();
        assert_eq!(snapshot(&rt.bank, state), ([700, 500, 0, 300], 1500));
        rt.bank
            .release_to(user(C), coins(120, GAS_TOKEN_ID), state)
            .unwrap();
        assert_eq!(snapshot(&rt.bank, state), ([700, 500, 120, 180], 1500));
        // The whole remainder: the module account's entry goes to zero.
        rt.bank
            .release_to(user(A), coins(180, GAS_TOKEN_ID), state)
            .unwrap();
        assert_eq!(snapshot(&rt.bank, state), ([880, 500, 120, 0], 1500));
        assert_eq!(
            rt.bank.balance_of(module, &GAS_TOKEN_ID, state).unwrap(),
            Amount::ZERO
        );
    });
}

#[test]
fn reserve_needs_the_balance() {
    let mut runner = runner();
    runner.query(|rt, state| {
        let before = snapshot(&rt.bank, state);
        // Too little (A has 1000) and none at all (C has no balance entry).
        for payer in [user(A), user(C)] {
            let amount = if payer == user(A) { 1001 } else { 1 };
            let error = rt
                .bank
                .reserve_from(payer, coins(amount, GAS_TOKEN_ID), state)
                .unwrap_err();
            assert_eq!(code(&error), "insufficient_balance");
            assert!(error.to_string().contains(&payer.to_string()));
            assert_eq!(snapshot(&rt.bank, state), before);
        }
    });
}

#[test]
fn release_more_than_reserved_fails() {
    let mut runner = runner();
    runner.query(|rt, state| {
        rt.bank
            .reserve_from(user(A), coins(50, GAS_TOKEN_ID), state)
            .unwrap();
        let before = snapshot(&rt.bank, state);
        let error = rt
            .bank
            .release_to(user(B), coins(51, GAS_TOKEN_ID), state)
            .unwrap_err();
        assert_eq!(code(&error), "insufficient_balance");
        assert!(
            error
                .to_string()
                .contains(&rt.bank.module_account().to_string())
        );
        assert_eq!(snapshot(&rt.bank, state), before);
    });
}

#[test]
fn burn_from_module_lowers_supply() {
    let mut runner = runner();
    runner.query(|rt, state| {
        rt.bank
            .reserve_from(user(A), coins(300, GAS_TOKEN_ID), state)
            .unwrap();
        rt.bank
            .burn_from_module(coins(100, GAS_TOKEN_ID), state)
            .unwrap();
        assert_eq!(snapshot(&rt.bank, state), ([700, 500, 0, 200], 1400));
        rt.bank
            .burn_from_module(coins(200, GAS_TOKEN_ID), state)
            .unwrap();
        assert_eq!(snapshot(&rt.bank, state), ([700, 500, 0, 0], 1200));
    });
}

#[test]
fn burn_from_module_rejections() {
    let mut runner = runner();
    let unknown = create(&mut runner, B, "Other", 6, 10, &[]);
    runner.query(|rt, state| {
        rt.bank
            .reserve_from(user(A), coins(30, GAS_TOKEN_ID), state)
            .unwrap();
        let before = snapshot(&rt.bank, state);
        let error = rt
            .bank
            .burn_from_module(coins(31, GAS_TOKEN_ID), state)
            .unwrap_err();
        assert_eq!(code(&error), "insufficient_balance");
        assert_eq!(snapshot(&rt.bank, state), before);
        // A token that exists, which the module account holds none of.
        let error = rt
            .bank
            .burn_from_module(coins(1, unknown), state)
            .unwrap_err();
        assert_eq!(code(&error), "insufficient_balance");
        let error = rt
            .bank
            .burn_from_module(coins(1, selendra_modules_api::TokenId::new([7; 32])), state)
            .unwrap_err();
        assert_eq!(code(&error), "token_not_found");
        assert_eq!(snapshot(&rt.bank, state), before);
        assert_eq!(
            rt.bank.total_supply(&unknown, state).unwrap(),
            Some(Amount::new(10))
        );
    });
}

#[test]
fn zero_amounts_write_nothing() {
    let mut runner = runner();
    runner.query(|rt, state| {
        let before = snapshot(&rt.bank, state);
        rt.bank
            .reserve_from(user(C), coins(0, GAS_TOKEN_ID), state)
            .unwrap();
        rt.bank
            .release_to(user(C), coins(0, GAS_TOKEN_ID), state)
            .unwrap();
        rt.bank
            .burn_from_module(coins(0, GAS_TOKEN_ID), state)
            .unwrap();
        assert_eq!(snapshot(&rt.bank, state), before);
        // A zero burn of a token that does not exist is still an error.
        let unknown = selendra_modules_api::TokenId::new([7; 32]);
        let error = rt
            .bank
            .burn_from_module(coins(0, unknown), state)
            .unwrap_err();
        assert_eq!(code(&error), "token_not_found");
    });
}

/// Plan D4: a SEL reservation, a partial burn, a refund and the reward; the balances always sum
/// to the supply, which fell by exactly the burned amount.
#[test]
fn supply_matches_balances_after_reserve_release_burn() {
    let mut runner = runner();
    let derived = TokenHolder::Derived(DerivedHolder::new([9; 32]));
    runner.query(|rt, state| {
        let all = |bank: &Bank<S>, state: &mut _| -> (u128, u128) {
            let mut sum = 0u128;
            for holder in [user(A), user(B), user(C), derived, bank.module_account()] {
                sum += bank.balance_of(holder, &GAS_TOKEN_ID, state).unwrap().get();
            }
            (
                sum,
                bank.total_supply(&GAS_TOKEN_ID, state)
                    .unwrap()
                    .unwrap()
                    .get(),
            )
        };
        assert_eq!(all(&rt.bank, state), (1500, 1500));
        rt.bank
            .reserve_from(user(A), coins(400, GAS_TOKEN_ID), state)
            .unwrap();
        assert_eq!(all(&rt.bank, state), (1500, 1500));
        rt.bank
            .burn_from_module(coins(40, GAS_TOKEN_ID), state)
            .unwrap();
        assert_eq!(all(&rt.bank, state), (1460, 1460));
        rt.bank
            .release_to(user(A), coins(100, GAS_TOKEN_ID), state)
            .unwrap();
        assert_eq!(all(&rt.bank, state), (1460, 1460));
        rt.bank
            .release_to(user(C), coins(260, GAS_TOKEN_ID), state)
            .unwrap();
        assert_eq!(all(&rt.bank, state), (1460, 1460));
        assert_eq!(
            rt.bank
                .balance_of(rt.bank.module_account(), &GAS_TOKEN_ID, state)
                .unwrap(),
            Amount::ZERO
        );
        assert_eq!(snapshot(&rt.bank, state), ([700, 500, 260, 0], 1460));
    });
}

/// Compile-level: the gas paths take any infallible accessor (a `BlockState`), not only a
/// metered one.
#[allow(dead_code)]
fn gas_paths_take_an_infallible_accessor<A: InfallibleStateAccessor>(
    bank: &mut Bank<S>,
    state: &mut A,
) {
    let _ = bank.reserve_from(user(A), coins(1, GAS_TOKEN_ID), state);
    let _ = bank.release_to(user(A), coins(1, GAS_TOKEN_ID), state);
    let _ = bank.burn_from_module(coins(1, GAS_TOKEN_ID), state);
    let _ = bank.balance_of(user(A), &GAS_TOKEN_ID, state);
}

/// Review finding (S5 #1): reserving from or releasing to the module account itself used to
/// return `Ok` and move nothing (`transfer_from`'s `from == to` shortcut). Both now fail
/// `module_account_as_holder` and change nothing.
#[test]
fn module_account_cannot_reserve_from_or_release_to_itself() {
    let mut runner = runner();
    runner.query(|rt, state| {
        let module = rt.bank.module_account();
        rt.bank
            .reserve_from(user(A), coins(100, GAS_TOKEN_ID), state)
            .unwrap();
        let before = snapshot(&rt.bank, state);
        assert_eq!(before.0[3], 100);
        let error = rt
            .bank
            .reserve_from(module, coins(10, GAS_TOKEN_ID), state)
            .unwrap_err();
        assert_eq!(code(&error), "module_account_as_holder");
        let error = rt
            .bank
            .release_to(module, coins(10, GAS_TOKEN_ID), state)
            .unwrap_err();
        assert_eq!(code(&error), "module_account_as_holder");
        assert_eq!(snapshot(&rt.bank, state), before);
    });
}
