//! The bank's supply invariant (per token, the sum of its balances equals its total supply) at
//! the 18-decimal extremes and over random operation sequences.

mod common;

use std::collections::BTreeMap;

use common::*;
use proptest::prelude::*;
use selendra_bank::{Bank, CallMessage, DerivedHolder, GAS_TOKEN_ID, TokenHolder};
use selendra_modules_api::{Amount, TokenId};

fn balance(runner: &mut Runner, holder: TokenHolder<S>, token: TokenId) -> u128 {
    runner
        .query(|rt, state| rt.bank.balance_of(holder, &token, state))
        .unwrap()
        .get()
}

fn supply(runner: &mut Runner, token: TokenId) -> u128 {
    runner
        .query(|rt, state| rt.bank.total_supply(&token, state))
        .unwrap()
        .unwrap()
        .get()
}

fn mint(runner: &mut Runner, sender: u8, token: TokenId, amount: u128, to: u8) -> String {
    let result = call(
        runner,
        sender,
        CallMessage::Mint {
            coins: coins(amount, token),
            mint_to_address: addr(to),
        },
    );
    error_code(result)
}

/// The error code a call reverted with, `""` if it committed.
fn error_code(result: selendra_modules_api::test_utils::CallResult<S>) -> String {
    if result.is_committed() {
        return String::new();
    }
    let selendra_modules_api::test_utils::CallResult { outcome, .. } = result;
    let selendra_state::metered::PhaseOutcome::Reverted(
        selendra_state::metered::RevertReason::Module(error),
    ) = outcome
    else {
        panic!("not reverted by the module")
    };
    error.error_detail().unwrap()["error_code"]
        .as_str()
        .unwrap()
        .to_owned()
}

/// SEL minted by the governance admin until the supply is `Amount::MAX`: balances split across
/// two holders, then one holder holding everything.
#[test]
fn mint_up_to_amount_max() {
    let mut runner = runner();
    // SEL starts at 1500 (A 1000, B 500).
    let half = u128::MAX / 2;
    assert_eq!(mint(&mut runner, A, GAS_TOKEN_ID, half, C), "");
    assert_eq!(
        mint(&mut runner, A, GAS_TOKEN_ID, u128::MAX - 1500 - half, B),
        ""
    );
    assert_eq!(supply(&mut runner, GAS_TOKEN_ID), u128::MAX);
    assert_eq!(balance(&mut runner, user(A), GAS_TOKEN_ID), 1000);
    assert_eq!(balance(&mut runner, user(C), GAS_TOKEN_ID), half);
    assert_eq!(
        balance(&mut runner, user(B), GAS_TOKEN_ID),
        u128::MAX - 1000 - half
    );
    // Everything to one holder.
    for from in [A, B] {
        let all = balance(&mut runner, user(from), GAS_TOKEN_ID);
        call(
            &mut runner,
            from,
            CallMessage::Transfer {
                to: addr(C),
                coins: coins(all, GAS_TOKEN_ID),
            },
        )
        .expect_committed();
    }
    assert_eq!(balance(&mut runner, user(C), GAS_TOKEN_ID), u128::MAX);
    assert_eq!(supply(&mut runner, GAS_TOKEN_ID), u128::MAX);
}

/// One more base unit fails `supply_overflow` and changes nothing, for SEL and for an
/// 18-decimal token with no cap.
#[test]
fn mint_past_amount_max_writes_nothing() {
    let mut runner = runner();
    let token = create(&mut runner, A, "Wide", 18, 5, &[A]);
    for (token, minter, start) in [(GAS_TOKEN_ID, A, 1500u128), (token, A, 5)] {
        assert_eq!(mint(&mut runner, minter, token, u128::MAX - start, B), "");
        let before = (
            supply(&mut runner, token),
            balance(&mut runner, user(A), token),
            balance(&mut runner, user(B), token),
        );
        assert_eq!(before.0, u128::MAX);
        for amount in [1, u128::MAX] {
            assert_eq!(
                mint(&mut runner, minter, token, amount, C),
                "supply_overflow"
            );
        }
        assert_eq!(
            before,
            (
                supply(&mut runner, token),
                balance(&mut runner, user(A), token),
                balance(&mut runner, user(B), token),
            )
        );
        assert_eq!(balance(&mut runner, user(C), token), 0);
    }
}

/// A holder receives until its balance is exactly `Amount::MAX`, the whole supply. A balance
/// overflow is then unreachable through the bank: a transfer needs a sender holding coins, and
/// all of them are the receiver's (the balances sum to the supply, at most `u128::MAX`).
#[test]
fn transfer_up_to_amount_max() {
    let mut runner = runner();
    let token = create(&mut runner, A, "Wide", 18, u128::MAX, &[]);
    let half = u128::MAX / 2;
    for amount in [half, u128::MAX - half] {
        call(
            &mut runner,
            A,
            CallMessage::Transfer {
                to: addr(C),
                coins: coins(amount, token),
            },
        )
        .expect_committed();
    }
    assert_eq!(balance(&mut runner, user(C), token), u128::MAX);
    assert_eq!(balance(&mut runner, user(A), token), 0);
    assert_eq!(supply(&mut runner, token), u128::MAX);
    // Nobody else holds any, so nobody can send C more; C may still send itself the lot.
    let result = call(
        &mut runner,
        A,
        CallMessage::Transfer {
            to: addr(C),
            coins: coins(1, token),
        },
    );
    assert!(!result.is_committed());
    assert_eq!(error_code(result), "insufficient_balance");
    call(
        &mut runner,
        C,
        CallMessage::Transfer {
            to: addr(C),
            coins: coins(u128::MAX, token),
        },
    )
    .expect_committed();
    assert_eq!(balance(&mut runner, user(C), token), u128::MAX);
}

#[test]
fn burn_at_the_extremes() {
    let mut runner = runner();
    let whole = create(&mut runner, C, "Whole", 18, u128::MAX, &[]);
    let short = create(&mut runner, C, "Short", 18, u128::MAX - 1, &[]);
    let full = create(&mut runner, C, "Full", 18, u128::MAX, &[]);
    // One unit short: nothing written.
    let result = call(
        &mut runner,
        C,
        CallMessage::Burn {
            coins: coins(u128::MAX, short),
        },
    );
    assert!(!result.is_committed());
    assert_eq!(balance(&mut runner, user(C), short), u128::MAX - 1);
    assert_eq!(supply(&mut runner, short), u128::MAX - 1);
    // The whole supply, to zero.
    call(
        &mut runner,
        C,
        CallMessage::Burn {
            coins: coins(u128::MAX, whole),
        },
    )
    .expect_committed();
    assert_eq!(balance(&mut runner, user(C), whole), 0);
    assert_eq!(supply(&mut runner, whole), 0);
    // From the module account.
    runner.query(|rt, state| {
        rt.bank
            .reserve_from(user(C), coins(u128::MAX - 1, short), state)
            .unwrap();
        let error = rt
            .bank
            .burn_from_module(coins(u128::MAX, short), state)
            .unwrap_err();
        assert_eq!(code(&error), "insufficient_balance");
        assert_eq!(
            rt.bank.total_supply(&short, state).unwrap(),
            Some(Amount::new(u128::MAX - 1))
        );
        rt.bank
            .burn_from_module(coins(u128::MAX - 1, short), state)
            .unwrap();
        assert_eq!(
            rt.bank.total_supply(&short, state).unwrap(),
            Some(Amount::ZERO)
        );
        assert_eq!(
            rt.bank
                .balance_of(rt.bank.module_account(), &short, state)
                .unwrap(),
            Amount::ZERO
        );
        // The whole of `u128::MAX` through the module account.
        rt.bank
            .reserve_from(user(C), coins(u128::MAX, full), state)
            .unwrap();
        rt.bank
            .burn_from_module(coins(u128::MAX, full), state)
            .unwrap();
        assert_eq!(
            rt.bank.total_supply(&full, state).unwrap(),
            Some(Amount::ZERO)
        );
        assert_eq!(
            rt.bank
                .balance_of(rt.bank.module_account(), &full, state)
                .unwrap(),
            Amount::ZERO
        );
        assert_eq!(
            rt.bank.balance_of(user(C), &full, state).unwrap(),
            Amount::ZERO
        );
    });
}

// -------------------------------------------------------------------------------------------
// The model-based test

const HOLDERS: usize = 5;
const TOKENS: usize = 2;

/// An operation, its amount of type `A`: [`Amt`] as generated, `u128` once resolved.
#[derive(Debug, Clone)]
enum Op<A> {
    Mint {
        token: usize,
        to: usize,
        amount: A,
        admin: bool,
    },
    Transfer {
        token: usize,
        from: usize,
        to: usize,
        amount: A,
    },
    Burn {
        token: usize,
        owner: usize,
        amount: A,
    },
    Reserve {
        token: usize,
        payer: usize,
        amount: A,
    },
    Release {
        token: usize,
        to: usize,
        amount: A,
    },
    BurnFromModule {
        token: usize,
        amount: A,
    },
}

/// An amount, resolved against the model when the operation runs.
#[derive(Debug, Clone, Copy)]
enum Amt {
    Literal(u128),
    /// The source holder's exact balance.
    Balance,
    /// The source holder's balance plus one (saturating).
    BalancePlusOne,
    /// The mint headroom: `u128::MAX - supply`.
    Headroom,
    /// The headroom plus one (saturating).
    HeadroomPlusOne,
}

fn amount() -> impl Strategy<Value = Amt> {
    prop_oneof![
        3 => prop_oneof![
            0..=1_000u128,
            (u128::MAX - 1_000)..=u128::MAX,
            any::<u128>()
        ]
        .prop_map(Amt::Literal),
        1 => Just(Amt::Balance),
        1 => Just(Amt::BalancePlusOne),
        1 => Just(Amt::Headroom),
        1 => Just(Amt::HeadroomPlusOne),
    ]
}

fn op() -> impl Strategy<Value = Op<Amt>> {
    let token = 0..TOKENS;
    let holder = 0..HOLDERS;
    prop_oneof![
        (
            token.clone(),
            holder.clone(),
            amount(),
            prop::bool::weighted(0.8)
        )
            .prop_map(|(token, to, amount, admin)| Op::Mint {
                token,
                to,
                amount,
                admin
            }),
        (token.clone(), holder.clone(), holder.clone(), amount()).prop_map(
            |(token, from, to, amount)| Op::Transfer {
                token,
                from,
                to,
                amount
            }
        ),
        (token.clone(), holder.clone(), amount()).prop_map(|(token, owner, amount)| Op::Burn {
            token,
            owner,
            amount
        }),
        (token.clone(), holder.clone(), amount()).prop_map(|(token, payer, amount)| Op::Reserve {
            token,
            payer,
            amount
        }),
        (token.clone(), holder, amount()).prop_map(|(token, to, amount)| Op::Release {
            token,
            to,
            amount
        }),
        (token, amount()).prop_map(|(token, amount)| Op::BurnFromModule { token, amount }),
    ]
}

/// Holder index 3 is the module account.
const MODULE: usize = 3;

#[derive(Debug, PartialEq, Eq)]
struct Model {
    balances: BTreeMap<(usize, usize), u128>,
    supply: [u128; TOKENS],
}

impl Model {
    /// The operation with its amount made concrete, from the balances and supply now.
    fn resolve(&self, op: &Op<Amt>) -> Op<u128> {
        let (token, source) = match *op {
            Op::Mint { token, to, .. } => (token, to),
            Op::Transfer { token, from, .. } => (token, from),
            Op::Burn { token, owner, .. } => (token, owner),
            Op::Reserve { token, payer, .. } => (token, payer),
            Op::Release { token, .. } | Op::BurnFromModule { token, .. } => (token, MODULE),
        };
        let headroom = u128::MAX - self.supply[token];
        let balance = self.balance(source, token);
        let resolve = |amount: Amt| match amount {
            Amt::Literal(value) => value,
            Amt::Balance => balance,
            Amt::BalancePlusOne => balance.saturating_add(1),
            Amt::Headroom => headroom,
            Amt::HeadroomPlusOne => headroom.saturating_add(1),
        };
        match *op {
            Op::Mint {
                token,
                to,
                amount,
                admin,
            } => Op::Mint {
                token,
                to,
                amount: resolve(amount),
                admin,
            },
            Op::Transfer {
                token,
                from,
                to,
                amount,
            } => Op::Transfer {
                token,
                from,
                to,
                amount: resolve(amount),
            },
            Op::Burn {
                token,
                owner,
                amount,
            } => Op::Burn {
                token,
                owner,
                amount: resolve(amount),
            },
            Op::Reserve {
                token,
                payer,
                amount,
            } => Op::Reserve {
                token,
                payer,
                amount: resolve(amount),
            },
            Op::Release { token, to, amount } => Op::Release {
                token,
                to,
                amount: resolve(amount),
            },
            Op::BurnFromModule { token, amount } => Op::BurnFromModule {
                token,
                amount: resolve(amount),
            },
        }
    }

    fn balance(&self, holder: usize, token: usize) -> u128 {
        self.balances.get(&(holder, token)).copied().unwrap_or(0)
    }

    fn set(&mut self, holder: usize, token: usize, value: u128) {
        if value == 0 {
            self.balances.remove(&(holder, token));
        } else {
            self.balances.insert((holder, token), value);
        }
    }

    /// Whether the operation succeeds; applies it if so, else changes nothing.
    fn apply(&mut self, op: &Op<u128>) -> bool {
        match *op {
            Op::Mint {
                token,
                to,
                amount,
                admin,
            } => {
                let Some(supply) = self.supply[token].checked_add(amount) else {
                    return false;
                };
                let Some(balance) = self.balance(to, token).checked_add(amount) else {
                    return false;
                };
                if !admin {
                    return false;
                }
                self.supply[token] = supply;
                self.set(to, token, balance);
                true
            }
            Op::Transfer {
                token,
                from,
                to,
                amount,
            } => self.transfer(token, from, to, amount),
            Op::Reserve {
                token,
                payer,
                amount,
            } => payer != MODULE && self.transfer(token, payer, MODULE, amount),
            Op::Release { token, to, amount } => {
                to != MODULE && self.transfer(token, MODULE, to, amount)
            }
            Op::Burn {
                token,
                owner,
                amount,
            } => self.burn(token, owner, amount),
            Op::BurnFromModule { token, amount } => self.burn(token, MODULE, amount),
        }
    }

    fn transfer(&mut self, token: usize, from: usize, to: usize, amount: u128) -> bool {
        let Some(new_from) = self.balance(from, token).checked_sub(amount) else {
            return false;
        };
        if from == to || amount == 0 {
            return true;
        }
        let Some(new_to) = self.balance(to, token).checked_add(amount) else {
            return false;
        };
        self.set(from, token, new_from);
        self.set(to, token, new_to);
        true
    }

    fn burn(&mut self, token: usize, owner: usize, amount: u128) -> bool {
        let Some(new_balance) = self.balance(owner, token).checked_sub(amount) else {
            return false;
        };
        let Some(new_supply) = self.supply[token].checked_sub(amount) else {
            return false;
        };
        self.set(owner, token, new_balance);
        self.supply[token] = new_supply;
        true
    }
}

fn run_sequence(ops: &[Op<Amt>]) {
    let mut runner = runner();
    // An 18-decimal token with admin `A`, no cap, 1000 coins for `A`.
    let token = create(&mut runner, A, "Model", 18, 1000, &[A]);
    let tokens = [GAS_TOKEN_ID, token];
    let derived = TokenHolder::Derived(DerivedHolder::new([9; 32]));
    let mut model = Model {
        balances: BTreeMap::from([((0, 0), 1000), ((1, 0), 500), ((0, 1), 1000)]),
        supply: [1500, 1000],
    };
    runner.query(|rt, state| {
        let holders = [user(A), user(B), user(C), rt.bank.module_account(), derived];
        for op in ops {
            let op = &model.resolve(op);
            let predicted = model.apply(op);
            let bank: &mut Bank<S> = &mut rt.bank;
            let actual = match *op {
                Op::Mint {
                    token,
                    to,
                    amount,
                    admin,
                } => {
                    let authorizer = if admin { user(A) } else { user(B) };
                    bank.mint(authorizer, coins(amount, tokens[token]), holders[to], state)
                }
                Op::Transfer {
                    token,
                    from,
                    to,
                    amount,
                } => bank.transfer_from(
                    holders[from],
                    holders[to],
                    coins(amount, tokens[token]),
                    state,
                ),
                Op::Burn {
                    token,
                    owner,
                    amount,
                } => bank.burn(holders[owner], coins(amount, tokens[token]), state),
                Op::Reserve {
                    token,
                    payer,
                    amount,
                } => bank.reserve_from(holders[payer], coins(amount, tokens[token]), state),
                Op::Release { token, to, amount } => {
                    bank.release_to(holders[to], coins(amount, tokens[token]), state)
                }
                Op::BurnFromModule { token, amount } => {
                    bank.burn_from_module(coins(amount, tokens[token]), state)
                }
            };
            assert_eq!(actual.is_ok(), predicted, "{op:?}: {actual:?}");
            for (t, token_id) in tokens.iter().enumerate() {
                let mut sum = 0u128;
                for (h, holder) in holders.iter().enumerate() {
                    let balance = bank.balance_of(*holder, token_id, state).unwrap().get();
                    assert_eq!(balance, model.balance(h, t), "{op:?}: holder {h} token {t}");
                    sum += balance;
                }
                let supply = bank.total_supply(token_id, state).unwrap().unwrap().get();
                assert_eq!(supply, model.supply[t], "{op:?}: supply of token {t}");
                assert_eq!(
                    sum, supply,
                    "{op:?}: balances sum to the supply of token {t}"
                );
            }
        }
    });
}

proptest! {
    #[test]
    fn supply_invariant_proptest(ops in prop::collection::vec(op(), 0..=64)) {
        run_sequence(&ops);
    }
}
