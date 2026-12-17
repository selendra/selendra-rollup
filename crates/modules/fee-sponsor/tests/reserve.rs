//! `reserve` and `refund`: the checks, the accounting, and that a refused call changes nothing.

mod common;

use common::*;
use selendra_bank::GAS_TOKEN_ID;
use selendra_fee_sponsor::{CallMessage, FeeSponsorError, PayeeRule, Terms, Usage};
use selendra_modules_api::{CallTarget, PriorityFeeBips, SponsorshipId};

/// A sponsorship of `O` in SEL with `deposit`, the terms `change` makes of the default ones
/// (`All` payees, `max_fee` 100, no tips).
fn sponsorship_with(
    runner: &mut Runner,
    deposit: u128,
    change: impl FnOnce(&mut Terms<S>),
) -> SponsorshipId {
    let mut t = terms(PayeeRule::All);
    change(&mut t);
    create(runner, t, deposit)
}

fn pause(runner: &mut Runner, id: SponsorshipId) {
    call(runner, O, CallMessage::Pause { sponsorship_id: id }).expect_committed();
}

#[test]
fn reserve_takes_the_fee_from_the_budget_into_the_banks_account() {
    let mut runner = runner();
    let id = sponsorship_with(&mut runner, 1_000, |_| {});
    let supply = runner.query(|rt, state| snapshot(rt, state, id, P)).supply;
    reserve(&mut runner, id, P, &details(id, 60, 0)).unwrap();
    assert_eq!(budget(&mut runner, id), Some(940));
    assert_eq!(balance(&mut runner, module_account(), None), 940);
    assert_eq!(balance(&mut runner, bank_account(), None), 60);
    // No account limits: no usage is kept.
    assert_eq!(usage(&mut runner, id, P), None);
    assert_eq!(
        runner.query(|rt, state| snapshot(rt, state, id, P)).supply,
        supply
    );
}

#[test]
fn policy_checks_at_each_boundary() {
    let mut runner = runner();
    let id = sponsorship_with(&mut runner, 10_000, |t| {
        t.policy.max_fee = amount(100);
        t.policy.max_priority_fee_bips = PriorityFeeBips(50);
        t.policy.max_gas_price = Some(gas_price(3));
        t.policy.gas_limit = Some(gas(7));
    });
    let with_limit = |max_fee: u128, tip: u64, limit: Option<[u64; 2]>| {
        let mut d = details(id, max_fee, tip);
        d.gas_limit = limit.map(Into::into);
        d
    };
    let try_it = |runner: &mut Runner, d: &selendra_modules_api::TxDetails<S>, price: [u128; 2]| {
        let price = [amount(price[0]), amount(price[1])].into();
        runner.query(|rt, state| reserve_full(rt, state, id, P, TARGET, d, price, 5))
    };
    let ok = with_limit(100, 50, Some([7, 7]));
    try_it(&mut runner, &ok, [3, 3]).unwrap();

    // max_fee: one past the limit.
    let error = try_it(&mut runner, &with_limit(101, 50, Some([7, 7])), [3, 3]).unwrap_err();
    assert_eq!(
        error,
        FeeSponsorError::MaxFeeAbovePolicy {
            max_fee: amount(101),
            limit: amount(100)
        }
    );
    // The tip.
    let error = try_it(&mut runner, &with_limit(100, 51, Some([7, 7])), [3, 3]).unwrap_err();
    assert_eq!(
        error,
        FeeSponsorError::TipAboveCap {
            max_priority_fee_bips: 51,
            cap: 50
        }
    );
    // The gas price, each dimension.
    for price in [[4, 3], [3, 4]] {
        let error = try_it(&mut runner, &ok, price).unwrap_err();
        assert_eq!(error, FeeSponsorError::GasPriceAbovePolicy, "{price:?}");
    }
    for price in [[2, 3], [3, 0], [0, 0]] {
        try_it(&mut runner, &ok, price).unwrap();
    }
    // The gas limit, each dimension, and a missing one.
    for limit in [[8, 7], [7, 8]] {
        let error = try_it(&mut runner, &with_limit(100, 50, Some(limit)), [3, 3]).unwrap_err();
        assert_eq!(error, FeeSponsorError::GasLimitAbovePolicy, "{limit:?}");
    }
    let error = try_it(&mut runner, &with_limit(100, 50, None), [3, 3]).unwrap_err();
    assert_eq!(error, FeeSponsorError::GasLimitRequired);
    try_it(&mut runner, &with_limit(100, 50, Some([0, 7])), [3, 3]).unwrap();
    // Without caps in the policy, any price and limit (or none) passes.
    let open = sponsorship_with(&mut runner, 10_000, |_| {});
    let mut d = details(open, 100, 0);
    d.gas_limit = Some(gas(u64::MAX));
    runner
        .query(|rt, state| reserve_full(rt, state, open, P, TARGET, &d, gas_price(u128::MAX), 5))
        .unwrap();
    d.gas_limit = None;
    try_reserve_at(&mut runner, open, P, &d, 5).unwrap();
}

#[test]
fn tip_above_the_cap_is_refused() {
    let mut runner = runner();
    // A cap of 0: no tips at all.
    let none = sponsorship_with(&mut runner, 1_000, |_| {});
    try_reserve_at(&mut runner, none, P, &details(none, 10, 0), 5).unwrap();
    let error = try_reserve_at(&mut runner, none, P, &details(none, 10, 1), 5).unwrap_err();
    assert_eq!(
        error,
        FeeSponsorError::TipAboveCap {
            max_priority_fee_bips: 1,
            cap: 0
        }
    );
    // The highest cap a sponsorship may have: 100% of the base fee.
    let full = sponsorship_with(&mut runner, 1_000, |t| {
        t.policy.max_priority_fee_bips = PriorityFeeBips(10_000);
    });
    try_reserve_at(&mut runner, full, P, &details(full, 10, 10_000), 5).unwrap();
    assert_eq!(
        try_reserve_at(&mut runner, full, P, &details(full, 10, 10_001), 5)
            .map_err(|error| code_of(&error)),
        Err("tip_above_cap".to_owned())
    );
}

#[test]
fn payees_and_targets() {
    let mut runner = runner();
    let all = sponsorship_with(&mut runner, 1_000, |_| {});
    let listed = create(&mut runner, terms(PayeeRule::Listed), 1_000);
    // `All`: any account.
    for account in [P, Q, X] {
        try_reserve_at(&mut runner, all, account, &details(all, 1, 0), 5).unwrap();
    }
    // `Listed`: only listed ones, and a removed one is refused again.
    let try_listed = |runner: &mut Runner, account: u8| {
        try_reserve_at(runner, listed, account, &details(listed, 1, 0), 5)
    };
    let not_a_payee = |account: u8| FeeSponsorError::NotAPayee {
        account: addr(account).to_string(),
    };
    assert_eq!(try_listed(&mut runner, P), Err(not_a_payee(P)));
    call(
        &mut runner,
        O,
        CallMessage::AddPayees {
            sponsorship_id: listed,
            payees: safe(&[addr(P)]),
        },
    )
    .expect_committed();
    assert_eq!(try_listed(&mut runner, P), Ok(()));
    assert_eq!(try_listed(&mut runner, Q), Err(not_a_payee(Q)));
    call(
        &mut runner,
        M,
        CallMessage::RemovePayees {
            sponsorship_id: listed,
            payees: safe(&[addr(P)]),
        },
    )
    .expect_committed();
    assert_eq!(try_listed(&mut runner, P), Err(not_a_payee(P)));

    // Targets are always listed, whatever the payees.
    let try_target = |runner: &mut Runner, id: SponsorshipId, target: CallTarget| {
        runner.query(|rt, state| {
            reserve_full(
                rt,
                state,
                id,
                P,
                target,
                &details(id, 1, 0),
                gas_price(1),
                5,
            )
        })
    };
    assert_eq!(try_target(&mut runner, all, TARGET), Ok(()));
    assert_eq!(
        try_target(&mut runner, all, OTHER_TARGET),
        Err(FeeSponsorError::TargetNotAllowed)
    );
    // The target is checked before the payee.
    assert_eq!(
        try_target(&mut runner, listed, OTHER_TARGET),
        Err(FeeSponsorError::TargetNotAllowed)
    );
    call(
        &mut runner,
        O,
        CallMessage::AddTargets {
            sponsorship_id: all,
            targets: safe(&[OTHER_TARGET]),
        },
    )
    .expect_committed();
    assert_eq!(try_target(&mut runner, all, OTHER_TARGET), Ok(()));
    call(
        &mut runner,
        O,
        CallMessage::RemoveTargets {
            sponsorship_id: all,
            targets: safe(&[TARGET]),
        },
    )
    .expect_committed();
    assert_eq!(
        try_target(&mut runner, all, TARGET),
        Err(FeeSponsorError::TargetNotAllowed)
    );
}

/// A contract target (Phase 7 S6) is listed and unlisted like a module target, is its own entry
/// (`Contract(a)` does not cover `Contract(b)` or a module), and a reservation is checked against
/// it.
#[test]
fn contract_targets_are_listed_unlisted_and_reserved_against() {
    let mut runner = runner();
    let id = sponsorship_with(&mut runner, 1_000, |_| {});
    let a = CallTarget::Contract(selendra_primitives::EthereumAddress::new([0xaa; 20]));
    let b = CallTarget::Contract(selendra_primitives::EthereumAddress::new([0xbb; 20]));
    let try_target = |runner: &mut Runner, target: CallTarget| {
        runner.query(|rt, state| {
            reserve_full(
                rt,
                state,
                id,
                P,
                target,
                &details(id, 1, 0),
                gas_price(1),
                5,
            )
        })
    };
    let is_target = |runner: &mut Runner, target: CallTarget| {
        runner.query(|rt, state| rt.fee_sponsor.is_target(&id, target, state).unwrap())
    };
    assert!(!is_target(&mut runner, a));
    assert_eq!(
        try_target(&mut runner, a),
        Err(FeeSponsorError::TargetNotAllowed)
    );
    call(
        &mut runner,
        O,
        CallMessage::AddTargets {
            sponsorship_id: id,
            targets: safe(&[a]),
        },
    )
    .expect_committed();
    assert!(is_target(&mut runner, a) && !is_target(&mut runner, b));
    assert_eq!(try_target(&mut runner, a), Ok(()));
    assert_eq!(
        try_target(&mut runner, b),
        Err(FeeSponsorError::TargetNotAllowed)
    );
    // A listed module target does not pay for a contract call, nor the other way round.
    assert_eq!(try_target(&mut runner, TARGET), Ok(()));
    call(
        &mut runner,
        O,
        CallMessage::RemoveTargets {
            sponsorship_id: id,
            targets: safe(&[TARGET]),
        },
    )
    .expect_committed();
    assert_eq!(try_target(&mut runner, a), Ok(()));
    assert_eq!(
        try_target(&mut runner, TARGET),
        Err(FeeSponsorError::TargetNotAllowed)
    );
    call(
        &mut runner,
        O,
        CallMessage::RemoveTargets {
            sponsorship_id: id,
            targets: safe(&[a]),
        },
    )
    .expect_committed();
    assert!(!is_target(&mut runner, a));
    assert_eq!(
        try_target(&mut runner, a),
        Err(FeeSponsorError::TargetNotAllowed)
    );
}

#[test]
fn token_must_match() {
    let mut runner = runner();
    let sel = sponsorship_with(&mut runner, 1_000, |_| {});
    call(
        &mut runner,
        O,
        create_message(Some(tok(1)), terms(PayeeRule::All), 1_000),
    )
    .expect_committed();
    let token = id_of(O, 1);
    let paid_in = |id: SponsorshipId, fee_token| {
        let mut d = details(id, 10, 0);
        d.fee_token = fee_token;
        d
    };
    let mismatch = |expected, actual| FeeSponsorError::TokenMismatch { expected, actual };
    let mut try_it = |id, fee_token| try_reserve_at(&mut runner, id, P, &paid_in(id, fee_token), 5);
    assert_eq!(try_it(sel, None), Ok(()));
    assert_eq!(try_it(sel, Some(tok(1))), Err(mismatch(None, Some(tok(1)))));
    assert_eq!(
        try_it(sel, Some(GAS_TOKEN_ID)),
        Err(mismatch(None, Some(GAS_TOKEN_ID)))
    );
    assert_eq!(try_it(token, Some(tok(1))), Ok(()));
    assert_eq!(try_it(token, None), Err(mismatch(Some(tok(1)), None)));
    assert_eq!(
        try_it(token, Some(tok(2))),
        Err(mismatch(Some(tok(1)), Some(tok(2))))
    );
    // A token sponsorship moves its token, not SEL.
    reserve(&mut runner, token, P, &paid_in(token, Some(tok(1)))).unwrap();
    assert_eq!(balance(&mut runner, module_account(), Some(tok(1))), 990);
    assert_eq!(balance(&mut runner, bank_account(), Some(tok(1))), 10);
    assert_eq!(balance(&mut runner, bank_account(), None), 0);
    assert_eq!(balance(&mut runner, module_account(), None), 1_000);
}

#[test]
fn expiry_and_pause() {
    let mut runner = runner();
    let id = sponsorship_with(&mut runner, 1_000, |t| t.expires_at = Some(at(5)));
    let try_at = |runner: &mut Runner, height: u64| {
        try_reserve_at(runner, id, P, &details(id, 1, 0), height)
    };
    // Usable while height < expires_at.
    assert_eq!(try_at(&mut runner, 4), Ok(()));
    assert_eq!(
        try_at(&mut runner, 5),
        Err(FeeSponsorError::Expired {
            sponsorship_id: id,
            expires_at: at(5),
            height: at(5)
        })
    );
    assert_eq!(code_of(&try_at(&mut runner, 6).unwrap_err()), "expired");
    // Paused: refused while it lasts, usable again after the resume.
    pause(&mut runner, id);
    assert_eq!(
        try_at(&mut runner, 4),
        Err(FeeSponsorError::Paused { sponsorship_id: id })
    );
    call(&mut runner, O, CallMessage::Resume { sponsorship_id: id }).expect_committed();
    assert_eq!(try_at(&mut runner, 4), Ok(()));
    // The terms can extend it.
    let mut t = terms(PayeeRule::All);
    t.expires_at = Some(at(50));
    call(
        &mut runner,
        O,
        CallMessage::UpdateTerms {
            sponsorship_id: id,
            terms: t,
        },
    )
    .expect_committed();
    assert_eq!(try_at(&mut runner, 5), Ok(()));
    // Unknown and closed sponsorships.
    let unknown = id_of(O, 9);
    assert_eq!(
        try_reserve_at(&mut runner, unknown, P, &details(unknown, 1, 0), 5),
        Err(FeeSponsorError::UnknownSponsorship {
            sponsorship_id: unknown
        })
    );
    call(&mut runner, O, CallMessage::Close { sponsorship_id: id }).expect_committed();
    assert_eq!(
        try_at(&mut runner, 5),
        Err(FeeSponsorError::Closed { sponsorship_id: id })
    );
}

#[test]
fn account_limits_reset_each_period() {
    let mut runner = runner();
    // Two transactions and 100 in fees per period of 10 heights.
    let id = sponsorship_with(&mut runner, 10_000, |t| {
        t.account_limits = limits(2, 100, 10);
    });
    let go = |runner: &mut Runner, account: u8, fee: u128, height: u64| {
        reserve_at(runner, id, account, &details(id, fee, 0), height)
    };
    let period = |start: u64, txs: u32, fees: u128| {
        Some(Usage {
            period_start: at(start),
            txs,
            fees: amount(fees),
        })
    };
    go(&mut runner, P, 40, 1).unwrap();
    assert_eq!(usage(&mut runner, id, P), period(1, 1, 40));
    go(&mut runner, P, 60, 10).unwrap();
    assert_eq!(usage(&mut runner, id, P), period(1, 2, 100));
    // The last height of the period: both limits hold.
    assert_eq!(
        go(&mut runner, P, 1, 10),
        Err(FeeSponsorError::TxLimitReached { max_txs: 2 })
    );
    // Another account has its own usage.
    go(&mut runner, Q, 1, 10).unwrap();
    assert_eq!(usage(&mut runner, id, Q), period(10, 1, 1));
    // The first height of the next period: a new one starts at that height.
    go(&mut runner, P, 100, 11).unwrap();
    assert_eq!(usage(&mut runner, id, P), period(11, 1, 100));
    // The fee limit: 100 reserved, one more is over, in the same period.
    assert_eq!(
        go(&mut runner, P, 1, 12),
        Err(FeeSponsorError::AccountFeeLimitReached { limit: amount(100) })
    );
    // A period that lasts until the end of time is never over (the sum overflows).
    let forever = sponsorship_with(&mut runner, 10_000, |t| {
        t.account_limits = limits(2, 100, u64::MAX);
    });
    let go_forever = |runner: &mut Runner, height: u64| {
        reserve_at(runner, forever, P, &details(forever, 1, 0), height)
    };
    go_forever(&mut runner, 1).unwrap();
    go_forever(&mut runner, u64::MAX).unwrap();
    assert_eq!(
        go_forever(&mut runner, u64::MAX),
        Err(FeeSponsorError::TxLimitReached { max_txs: 2 })
    );
    // A period of one height: every height is a new one.
    let one = sponsorship_with(&mut runner, 10_000, |t| {
        t.account_limits = limits(1, 100, 1);
    });
    reserve_at(&mut runner, one, P, &details(one, 1, 0), 3).unwrap();
    assert!(reserve_at(&mut runner, one, P, &details(one, 1, 0), 3).is_err());
    reserve_at(&mut runner, one, P, &details(one, 1, 0), 4).unwrap();
}

#[test]
fn several_sponsorships_for_one_user_are_picked_by_explicit_id() {
    let mut runner = runner();
    let small = sponsorship_with(&mut runner, 150, |_| {});
    let large = sponsorship_with(&mut runner, 5_000, |_| {});
    let narrow = create(&mut runner, terms(PayeeRule::Listed), 5_000);
    // P is paid by the sponsorship the transaction names, and only by it.
    reserve(&mut runner, small, P, &details(small, 100, 0)).unwrap();
    reserve(&mut runner, large, P, &details(large, 100, 0)).unwrap();
    assert_eq!(budget(&mut runner, small), Some(50));
    assert_eq!(budget(&mut runner, large), Some(4_900));
    assert_eq!(budget(&mut runner, narrow), Some(5_000));
    // The small one is out: P is not moved to the large one.
    assert_eq!(
        reserve(&mut runner, small, P, &details(small, 100, 0)),
        Err(FeeSponsorError::BudgetExhausted {
            budget: amount(50),
            max_fee: amount(100)
        })
    );
    // P is not a payee of the third, whatever else P can use.
    assert_eq!(
        code_of(&reserve(&mut runner, narrow, P, &details(narrow, 1, 0)).unwrap_err()),
        "not_a_payee"
    );
    assert_eq!(budget(&mut runner, large), Some(4_900));
}

#[test]
fn budget_exhaustion_within_a_block() {
    let mut runner = runner();
    let id = sponsorship_with(&mut runner, 150, |_| {});
    reserve(&mut runner, id, P, &details(id, 100, 0)).unwrap();
    assert_eq!(
        reserve(&mut runner, id, Q, &details(id, 100, 0)),
        Err(FeeSponsorError::BudgetExhausted {
            budget: amount(50),
            max_fee: amount(100)
        })
    );
    // What is left is still usable, to the last unit.
    reserve(&mut runner, id, Q, &details(id, 50, 0)).unwrap();
    assert_eq!(budget(&mut runner, id), Some(0));
    assert_eq!(
        code_of(&reserve(&mut runner, id, P, &details(id, 1, 0)).unwrap_err()),
        "budget_exhausted"
    );
    // A zero fee needs no budget.
    reserve(&mut runner, id, P, &details(id, 0, 0)).unwrap();
    assert_eq!(balance(&mut runner, bank_account(), None), 150);
    assert_eq!(balance(&mut runner, module_account(), None), 0);
}

#[test]
fn reverted_transaction_still_counts_and_a_refused_one_does_not() {
    let mut runner = runner();
    let id = sponsorship_with(&mut runner, 1_000, |t| {
        t.account_limits = limits(2, 100, 100);
    });
    // A reserved transaction that reverts: the unused fee comes back, the transaction and the
    // fee actually spent stay counted.
    reserve(&mut runner, id, P, &details(id, 60, 0)).unwrap();
    refund(&mut runner, id, P, 25).unwrap();
    assert_eq!(
        usage(&mut runner, id, P),
        Some(Usage {
            period_start: runner.height(),
            txs: 1,
            fees: amount(35)
        })
    );
    // A refused reservation (over the budget of the policy) counts nowhere.
    let before = usage(&mut runner, id, P);
    assert_eq!(
        code_of(&reserve(&mut runner, id, P, &details(id, 101, 0)).unwrap_err()),
        "max_fee_above_policy"
    );
    assert_eq!(usage(&mut runner, id, P), before);
    // So the second transaction is still allowed, and the third is not.
    reserve(&mut runner, id, P, &details(id, 10, 0)).unwrap();
    assert_eq!(
        reserve(&mut runner, id, P, &details(id, 10, 0)),
        Err(FeeSponsorError::TxLimitReached { max_txs: 2 })
    );
    assert_eq!(usage(&mut runner, id, P).unwrap().txs, 2);
}

#[test]
fn withdraw_while_a_reservation_is_outstanding() {
    let mut runner = runner();
    let id = sponsorship_with(&mut runner, 1_000, |_| {});
    reserve(&mut runner, id, P, &details(id, 100, 0)).unwrap();
    // Only the unreserved budget leaves.
    let withdraw = |runner: &mut Runner, value: u128| {
        call(
            runner,
            O,
            CallMessage::Withdraw {
                sponsorship_id: id,
                amount: amount(value),
            },
        )
    };
    assert_eq!(code(&withdraw(&mut runner, 901)), "insufficient_budget");
    withdraw(&mut runner, 900).expect_committed();
    assert_eq!(budget(&mut runner, id), Some(0));
    assert_eq!(balance(&mut runner, module_account(), None), 0);
    assert_eq!(balance(&mut runner, bank_account(), None), 100);
    // What the transaction did not use goes back to the budget, and can be taken out.
    refund(&mut runner, id, P, 70).unwrap();
    assert_eq!(budget(&mut runner, id), Some(70));
    withdraw(&mut runner, 70).expect_committed();
    assert_eq!(balance(&mut runner, user(O), None), 100_000 - 1_000 + 970);
    assert_eq!(balance(&mut runner, module_account(), None), 0);
    assert_eq!(balance(&mut runner, bank_account(), None), 30);
}

#[test]
fn close_during_its_own_transaction_refunds_the_owner() {
    let mut runner = runner();
    let id = sponsorship_with(&mut runner, 1_000, |t| {
        t.account_limits = limits(5, 500, 100);
    });
    // The owner's transaction, paid by the sponsorship, closes it.
    reserve(&mut runner, id, O, &details(id, 100, 0)).unwrap();
    call(&mut runner, O, CallMessage::Close { sponsorship_id: id }).expect_committed();
    assert_eq!(balance(&mut runner, user(O), None), 100_000 - 1_000 + 900);
    assert_eq!(balance(&mut runner, module_account(), None), 0);
    // The refund arrives after the close: it goes straight to the owner.
    refund(&mut runner, id, O, 60).unwrap();
    assert_eq!(balance(&mut runner, user(O), None), 100_000 - 1_000 + 960);
    assert_eq!(budget(&mut runner, id), Some(0));
    assert_eq!(balance(&mut runner, module_account(), None), 0);
    assert_eq!(balance(&mut runner, bank_account(), None), 40);
    assert_eq!(usage(&mut runner, id, O).unwrap().fees, amount(40));
    // A payee other than the owner: the same, and the owner gets it.
    let other = sponsorship_with(&mut runner, 1_000, |_| {});
    reserve(&mut runner, other, P, &details(other, 100, 0)).unwrap();
    call(
        &mut runner,
        O,
        CallMessage::Close {
            sponsorship_id: other,
        },
    )
    .expect_committed();
    let before = balance(&mut runner, user(O), None);
    let payee_before = balance(&mut runner, user(P), None);
    refund(&mut runner, other, P, 100).unwrap();
    assert_eq!(balance(&mut runner, user(O), None), before + 100);
    assert_eq!(balance(&mut runner, user(P), None), payee_before);
    // A token sponsorship's refund pays the owner in the token.
    call(
        &mut runner,
        O,
        create_message(Some(tok(1)), terms(PayeeRule::All), 500),
    )
    .expect_committed();
    let token = id_of(O, 2);
    let mut d = details(token, 50, 0);
    d.fee_token = Some(tok(1));
    reserve(&mut runner, token, P, &d).unwrap();
    call(
        &mut runner,
        O,
        CallMessage::Close {
            sponsorship_id: token,
        },
    )
    .expect_committed();
    refund(&mut runner, token, P, 50).unwrap();
    assert_eq!(balance(&mut runner, user(O), Some(tok(1))), 100_000);
    assert_eq!(balance(&mut runner, module_account(), Some(tok(1))), 0);
    assert_eq!(balance(&mut runner, bank_account(), Some(tok(1))), 0);
}

#[test]
fn refund_restores_budget_and_usage() {
    let mut runner = runner();
    let id = sponsorship_with(&mut runner, 1_000, |t| {
        t.account_limits = limits(5, 500, 100);
    });
    let height = runner.height();
    reserve(&mut runner, id, P, &details(id, 80, 0)).unwrap();
    reserve(&mut runner, id, Q, &details(id, 80, 0)).unwrap();
    assert_eq!(budget(&mut runner, id), Some(840));
    refund(&mut runner, id, P, 30).unwrap();
    assert_eq!(budget(&mut runner, id), Some(870));
    assert_eq!(
        usage(&mut runner, id, P),
        Some(Usage {
            period_start: height,
            txs: 1,
            fees: amount(50)
        })
    );
    assert_eq!(usage(&mut runner, id, Q).unwrap().fees, amount(80));
    assert_eq!(balance(&mut runner, module_account(), None), 870);
    assert_eq!(balance(&mut runner, bank_account(), None), 130);
    // A zero refund succeeds and changes nothing.
    refund(&mut runner, id, P, 0).unwrap();
    assert_eq!(budget(&mut runner, id), Some(870));
    // The usage saturates at zero (the terms may have changed since): P used 50, 100 comes back.
    refund(&mut runner, id, P, 100).unwrap();
    assert_eq!(usage(&mut runner, id, P).unwrap().fees, amount(0));
    assert_eq!(usage(&mut runner, id, P).unwrap().txs, 1);
    assert_eq!(budget(&mut runner, id), Some(970));
    // An account without a usage entry: only the budget moves.
    refund(&mut runner, id, X, 10).unwrap();
    assert_eq!(budget(&mut runner, id), Some(980));
    assert_eq!(usage(&mut runner, id, X), None);
    // More than the bank holds for reservations is a bank error, and changes nothing.
    let before = runner.query(|rt, state| snapshot(rt, state, id, Q));
    let error = refund(&mut runner, id, Q, 1_000).unwrap_err();
    assert_eq!(code_of(&error), "bank");
    assert_eq!(runner.query(|rt, state| snapshot(rt, state, id, Q)), before);
    // An unknown sponsorship is corrupt state, and an error.
    let unknown = id_of(O, 9);
    assert_eq!(
        refund(&mut runner, unknown, P, 1),
        Err(FeeSponsorError::UnknownSponsorship {
            sponsorship_id: unknown
        })
    );
}

/// Every refusal of `reserve` leaves the state exactly as it was (one working set: the
/// snapshot after the failed call is compared with the one before).
#[test]
fn a_refused_reserve_changes_nothing() {
    let mut runner = runner();
    let base = |t: &mut Terms<S>| t.account_limits = limits(1, 100, 100);
    let paused = sponsorship_with(&mut runner, 1_000, base);
    pause(&mut runner, paused);
    let closed = sponsorship_with(&mut runner, 1_000, base);
    call(
        &mut runner,
        O,
        CallMessage::Close {
            sponsorship_id: closed,
        },
    )
    .expect_committed();
    let expired = sponsorship_with(&mut runner, 1_000, |t| t.expires_at = Some(at(5)));
    let listed = sponsorship_with(&mut runner, 1_000, |t| t.payees = PayeeRule::Listed);
    let poor = sponsorship_with(&mut runner, 10, |_| {});
    let gas_capped = sponsorship_with(&mut runner, 1_000, |t| {
        t.policy.max_gas_price = Some(gas_price(1));
        t.policy.gas_limit = Some(gas(5));
    });
    let used = sponsorship_with(&mut runner, 1_000, base);
    reserve(&mut runner, used, P, &details(used, 100, 0)).unwrap();

    let mut wrong_token = details(poor, 1, 0);
    wrong_token.fee_token = Some(tok(1));
    let mut gas_limit_over = details(gas_capped, 1, 0);
    gas_limit_over.gas_limit = Some(gas(6));
    let cases: Vec<(SponsorshipId, selendra_modules_api::TxDetails<S>, u64, &str)> = vec![
        (
            id_of(O, 99),
            details(id_of(O, 99), 1, 0),
            5,
            "unknown_sponsorship",
        ),
        (closed, details(closed, 1, 0), 5, "closed"),
        (paused, details(paused, 1, 0), 5, "paused"),
        (expired, details(expired, 1, 0), 5, "expired"),
        (poor, wrong_token, 5, "token_mismatch"),
        (poor, details(poor, 101, 0), 5, "max_fee_above_policy"),
        (poor, details(poor, 1, 1), 5, "tip_above_cap"),
        (
            gas_capped,
            details(gas_capped, 1, 0),
            5,
            "gas_limit_required",
        ),
        (gas_capped, gas_limit_over, 5, "gas_limit_above_policy"),
        (listed, details(listed, 1, 0), 5, "not_a_payee"),
        (used, details(used, 1, 0), 50, "tx_limit_reached"),
        (poor, details(poor, 11, 0), 5, "budget_exhausted"),
    ];
    for (id, d, height, expected) in cases {
        runner.query(|rt, state| {
            let before = snapshot(rt, state, id, P);
            let error = reserve_in(rt, state, id, P, &d, height).unwrap_err();
            assert_eq!(code_of(&error), expected);
            assert_eq!(snapshot(rt, state, id, P), before, "{expected} wrote");
        });
    }
    // The account limit's own refusals, with a reservation that fits the policy.
    runner.query(|rt, state| {
        let before = snapshot(rt, state, used, P);
        let mut d = details(used, 1, 0);
        d.max_fee = amount(1);
        let error =
            reserve_full(rt, state, used, P, OTHER_TARGET, &d, gas_price(1), 5).unwrap_err();
        assert_eq!(code_of(&error), "target_not_allowed");
        assert_eq!(snapshot(rt, state, used, P), before);
    });
    // The fee limit: a policy above the account's, so one transaction is over the limit.
    let tight = sponsorship_with(&mut runner, 1_000, |t| {
        t.account_limits = limits(5, 50, 100);
    });
    runner.query(|rt, state| {
        let before = snapshot(rt, state, tight, P);
        let error = reserve_in(rt, state, tight, P, &details(tight, 51, 0), 5).unwrap_err();
        assert_eq!(code_of(&error), "account_fee_limit_reached");
        assert_eq!(snapshot(rt, state, tight, P), before);
    });
}

/// Replaces the terms of `id` (by the owner) with the default ones and these `limits`.
fn set_limits(
    runner: &mut Runner,
    id: SponsorshipId,
    limits: Option<selendra_fee_sponsor::AccountLimits>,
) {
    let mut t = terms(PayeeRule::All);
    t.account_limits = limits;
    call(
        runner,
        O,
        CallMessage::UpdateTerms {
            sponsorship_id: id,
            terms: t,
        },
    )
    .expect_committed();
}

/// `refund` reads the state again: the sponsored transaction may itself have paused the
/// sponsorship and replaced its terms, and the refund still lands, and corrects the usage the
/// reservation counted (review finding B1: this test used to assert nothing about the usage).
#[test]
fn refund_reads_the_state_again() {
    let mut runner = runner();
    let id = sponsorship_with(&mut runner, 1_000, |t| {
        t.account_limits = limits(5, 500, 100);
    });
    let height = runner.height().get();
    reserve(&mut runner, id, P, &details(id, 100, 0)).unwrap();
    assert_eq!(
        usage(&mut runner, id, P),
        Some(Usage {
            period_start: at(height),
            txs: 1,
            fees: amount(100)
        })
    );
    // The transaction paused the sponsorship and changed its limits: the refund still lands.
    pause(&mut runner, id);
    set_limits(&mut runner, id, limits(1, 1, 1));
    refund(&mut runner, id, P, 40).unwrap();
    assert_eq!(budget(&mut runner, id), Some(940));
    assert_eq!(balance(&mut runner, module_account(), None), 940);
    assert_eq!(
        usage(&mut runner, id, P),
        Some(Usage {
            period_start: at(height),
            txs: 1,
            fees: amount(60)
        })
    );
}

/// Review finding B1: a refund larger than the usage's `fees` (the terms changed in between)
/// saturates at zero and leaves `txs` alone.
#[test]
fn a_refund_above_the_recorded_fees_saturates() {
    let mut runner = runner();
    let id = sponsorship_with(&mut runner, 1_000, |t| {
        t.account_limits = limits(5, 500, 100);
    });
    let height = runner.height().get();
    reserve(&mut runner, id, P, &details(id, 20, 0)).unwrap();
    // Without limits another account reserves 100 (no usage), so the bank holds 120.
    set_limits(&mut runner, id, None);
    reserve(&mut runner, id, Q, &details(id, 100, 0)).unwrap();
    set_limits(&mut runner, id, limits(5, 500, 100));
    refund(&mut runner, id, P, 50).unwrap();
    assert_eq!(
        usage(&mut runner, id, P),
        Some(Usage {
            period_start: at(height),
            txs: 1,
            fees: amount(0)
        })
    );
    assert_eq!(budget(&mut runner, id), Some(1_000 - 120 + 50));
}

/// Review finding F2: with the limits off `reserve` counts nothing, so `refund` must not lower
/// an old entry either, or the account could exceed its limit once the limits return.
#[test]
fn turning_limits_off_and_on_does_not_undercount() {
    let mut runner = runner();
    let id = sponsorship_with(&mut runner, 1_000, |t| {
        t.account_limits = limits(5, 100, 1_000);
    });
    let height = runner.height().get();
    reserve(&mut runner, id, P, &details(id, 100, 0)).unwrap();
    let full = Usage {
        period_start: at(height),
        txs: 1,
        fees: amount(100),
    };
    assert_eq!(usage(&mut runner, id, P), Some(full));
    set_limits(&mut runner, id, None);
    reserve(&mut runner, id, P, &details(id, 100, 0)).unwrap();
    refund(&mut runner, id, P, 100).unwrap();
    set_limits(&mut runner, id, limits(5, 100, 1_000));
    assert_eq!(usage(&mut runner, id, P), Some(full));
    assert_eq!(
        reserve(&mut runner, id, P, &details(id, 1, 0)),
        Err(FeeSponsorError::AccountFeeLimitReached { limit: amount(100) })
    );
}
