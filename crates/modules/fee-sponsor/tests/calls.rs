//! The calls: creation, the roles, deposits and withdrawals, pause, close.

mod common;

use common::*;
use selendra_bank::GAS_TOKEN_ID;
use selendra_fee_sponsor::{CallMessage, FeeSponsorError, PayeeRule};
use selendra_modules_api::{CallTarget, PriorityFeeBips, SponsorshipId};

fn msg_for(call: &str, id: SponsorshipId) -> CallMessage<S> {
    match call {
        "add_payees" => CallMessage::AddPayees {
            sponsorship_id: id,
            payees: safe(&[addr(P)]),
        },
        "remove_payees" => CallMessage::RemovePayees {
            sponsorship_id: id,
            payees: safe(&[addr(P)]),
        },
        "add_targets" => CallMessage::AddTargets {
            sponsorship_id: id,
            targets: safe(&[OTHER_TARGET]),
        },
        "remove_targets" => CallMessage::RemoveTargets {
            sponsorship_id: id,
            targets: safe(&[TARGET]),
        },
        "update_terms" => CallMessage::UpdateTerms {
            sponsorship_id: id,
            terms: terms(PayeeRule::Listed),
        },
        "set_managers" => CallMessage::SetManagers {
            sponsorship_id: id,
            managers: safe(&[addr(P)]),
        },
        "deposit" => CallMessage::Deposit {
            sponsorship_id: id,
            amount: amount(10),
        },
        "withdraw" => CallMessage::Withdraw {
            sponsorship_id: id,
            amount: amount(10),
        },
        "pause" => CallMessage::Pause { sponsorship_id: id },
        "resume" => CallMessage::Resume { sponsorship_id: id },
        "close" => CallMessage::Close { sponsorship_id: id },
        other => panic!("no call {other}"),
    }
}

const CALLS: [&str; 11] = [
    "add_payees",
    "remove_payees",
    "add_targets",
    "remove_targets",
    "update_terms",
    "set_managers",
    "deposit",
    "withdraw",
    "pause",
    "resume",
    "close",
];

#[test]
fn create_assigns_the_id_and_counts_per_owner() {
    let mut runner = runner();
    assert_eq!(next_index(&mut runner, O), 0);
    let first = create(&mut runner, terms(PayeeRule::All), 500);
    let second = create(&mut runner, terms(PayeeRule::Listed), 0);
    assert_eq!(first, id_of(O, 0));
    assert_eq!(second, id_of(O, 1));
    assert_ne!(first, second);
    assert_eq!(next_index(&mut runner, O), 2);
    // Another owner counts on its own.
    call(
        &mut runner,
        X,
        create_message(None, terms(PayeeRule::All), 1),
    )
    .expect_committed();
    assert_eq!(next_index(&mut runner, X), 1);
    assert_eq!(next_index(&mut runner, O), 2);
    assert!(sponsorship(&mut runner, id_of(X, 0)).is_some());

    let record = sponsorship(&mut runner, first).unwrap();
    assert_eq!(record.owner, addr(O));
    assert_eq!(record.token, None);
    assert_eq!(record.terms, terms(PayeeRule::All));
    assert!(!record.paused && !record.closed);
    assert_eq!(budget(&mut runner, first), Some(500));
    assert_eq!(budget(&mut runner, second), Some(0));
    assert_eq!(budget(&mut runner, id_of(O, 2)), None);
    let (is_target, other, managers) = runner.query(|rt, state| {
        (
            rt.fee_sponsor.is_target(&first, TARGET, state).unwrap(),
            rt.fee_sponsor
                .is_target(&first, OTHER_TARGET, state)
                .unwrap(),
            rt.fee_sponsor.managers(&first, state).unwrap(),
        )
    });
    assert!(is_target && !other);
    assert_eq!(&managers[..], &[addr(M)]);
}

#[test]
fn create_moves_the_deposit_into_the_module_account() {
    let mut runner = runner();
    let id = create(&mut runner, terms(PayeeRule::All), 700);
    assert_eq!(balance(&mut runner, user(O), None), 100_000 - 700);
    assert_eq!(balance(&mut runner, module_account(), None), 700);
    assert_eq!(budget(&mut runner, id), Some(700));
    // In a fee token.
    call(
        &mut runner,
        O,
        create_message(Some(tok(1)), terms(PayeeRule::All), 300),
    )
    .expect_committed();
    let token_id = id_of(O, 1);
    assert_eq!(
        sponsorship(&mut runner, token_id).unwrap().token,
        Some(tok(1))
    );
    assert_eq!(balance(&mut runner, user(O), Some(tok(1))), 100_000 - 300);
    assert_eq!(balance(&mut runner, module_account(), Some(tok(1))), 300);
    assert_eq!(balance(&mut runner, module_account(), None), 700);
}

#[test]
fn create_refuses_sel_by_id_and_unlisted_tokens() {
    let mut runner = runner();
    let result = call(
        &mut runner,
        O,
        create_message(Some(GAS_TOKEN_ID), terms(PayeeRule::All), 1),
    );
    assert_rejected(&result, FeeSponsorError::SelIsImplicit);
    // A bank token that is not listed, and one the bank does not have.
    for token_id in [tok(2), tok(9)] {
        let result = call(
            &mut runner,
            O,
            create_message(Some(token_id), terms(PayeeRule::All), 1),
        );
        assert_rejected(&result, FeeSponsorError::NotAFeeToken { token_id });
    }
    assert_eq!(next_index(&mut runner, O), 0);
    assert_eq!(balance(&mut runner, user(O), None), 100_000);
    assert_eq!(balance(&mut runner, module_account(), None), 0);
}

#[test]
fn create_refuses_bad_terms_at_each_bound() {
    let mut runner = runner();
    let try_terms = |runner: &mut Runner, terms| call(runner, O, create_message(None, terms, 0));

    // max_fee: 0 refused, 1 accepted.
    let mut t = terms(PayeeRule::All);
    t.policy.max_fee = amount(0);
    assert_rejected(
        &try_terms(&mut runner, t.clone()),
        FeeSponsorError::ZeroPolicyMaxFee,
    );
    t.policy.max_fee = amount(1);
    try_terms(&mut runner, t).expect_committed();

    // The tip cap: 10 000 accepted, 10 001 refused.
    let mut t = terms(PayeeRule::All);
    t.policy.max_priority_fee_bips = PriorityFeeBips(10_000);
    try_terms(&mut runner, t.clone()).expect_committed();
    t.policy.max_priority_fee_bips = PriorityFeeBips(10_001);
    assert_rejected(
        &try_terms(&mut runner, t),
        FeeSponsorError::TipCapTooHigh {
            max_priority_fee_bips: 10_001,
        },
    );

    // The account limits: each part at least 1.
    for (limits, error) in [
        (limits(0, 1, 1), FeeSponsorError::ZeroMaxTxs),
        (limits(1, 0, 1), FeeSponsorError::ZeroAccountMaxFee),
        (limits(1, 1, 0), FeeSponsorError::ZeroPeriod),
    ] {
        let mut t = terms(PayeeRule::All);
        t.account_limits = limits;
        assert_rejected(&try_terms(&mut runner, t), error);
    }
    let mut t = terms(PayeeRule::All);
    t.account_limits = limits(1, 1, 1);
    try_terms(&mut runner, t).expect_committed();

    // The expiry must be above the current height (1): 1 refused, 2 accepted.
    let height = runner.height();
    let mut t = terms(PayeeRule::All);
    t.expires_at = Some(height);
    assert_rejected(
        &try_terms(&mut runner, t.clone()),
        FeeSponsorError::ExpiryInPast {
            expires_at: height,
            height,
        },
    );
    t.expires_at = Some(at(height.get() + 1));
    try_terms(&mut runner, t).expect_committed();
    // Four created: the refused ones did not count.
    assert_eq!(next_index(&mut runner, O), 4);
}

#[test]
fn create_refuses_duplicate_managers_and_a_short_balance() {
    let mut runner = runner();
    let result = call(
        &mut runner,
        O,
        CallMessage::CreateSponsorship {
            token: None,
            terms: terms(PayeeRule::All),
            targets: safe(&[TARGET]),
            managers: safe(&[addr(M), addr(P), addr(M)]),
            deposit: amount(1),
        },
    );
    assert_rejected(
        &result,
        FeeSponsorError::DuplicateManager {
            manager: addr(M).to_string(),
        },
    );
    // O has 100 000 SEL.
    let result = call(
        &mut runner,
        O,
        create_message(None, terms(PayeeRule::All), 100_001),
    );
    assert_eq!(code(&result), "bank");
    assert_eq!(next_index(&mut runner, O), 0);
    assert_eq!(balance(&mut runner, user(O), None), 100_000);
    // The whole balance is fine, and eight managers.
    call(
        &mut runner,
        O,
        CallMessage::CreateSponsorship {
            token: None,
            terms: terms(PayeeRule::All),
            targets: safe(&[]),
            managers: safe(&[
                addr(1),
                addr(3),
                addr(4),
                addr(5),
                addr(6),
                addr(7),
                addr(8),
                addr(9),
            ]),
            deposit: amount(100_000),
        },
    )
    .expect_committed();
    assert_eq!(balance(&mut runner, user(O), None), 0);
}

/// Owner, manager and stranger against every call (Resume on a paused sponsorship).
#[test]
fn only_the_owner_or_managers_manage() {
    // `Some(true)`: the owner only; `Some(false)`: the owner and managers; `None`: anyone.
    let owner_only = |call: &str| match call {
        "update_terms" | "set_managers" | "withdraw" | "close" => Some(true),
        "deposit" => None,
        _ => Some(false),
    };
    for call_name in CALLS {
        for (caller, who) in [(O, "owner"), (M, "manager"), (X, "stranger")] {
            let mut runner = runner();
            let id = create(&mut runner, terms(PayeeRule::All), 100);
            if call_name == "resume" {
                call(&mut runner, O, CallMessage::Pause { sponsorship_id: id }).expect_committed();
            }
            let result = call(&mut runner, caller, msg_for(call_name, id));
            let allowed = match owner_only(call_name) {
                None => true,
                Some(true) => caller == O,
                Some(false) => caller != X,
            };
            if allowed {
                assert!(
                    result.is_committed(),
                    "{call_name} by {who}: {:?}",
                    result.outcome
                );
            } else {
                let expected = if owner_only(call_name) == Some(true) {
                    FeeSponsorError::NotOwner {
                        sender: addr(caller).to_string(),
                    }
                } else {
                    FeeSponsorError::NotOwnerOrManager {
                        sender: addr(caller).to_string(),
                    }
                };
                assert_eq!(
                    rejected(&result),
                    selendra_modules_api::ErrorDetail::error_detail(&expected).unwrap(),
                    "{call_name} by {who}"
                );
            }
        }
    }
}

/// Review finding F1: a manager cannot raise the tip cap (or any other term): `UpdateTerms` is
/// the owner's only, so a colluding sequencer gets at most the tips the owner allowed.
#[test]
fn a_manager_cannot_raise_the_tip_cap() {
    let mut runner = runner();
    let id = create(&mut runner, terms(PayeeRule::All), 100);
    let before = sponsorship(&mut runner, id).unwrap();
    let mut raised = before.terms.clone();
    raised.policy.max_priority_fee_bips = selendra_modules_api::PriorityFeeBips(10_000);
    raised.policy.max_fee = amount(100);
    raised.account_limits = None;
    let result = call(
        &mut runner,
        M,
        CallMessage::UpdateTerms {
            sponsorship_id: id,
            terms: raised,
        },
    );
    assert_rejected(
        &result,
        FeeSponsorError::NotOwner {
            sender: addr(M).to_string(),
        },
    );
    assert_eq!(sponsorship(&mut runner, id).unwrap(), before);
    // A reservation with a tip is still refused.
    assert_eq!(
        reserve(&mut runner, id, P, &details(id, 10, 100)),
        Err(FeeSponsorError::TipAboveCap {
            max_priority_fee_bips: 100,
            cap: 0,
        })
    );
}

#[test]
fn unknown_and_closed_sponsorships_refuse_every_call() {
    let mut runner = runner();
    let unknown = id_of(O, 7);
    for call_name in CALLS {
        let result = call(&mut runner, O, msg_for(call_name, unknown));
        assert_rejected(
            &result,
            FeeSponsorError::UnknownSponsorship {
                sponsorship_id: unknown,
            },
        );
    }
    let id = create(&mut runner, terms(PayeeRule::All), 100);
    call(&mut runner, O, CallMessage::Close { sponsorship_id: id }).expect_committed();
    for call_name in CALLS {
        let result = call(&mut runner, O, msg_for(call_name, id));
        assert_rejected(&result, FeeSponsorError::Closed { sponsorship_id: id });
    }
}

#[test]
fn payees_targets_and_terms_calls() {
    let mut runner = runner();
    let id = create(&mut runner, terms(PayeeRule::Listed), 100);
    let is_payee = |runner: &mut Runner, byte: u8| {
        runner.query(|rt, state| rt.fee_sponsor.is_payee(&id, &addr(byte), state).unwrap())
    };
    let is_target = |runner: &mut Runner, target: CallTarget| {
        runner.query(|rt, state| rt.fee_sponsor.is_target(&id, target, state).unwrap())
    };
    // Idempotent additions and removals.
    for _ in 0..2 {
        call(
            &mut runner,
            M,
            CallMessage::AddPayees {
                sponsorship_id: id,
                payees: safe(&[addr(P), addr(P), addr(Q)]),
            },
        )
        .expect_committed();
    }
    assert!(is_payee(&mut runner, P) && is_payee(&mut runner, Q) && !is_payee(&mut runner, X));
    for _ in 0..2 {
        call(
            &mut runner,
            O,
            CallMessage::RemovePayees {
                sponsorship_id: id,
                payees: safe(&[addr(P), addr(X)]),
            },
        )
        .expect_committed();
    }
    assert!(!is_payee(&mut runner, P) && is_payee(&mut runner, Q));
    for _ in 0..2 {
        call(&mut runner, M, msg_for("add_targets", id)).expect_committed();
    }
    assert!(is_target(&mut runner, OTHER_TARGET) && is_target(&mut runner, TARGET));
    call(&mut runner, M, msg_for("remove_targets", id)).expect_committed();
    assert!(!is_target(&mut runner, TARGET));

    // UpdateTerms replaces the terms and keeps the rest.
    let mut new_terms = terms(PayeeRule::All);
    new_terms.policy.max_fee = amount(7);
    call(
        &mut runner,
        O,
        CallMessage::UpdateTerms {
            sponsorship_id: id,
            terms: new_terms.clone(),
        },
    )
    .expect_committed();
    let record = sponsorship(&mut runner, id).unwrap();
    assert_eq!(record.terms, new_terms);
    assert_eq!(record.owner, addr(O));
    // Bad terms are refused, with the same checks as at creation.
    new_terms.expires_at = Some(runner.height());
    let result = call(
        &mut runner,
        O,
        CallMessage::UpdateTerms {
            sponsorship_id: id,
            terms: new_terms,
        },
    );
    assert_eq!(code(&result), "expiry_in_past");
    assert_eq!(
        sponsorship(&mut runner, id).unwrap().terms.policy.max_fee,
        amount(7)
    );
}

#[test]
fn managers_are_replaced_by_the_owner() {
    let mut runner = runner();
    let id = create(&mut runner, terms(PayeeRule::All), 100);
    let dup = call(
        &mut runner,
        O,
        CallMessage::SetManagers {
            sponsorship_id: id,
            managers: safe(&[addr(P), addr(Q), addr(P)]),
        },
    );
    assert_eq!(code(&dup), "duplicate_manager");
    call(&mut runner, O, msg_for("set_managers", id)).expect_committed();
    let managers = runner.query(|rt, state| rt.fee_sponsor.managers(&id, state).unwrap());
    assert_eq!(&managers[..], &[addr(P)]);
    // M lost its rights, P has them.
    assert_eq!(
        code(&call(&mut runner, M, msg_for("pause", id))),
        "not_owner_or_manager"
    );
    call(&mut runner, P, msg_for("pause", id)).expect_committed();
    // No managers at all.
    call(
        &mut runner,
        O,
        CallMessage::SetManagers {
            sponsorship_id: id,
            managers: safe(&[]),
        },
    )
    .expect_committed();
    assert!(
        runner
            .query(|rt, state| rt.fee_sponsor.managers(&id, state).unwrap())
            .is_empty()
    );
    assert_eq!(
        code(&call(&mut runner, P, msg_for("resume", id))),
        "not_owner_or_manager"
    );
}

#[test]
fn deposit_by_anyone_becomes_the_owners_to_withdraw() {
    let mut runner = runner();
    let id = create(&mut runner, terms(PayeeRule::All), 100);
    let zero = call(
        &mut runner,
        X,
        CallMessage::Deposit {
            sponsorship_id: id,
            amount: amount(0),
        },
    );
    assert_rejected(&zero, FeeSponsorError::ZeroAmount);
    call(
        &mut runner,
        X,
        CallMessage::Deposit {
            sponsorship_id: id,
            amount: amount(40),
        },
    )
    .expect_committed();
    assert_eq!(budget(&mut runner, id), Some(140));
    assert_eq!(balance(&mut runner, user(X), None), 100_000 - 40);
    assert_eq!(balance(&mut runner, module_account(), None), 140);
    // X cannot take it back; O can.
    let result = call(
        &mut runner,
        X,
        CallMessage::Withdraw {
            sponsorship_id: id,
            amount: amount(40),
        },
    );
    assert_eq!(code(&result), "not_owner");
    call(
        &mut runner,
        O,
        CallMessage::Withdraw {
            sponsorship_id: id,
            amount: amount(140),
        },
    )
    .expect_committed();
    assert_eq!(balance(&mut runner, user(O), None), 100_000 + 40);
    assert_eq!(balance(&mut runner, module_account(), None), 0);
    // A deposit the depositor cannot cover changes nothing.
    let result = call(
        &mut runner,
        X,
        CallMessage::Deposit {
            sponsorship_id: id,
            amount: amount(1_000_000),
        },
    );
    assert_eq!(code(&result), "bank");
    assert_eq!(budget(&mut runner, id), Some(0));
}

#[test]
fn withdraw_is_bounded_by_the_budget_and_works_while_paused_or_expired() {
    let mut runner = runner();
    let mut t = terms(PayeeRule::All);
    t.expires_at = Some(at(3));
    let id = create(&mut runner, t, 100);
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
    assert_rejected(&withdraw(&mut runner, 0), FeeSponsorError::ZeroAmount);
    assert_rejected(
        &withdraw(&mut runner, 101),
        FeeSponsorError::InsufficientBudget {
            budget: amount(100),
            amount: amount(101),
        },
    );
    // Paused: the owner still takes tokens out.
    call(&mut runner, O, msg_for("pause", id)).expect_committed();
    withdraw(&mut runner, 30).expect_committed();
    assert_eq!(budget(&mut runner, id), Some(70));
    // Expired (height 3 and after): the same.
    runner.advance_blocks(3);
    assert!(runner.height() >= at(3));
    withdraw(&mut runner, 70).expect_committed();
    assert_eq!(budget(&mut runner, id), Some(0));
    assert_eq!(balance(&mut runner, user(O), None), 100_000);
    assert_eq!(balance(&mut runner, module_account(), None), 0);
}

#[test]
fn pause_and_resume_refuse_to_change_nothing() {
    let mut runner = runner();
    let id = create(&mut runner, terms(PayeeRule::All), 100);
    assert_rejected(
        &call(&mut runner, O, msg_for("resume", id)),
        FeeSponsorError::NotPaused { sponsorship_id: id },
    );
    call(&mut runner, M, msg_for("pause", id)).expect_committed();
    assert!(sponsorship(&mut runner, id).unwrap().paused);
    assert_rejected(
        &call(&mut runner, O, msg_for("pause", id)),
        FeeSponsorError::AlreadyPaused { sponsorship_id: id },
    );
    call(&mut runner, M, msg_for("resume", id)).expect_committed();
    assert!(!sponsorship(&mut runner, id).unwrap().paused);
}

#[test]
fn close_pays_the_budget_to_the_owner_for_good() {
    let mut runner = runner();
    let id = create(&mut runner, terms(PayeeRule::All), 250);
    call(
        &mut runner,
        X,
        CallMessage::Deposit {
            sponsorship_id: id,
            amount: amount(50),
        },
    )
    .expect_committed();
    call(&mut runner, O, msg_for("close", id)).expect_committed();
    let record = sponsorship(&mut runner, id).unwrap();
    assert!(record.closed);
    assert_eq!(record.owner, addr(O));
    assert_eq!(budget(&mut runner, id), Some(0));
    assert_eq!(balance(&mut runner, user(O), None), 100_000 + 50);
    assert_eq!(balance(&mut runner, module_account(), None), 0);
    // Permanent: nothing reopens it, and a second close is refused.
    assert_eq!(code(&call(&mut runner, O, msg_for("close", id))), "closed");
    assert_eq!(
        code(&call(&mut runner, O, msg_for("deposit", id))),
        "closed"
    );
}

/// Each call's event, with the id, the fields changed and the new budget where it moved.
#[cfg(feature = "native")]
#[test]
fn events_of_each_call() {
    use selendra_fee_sponsor::Event;
    let mut runner = runner();
    let result = call(
        &mut runner,
        O,
        create_message(None, terms(PayeeRule::All), 90),
    );
    let id = id_of(O, 0);
    assert_eq!(
        result.events_of::<Event<S>>(),
        vec![&Event::SponsorshipCreated {
            sponsorship_id: id,
            owner: addr(O),
            token: None,
            terms: terms(PayeeRule::All),
            targets: safe(&[TARGET]),
            managers: safe(&[addr(M)]),
            budget: amount(90),
        }]
    );
    let result = call(&mut runner, X, msg_for("deposit", id));
    assert_eq!(
        result.events_of::<Event<S>>(),
        vec![&Event::Deposited {
            sponsorship_id: id,
            depositor: addr(X),
            amount: amount(10),
            budget: amount(100),
        }]
    );
    let result = call(&mut runner, O, msg_for("withdraw", id));
    assert_eq!(
        result.events_of::<Event<S>>(),
        vec![&Event::Withdrawn {
            sponsorship_id: id,
            amount: amount(10),
            budget: amount(90),
        }]
    );
    let result = call(&mut runner, O, msg_for("pause", id));
    assert_eq!(
        result.events_of::<Event<S>>(),
        vec![&Event::Paused { sponsorship_id: id }]
    );
    let result = call(&mut runner, O, msg_for("resume", id));
    assert_eq!(
        result.events_of::<Event<S>>(),
        vec![&Event::Resumed { sponsorship_id: id }]
    );
    let result = call(&mut runner, O, msg_for("add_payees", id));
    assert_eq!(
        result.events_of::<Event<S>>(),
        vec![&Event::PayeesAdded {
            sponsorship_id: id,
            payees: safe(&[addr(P)]),
        }]
    );
    let result = call(&mut runner, O, msg_for("close", id));
    assert_eq!(
        result.events_of::<Event<S>>(),
        vec![&Event::SponsorshipClosed {
            sponsorship_id: id,
            refunded: amount(90),
        }]
    );
}
