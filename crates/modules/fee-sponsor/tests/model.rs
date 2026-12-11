//! A model-based test: random calls, reservations and refunds against a model of the budgets
//! and of the accounts' usage. The model predicts every call's result, and every reservation's
//! exact result (the limits, the periods, the listed payees). After every step the module's bank
//! account holds, per token, exactly the sum of the budgets, the bank's account the reservations
//! not yet refunded, no supply moves, and every account's usage is the model's.
//! `the_model_reaches_the_interesting_cases` fixes the seed and counts the cases reached, so the
//! model cannot become vacuous.

mod common;

use common::*;
use proptest::prelude::*;
use proptest::strategy::ValueTree;
use proptest::test_runner::{Config, TestRunner as ProptestRunner};
use selendra_fee_sponsor::{CallMessage, FeeSponsorError, PayeeRule, Usage};
use selendra_modules_api::SponsorshipId;

/// The accounts that reserve.
const SENDERS: [u8; 3] = [P, Q, X];

#[derive(Debug, Clone)]
enum Op {
    Create {
        owner: bool,
        token: bool,
        deposit: u128,
    },
    Deposit {
        sponsorship: usize,
        amount: u128,
    },
    Withdraw {
        sponsorship: usize,
        amount: u128,
    },
    Close {
        sponsorship: usize,
    },
    Pause {
        sponsorship: usize,
    },
    Resume {
        sponsorship: usize,
    },
    Reserve {
        sponsorship: usize,
        sender: usize,
        max_fee: u128,
    },
    Refund {
        sponsorship: usize,
        sender: usize,
        amount: u128,
    },
    /// `limits` is `(max_txs, max_fee, period_heights)`.
    UpdateTerms {
        sponsorship: usize,
        by_manager: bool,
        listed: bool,
        limits: Option<(u32, u128, u64)>,
    },
    AddPayee {
        sponsorship: usize,
        sender: usize,
    },
    RemovePayee {
        sponsorship: usize,
        sender: usize,
    },
    Advance {
        blocks: u64,
    },
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        3 => (any::<bool>(), any::<bool>(), 200u128..2_000).prop_map(|(owner, token, deposit)| {
            Op::Create {
                owner,
                token,
                deposit,
            }
        }),
        2 => (0usize..2, 0u128..500).prop_map(|(sponsorship, amount)| Op::Deposit {
            sponsorship,
            amount
        }),
        1 => (0usize..2, 0u128..1_500).prop_map(|(sponsorship, amount)| Op::Withdraw {
            sponsorship,
            amount
        }),
        1 => (0usize..2).prop_map(|sponsorship| Op::Close { sponsorship }),
        1 => (0usize..2).prop_map(|sponsorship| Op::Pause { sponsorship }),
        2 => (0usize..2).prop_map(|sponsorship| Op::Resume { sponsorship }),
        20 => (0usize..2, 0usize..3, 0u128..60).prop_map(|(sponsorship, sender, max_fee)| {
            Op::Reserve {
                sponsorship,
                sender,
                max_fee,
            }
        }),
        5 => (0usize..2, 0usize..3, 0u128..150).prop_map(|(sponsorship, sender, amount)| {
            Op::Refund {
                sponsorship,
                sender,
                amount,
            }
        }),
        8 => (
            0usize..2,
            prop::bool::weighted(0.1),
            any::<bool>(),
            prop::option::weighted(0.85, (1u32..4, 20u128..200, 2u64..8)),
        )
            .prop_map(|(sponsorship, by_manager, listed, limits)| Op::UpdateTerms {
                sponsorship,
                by_manager,
                listed,
                limits,
            }),
        4 => (0usize..2, 0usize..3).prop_map(|(sponsorship, sender)| Op::AddPayee {
            sponsorship,
            sender
        }),
        1 => (0usize..2, 0usize..3).prop_map(|(sponsorship, sender)| Op::RemovePayee {
            sponsorship,
            sender
        }),
        4 => (1u64..3).prop_map(|blocks| Op::Advance { blocks }),
    ]
}

/// An account's usage in the model: `(period_start, txs, fees)`.
type ModelUsage = (u64, u32, u128);

struct Model {
    id: SponsorshipId,
    owner: u8,
    token: Option<selendra_modules_api::TokenId>,
    budget: u128,
    outstanding: u128,
    paused: bool,
    closed: bool,
    listed: bool,
    /// `(max_txs, max_fee, period_heights)`.
    limits: Option<(u32, u128, u64)>,
    payees: [bool; 3],
    usage: [Option<ModelUsage>; 3],
}

/// What a run reached: the cases that make the model more than the bookkeeping.
#[derive(Debug, Default)]
struct Stats {
    reserved: usize,
    reserved_under_limits: usize,
    reserved_as_listed_payee: usize,
    /// A reservation that started a new period over an entry of an old one.
    rollovers: usize,
    tx_limit_refusals: usize,
    fee_limit_refusals: usize,
    not_a_payee_refusals: usize,
    terms_updated: usize,
}

fn tok1() -> selendra_modules_api::TokenId {
    tok(1)
}

fn period_over(start: u64, period: u64, height: u64) -> bool {
    start.checked_add(period).is_some_and(|end| height >= end)
}

fn run(ops: &[Op], stats: &mut Stats) -> Result<(), TestCaseError> {
    let mut runner = runner();
    let supplies = [None, Some(tok1())].map(|token| {
        runner.query(|rt, state| {
            rt.bank
                .total_supply(&token.unwrap_or(selendra_bank::GAS_TOKEN_ID), state)
                .unwrap()
                .unwrap()
        })
    });
    let mut model: Vec<Model> = Vec::new();
    let mut next = [0u64; 2];
    for op in ops.iter().cloned() {
        match op {
            Op::Create {
                owner,
                token,
                deposit,
            } => {
                let (byte, slot) = if owner { (O, 0) } else { (X, 1) };
                let token = token.then(tok1);
                let result = call(
                    &mut runner,
                    byte,
                    create_message(token, terms(PayeeRule::All), deposit),
                );
                prop_assert!(result.is_committed());
                model.push(Model {
                    id: id_of(byte, next[slot]),
                    owner: byte,
                    token,
                    budget: deposit,
                    outstanding: 0,
                    paused: false,
                    closed: false,
                    listed: false,
                    limits: None,
                    payees: [false; 3],
                    usage: [None; 3],
                });
                next[slot] += 1;
            }
            Op::Deposit {
                sponsorship,
                amount: value,
            } => {
                let Some(sp) = model.get_mut(sponsorship) else {
                    continue;
                };
                let result = call(
                    &mut runner,
                    X,
                    CallMessage::Deposit {
                        sponsorship_id: sp.id,
                        amount: amount(value),
                    },
                );
                let ok = !sp.closed && value > 0;
                prop_assert_eq!(result.is_committed(), ok);
                if ok {
                    sp.budget += value;
                }
            }
            Op::Withdraw {
                sponsorship,
                amount: value,
            } => {
                let Some(sp) = model.get_mut(sponsorship) else {
                    continue;
                };
                let result = call(
                    &mut runner,
                    sp.owner,
                    CallMessage::Withdraw {
                        sponsorship_id: sp.id,
                        amount: amount(value),
                    },
                );
                let ok = !sp.closed && value > 0 && value <= sp.budget;
                prop_assert_eq!(result.is_committed(), ok);
                if ok {
                    sp.budget -= value;
                }
            }
            Op::Close { sponsorship } => {
                let Some(sp) = model.get_mut(sponsorship) else {
                    continue;
                };
                let result = call(
                    &mut runner,
                    sp.owner,
                    CallMessage::Close {
                        sponsorship_id: sp.id,
                    },
                );
                prop_assert_eq!(result.is_committed(), !sp.closed);
                if !sp.closed {
                    sp.closed = true;
                    sp.budget = 0;
                }
            }
            Op::Pause { sponsorship } => {
                let Some(sp) = model.get_mut(sponsorship) else {
                    continue;
                };
                let result = call(
                    &mut runner,
                    sp.owner,
                    CallMessage::Pause {
                        sponsorship_id: sp.id,
                    },
                );
                let ok = !sp.closed && !sp.paused;
                prop_assert_eq!(result.is_committed(), ok);
                sp.paused |= ok;
            }
            Op::Resume { sponsorship } => {
                let Some(sp) = model.get_mut(sponsorship) else {
                    continue;
                };
                let result = call(
                    &mut runner,
                    sp.owner,
                    CallMessage::Resume {
                        sponsorship_id: sp.id,
                    },
                );
                let ok = !sp.closed && sp.paused;
                prop_assert_eq!(result.is_committed(), ok);
                if ok {
                    sp.paused = false;
                }
            }
            Op::UpdateTerms {
                sponsorship,
                by_manager,
                listed,
                limits,
            } => {
                let Some(sp) = model.get_mut(sponsorship) else {
                    continue;
                };
                let mut t = terms(if listed {
                    PayeeRule::Listed
                } else {
                    PayeeRule::All
                });
                t.account_limits =
                    limits.and_then(|(txs, fee, period)| self::limits(txs, fee, period));
                let sender = if by_manager { M } else { sp.owner };
                let result = call(
                    &mut runner,
                    sender,
                    CallMessage::UpdateTerms {
                        sponsorship_id: sp.id,
                        terms: t,
                    },
                );
                // Only the owner changes the terms.
                let ok = !sp.closed && !by_manager;
                prop_assert_eq!(result.is_committed(), ok);
                if ok {
                    sp.listed = listed;
                    sp.limits = limits;
                    stats.terms_updated += 1;
                }
            }
            Op::AddPayee {
                sponsorship,
                sender,
            } => {
                let Some(sp) = model.get_mut(sponsorship) else {
                    continue;
                };
                let result = call(
                    &mut runner,
                    sp.owner,
                    CallMessage::AddPayees {
                        sponsorship_id: sp.id,
                        payees: safe(&[addr(SENDERS[sender])]),
                    },
                );
                prop_assert_eq!(result.is_committed(), !sp.closed);
                if !sp.closed {
                    sp.payees[sender] = true;
                }
            }
            Op::RemovePayee {
                sponsorship,
                sender,
            } => {
                let Some(sp) = model.get_mut(sponsorship) else {
                    continue;
                };
                let result = call(
                    &mut runner,
                    M,
                    CallMessage::RemovePayees {
                        sponsorship_id: sp.id,
                        payees: safe(&[addr(SENDERS[sender])]),
                    },
                );
                prop_assert_eq!(result.is_committed(), !sp.closed);
                if !sp.closed {
                    sp.payees[sender] = false;
                }
            }
            Op::Advance { blocks } => runner.advance_blocks(blocks),
            Op::Reserve {
                sponsorship,
                sender,
                max_fee,
            } => {
                let Some(sp) = model.get_mut(sponsorship) else {
                    continue;
                };
                let height = runner.height().get();
                let mut d = details(sp.id, max_fee, 0);
                d.fee_token = sp.token;
                let result = reserve(&mut runner, sp.id, SENDERS[sender], &d);
                // The checks in the module's order. The policy's max_fee is 100.
                let live = match sp.usage[sender] {
                    Some((start, ..))
                        if sp
                            .limits
                            .is_some_and(|(_, _, period)| period_over(start, period, height)) =>
                    {
                        None
                    }
                    other => other,
                };
                let (start, txs, fees) = live.unwrap_or((height, 0, 0));
                let expected: Result<(), FeeSponsorError> = if sp.closed {
                    Err(FeeSponsorError::Closed {
                        sponsorship_id: sp.id,
                    })
                } else if sp.paused {
                    Err(FeeSponsorError::Paused {
                        sponsorship_id: sp.id,
                    })
                } else if max_fee > 100 {
                    Err(FeeSponsorError::MaxFeeAbovePolicy {
                        max_fee: amount(max_fee),
                        limit: amount(100),
                    })
                } else if sp.listed && !sp.payees[sender] {
                    Err(FeeSponsorError::NotAPayee {
                        account: addr(SENDERS[sender]).to_string(),
                    })
                } else if let Some((max_txs, ..)) =
                    sp.limits.filter(|(max_txs, ..)| txs + 1 > *max_txs)
                {
                    Err(FeeSponsorError::TxLimitReached { max_txs })
                } else if let Some((_, limit, _)) =
                    sp.limits.filter(|(_, limit, _)| fees + max_fee > *limit)
                {
                    Err(FeeSponsorError::AccountFeeLimitReached {
                        limit: amount(limit),
                    })
                } else if max_fee > sp.budget {
                    Err(FeeSponsorError::BudgetExhausted {
                        budget: amount(sp.budget),
                        max_fee: amount(max_fee),
                    })
                } else {
                    Ok(())
                };
                prop_assert_eq!(&result, &expected);
                match &expected {
                    Ok(()) => {
                        stats.reserved += 1;
                        stats.reserved_as_listed_payee += usize::from(sp.listed);
                        if sp.limits.is_some() {
                            stats.reserved_under_limits += 1;
                            stats.rollovers +=
                                usize::from(live.is_none() && sp.usage[sender].is_some());
                            sp.usage[sender] = Some((start, txs + 1, fees + max_fee));
                        }
                        sp.budget -= max_fee;
                        sp.outstanding += max_fee;
                    }
                    Err(FeeSponsorError::TxLimitReached { .. }) => stats.tx_limit_refusals += 1,
                    Err(FeeSponsorError::AccountFeeLimitReached { .. }) => {
                        stats.fee_limit_refusals += 1;
                    }
                    Err(FeeSponsorError::NotAPayee { .. }) => stats.not_a_payee_refusals += 1,
                    Err(_) => {}
                }
            }
            Op::Refund {
                sponsorship,
                sender,
                amount: value,
            } => {
                let Some(sp) = model.get_mut(sponsorship) else {
                    continue;
                };
                let value = value.min(sp.outstanding);
                let result = refund(&mut runner, sp.id, SENDERS[sender], value);
                prop_assert!(result.is_ok(), "{:?}", result);
                sp.outstanding -= value;
                if !sp.closed {
                    sp.budget += value;
                }
                // Only an account under limits has an entry to correct (even a stale one).
                if sp.limits.is_some()
                    && let Some((start, txs, fees)) = sp.usage[sender]
                {
                    sp.usage[sender] = Some((start, txs, fees.saturating_sub(value)));
                }
            }
        }
        for (slot, token) in [None, Some(tok1())].into_iter().enumerate() {
            let budgets: u128 = model
                .iter()
                .filter(|sp| sp.token == token)
                .map(|sp| sp.budget)
                .sum();
            let held: u128 = model
                .iter()
                .filter(|sp| sp.token == token)
                .map(|sp| sp.outstanding)
                .sum();
            prop_assert_eq!(balance(&mut runner, module_account(), token), budgets);
            prop_assert_eq!(balance(&mut runner, bank_account(), token), held);
            let supply = runner.query(|rt, state| {
                rt.bank
                    .total_supply(&token.unwrap_or(selendra_bank::GAS_TOKEN_ID), state)
                    .unwrap()
                    .unwrap()
            });
            prop_assert_eq!(supply, supplies[slot]);
        }
        for sp in &model {
            prop_assert_eq!(budget(&mut runner, sp.id), Some(sp.budget));
            for (index, sender) in SENDERS.into_iter().enumerate() {
                let expected = sp.usage[index].map(|(start, txs, fees)| Usage {
                    period_start: at(start),
                    txs,
                    fees: amount(fees),
                });
                prop_assert_eq!(usage(&mut runner, sp.id, sender), expected);
            }
        }
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    #[test]
    fn the_module_account_equals_the_sum_of_the_budgets(ops in proptest::collection::vec(op(), 1..80)) {
        run(&ops, &mut Stats::default())?;
    }
}

/// With a fixed seed the model reaches successful reservations under limits, period rollovers,
/// listed payees and each refusal, often enough that it cannot be vacuous.
#[test]
fn the_model_reaches_the_interesting_cases() {
    let mut proptest_runner = ProptestRunner::new_with_rng(
        Config::default(),
        proptest::test_runner::TestRng::deterministic_rng(
            proptest::test_runner::RngAlgorithm::ChaCha,
        ),
    );
    let strategy = proptest::collection::vec(op(), 1..80);
    let mut stats = Stats::default();
    for _ in 0..150 {
        let ops = strategy.new_tree(&mut proptest_runner).unwrap().current();
        run(&ops, &mut stats).unwrap();
    }
    eprintln!("{stats:?}");
    assert!(stats.reserved >= 300, "{stats:?}");
    assert!(stats.reserved_under_limits >= 100, "{stats:?}");
    assert!(stats.reserved_as_listed_payee >= 20, "{stats:?}");
    assert!(stats.rollovers >= 8, "{stats:?}");
    assert!(stats.tx_limit_refusals >= 20, "{stats:?}");
    assert!(stats.fee_limit_refusals >= 8, "{stats:?}");
    assert!(stats.not_a_payee_refusals >= 50, "{stats:?}");
    assert!(stats.terms_updated >= 100, "{stats:?}");
}
