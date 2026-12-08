//! `Register`, `Deposit` and `Exit` through a runtime: the bond moves into the module's account
//! and back, the count follows, every error path writes nothing, and the events.

mod common;

use common::*;
use selendra_prover_incentives::ProverIncentivesError;

/// Registering moves the bond to the module's account, sets the entry and counts the prover.
#[test]
#[cfg_attr(not(feature = "native"), allow(unused_variables))]
fn register_bonds_and_counts() {
    let mut runner = runner();
    let result = register(&mut runner, U, 700).expect_committed();
    assert_eq!(bond(&mut runner, U), Some(700));
    assert_eq!(count(&mut runner), 2);
    assert_eq!(balance(&mut runner, user(U)), 9300);
    assert_eq!(held(&mut runner), GENESIS_BOND + 700);
    assert_eq!(supply(&mut runner), SUPPLY);
    // Exactly the minimum is enough.
    register(&mut runner, V, MINIMUM_BOND).expect_committed();
    assert_eq!(bond(&mut runner, V), Some(MINIMUM_BOND));
    assert_eq!(count(&mut runner), 3);
    #[cfg(feature = "native")]
    {
        use selendra_prover_incentives::Event;
        assert_eq!(
            result.events_of::<Event<S>>(),
            [&Event::Registered {
                prover: addr(U),
                amount: amount(700)
            }]
        );
        assert_eq!(result.events.len(), 1);
    }
}

/// A bond below the minimum is rejected (upstream allowed it); at the minimum it passes.
#[test]
fn register_below_minimum_is_rejected() {
    let mut runner = runner();
    let result = register(&mut runner, U, MINIMUM_BOND - 1);
    assert_rejected(
        &result,
        ProverIncentivesError::BondTooSmall {
            amount: amount(499),
            minimum_bond: amount(500),
        },
    );
    assert_eq!(rejected(&result)["error_code"], "bond_too_small");
    assert_eq!(bond(&mut runner, U), None);
    assert_eq!(count(&mut runner), 1);
    assert_eq!(balance(&mut runner, user(U)), 10_000);
}

#[test]
fn register_twice_is_rejected() {
    let mut runner = runner();
    // The genesis prover, and one registered by a call.
    assert_rejected(
        &register(&mut runner, G, 600),
        ProverIncentivesError::AlreadyRegistered {
            prover: addr(G).to_string(),
        },
    );
    register(&mut runner, U, 600).expect_committed();
    assert_rejected(
        &register(&mut runner, U, 600),
        ProverIncentivesError::AlreadyRegistered {
            prover: addr(U).to_string(),
        },
    );
    assert_eq!(bond(&mut runner, U), Some(600));
    assert_eq!(bond(&mut runner, G), Some(GENESIS_BOND));
    assert_eq!(count(&mut runner), 2);
}

/// A deposit adds to the bond, and the funds leave the depositor.
#[test]
#[cfg_attr(not(feature = "native"), allow(unused_variables))]
fn deposit_adds_to_the_bond() {
    let mut runner = runner();
    let result = deposit(&mut runner, G, 50).expect_committed();
    assert_eq!(bond(&mut runner, G), Some(GENESIS_BOND + 50));
    assert_eq!(balance(&mut runner, user(G)), 450);
    assert_eq!(held(&mut runner), GENESIS_BOND + 50);
    assert_eq!(count(&mut runner), 1);
    // A deposit of zero changes no balance (as the registry's).
    deposit(&mut runner, G, 0).expect_committed();
    assert_eq!(bond(&mut runner, G), Some(GENESIS_BOND + 50));
    #[cfg(feature = "native")]
    {
        use selendra_prover_incentives::Event;
        assert_eq!(
            result.events_of::<Event<S>>(),
            [&Event::Deposited {
                prover: addr(G),
                deposit: amount(50)
            }]
        );
    }
}

#[test]
fn deposit_unregistered_is_rejected() {
    let mut runner = runner();
    assert_rejected(
        &deposit(&mut runner, U, 100),
        ProverIncentivesError::NotRegistered {
            prover: addr(U).to_string(),
        },
    );
    assert_eq!(bond(&mut runner, U), None);
    assert_eq!(balance(&mut runner, user(U)), 10_000);
    assert_eq!(held(&mut runner), GENESIS_BOND);
}

/// The whole bond comes back, the prover is unregistered and uncounted, and the event names it.
#[test]
#[cfg_attr(not(feature = "native"), allow(unused_variables))]
fn exit_returns_the_whole_bond_and_uncounts() {
    let mut runner = runner();
    register(&mut runner, U, 700).expect_committed();
    deposit(&mut runner, U, 100).expect_committed();
    assert_eq!(count(&mut runner), 2);
    let result = exit(&mut runner, U).expect_committed();
    assert_eq!(bond(&mut runner, U), None);
    assert_eq!(count(&mut runner), 1);
    assert_eq!(balance(&mut runner, user(U)), 10_000);
    assert_eq!(held(&mut runner), GENESIS_BOND);
    assert_eq!(supply(&mut runner), SUPPLY);
    #[cfg(feature = "native")]
    {
        use selendra_prover_incentives::Event;
        assert_eq!(
            result.events_of::<Event<S>>(),
            [&Event::Exited {
                prover: addr(U),
                amount_withdrawn: amount(800)
            }]
        );
    }
    // The last prover can leave: the count reaches zero.
    exit(&mut runner, G).expect_committed();
    assert_eq!(count(&mut runner), 0);
    assert_eq!(held(&mut runner), 0);
    assert_eq!(balance(&mut runner, user(G)), 1500);
}

#[test]
fn exit_unregistered_is_rejected() {
    let mut runner = runner();
    assert_rejected(
        &exit(&mut runner, U),
        ProverIncentivesError::NotRegistered {
            prover: addr(U).to_string(),
        },
    );
    // Exiting twice: the second finds nothing.
    exit(&mut runner, G).expect_committed();
    assert_rejected(
        &exit(&mut runner, G),
        ProverIncentivesError::NotRegistered {
            prover: addr(G).to_string(),
        },
    );
    assert_eq!(count(&mut runner), 0);
}

#[test]
fn register_after_exit_works() {
    let mut runner = runner();
    register(&mut runner, U, 600).expect_committed();
    exit(&mut runner, U).expect_committed();
    register(&mut runner, U, 900).expect_committed();
    assert_eq!(bond(&mut runner, U), Some(900));
    assert_eq!(count(&mut runner), 2);
    assert_eq!(balance(&mut runner, user(U)), 9100);
    assert_eq!(held(&mut runner), GENESIS_BOND + 900);
}

/// The balances, the module's account, the bonds and the count.
fn snapshot(runner: &mut Runner) -> (Vec<u128>, u128, Vec<Option<u128>>, u32) {
    let balances = [A, U, V, G]
        .into_iter()
        .map(|byte| balance(runner, user(byte)))
        .collect();
    let bonds = [A, U, V, G]
        .into_iter()
        .map(|byte| bond(runner, byte))
        .collect();
    (balances, held(runner), bonds, count(runner))
}

/// Every error path writes nothing: no balance, bond or count changes, and no event is emitted.
#[test]
fn a_failed_call_writes_nothing() {
    let mut runner = runner();
    register(&mut runner, U, 600).expect_committed();
    let before = snapshot(&mut runner);
    // `V` holds 10 000, `G` 500.
    let failures = [
        register(&mut runner, G, 600),
        register(&mut runner, U, 600),
        register(&mut runner, V, MINIMUM_BOND - 1),
        register(&mut runner, V, 10_001),
        deposit(&mut runner, V, 1),
        deposit(&mut runner, G, 501),
        exit(&mut runner, V),
        exit(&mut runner, A),
    ];
    let codes: Vec<String> = failures
        .iter()
        .map(|result| rejected(result)["error_code"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(
        codes,
        [
            "already_registered",
            "already_registered",
            "bond_too_small",
            "bank",
            "not_registered",
            "bank",
            "not_registered",
            "not_registered"
        ]
    );
    assert_rejected(&failures[3], insufficient(user(V), 10_000, 10_001));
    assert_rejected(&failures[5], insufficient(user(G), 500, 501));
    for result in &failures {
        assert!(result.events.is_empty());
    }
    assert_eq!(snapshot(&mut runner), before);
}

/// The module's SEL balance is the sum of the bonds after any sequence of calls.
#[test]
fn module_balance_equals_the_sum_of_bonds() {
    let mut runner = runner();
    assert_eq!(held(&mut runner), bonds_sum(&mut runner));
    let steps: [(&str, u8, u128); 9] = [
        ("register", U, 700),
        ("register", V, 500),
        ("deposit", U, 300),
        ("deposit", G, 50),
        ("exit", V, 0),
        ("deposit", U, 1),
        ("exit", G, 0),
        ("register", V, 999),
        ("exit", U, 0),
    ];
    for (kind, sender, value) in steps {
        match kind {
            "register" => register(&mut runner, sender, value),
            "deposit" => deposit(&mut runner, sender, value),
            _ => exit(&mut runner, sender),
        }
        .expect_committed();
        assert_eq!(held(&mut runner), bonds_sum(&mut runner), "{kind} {sender}");
        let counted = [A, U, V, G]
            .into_iter()
            .filter(|byte| bond(&mut runner, *byte).is_some())
            .count();
        assert_eq!(u64::from(count(&mut runner)), counted as u64);
        assert_eq!(supply(&mut runner), SUPPLY);
    }
    // Only `V` (999) is left.
    assert_eq!(bonds_sum(&mut runner), 999);
}
