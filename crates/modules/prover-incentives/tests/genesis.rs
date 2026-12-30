//! The module's genesis: the minimum bond and the first provers; each rule; the strict JSON.

mod common;

use common::*;
use selendra_modules_api::test_utils::TestRunner;
use selendra_prover_incentives::ProverIncentivesConfig;

fn with_provers(provers: Vec<(u8, u128)>) -> RtGenesisConfig<S> {
    let mut config = config();
    config.prover_incentives.initial_provers = provers
        .into_iter()
        .map(|(byte, bond)| (addr(byte), amount(bond)))
        .collect();
    config
}

fn error_of(config: &RtGenesisConfig<S>) -> String {
    TestRunner::<S, Rt<S>>::new(Rt::default(), config)
        .unwrap_err()
        .to_string()
}

/// Genesis bonds the first prover: its entry, the count, the minimum, and the bond in the
/// module's account.
#[test]
fn genesis_bonds_the_initial_provers() {
    let mut runner = runner();
    assert_eq!(bond(&mut runner, G), Some(GENESIS_BOND));
    assert_eq!(count(&mut runner), 1);
    assert_eq!(held(&mut runner), GENESIS_BOND);
    assert_eq!(balance(&mut runner, user(G)), 500);
    assert_eq!(supply(&mut runner), SUPPLY);
    runner.query(|rt, state| {
        assert_eq!(
            rt.prover_incentives.minimum_bond(state).unwrap(),
            amount(MINIMUM_BOND)
        );
    });
}

/// The count equals the provers, and every bond is moved into the module's account.
#[test]
fn genesis_count_equals_the_provers() {
    let config = with_provers(vec![(G, 600), (U, 500), (V, 2000)]);
    let mut runner = TestRunner::<S, Rt<S>>::new(Rt::default(), &config).unwrap();
    assert_eq!(count(&mut runner), 3);
    assert_eq!(held(&mut runner), 3100);
    assert_eq!(bonds_sum(&mut runner), 3100);
    assert_eq!(balance(&mut runner, user(U)), 9500);
    assert_eq!(balance(&mut runner, user(V)), 8000);
    assert_eq!(balance(&mut runner, user(G)), 900);
}

/// Zero initial provers is allowed (upstream required one): the chain starts in Operator mode.
#[test]
fn genesis_without_provers_is_allowed() {
    let mut runner = TestRunner::<S, Rt<S>>::new(Rt::default(), &with_provers(vec![])).unwrap();
    assert_eq!(count(&mut runner), 0);
    assert_eq!(held(&mut runner), 0);
    assert_eq!(bond(&mut runner, G), None);
}

/// A minimum bond of 0 is rejected, before any write; 1 passes.
#[test]
fn genesis_minimum_bond_zero_rejected() {
    let mut zero = config();
    zero.prover_incentives.minimum_bond = amount(0);
    assert_eq!(error_of(&zero), "the minimum bond must be at least 1");
    zero.prover_incentives.initial_provers.clear();
    assert_eq!(error_of(&zero), "the minimum bond must be at least 1");
    let mut one = config();
    one.prover_incentives.minimum_bond = amount(1);
    TestRunner::<S, Rt<S>>::new(Rt::default(), &one).unwrap();
}

/// S11b: the proving penalty is at most the minimum bond, checked before any write.
#[test]
fn genesis_proving_penalty_above_minimum_bond_rejected() {
    let mut above = config();
    above.prover_incentives.proving_penalty = amount(MINIMUM_BOND + 1);
    assert_eq!(
        error_of(&above),
        "the proving penalty 501 is above the minimum bond 500"
    );
    let mut equal = config();
    equal.prover_incentives.proving_penalty = amount(MINIMUM_BOND);
    TestRunner::<S, Rt<S>>::new(Rt::default(), &equal).unwrap();
}

/// Each initial bond reaches the minimum; at the minimum it passes.
#[test]
fn genesis_bond_below_minimum_rejected() {
    assert_eq!(
        error_of(&with_provers(vec![(G, 499)])),
        "the bond 499 is below the minimum 500"
    );
    // The second one too.
    assert_eq!(
        error_of(&with_provers(vec![(G, 500), (U, 499)])),
        "the bond 499 is below the minimum 500"
    );
    TestRunner::<S, Rt<S>>::new(Rt::default(), &with_provers(vec![(G, 500)])).unwrap();
}

/// An address twice is rejected (upstream failed on the second registration).
#[test]
fn genesis_duplicate_prover_rejected() {
    assert_eq!(
        error_of(&with_provers(vec![(G, 500), (U, 600), (G, 700)])),
        format!("{} is an initial prover twice", addr(G))
    );
}

/// A bond the prover cannot pay fails genesis, with the bank's error.
#[test]
fn genesis_bond_without_funds_fails() {
    let error = error_of(&with_provers(vec![(G, 1501)]));
    assert!(error.contains("less than 1501"), "{error}");
}

fn json(extra: &str) -> String {
    format!(
        r#"{{"minimum_bond":"500","initial_provers":[["{}","1000"]],"proving_penalty":"0"{extra}}}"#,
        addr(G)
    )
}

/// Exactly the three fields, nothing else; amounts are strings.
#[test]
fn config_json_is_strict() {
    let parsed = serde_json::from_str::<ProverIncentivesConfig<S>>(&json("")).unwrap();
    assert_eq!(parsed, config().prover_incentives);
    assert_eq!(serde_json::to_string(&parsed).unwrap(), json(""));
    assert!(serde_json::from_str::<ProverIncentivesConfig<S>>(&json(r#","x":1"#)).is_err());
    // Upstream's admin is not ported.
    assert!(serde_json::from_str::<ProverIncentivesConfig<S>>(&json(r#","admin":null"#)).is_err());
    for field in ["minimum_bond", "initial_provers", "proving_penalty"] {
        let mut value: serde_json::Value = serde_json::from_str(&json("")).unwrap();
        value.as_object_mut().unwrap().remove(field);
        assert!(
            serde_json::from_value::<ProverIncentivesConfig<S>>(value).is_err(),
            "{field}"
        );
    }
    assert!(
        serde_json::from_str::<ProverIncentivesConfig<S>>(&json("").replace(r#""500""#, "500"))
            .is_err()
    );
}
