//! The registry's genesis: the first sequencer's bond, the minimum bond, the preferred sequencer;
//! the strict JSON.

mod common;

use common::*;
use selendra_modules_api::test_utils::TestRunner;
use selendra_sequencer_registry::SequencerRegistryConfig;

#[test]
fn genesis_writes_the_first_sequencer() {
    let mut runner = runner();
    assert_eq!(known(&mut runner, 0), Some(active(addr(SEQ), GENESIS_BOND)));
    // The bond moved into the registry's account.
    assert_eq!(held(&mut runner), GENESIS_BOND);
    assert_eq!(balance(&mut runner, user(SEQ)), 500);
    assert_eq!(supply(&mut runner), SUPPLY);
    runner.query(|rt, state| {
        let registry = &rt.sequencer_registry;
        assert_eq!(registry.minimum_bond(state).unwrap(), amount(MINIMUM_BOND));
        assert_eq!(
            registry.preferred_sequencer(state).unwrap(),
            Some((da(0), addr(SEQ)))
        );
        assert_eq!(registry.is_sender_allowed(&da(0), state), Ok(()));
        assert_eq!(
            registry
                .escrowed(&selendra_bank::DerivedHolder::new([1; 32]), state)
                .unwrap(),
            None
        );
    });
}

#[test]
fn genesis_without_the_preferred_flag_sets_none() {
    let mut config = config();
    config.sequencer_registry.is_preferred_sequencer = false;
    let mut runner = TestRunner::<S, Rt<S>>::new(Rt::default(), &config).unwrap();
    assert_eq!(known(&mut runner, 0), Some(active(addr(SEQ), GENESIS_BOND)));
    runner.query(|rt, state| {
        assert_eq!(
            rt.sequencer_registry.preferred_sequencer(state).unwrap(),
            None
        );
    });
}

/// The genesis bond must reach the minimum, like any registration (upstream wrote the minimum
/// after registering, so the genesis sequencer skipped it). Fails without the check: genesis
/// would succeed with a bond of 499.
#[test]
fn genesis_bond_below_minimum_rejected() {
    let mut below = config();
    below.sequencer_registry.seq_bond = amount(MINIMUM_BOND - 1);
    let error = TestRunner::<S, Rt<S>>::new(Rt::default(), &below).unwrap_err();
    assert_eq!(error.to_string(), "the bond 499 is below the minimum 500");
    // The bond at the minimum passes.
    let mut at = config();
    at.sequencer_registry.seq_bond = amount(MINIMUM_BOND);
    let mut runner = TestRunner::<S, Rt<S>>::new(Rt::default(), &at).unwrap();
    assert_eq!(stake(&mut runner, 0), Some(MINIMUM_BOND));
    assert_eq!(balance(&mut runner, user(SEQ)), 1500 - MINIMUM_BOND);
}

/// Review finding 8 (S8): a minimum bond of 0 is rejected at genesis, before any write (it would
/// let `Register { amount: 0 }` make an active sequencer with no stake). Fails without the check:
/// genesis would succeed. A minimum of 1 passes.
#[test]
fn genesis_minimum_bond_zero_rejected() {
    let mut zero = config();
    zero.sequencer_registry.minimum_bond = amount(0);
    let error = TestRunner::<S, Rt<S>>::new(Rt::default(), &zero).unwrap_err();
    assert_eq!(error.to_string(), "the minimum bond must be at least 1");
    // Checked first: before the bond (here also zero, so not below the minimum) is moved.
    zero.sequencer_registry.seq_bond = amount(0);
    let error = TestRunner::<S, Rt<S>>::new(Rt::default(), &zero).unwrap_err();
    assert_eq!(error.to_string(), "the minimum bond must be at least 1");
    let mut one = config();
    one.sequencer_registry.minimum_bond = amount(1);
    TestRunner::<S, Rt<S>>::new(Rt::default(), &one).unwrap();
}

/// A bond the first sequencer cannot pay fails genesis, with the bank's error.
#[test]
fn genesis_bond_without_funds_fails() {
    let mut poor = config();
    poor.sequencer_registry.seq_bond = amount(1501);
    let error = TestRunner::<S, Rt<S>>::new(Rt::default(), &poor).unwrap_err();
    assert!(error.to_string().contains("less than 1501"), "{error}");
}

fn json(extra: &str) -> String {
    format!(
        r#"{{"seq_rollup_address":"{}","seq_da_address":"{}","seq_bond":"1000","minimum_bond":"500","is_preferred_sequencer":true{extra}}}"#,
        addr(SEQ),
        "0x".to_owned() + &"00".repeat(32),
    )
}

/// Exactly the five fields, nothing else; amounts are strings.
#[test]
fn config_json_is_strict() {
    let parsed = serde_json::from_str::<SequencerRegistryConfig<S>>(&json("")).unwrap();
    assert_eq!(parsed, config().sequencer_registry);
    assert_eq!(serde_json::to_string(&parsed).unwrap(), json(""));
    // Unknown fields (upstream's nested `sequencer_config` shape included) are rejected.
    assert!(serde_json::from_str::<SequencerRegistryConfig<S>>(&json(r#","x":1"#)).is_err());
    // Every field is required.
    for field in [
        "seq_rollup_address",
        "seq_da_address",
        "seq_bond",
        "minimum_bond",
        "is_preferred_sequencer",
    ] {
        let mut value: serde_json::Value = serde_json::from_str(&json("")).unwrap();
        value.as_object_mut().unwrap().remove(field);
        assert!(
            serde_json::from_value::<SequencerRegistryConfig<S>>(value).is_err(),
            "{field}"
        );
    }
    assert!(
        serde_json::from_str::<SequencerRegistryConfig<S>>(&json("").replace(r#""1000""#, "1000"))
            .is_err()
    );
}
