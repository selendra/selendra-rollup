//! The module's genesis: the devnet values written and read back, the initial base fee rule,
//! the strict JSON.

mod common;

use common::*;
use selendra_fee_params::FeeParamsConfig;
use selendra_modules_api::test_utils::TestRunner;
use selendra_modules_api::{Amount, GasPrice};

/// The devnet values (README, TODO L32), exactly: initial `[1e9, 1e9]` (1 gwei), floor
/// `[1e8, 1e8]`, D 48, E 2, burn 10 %, limits `[1e11; 2]` / `[1e9; 2]` / `[5e5; 2]`. Genesis
/// writes them as the current value with nothing pending, at every height; the devnet
/// `genesis.json` itself stays Phase 8.
#[test]
fn devnet_values_are_written_and_read_back() {
    let mut runner = runner();
    for height in [0, 1, 1_000] {
        let params = params_at(&mut runner, height);
        assert_eq!(params, devnet_params());
        assert_eq!(params.block_gas_limit(), gas(100_000_000_000));
        assert_eq!(params.max_tx_gas(), gas(1_000_000_000));
        assert_eq!(params.max_forced_tx_gas(), gas(500_000));
        assert_eq!(params.min_base_fee_per_gas(), price(100_000_000));
        assert_eq!(params.base_fee_max_change_denominator(), 48);
        assert_eq!(params.elasticity_multiplier(), 2);
        assert_eq!(params.percent_base_fee_to_burn().get(), 10);
    }
    assert_eq!(pending_at(&mut runner, 1), None);
    assert_eq!(
        runner
            .query(|rt, state| rt.fee_params.initial_base_fee_per_gas(state))
            .unwrap(),
        price(1_000_000_000)
    );
}

/// Rule 7: per dimension, the initial base fee is at least the floor (equal is fine).
#[test]
fn initial_base_fee_below_the_floor_is_rejected() {
    let floor = 100_000_000;
    let at_floor = GasPrice::from([Amount::new(floor), Amount::new(floor)]);
    assert!(TestRunner::<S, Rt<S>>::new(Rt::default(), &config(devnet_params(), at_floor)).is_ok());

    let below_in_dimension_1 = GasPrice::from([Amount::new(floor + 5), Amount::new(floor - 1)]);
    let error = TestRunner::<S, Rt<S>>::new(
        Rt::default(),
        &config(devnet_params(), below_in_dimension_1),
    )
    .unwrap_err();
    assert_eq!(
        error.to_string(),
        "dimension 1: the initial base fee 99999999 is below the minimum 100000000"
    );
    let below_in_dimension_0 = GasPrice::from([Amount::new(0), Amount::new(floor)]);
    assert!(
        TestRunner::<S, Rt<S>>::new(
            Rt::default(),
            &config(devnet_params(), below_in_dimension_0)
        )
        .unwrap_err()
        .to_string()
        .starts_with("dimension 0:")
    );
}

const DEVNET_PARAMS_JSON: &str = r#"{"block_gas_limit":[100000000000,100000000000],"max_tx_gas":[1000000000,1000000000],"max_forced_tx_gas":[500000,500000],"min_base_fee_per_gas":["100000000","100000000"],"base_fee_max_change_denominator":48,"elasticity_multiplier":2,"percent_base_fee_to_burn":10}"#;

fn config_json(params: &str, rest: &str) -> String {
    format!(r#"{{"params":{params}{rest}}}"#)
}

/// The config's JSON is strict: exactly `params` and `initial_base_fee_per_gas`; unknown or
/// missing fields are rejected, and so are invalid parameters (they never reach genesis).
#[test]
fn config_json_is_strict() {
    let good = config_json(
        DEVNET_PARAMS_JSON,
        r#","initial_base_fee_per_gas":["1000000000","1000000000"]"#,
    );
    let config = serde_json::from_str::<FeeParamsConfig<S>>(&good).unwrap();
    assert_eq!(config.params, devnet_params());
    assert_eq!(config.initial_base_fee_per_gas, price(1_000_000_000));
    assert_eq!(serde_json::to_string(&config).unwrap(), good);

    // A whole runtime config, through the derived genesis decoder.
    let runtime_config = serde_json::from_value::<RtGenesisConfig<S>>(serde_json::json!({
        "governance": {"admin": addr(A).to_string()},
        "fee_params": serde_json::from_str::<serde_json::Value>(&good).unwrap(),
    }))
    .unwrap();
    let mut runner = TestRunner::<S, Rt<S>>::new(Rt::default(), &runtime_config).unwrap();
    assert_eq!(params_at(&mut runner, 1), devnet_params());

    for (name, bad) in [
        (
            "unknown field",
            config_json(
                DEVNET_PARAMS_JSON,
                r#","initial_base_fee_per_gas":["1","1"],"extra":1"#,
            ),
        ),
        ("missing initial fee", config_json(DEVNET_PARAMS_JSON, "")),
        (
            "missing params",
            r#"{"initial_base_fee_per_gas":["1","1"]}"#.to_owned(),
        ),
        (
            "invalid params: D 0",
            config_json(
                &DEVNET_PARAMS_JSON.replace(
                    r#""base_fee_max_change_denominator":48"#,
                    r#""base_fee_max_change_denominator":0"#,
                ),
                r#","initial_base_fee_per_gas":["1000000000","1000000000"]"#,
            ),
        ),
        (
            "invalid params: burn 101",
            config_json(
                &DEVNET_PARAMS_JSON.replace(
                    r#""percent_base_fee_to_burn":10"#,
                    r#""percent_base_fee_to_burn":101"#,
                ),
                r#","initial_base_fee_per_gas":["1000000000","1000000000"]"#,
            ),
        ),
        (
            "invalid params: an unknown field",
            config_json(
                &DEVNET_PARAMS_JSON.replace("}", r#","x":1}"#),
                r#","initial_base_fee_per_gas":["1000000000","1000000000"]"#,
            ),
        ),
        (
            "invalid params: the array form",
            config_json(
                "[[100000000000,100000000000],[1000000000,1000000000],[500000,500000],[\"1\",\"1\"],48,2,10]",
                r#","initial_base_fee_per_gas":["1000000000","1000000000"]"#,
            ),
        ),
    ] {
        assert!(
            serde_json::from_str::<FeeParamsConfig<S>>(&bad).is_err(),
            "{name} accepted"
        );
    }
}

/// Rule 7 (S8): a genesis config whose `max_forced_tx_gas` is below `MIN_MAX_FORCED_TX_GAS` in a
/// dimension never reaches genesis (its JSON is rejected); one at the minimum is accepted.
#[test]
fn genesis_forced_gas_floor_is_enforced() {
    let floor = selendra_fee_params::MIN_MAX_FORCED_TX_GAS;
    let json = |forced: [u64; 2]| {
        config_json(
            &DEVNET_PARAMS_JSON.replace(
                r#""max_forced_tx_gas":[500000,500000]"#,
                &format!(r#""max_forced_tx_gas":[{},{}]"#, forced[0], forced[1]),
            ),
            r#","initial_base_fee_per_gas":["1000000000","1000000000"]"#,
        )
    };
    let at_floor = serde_json::from_str::<FeeParamsConfig<S>>(&json(floor)).unwrap();
    assert!(
        TestRunner::<S, Rt<S>>::new(
            Rt::default(),
            &config(at_floor.params, at_floor.initial_base_fee_per_gas),
        )
        .is_ok()
    );
    for forced in [[floor[0] - 1, floor[1]], [floor[0], 0]] {
        let error = serde_json::from_str::<FeeParamsConfig<S>>(&json(forced)).unwrap_err();
        assert!(
            error.to_string().contains("is below the minimum"),
            "{error}"
        );
    }
}

#[cfg(feature = "arbitrary")]
mod arbitrary_values {
    use proptest::prelude::*;
    use proptest::test_runner::{Config, TestRunner as Proptest};

    use super::*;

    /// Guards the review finding "valid generated genesis configs": every generated
    /// `FeeParamsConfig` (the `arbitrary` impl: its initial base fee drawn from the floor up)
    /// passes genesis. Before the fix the initial fee was independent of the floor, and genesis
    /// rejected the configs generated from short or low inputs.
    #[test]
    fn generated_configs_pass_genesis() {
        use arbitrary::{Arbitrary, Unstructured};
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut generated = 0;
        for round in 0..200usize {
            // Short inputs too: an exhausted input reads as zeros, where an initial fee drawn
            // independently of the floor falls below it.
            let bytes: Vec<u8> = (0..(round * 3) % 512)
                .map(|_| {
                    seed = seed
                        .wrapping_mul(6_364_136_223_846_793_005)
                        .wrapping_add(1_442_695_040_888_963_407);
                    seed.to_le_bytes()[5]
                })
                .collect();
            let Ok(generated_config) =
                FeeParamsConfig::<S>::arbitrary(&mut Unstructured::new(&bytes))
            else {
                continue;
            };
            generated += 1;
            let result = TestRunner::<S, Rt<S>>::new(
                Rt::default(),
                &config(
                    generated_config.params,
                    generated_config.initial_base_fee_per_gas,
                ),
            );
            assert!(result.is_ok(), "genesis rejected a generated config");
        }
        assert!(generated > 20, "only {generated} configs generated");
        // The proptest strategy of the parameters, with the floor-or-more initial fee.
        let mut proptest = Proptest::new(Config::with_cases(16));
        proptest
            .run(&any::<Params>(), |params| {
                let initial: [Amount; 2] = params.min_base_fee_per_gas().into();
                prop_assert!(
                    TestRunner::<S, Rt<S>>::new(
                        Rt::default(),
                        &config(params, GasPrice::from(initial))
                    )
                    .is_ok()
                );
                Ok(())
            })
            .unwrap();
    }

    /// Guards the cap finding at genesis: a floor above `MAX_MIN_BASE_FEE_PER_GAS` never reaches
    /// genesis (the config's JSON is rejected), and a floor at the cap is accepted.
    #[test]
    fn genesis_floor_cap_is_enforced() {
        let cap = selendra_fee_params::MAX_MIN_BASE_FEE_PER_GAS[0].0;
        let json = |floor: u128| {
            config_json(
                &DEVNET_PARAMS_JSON.replace(
                    r#""min_base_fee_per_gas":["100000000","100000000"]"#,
                    &format!(r#""min_base_fee_per_gas":["{floor}","{floor}"]"#),
                ),
                &format!(r#","initial_base_fee_per_gas":["{cap}","{cap}"]"#),
            )
        };
        let at_cap = serde_json::from_str::<FeeParamsConfig<S>>(&json(cap)).unwrap();
        let runner = TestRunner::<S, Rt<S>>::new(
            Rt::default(),
            &config(at_cap.params, at_cap.initial_base_fee_per_gas),
        );
        assert!(runner.is_ok());
        assert!(serde_json::from_str::<FeeParamsConfig<S>>(&json(cap + 1)).is_err());
        assert!(serde_json::from_str::<FeeParamsConfig<S>>(&json(u128::MAX)).is_err());
    }
}
