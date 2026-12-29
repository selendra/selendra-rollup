//! Genesis: what it writes, what it refuses, and the configuration's JSON.

mod common;

use common::*;
use selendra_chain_state::{ChainStateConfig, MAX_CHAIN_ID};
use selendra_mock_zkvm::MockCodeCommitment;
use selendra_modules_api::test_utils::TestRunner;
use selendra_modules_api::{Genesis, GenesisStateAccessor, KernelStateAccessor, Module};
use selendra_state::{BorshCodec, KernelStateValue, Prefix};

#[test]
fn genesis_writes_the_chain_id_commitments_and_time() {
    // Milliseconds are rounded down.
    let (runtime, mut checkpoint) = genesis_at(1_700_000_000_999);
    let state = &mut KernelStateAccessor::new(&mut checkpoint);
    let chain_state = &runtime.chain_state;
    assert_eq!(chain_state.chain_id(state), Some(CHAIN_ID));
    assert_eq!(
        chain_state.inner_code_commitment(state),
        Some(MockCodeCommitment([1; 32]))
    );
    assert_eq!(
        chain_state.outer_code_commitment(state),
        Some(MockCodeCommitment([2; 32]))
    );
    assert_eq!(block_time(state), Some(1_700_000_000));
    assert_eq!(slot_da_time(state, 0), Some(1_700_000_000));
    // The versions are not written.
    assert_eq!(true_slot(state), None);
    assert_eq!(visible_slot(state), None);
    assert_eq!(height(state), None);
    assert_eq!(block_gas(state), None);
}

#[test]
fn negative_genesis_time_is_zero() {
    for millis in [-1, -5_000, i64::MIN] {
        let (_, mut checkpoint) = genesis_at(millis);
        let state = &mut KernelStateAccessor::new(&mut checkpoint);
        assert_eq!(block_time(state), Some(0), "{millis}");
        assert_eq!(slot_da_time(state, 0), Some(0), "{millis}");
    }
}

#[test]
fn chain_id_bounds() {
    assert_eq!(MAX_CHAIN_ID, 4_503_599_627_370_476);
    for chain_id in [1, MAX_CHAIN_ID] {
        assert!(TestRunner::<S, Rt<S>>::new(Rt::default(), &config(chain_id)).is_ok());
    }
    for chain_id in [0, MAX_CHAIN_ID + 1, u64::MAX] {
        let error = TestRunner::<S, Rt<S>>::new(Rt::default(), &config(chain_id)).unwrap_err();
        assert_eq!(
            error.to_string(),
            format!("the chain ID {chain_id} is not in 1..={MAX_CHAIN_ID}")
        );
    }
}

/// Without `fee_params`' state (its genesis not run, or an item missing), genesis fails and
/// writes nothing.
#[test]
fn missing_fee_params_state_is_refused() {
    let genesis_config = config(CHAIN_ID);
    for (deleted, expected) in [
        (None, "the fee parameters are not set"),
        (Some(1), "the initial base fee is not set"),
    ] {
        let mut runtime = Rt::<S>::default();
        let mut state = GenesisStateAccessor::<S>::new(empty_checkpoint()).unwrap();
        if let Some(item) = deleted {
            Module::genesis(
                &mut runtime.fee_params,
                &header(0),
                &genesis_config.fee_params,
                &mut state,
            )
            .unwrap();
            KernelStateValue::<u8>::with_codec(Prefix::new(5, item), BorshCodec)
                .delete(&mut state)
                .unwrap();
        }
        let error = Module::genesis(
            &mut runtime.chain_state,
            &header(0),
            &genesis_config.chain_state,
            &mut state,
        )
        .unwrap_err();
        assert!(error.to_string().starts_with(expected), "{error}");
        assert_eq!(runtime.chain_state.chain_id(&mut state), None);
    }
}

/// The derived runtime genesis runs `fee_params`' before chain-state's.
#[test]
fn runtime_genesis_succeeds() {
    let mut runtime = Rt::<S>::default();
    let mut state = GenesisStateAccessor::<S>::new(empty_checkpoint()).unwrap();
    runtime
        .genesis(&header(0), &config(CHAIN_ID), &mut state)
        .unwrap();
}

/// P8-36: the configuration has a JSON schema, like every module's.
#[test]
fn config_has_a_json_schema() {
    let schema = schemars::schema_for!(ChainStateConfig<S>).to_value();
    assert_eq!(schema["additionalProperties"], false);
    for field in ["inner_code_commitment", "outer_code_commitment"] {
        assert_eq!(schema["properties"][field]["type"], "string", "{field}");
    }
    assert_eq!(schema["properties"]["chain_id"]["type"], "integer");
}

#[test]
fn config_json_is_strict() {
    let inner = format!("\"0x{}\"", "01".repeat(32));
    let outer = format!("\"0x{}\"", "02".repeat(32));
    let good = format!(
        r#"{{"chain_id":1961,"inner_code_commitment":{inner},"outer_code_commitment":{outer}}}"#
    );
    let parsed = serde_json::from_str::<ChainStateConfig<S>>(&good).unwrap();
    assert_eq!(parsed, config(CHAIN_ID).chain_state);
    assert_eq!(serde_json::to_string(&parsed).unwrap(), good);

    for (name, bad) in [
        ("unknown field", good.replace('}', r#","x":1}"#)),
        ("array form", format!("[1961,{inner},{outer}]")),
        ("missing field", r#"{"chain_id":1961}"#.to_owned()),
    ] {
        assert!(
            serde_json::from_str::<ChainStateConfig<S>>(&bad).is_err(),
            "{name} accepted"
        );
    }
}
