//! The devnet genesis (`genesis/devnet.json`): it parses, applies and leaves the locked values
//! in state.

mod common;

use common::*;
use selendra_interface::common::RollupHeight;
use selendra_interface::da::Time;
use selendra_interface::stf::StateTransitionFunction;
use selendra_mock_da::MockBlockHeader;
use selendra_modules_api::{Amount, ChainInfo, GasUnit, KernelStateAccessor, Percent};
use selendra_state::StateCheckpoint;
use selendra_state::test_storage::TestStorage;
use selendra_stf::{GenesisError, GenesisParams, StfBlueprint};

fn init(config: Config) -> Result<TestStorage, GenesisError> {
    StfBlueprint::<S, Rt>::new()
        .init_chain(
            &MockBlockHeader::new(0, Time::from_millis(1_700_000_000_000)),
            TestStorage::default(),
            GenesisParams {
                runtime: config,
                genesis_slot_number: 0,
            },
        )
        .map(|(_, storage)| storage)
}

#[test]
fn devnet_genesis_leaves_the_locked_values_in_state() {
    let storage = init(devnet()).expect("devnet genesis applies");
    let team_evm = TEAM_EVM.parse().unwrap();

    // 300,000,000 SEL in all; the bonds (sequencer and prover, 1,000 SEL each) left the
    // ed25519 account for the modules' accounts.
    assert_eq!(supply(&storage), 300_000_000 * SEL);
    assert_eq!(balance(&storage, team()), 150_000_000 * SEL - 2_000 * SEL);
    assert_eq!(balance(&storage, team_evm), 150_000_000 * SEL);

    let rt = Rt::default();
    let mut checkpoint = StateCheckpoint::new(storage);
    let mut state = KernelStateAccessor::<S>::new(&mut checkpoint);
    assert_eq!(rt.governance.admin(&mut state).unwrap(), team());
    assert_eq!(rt.chain_state.chain_id(&mut state), Some(CHAIN_ID));
    assert_eq!(
        ChainInfo::chain_id(&rt.chain_state, &mut state),
        Some(CHAIN_ID)
    );
    let params = rt
        .fee_params
        .params_at(RollupHeight::GENESIS, &mut state)
        .unwrap();
    assert_eq!(
        params.block_gas_limit(),
        GasUnit::from([100_000_000_000; 2])
    );
    assert_eq!(params.max_tx_gas(), GasUnit::from([1_000_000_000; 2]));
    assert_eq!(params.max_forced_tx_gas(), GasUnit::from([500_000; 2]));
    assert_eq!(
        params.min_base_fee_per_gas(),
        [Amount::new(100_000_000); 2].into()
    );
    assert_eq!(params.base_fee_max_change_denominator(), 48);
    assert_eq!(params.elasticity_multiplier(), 2);
    assert_eq!(params.percent_base_fee_to_burn(), Percent::new(10).unwrap());
    assert_eq!(
        rt.fee_params.initial_base_fee_per_gas(&mut state).unwrap(),
        [Amount::new(1_000_000_000); 2].into()
    );
}

/// The JSON object is strict at every level.
#[test]
fn an_unknown_field_is_refused() {
    let json: serde_json::Value = serde_json::from_str(DEVNET).unwrap();
    for path in [vec![], vec!["evm"], vec!["chain_state"], vec!["bank"]] {
        let mut json = json.clone();
        let mut object = &mut json;
        for key in &path {
            object = &mut object[*key];
        }
        object["extra"] = serde_json::json!(1);
        let error = serde_json::from_str::<Config>(&json.to_string()).unwrap_err();
        assert!(error.to_string().contains("extra"), "{path:?}: {error}");
    }
}

#[test]
fn a_chain_id_mismatch_is_refused() {
    let mut config = devnet();
    config.evm.chain_id = 1962;
    let error = init(config).unwrap_err();
    assert!(
        format!("{error:?}").contains("is not the chain's chain ID 1961"),
        "{error:?}"
    );
}
