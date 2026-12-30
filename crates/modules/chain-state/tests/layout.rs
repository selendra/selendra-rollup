//! The module's identity and layout, and its place in a runtime.

mod common;

use common::*;
use selendra_chain_state::{ChainStateError, ChainStateModule};
use selendra_fee_params::FeeParamsModule;
use selendra_governance::Governance;
use selendra_modules_api::test_utils::assert_module_layout;
use selendra_modules_api::{
    ErrorDetail, LayoutError, ModuleDescriptor, ModuleKey, StateItem, check_layout,
};

/// Discriminant 13, name `chain_state`, eleven state items, holding fee_params (5).
#[test]
fn module_layout_known_answer() {
    let items = [
        "true_slot_number",
        "visible_slot_number",
        "rollup_height",
        "slot_roots",
        "slot_da_times",
        "block_time",
        "block_gas",
        "chain_id",
        "inner_code_commitment",
        "outer_code_commitment",
        "slot_hashes",
    ];
    let layout: Vec<StateItem> = items
        .iter()
        .zip(0..)
        .map(|(name, item)| StateItem::new(item, name))
        .collect();
    assert_module_layout::<ChainStateModule<S>>(13, "chain_state", &layout, &[(5, "fee_params")]);
}

/// A runtime must list `fee_params` before `chain_state`, which holds it.
#[test]
fn fee_params_is_listed_before_its_holder() {
    let governance = ModuleDescriptor::of::<Governance<S>>();
    let fee_params = ModuleDescriptor::of::<FeeParamsModule<S>>();
    let chain_state = ModuleDescriptor::of::<ChainStateModule<S>>();
    assert_eq!(check_layout(&[governance, fee_params, chain_state]), Ok(()));
    assert_eq!(
        check_layout(&[governance, chain_state, fee_params]),
        Err(LayoutError::DependencyAfterHolder {
            module: ModuleKey {
                discriminant: 13,
                name: "chain_state"
            },
            dependency: ModuleKey {
                discriminant: 5,
                name: "fee_params"
            },
        })
    );
}

#[test]
fn error_detail() {
    let error = ChainStateError::ChainIdOutOfRange {
        chain_id: 0,
        max: 7,
    };
    assert_eq!(
        serde_json::Value::Object(error.error_detail().unwrap()),
        serde_json::json!({"error_code": "chain_id_out_of_range", "chain_id": 0, "max": 7})
    );
}
