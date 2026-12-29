//! The module's identity and layout, and its place in a runtime.

mod common;

use common::*;
use selendra_bank::Bank;
use selendra_blob_storage::BlobStorage;
use selendra_chain_state::ChainStateModule;
use selendra_modules_api::test_utils::assert_module_layout;
use selendra_modules_api::{LayoutError, ModuleDescriptor, check_layout};
use selendra_sequencer_registry::SequencerRegistry;

/// Discriminant 14, name `blob_storage`, no state items, holding the registry (6), chain-state
/// (13) and the bank (2).
#[test]
fn module_layout_known_answer() {
    assert_module_layout::<BlobStorage<S>>(
        14,
        "blob_storage",
        &[],
        &[(6, "sequencer_registry"), (13, "chain_state"), (2, "bank")],
    );
}

#[test]
fn what_it_holds_is_listed_before_it() {
    use selendra_fee_params::FeeParamsModule;
    use selendra_governance::Governance;

    let governance = ModuleDescriptor::of::<Governance<S>>();
    let bank = ModuleDescriptor::of::<Bank<S>>();
    let registry = ModuleDescriptor::of::<SequencerRegistry<S>>();
    let fee_params = ModuleDescriptor::of::<FeeParamsModule<S>>();
    let chain_state = ModuleDescriptor::of::<ChainStateModule<S>>();
    let blobs = ModuleDescriptor::of::<BlobStorage<S>>();
    let order = [governance, bank, registry, fee_params, chain_state, blobs];
    assert_eq!(check_layout(&order), Ok(()));
    let early = [governance, bank, registry, fee_params, blobs, chain_state];
    assert!(matches!(
        check_layout(&early),
        Err(LayoutError::DependencyAfterHolder { .. })
    ));
}
