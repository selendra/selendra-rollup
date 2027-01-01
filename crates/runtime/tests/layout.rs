//! The runtime's module order, and its layout check for the node's spec (the guest's is checked
//! in the library).

mod common;

use common::*;
use selendra_modules_api::DispatchCall;

/// The node's storage is `selendra-db`'s, which is not built for 32-bit targets.
#[cfg(all(feature = "native", not(target_pointer_width = "32")))]
const _: () = selendra_runtime::SelendraRuntime::<
    selendra_modules_api::SelendraSpec<
        selendra_mock_da::MockDaSpec,
        selendra_mock_zkvm::MockZkvm,
        selendra_mock_zkvm::MockZkvm,
        selendra_db::NomtProverStorage<
            selendra_state::StateStorageSpec,
            selendra_mock_da::MockHash,
        >,
    >,
>::__CHECK_LAYOUT;

#[test]
fn the_modules_are_in_hook_order_with_their_discriminants() {
    let modules: Vec<(u8, &str)> = <Rt as DispatchCall>::MODULES
        .iter()
        .map(|module| (module.key().discriminant, module.key().name))
        .collect();
    assert_eq!(
        modules,
        [
            (1, "governance"),
            (2, "bank"),
            (3, "accounts"),
            (4, "uniqueness"),
            (5, "fee_params"),
            (6, "sequencer_registry"),
            (8, "prover_incentives"),
            (9, "operating_mode"),
            (7, "operator_incentives"),
            (10, "price_oracle"),
            (11, "fee_tokens"),
            (12, "fee_sponsor"),
            (13, "chain_state"),
            (14, "blob_storage"),
            (15, "evm"),
        ]
    );
    <Rt as DispatchCall>::validate_layout().unwrap();
}
