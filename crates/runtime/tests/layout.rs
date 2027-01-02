//! The runtime's module order. Its layout check for the guest's spec is in the library, and for
//! the node's spec in `selendra-db`'s tests (`runtime_layout.rs`).

mod common;

use common::*;
use selendra_modules_api::DispatchCall;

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
