//! The runtime's layout check for the node's spec, over this crate's prover storage (the guest's
//! spec is checked in `selendra-runtime`). It is evaluated when the test is compiled.

use selendra_db::NomtProverStorage;
use selendra_mock_da::{MockDaSpec, MockHash};
use selendra_mock_zkvm::MockZkvm;
use selendra_modules_api::{DispatchCall, SelendraSpec};
use selendra_runtime::SelendraRuntime;
use selendra_state::StateStorageSpec;

const _: () = SelendraRuntime::<
    SelendraSpec<MockDaSpec, MockZkvm, MockZkvm, NomtProverStorage<StateStorageSpec, MockHash>>,
>::__CHECK_LAYOUT;
