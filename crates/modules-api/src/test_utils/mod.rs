//! Test support for this crate and the crates built on it (`test-utils` feature; never in a
//! node or guest build): specs over the mock DA layer and zkVM (and [`DistinctCostSpec`], whose
//! gas costs are all distinct), a mock kernel ([`MockKernel`]), capabilities over in-memory maps
//! ([`MockCapabilities`]), a runner for a test runtime's genesis, calls and blocks
//! ([`TestRunner`]), the checks every module crate runs on its own types
//! ([`assert_module_layout`], [`assert_call_tags`], [`assert_consensus_roundtrip`] and, with
//! `arbitrary`, [`consensus_roundtrip_tests!`](crate::consensus_roundtrip_tests)) and, with
//! `native`, users that sign transactions ([`TestUser`]).

mod capabilities;
mod checks;
mod kernel;
mod runner;
mod spec;
#[cfg(test)]
mod tests;
#[cfg(feature = "native")]
mod user;

pub use capabilities::MockCapabilities;
pub use checks::{assert_call_tags, assert_consensus_roundtrip, assert_module_layout};
pub use kernel::MockKernel;
pub use runner::{
    CallResult, FeeCallResult, HasGasEnforcer, TestRunner, TestRuntime, UNDISPATCHED_TIMESTAMP,
    context, context_with, evm_address, standard_address,
};
pub use spec::{DISTINCT_GAS_SCHEDULE, DistinctCostSpec};
#[cfg(feature = "native")]
pub use user::TestUser;

pub use selendra_mock_da::{MockAddress, MockBlockHeader, MockDaSpec};
pub use selendra_mock_zkvm::MockZkvm;
pub use selendra_state::test_storage::TestStorage;

use crate::SelendraSpec;

/// [`SelendraSpec`] over the mock DA layer and zkVM, with `selendra-state`'s in-memory
/// [`TestStorage`] (prover and verifier modes; works on 32-bit targets and in the guest
/// configuration).
pub type TestSpec = SelendraSpec<MockDaSpec, MockZkvm, MockZkvm, TestStorage>;

/// [`SelendraSpec`] over the mock DA layer and zkVM, with the zk guest's storage
/// (`NomtVerifierStorage<StateStorageSpec>`, the default).
pub type TestGuestSpec = SelendraSpec<MockDaSpec, MockZkvm, MockZkvm>;
