//! Selendra's runtime, [`SelendraRuntime`]: every module in the order its hooks run, the kernel
//! ([`SoftConfirmationsKernel`]), the capabilities ([`SelendraCapabilities`]), the
//! authenticators of native, EIP-712 and Ethereum transactions, and the runtime version table.
//!
//! Genesis is one strict JSON object, the derived [`SelendraRuntimeGenesisConfig`]
//! (`genesis/devnet.json` for the mock DA; `docs/genesis.md` lists every field's source).
//!
//! The field order below is the hook order and is checked at compile time: every module comes
//! after the modules it holds. Changing it, or any module's discriminant, state layout or call
//! encoding, changes consensus ([`SCHEMA_HASH`] pins the encodings).

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

#[cfg(feature = "borsh-schema")]
mod schema;

use selendra_accounts::Accounts;
use selendra_bank::Bank;
use selendra_blob_storage::BlobStorage;
use selendra_capabilities::SelendraCapabilities;
use selendra_chain_state::ChainStateModule;
use selendra_evm::{Evm, RlpAuthenticator};
use selendra_fee_params::FeeParamsModule;
use selendra_fee_sponsor::FeeSponsor;
use selendra_fee_tokens::FeeTokens;
use selendra_governance::Governance;
use selendra_kernels::SoftConfirmationsKernel;
use selendra_mock_da::MockDaSpec;
use selendra_mock_zkvm::MockZkvm;
use selendra_modules_api::authenticator::{RuntimeVersions, SelendraAuthenticator};
use selendra_modules_api::capabilities::{Guard, HasCapabilities};
use selendra_modules_api::transaction::{SchemaHash, VersionTable, VersionWindow};
use selendra_modules_api::{
    DispatchCall, Event, Genesis, HasKernel, Hooks, MessageCodec, Runtime, SelendraSpec, Spec,
};
use selendra_operating_mode::OperatingModeModule;
use selendra_operator_incentives::OperatorIncentives;
use selendra_price_oracle::PriceOracle;
use selendra_prover_incentives::ProverIncentives;
use selendra_sequencer_registry::SequencerRegistry;
use selendra_uniqueness::Uniqueness;

/// The schema hash of spec version 1: `SHA-256(borsh(BorshSchemaContainer))` of the types a
/// signature commits to (the runtime call, the transaction details and the signing payload and
/// envelope of both signature schemes), for the mock DA's addresses. The golden test
/// `schema_hash_is_the_hash_of_the_transaction_types` computes it and prints the new value on a
/// mismatch; a change means a new version window.
pub const SCHEMA_HASH: SchemaHash = [
    0x19, 0xae, 0x29, 0xd2, 0x1e, 0x51, 0xcb, 0xbb, 0xd1, 0xa0, 0xb9, 0x1a, 0x9f, 0x07, 0x63, 0xf2,
    0x81, 0xd3, 0x29, 0xed, 0x81, 0x60, 0x6b, 0x3f, 0xc5, 0x1c, 0x50, 0x21, 0xce, 0xd7, 0x16, 0x62,
];

/// The EVM module over chain-state's block context.
pub type SelendraEvm<S> = Evm<S, ChainStateModule<S>>;

/// Selendra's runtime (see the crate docs). The fields are the modules, in hook order.
#[derive(Clone, Default, DispatchCall, MessageCodec, Genesis, Event, Hooks)]
pub struct SelendraRuntime<S: Spec> {
    /// The admin.
    pub governance: Governance<S>,
    /// Token balances.
    pub bank: Bank<S>,
    /// Credentials and addresses.
    pub accounts: Accounts<S>,
    /// Transaction uniqueness.
    pub uniqueness: Uniqueness<S>,
    /// Gas and base fee parameters.
    pub fee_params: FeeParamsModule<S>,
    /// Sequencers and their stakes.
    pub sequencer_registry: SequencerRegistry<S>,
    /// Provers and their rewards.
    pub prover_incentives: ProverIncentives<S>,
    /// Operator or zk mode.
    pub operating_mode: OperatingModeModule<S>,
    /// The operator's reward address.
    pub operator_incentives: OperatorIncentives<S>,
    /// Price feeds.
    pub price_oracle: PriceOracle<S>,
    /// Tokens that pay fees.
    pub fee_tokens: FeeTokens<S>,
    /// Sponsored fees.
    pub fee_sponsor: FeeSponsor<S>,
    /// The chain's bookkeeping.
    pub chain_state: ChainStateModule<S>,
    /// The blobs each slot runs.
    pub blob_storage: BlobStorage<S>,
    /// The EVM.
    pub evm: SelendraEvm<S>,
}

/// Each module's call message into the runtime's call (the RLP authenticator needs the EVM's).
/// Written out, not `#[runtime(call_from)]`: over a generic spec the derive's impls name the
/// message through `Module::CallMessage`, which the compiler cannot tell from the call type
/// itself (E0119).
macro_rules! call_from {
    ($($variant:ident($message:ty),)*) => {
        $(
            impl<S: Spec> From<$message> for SelendraRuntimeCall<S> {
                fn from(message: $message) -> Self {
                    Self::$variant(message)
                }
            }
        )*
    };
}

call_from! {
    Governance(selendra_governance::CallMessage<S>),
    Bank(selendra_bank::CallMessage<S>),
    Accounts(selendra_accounts::CallMessage<S>),
    FeeParams(selendra_fee_params::CallMessage<S>),
    SequencerRegistry(selendra_sequencer_registry::CallMessage<S>),
    ProverIncentives(selendra_prover_incentives::CallMessage),
    OperatingMode(selendra_operating_mode::CallMessage),
    OperatorIncentives(selendra_operator_incentives::CallMessage<S>),
    PriceOracle(selendra_price_oracle::CallMessage<S>),
    FeeTokens(selendra_fee_tokens::CallMessage<S>),
    FeeSponsor(selendra_fee_sponsor::CallMessage<S>),
    Evm(selendra_evm::CallMessage),
}

impl<S: Spec> HasCapabilities<S> for SelendraRuntime<S> {
    type Capabilities<'a> = SelendraCapabilities<'a, S>;

    fn capabilities(&mut self) -> Guard<SelendraCapabilities<'_, S>> {
        Guard::new(SelendraCapabilities {
            bank: &mut self.bank,
            fee_tokens: &self.fee_tokens,
            fee_sponsor: &mut self.fee_sponsor,
            fee_params: &self.fee_params,
            operator_incentives: &self.operator_incentives,
            prover_incentives: &mut self.prover_incentives,
            chain_state: &self.chain_state,
            sequencer_registry: &mut self.sequencer_registry,
            accounts: &self.accounts,
            uniqueness: &mut self.uniqueness,
        })
    }
}

impl<S: Spec> RuntimeVersions for SelendraRuntime<S> {
    const VERSIONS: VersionTable<'static> =
        VersionTable::new_or_panic(&[VersionWindow::open(1, SCHEMA_HASH, 0)]);
}

impl<S: Spec> HasKernel<S> for SelendraRuntime<S> {
    type Kernel<'a> = SoftConfirmationsKernel<'a, S>;

    fn kernel(&mut self) -> Self::Kernel<'_> {
        SoftConfirmationsKernel::new(
            &mut self.chain_state,
            &mut self.blob_storage,
            &self.operating_mode,
        )
    }
}

impl<S: Spec> Runtime<S> for SelendraRuntime<S> {
    type Auth = SelendraAuthenticator<S, Self, Self, RlpAuthenticator>;
}

/// The spec of the zk guest for M1: the mock DA and the mock zkVM, over the verifier storage
/// (Phase 9 adds the Avail and SP1 one).
pub type GuestSpec = SelendraSpec<MockDaSpec, MockZkvm, MockZkvm>;

// The layout check of the runtime's modules. The node's spec (its NOMT prover storage is in
// `selendra-db`, which the guest does not build) is checked by `selendra-db`'s tests.
const _: () = SelendraRuntime::<GuestSpec>::__CHECK_LAYOUT;
