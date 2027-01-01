//! The Selendra module system's API: what modules, the runtime and the state transition function
//! are written against.
//!
//! So far:
//! - [`gas`]: multi-dimensional gas ([`GasUnit`], [`GasPrice`]), the meters ([`BasicGasMeter`]
//!   for one transaction, [`SlotGasMeter`] for a block, [`UnlimitedGasMeter`]), a block's gas
//!   record ([`BlockGasInfo`]), the gas meter module code charges ([`GasMeter`]) and the
//!   metered utilities ([`MeteredHasher`], [`MeteredReader`], [`MeteredBorshDeserialize`]);
//! - [`state`]: the state module code runs on: the transaction accessors ([`WorkingSet`],
//!   [`PreExecWorkingSet`], [`RevertableTxState`], [`GenesisStateAccessor`]), the block hooks'
//!   [`BlockState`], the kernel's [`KernelStateAccessor`], the traits module code is written
//!   against ([`TxState`], [`GenesisState`], [`StateAccessor`]) and events
//!   ([`EventContainer`], [`TypeErasedEvent`]);
//! - [`VersionedStateValue`]: a kernel value kept per slot number;
//! - [`module`]: the traits a module implements ([`ModuleInfo`], [`Module`], with its hooks) and
//!   those built on them ([`Genesis`], [`EventEmitter`]), its calls and events ([`CallMessage`],
//!   [`ModuleEvent`]), what a runtime implements over its modules ([`DispatchCall`],
//!   [`EncodeCall`], [`RuntimeEventProcessor`]), the [`Context`] a call runs with; the [`Spec`]
//!   trait every module is generic over, the chain's [`SelendraSpec`], its per-operation
//!   [`GasSchedule`], and how an account is derived from the key that signs ([`Credential`],
//!   [`AccountAddress`]);
//! - the derives: [`ModuleInfo`](macro@ModuleInfo) (a module's identity and state layout),
//!   [`ModuleEvent`](macro@ModuleEvent) (its events' names), the runtime's
//!   ([`DispatchCall`](macro@DispatchCall) and its call type, [`MessageCodec`](macro@MessageCodec),
//!   [`Genesis`](macro@Genesis) and its configuration type, [`Event`](macro@Event) and its event
//!   type, [`Hooks`](macro@Hooks)) and [`ConsensusType`](macro@ConsensusType) (a type allowed in
//!   consensus data);
//! - [`check_layout`]: the rules between a runtime's modules ([`LayoutError`]), which the
//!   runtime derives check at compile time, and [`validate_layout`], which genesis and the node
//!   check at run time (also the held modules' types); a module's identity for them
//!   ([`module_identity!`]);
//! - [`hooks`]: a runtime's hooks ([`TxHooks`], [`BlockHooks`], [`FinalizeHook`]);
//! - [`sort_values_by_modules_dependencies`]: the order of the modules' genesis (dependencies
//!   first, [`ModuleDescriptor`]);
//! - [`common`]: token amounts ([`Amount`]), 32-byte ids shown as bech32m ([`hash32_id!`],
//!   [`ModuleId`], [`TokenId`]), module errors ([`ModuleError`], [`ErrorDetail`]) and the cryptography
//!   bounds of the module system ([`PublicKeyExt`], [`SignatureExt`]);
//! - [`ChainInfo`]: the block's base fee and time, which chain-state provides and the EVM reads;
//! - [`runtime`]: what the state transition function needs of a runtime ([`Runtime`]), and
//!   [`OperatingMode`];
//! - [`kernel`]: the kernel's traits ([`Kernel`], [`KernelOperatingMode`], [`ChainState`],
//!   [`BlobSelector`], [`HasKernel`]) and the rollup blocks a DA slot makes
//!   ([`BlobSelectorOutput`]);
//! - [`transaction`]: a transaction's details ([`TxDetails`], [`AuthenticatedTransactionData`],
//!   [`PriorityFeeBips`]), native transactions (single-key or multisig, ed25519 or secp256k1:
//!   [`transaction::Transaction`]), what they sign ([`transaction::TransactionSigningPayload`],
//!   committing to the network and the runtime version, [`transaction::RuntimeCommitment`]), the
//!   runtime versions accepted by height ([`transaction::VersionTable`]), multisigs
//!   ([`transaction::Multisig`]), what authentication establishes
//!   ([`transaction::AuthorizationData`]) and what fees pay
//!   ([`transaction::TransactionConsumption`]);
//! - [`batch`]: a blob the selector chose ([`SelectedBlob`], [`BlobDataWithId`]), a proof
//!   blob's format ([`ProofBlob`]), a batch with
//!   its ID ([`BatchWithId`]) and a batch's receipt ([`BatchReceipt`],
//!   [`BatchSequencerReceipt`]);
//! - [`tx_receipt`]: a transaction's receipt ([`TransactionReceipt`], [`TxEffect`], their contents
//!   and [`TxProcessingError`]);
//! - [`capabilities`]: what a runtime provides the state transition function
//!   ([`capabilities::HasCapabilities`]): gas enforcement, authentication and authorization of
//!   transactions, the sequencer's authorization and pay, proof processing;
//! - [`authenticator`]: the native authenticator ([`authenticator::SelendraAuthenticator`]),
//!   which reads a transaction's envelope ([`authenticator::AuthenticatorInput`]) and
//!   authenticates the native transaction in it against the chain ID and the runtime versions
//!   accepted, charging every stage first.
//!
//! Every type that is stored or signed is a consensus type
//! ([`ConsensusType`](trait@ConsensusType)); encodings are in `docs/serialization.md`, "Module
//! system types".
//!
//! # Features
//! - `native`: node-only code, never compiled into the zk guest (`PrivateKeyExt`), and it keeps
//!   the events module code emits (without it they are charged the same gas, then dropped: the
//!   zk guest keeps none, so a build that reads events needs it).
//! - `arbitrary`: `arbitrary::Arbitrary` and proptest strategies for this crate's types.
//! - `test-utils`: `test_utils`, spec aliases over the mock DA, the mock zkVM and
//!   `selendra-state`'s in-memory `TestStorage`, a spec whose gas costs are all distinct, a
//!   mock kernel, capabilities over in-memory maps and (with `native`) test users that sign
//!   transactions. Never in a node or guest build.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

// The module system's derives (`selendra-macros`) name this crate by its path; this lets them be
// used inside it too.
extern crate self as selendra_modules_api;

pub mod authenticator;
pub mod batch;
#[cfg(feature = "borsh-schema")]
mod borsh_schema;
pub mod capabilities;
mod chain_info;
pub mod common;
mod consensus_types;
mod dependencies;
mod derives;
pub mod gas;
pub mod hooks;
pub mod kernel;
mod layout;
mod macro_support;
pub mod module;
pub mod runtime;
pub mod state;
#[cfg(feature = "test-utils")]
pub mod test_utils;
pub mod transaction;
pub mod tx_receipt;
mod versioned_value;

// `selendra-interface/native` marks a node build, where this crate's node-only items are
// expected too. Cargo cannot make the first imply the second (the dependency points the other
// way), so say what to do instead of failing later with missing items.
#[cfg(not(feature = "native"))]
selendra_interface::__if_native! {
    compile_error!(
        "`selendra-interface/native` is enabled but `selendra-modules-api/native` is not: enable both"
    );
}

pub use batch::{
    BatchReceipt, BatchSequencerOutcome, BatchSequencerReceipt, BatchWithId, BlobDataWithId,
    ProofBlob, ProofType, SelectedBlob,
};
pub use chain_info::ChainInfo;
#[cfg(feature = "native")]
pub use common::PrivateKeyExt;
pub use common::{
    Amount, CallTarget, ConversionRate, CoreModuleError, ErrorContext, ErrorDetail,
    ErrorDetailError, InvalidIdLength, ModuleError, ModuleId, NotInstantiable, ParseAmountError,
    Percent, PercentOutOfRange, PublicKeyExt, SequencerType, SignatureExt, SponsorshipId, TokenId,
    mul_div_ceil, mul_div_floor, to_json_object,
};
pub use dependencies::{
    DependencyError, ModuleDescriptor, ModuleKey, sort_values_by_modules_dependencies,
};
// The derives share their traits' names where there is one (another namespace: one `use`
// brings both).
pub use derives::{
    ConsensusType, DispatchCall, Event, Genesis, Hooks, MessageCodec, ModuleEvent, ModuleInfo,
};
pub use gas::{
    BasicGasMeter, BlockGasInfo, Fraction, GAS_DIMENSIONS, Gas, GasArray, GasInfo, GasMeter,
    GasMeteringError, GasPrice, GasUnit, ImpossibleToRefundGasDetails,
    MAX_SEQUENCER_EXEC_GAS_PER_TX, MeteredBorshDeserialize, MeteredBorshDeserializeError,
    MeteredHasher, MeteredReader, OutOfFundsDetails, OutOfGasDetails, PREFERRED_DATA_FRACTION,
    SlotGasMeter, SlotOutOfGasDetails, TxMeter, UnlimitedGasMeter,
};
pub use hooks::{BlockHooks, FinalizeHook, TxHooks};
pub use kernel::{
    BlobSelector, BlobSelectorOutput, ChainState, HasKernel, Kernel, KernelOperatingMode,
    MAX_ROLLUP_BLOCKS_PER_SLOT, RollupBlockInfo, SelectedRollupBlock,
};
pub use layout::{LayoutError, check_layout, validate_layout};
pub use module::{
    AccountAddress, CallMessage, Context, Credential, CryptoSpecExt, DispatchCall, EncodeCall,
    EventEmitter, GasSchedule, Genesis, MAX_EVENT_NAME_LEN, MAX_MODULE_NAME_LEN, Module,
    ModuleEvent, ModuleInfo, ModuleMessage, RuntimeEventProcessor, SchemeCosts, SelendraSpec, Spec,
    StateItem,
};
pub use runtime::{OperatingMode, Runtime};
// The marker of consensus data (`selendra-interface`), which every stored, signed or emitted
// type implements.
pub use selendra_interface::common::ConsensusType;
// Where a transaction runs, for `Context` (`selendra-interface`).
pub use selendra_interface::stf::ExecutionContext;
// The metered state access the accessors are built on, for module code (`selendra-state`).
pub use selendra_state::metered::{
    MAX_CACHE_KEY_LEN, MAX_EVENT_KEY_LEN, Metered, MeteredRef, MeteredView, PhaseOutcome,
    RevertReason, ScopeEnd, StateAccessError, TxRights,
};
pub use selendra_state::{
    AccessoryStateReaderAndWriter, StateReader, StateReaderAndWriter, StateWriter, VersionReader,
};
pub use state::{
    BlockState, EventContainer, FinalizedGenesis, FinalizedPreExec, FinalizedWorkingSet,
    GenesisState, GenesisStateAccessor, InfallibleKernelStateAccessor, InfallibleKernelStateReader,
    InfallibleStateAccessor, KernelStateAccessor, NotAtGenesis, PreExecWorkingSet,
    PrivilegedKernelAccessor, RevertableTxState, SpecCheckpoint, StateAccessor, TxOutcome, TxState,
    TxStateError, TypeErasedEvent, WorkingSet,
};
pub use transaction::{
    AuthenticatedTransactionData, PriorityFeeApplyOverflowError, PriorityFeeBips, TxDetails,
    required_option,
};
pub use tx_receipt::{
    IgnoredTxContents, RevertedTxContents, SkippedTxContents, SuccessfulTxContents,
    TransactionReceipt, TxEffect, TxProcessingError, TxReceiptContents,
};
pub use versioned_value::VersionedStateValue;

/// What the macros of this crate (and the module system's derives) expand to. Not public API.
#[doc(hidden)]
pub mod __private {
    #[cfg(feature = "arbitrary")]
    pub use arbitrary;
    #[cfg(feature = "arbitrary")]
    pub use proptest;
    pub use selendra_interface::da::DaSpec;
    pub use selendra_primitives::bech32;
    pub use selendra_state::{AccessoryStateReaderAndWriter, Prefix, Storage};
    pub use std::borrow::Cow;
    pub use std::vec::Vec;
    pub use {borsh, schemars, serde, serde_json};

    pub use crate::macro_support::{
        GenesisConfigFields, MessageEnum, deserialize_genesis_config, deserialize_message,
        fill_element, fill_slot, messages_schema, no_field_at, no_module_with, take_slot,
        unknown_module_tag,
    };
    pub use crate::transaction::AuthenticatedTransactionData;
    // `ConsensusType` is the trait and its derive.
    pub use crate::{
        BlockHooks, BlockState, CallTarget, ConsensusType, Context, DispatchCall, EncodeCall,
        FinalizeHook, Genesis, GenesisState, MAX_EVENT_NAME_LEN, Module, ModuleDescriptor,
        ModuleError, ModuleEvent, ModuleId, ModuleInfo, ModuleMessage, RuntimeEventProcessor, Spec,
        StateItem, TxHooks, TxState, TypeErasedEvent, sort_values_by_modules_dependencies,
    };

    /// Compiles only if the module `M` runs with the spec `S`: `#[derive(ModuleInfo)]` checks
    /// each `#[module]` field with it, the runtime derives each module of the runtime.
    pub const fn same_spec<M: ModuleInfo<Spec = S>, S: Spec>() {}
}
