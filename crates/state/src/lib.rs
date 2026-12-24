//! Selendra state: the namespaces state is partitioned into, the storage keys and values
//! ([`SlotKey`], [`SlotValue`]), the codecs that turn typed items into those bytes, the typed
//! containers modules keep their state in ([`StateValue`], [`StateMap`], [`StateVec`] and their
//! kernel and accessory variants), and the layer under them: the [`Storage`] interface, the
//! [`Witness`] the native prover records for the zk guest, and the [`StateCheckpoint`] holding
//! a block's reads and writes, and the versions it executes at ([`VersionReader`], read from
//! its own state through a [`BootstrapReader`]).
//!
//! An unmetered write of more than [`metered::MAX_STATE_VALUE_SIZE`] bytes is refused and
//! recorded on the checkpoint ([`RefusedWrites`]), never applied and never a panic.
//!
//! Transactions run on top of the checkpoint with metered access ([`metered`]): a journal per
//! transaction ([`TxScratchpad`]), metered phases ([`MeteredTx`]) whose first failed access
//! poisons and reverts them, nested scopes, and the hook ([`Metered`]) through which every
//! transaction accessor gets gas-charging [`StateReader`]/[`StateWriter`] impls for the
//! namespaces its rights grant.
//!
//! Two more pieces serve the EVM (Phase 7): the per-block cache ([`PerBlockCache`], values that
//! are not state and live as long as the checkpoint, with charged puts: [`CacheSize`]), and the
//! uncharged accessor ([`metered::UnchargedRef`]), User state access that charges no state gas
//! for the one caller that another meter prices, behind a sealed marker that `make guest`
//! allow-lists.
//!
//! The NOMT state trees: their root ([`StorageRoot`]), the canonical multi-proof
//! ([`NomtProof`]), proof verification ([`verify_storage_proof`], [`verify_namespace`]) and the
//! zk-guest storage ([`NomtVerifierStorage`]). All of it is in the guest build too. The native
//! prover storage, which needs the NOMT database, is `NomtProverStorage` in the node-only
//! `selendra-db` crate.
//!
//! Containers do not hold data: they compute keys and encode values, and read and write through
//! an accessor ([`StateReader`] / [`StateWriter`]) for their namespace. The storage key layout
//! is specified in `docs/serialization.md` ("State keys").
//!
//! State is hashed with one hash function, [`StateHasher`] (SHA-256): the trees' key paths,
//! value hashes and nodes, and the global root. [`StateStorageSpec`] is the storage spec with
//! it; the hashing convention of the trees is [`key_path`] and [`leaf_value_bytes`], shared by
//! the verifier and the node's prover.
//!
//! # Features
//! - `native`: node-only code, never compiled into the zk guest: `NativeStorage`, accessory
//!   reads, storage proofs (`get_with_proof`), raw container APIs and historical reads.
//! - `rockbound` (implies `native`): rockbound's `VersionedSchemaKeyMarker` and `HasPrefix` for
//!   [`SlotKey`], so the node's flat store (RocksDB) can key values by it.
//! - `arbitrary`: `NamespacedStateMap::arbitrary_state_map`.
//! - `test-utils`: `test_utils`, helpers for the node's storage tests (random container
//!   operations, a model of a checkpoint, witness helpers); `test_storage`, an in-memory
//!   [`Storage`] with a prover and a verifier mode, for tests of crates built on this one
//!   (also on 32-bit targets and in the guest configuration); `test_vectors`, the known-answer
//!   vectors of the state trees; and the checkpoint constructors that start at the genesis
//!   versions (`StateCheckpoint::new`, `StateCheckpoint::with_witness`). Never in a node or
//!   guest build.

// Doctests run in the guest configuration too (`cargo test --no-default-features`), where
// neither `cfg(test)` nor `test-utils` is set. So they never use `StateCheckpoint::new`,
// `StateCheckpoint::with_witness` or `test_storage`: they are generic over `St: Storage`, or
// build checkpoints with `StateCheckpoint::new_with(NomtVerifierStorage::new(), ..)`.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod accessors;
mod cache;
mod checkpoint;
pub mod codec;
mod consensus_types;
pub mod containers;
pub mod metered;
pub mod namespaces;
mod nomt;
mod per_block;
mod slot;
mod storage;
mod storage_root;
#[cfg(test)]
mod test_state;
#[cfg(any(test, feature = "test-utils"))]
pub mod test_storage;
#[cfg(any(test, feature = "test-utils"))]
pub mod test_utils;
mod unmetered;
mod version;
mod witness;

// `selendra-interface/native` marks a node build, where this crate's node-only items
// (`NativeStorage`, accessory reads, proofs) are expected too. Cargo cannot make the first imply
// the second (the dependency points the other way), so say what to do instead of failing later
// with missing items.
#[cfg(not(feature = "native"))]
selendra_interface::__if_native! {
    compile_error!(
        "`selendra-interface/native` is enabled but `selendra-state/native` is not: enable both"
    );
}

#[cfg(feature = "native")]
pub use accessors::ProvenStateAccessor;
pub use accessors::{
    AccessoryStateReaderAndWriter, InfallibleStateReaderAndWriter, StateReader,
    StateReaderAndWriter, StateWriter,
};
pub use cache::{
    AccessSize, IsValueCached, OrderedReadsAndWrites, ProvableStorageCache, StateAccesses,
};
#[cfg(feature = "native")]
pub use checkpoint::AccessoryStateCheckpoint;
pub use checkpoint::{AccessoryDelta, FirstTimeReads, StateCheckpoint};
pub use codec::{
    BorshCodec, EncodeLike, StateCodec, StateItemCodec, StateItemDecoder, StateItemEncoder,
};
pub use containers::{
    AccessoryStateMap, AccessoryStateValue, AccessoryStateVec, Borrowed, BorrowedMut,
    KernelStateMap, KernelStateValue, KernelStateVec, NamespacedStateMap, NamespacedStateValue,
    NamespacedStateVec, StateMap, StateMapError, StateValue, StateValueError, StateVec,
    StateVecError, StateVecIter,
};
#[cfg(feature = "native")]
pub use containers::{RawMapEntry, StateVecRawIter};
pub use metered::{
    Metered, MeteredRef, MeteredTx, MeteredView, ScopeEnd, ScopeToken, StateAccessError,
    TxScratchpad,
};
pub use namespaces::{
    Accessory, CompileTimeNamespace, Kernel, Namespace, ProvableCompileTimeNamespace,
    ProvableNamespace, User,
};
// `self::`: in test builds the `nomt` crate (a dev-dependency) has the same name.
#[cfg(any(test, feature = "test-utils"))]
pub use self::nomt::test_vectors;
pub use self::nomt::{
    InvalidNomtProof, NomtProof, NomtVerifierStorage, key_path, leaf_value_bytes,
    namespace_needs_proof, verify_namespace, verify_storage_proof,
};
pub use per_block::{CacheSize, PerBlockCache};
pub use slot::{Prefix, SlotKey, SlotKeyTooShort, SlotValue};
pub use storage::{
    DefaultStorageSpec, MerkleProofSpec, NodeLeaf, NodeLeafAndMaybeValue, StateRoot, StateUpdate,
    Storage, StorageProof, VAL_HASH_AND_SIZE_LEN, val_hash_and_size,
};
#[cfg(feature = "native")]
pub use storage::{NativeStorage, ProofOutput};
pub use storage_root::{GLOBAL_ROOT_TAG, StorageRoot};
pub use unmetered::{RefusedWrite, RefusedWrites, UnmeteredTarget};
pub use version::{BootstrapReader, CheckpointVersions, VersionReader};
pub use witness::{ArrayWitness, InvalidWitness, Witness};

/// The state hasher: SHA-256, the only hash function of state. The NOMT trees (key paths,
/// value hashes, nodes), the values' leaves ([`NodeLeaf`]) and the global root
/// ([`StateRoot::global_root`]) all use it, natively and in the zk guest; never mix in another
/// one.
///
/// It is `sha2`'s `Sha256`, pinned to the exact version (`=0.10.9`) that the SP1 guest patches
/// with its SHA-256 precompile: the guest build replaces this same crate, so native and guest
/// execution hash with the same function. The node's databases record which hasher wrote them
/// and refuse to open with another one (`selendra-db`'s `DbGroup::open`).
pub type StateHasher = sha2::Sha256;

/// The storage spec of the chain's state: an [`ArrayWitness`] and [`StateHasher`]. Use it for
/// the NOMT storages (`NomtVerifierStorage<StateStorageSpec>`, the node's prover storage)
/// rather than spelling the hasher out.
pub type StateStorageSpec = DefaultStorageSpec<StateHasher>;
