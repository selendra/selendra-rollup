//! Selendra's uniqueness module (discriminant 4, `uniqueness`): replay protection.
//!
//! A transaction carries [`UniquenessData`] ([`check_uniqueness`](Uniqueness::check_uniqueness)
//! says whether it is acceptable, [`mark_tx_attempted`](Uniqueness::mark_tx_attempted) records
//! that it was included), in one of three modes:
//! - **Nonce**: consecutive nonces, one after the other ([`Uniqueness::next_nonce`]);
//! - **Generation**: the hashes of recent generations are remembered, at most
//!   [`MAX_STORED_TX_HASHES_PER_CREDENTIAL`] of them; a hash seen in its generation is a
//!   duplicate. A generation is accepted from `latest - (PAST_TRANSACTION_GENERATIONS - 1)`; a
//!   transaction at a new latest generation `g` prunes the buckets below `g - PAST` (upstream's),
//!   so the bucket at `g - PAST`, one more than accepted, stays (its hashes count toward the
//!   maximum until the next newer generation prunes it);
//! - **Window**: nonces need not be consecutive; a bitmap remembers which of the last
//!   [`PAST_TRANSACTIONS_WINDOW`] below the highest seen were used ([`Window`]).
//!
//! Everything is keyed by the **credential id**, for every address the credential acts as: one
//! credential has one nonce, one set of generations and one window, whichever address a
//! transaction of it runs as.
//!
//! The module has no calls and no events. Its operations never panic: where upstream used
//! `expect` and `assert!` (marking something the check had rejected, a nonce at `u64::MAX`, a
//! full credential at the top generation) it returns a typed [`UniquenessError`]. Marking
//! re-runs the check on the value it read, so a check that passes means marking succeeds
//! (barring a failed state access), and marking never writes a state the check would reject.
//!
//! Ported from upstream `sov-uniqueness` (c7046e2): `docs/provenance.md` lists what changed.

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

mod error;
mod generations;
mod nonces;
mod window;

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::marker::PhantomData;

pub use error::UniquenessError;
pub use generations::Buckets;
use selendra_interface::TxHash;
use selendra_interface::crypto::CredentialId;
use selendra_modules_api::transaction::UniquenessData;
use selendra_modules_api::{
    Context, ExecutionContext, GenesisState, Module, ModuleId, ModuleInfo, NotInstantiable, Spec,
    StateAccessor, StateReader, TxState,
};
use selendra_state::{StateMap, User};
pub use window::Window;

/// How many generations below the latest a credential's transactions are accepted (a transaction
/// of a generation older than `latest - (PAST_TRANSACTION_GENERATIONS - 1)` is rejected). The
/// buckets kept are one more: a transaction at a new latest generation `g` keeps `g - PAST`
/// and up (upstream's), and `next_generation` of `GenerationFull` is `earliest + PAST`, meaning
/// "use one greater".
pub const PAST_TRANSACTION_GENERATIONS: u64 = 5000;
/// How many nonces the [`Window`] covers: the nonces `start_nonce..start_nonce + PAST_TRANSACTIONS_WINDOW`.
pub const PAST_TRANSACTIONS_WINDOW: u64 = 1000;
/// The bytes of a [`Window`]'s bitmap at most: `ceil(PAST_TRANSACTIONS_WINDOW / 8)`.
pub const WINDOW_BYTES: u64 = PAST_TRANSACTIONS_WINDOW.div_ceil(8);
/// The most transaction hashes a credential's generations hold. Worst case, one hash per
/// generation: `1700 × (8 + 4 + 32) + 4` bytes, about 75 KB, far below the state value limit
/// (`MAX_STATE_VALUE_SIZE`, 1 MiB).
pub const MAX_STORED_TX_HASHES_PER_CREDENTIAL: u64 = 1700;

const _: () = assert!(PAST_TRANSACTION_GENERATIONS > 0);
const _: () = assert!(PAST_TRANSACTIONS_WINDOW >= 8 && PAST_TRANSACTIONS_WINDOW < 65536);

/// The uniqueness module. It holds no other module.
#[derive(Clone, ModuleInfo)]
#[module_info(discriminant = 4, name = "uniqueness")]
pub struct Uniqueness<S: Spec> {
    #[id]
    id: ModuleId,
    /// Per credential id, the remembered hashes by generation.
    #[state(item = 0)]
    generations: StateMap<CredentialId, BTreeMap<u64, BTreeSet<TxHash>>>,
    /// Per credential id, the nonce its next `Nonce` transaction carries.
    #[state(item = 1)]
    nonces: StateMap<CredentialId, u64>,
    /// Per credential id, the window of seen nonces.
    #[state(item = 2)]
    window: StateMap<CredentialId, Window>,
    #[phantom]
    spec: PhantomData<S>,
}

impl<S: Spec> Module for Uniqueness<S> {
    type Config = ();
    type CallMessage = NotInstantiable;
    type Event = NotInstantiable;
    type Error = UniquenessError;

    fn genesis(
        &mut self,
        _genesis_rollup_header: &<S::Da as selendra_interface::da::DaSpec>::BlockHeader,
        _config: &(),
        _state: &mut impl GenesisState<S>,
    ) -> anyhow::Result<()> {
        Ok(())
    }

    fn call(
        &mut self,
        message: NotInstantiable,
        _context: &Context<S>,
        _state: &mut impl TxState<S>,
    ) -> Result<(), UniquenessError> {
        match message {}
    }
}

impl<S: Spec> Uniqueness<S> {
    /// Checks that a transaction with `uniqueness` from `credential_id` is acceptable. The
    /// transaction's `non_malleable_hash` is what a generation remembers. It writes nothing.
    ///
    /// A `Nonce` must equal the stored nonce, or be at least it when `execution_context` is
    /// [`ExecutionContext::SequencerWarmUp`]. A credential with nothing stored accepts any
    /// generation (they may be timestamps) and any nonce of the first window.
    ///
    /// A check that passes means [`mark_tx_attempted`](Self::mark_tx_attempted) succeeds on the
    /// same state (barring a failed state access).
    ///
    /// # Errors
    /// The transaction is not unique ([`UniquenessError`]), or the read failed.
    pub fn check_uniqueness<A: StateReader<User>>(
        &self,
        credential_id: &CredentialId,
        uniqueness: UniquenessData,
        non_malleable_hash: &TxHash,
        execution_context: &ExecutionContext,
        state: &mut A,
    ) -> Result<(), UniquenessError> {
        match uniqueness {
            UniquenessData::Nonce(nonce) => {
                self.check_nonce(credential_id, nonce, execution_context, state)
            }
            UniquenessData::Generation(generation) => {
                self.check_generation(credential_id, generation, non_malleable_hash, state)
            }
            UniquenessData::Window(nonce) => self.check_window(credential_id, nonce, state),
        }
    }

    /// Records that a transaction was included, so that it is not acceptable again. It takes no
    /// execution context (the authorizer's marking gets none): for a `Nonce` it advances the
    /// stored nonce; for a `Generation` or a `Window` it re-runs the check on the value it read
    /// and returns the check's error instead of writing. It writes nothing on an error.
    ///
    /// # Errors
    /// The check's error for a `Generation` or a `Window` that would not pass, or
    /// [`UniquenessError::NonceExhausted`] for a nonce at `u64::MAX`, or the access failed.
    pub fn mark_tx_attempted<A: StateAccessor>(
        &mut self,
        credential_id: &CredentialId,
        uniqueness: UniquenessData,
        non_malleable_hash: &TxHash,
        state: &mut A,
    ) -> Result<(), UniquenessError> {
        match uniqueness {
            UniquenessData::Nonce(_) => self.mark_nonce(credential_id, state),
            UniquenessData::Generation(generation) => {
                self.mark_generation(credential_id, generation, non_malleable_hash, state)
            }
            UniquenessData::Window(nonce) => self.mark_window(credential_id, nonce, state),
        }
    }
}
