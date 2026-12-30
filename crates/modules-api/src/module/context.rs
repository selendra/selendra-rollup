//! [`Context`]: who sent a transaction and who included it.

use selendra_interface::TxHash;
use selendra_interface::da::DaSpec;
use selendra_interface::stf::ExecutionContext;

use super::{Credential, Spec};
use crate::SequencerType;
use crate::transaction::PriorityFeeBips;
use crate::transaction::UniquenessData;

/// The context a transaction's call runs in: its sender (the account, and the credential that
/// authenticated it), the sequencer that included it (on the rollup and on the DA layer), and
/// where it runs (a node, or a sequencer before inclusion).
///
/// The credential is typed ([`Credential`]: an ed25519 or secp256k1 key, or a multisig), so
/// module code matches on its kind instead of guessing a type (upstream kept credentials in a
/// `TypeId` map behind `Rc`, which made `Context` neither `Send` nor `Sync`). `Context` is
/// `Send` and `Sync`.
///
/// It carries no sequencing data (upstream's `SequencingContext`, the preferred sequencer's
/// timestamps and payloads): that is the sequencer's, Phase 11. It does carry the transaction's
/// [`UniquenessData`] (not sequencing data: it is what makes the transaction unique), which the
/// EVM reads as the caller's nonce (Phase 7, D4), and its [`TxHash`], which the EVM block carries
/// so that every Ethereum transaction hash is unique (Phase 7, S4b).
///
/// It carries the time of the block being built ([`block_timestamp`](Self::block_timestamp)),
/// because a call, and the fee reservation before it (whose state cannot read kernel state),
/// need it: the price oracle's staleness is counted in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Context<S: Spec> {
    sender: S::Address,
    sender_credential: Credential,
    sequencer: S::Address,
    sequencer_da_address: <S::Da as DaSpec>::Address,
    execution_context: ExecutionContext,
    sequencer_type: SequencerType,
    uniqueness: Option<UniquenessData>,
    tx_hash: Option<TxHash>,
    block_timestamp: u64,
    max_priority_fee_bips: PriorityFeeBips,
}

impl<S: Spec> Context<S> {
    /// The context of a transaction from `sender`, authenticated by `sender_credential`,
    /// included by `sequencer` (`sequencer_da_address` on the DA layer, of kind
    /// `sequencer_type`). It does not say who pays the fees: the transaction's
    /// [`GasReservation`](crate::capabilities::GasReservation) does.
    ///
    /// `block_timestamp` is the time of the block being built, in seconds since the Unix epoch
    /// (chain-state's `block_time`, the value the EVM's `TIMESTAMP` reads). The state transition
    /// function fills it from
    /// [`ChainInfo::block_timestamp`](crate::ChainInfo::block_timestamp) (Phase 8 S10). It has no
    /// default: a time of 0 would make every price look fresh.
    pub fn new(
        sender: S::Address,
        sender_credential: Credential,
        sequencer: S::Address,
        sequencer_da_address: <S::Da as DaSpec>::Address,
        execution_context: ExecutionContext,
        sequencer_type: SequencerType,
        block_timestamp: u64,
    ) -> Self {
        Self {
            sender,
            sender_credential,
            sequencer,
            sequencer_da_address,
            execution_context,
            sequencer_type,
            uniqueness: None,
            tx_hash: None,
            block_timestamp,
            max_priority_fee_bips: PriorityFeeBips::ZERO,
        }
    }

    /// This context at another block time: the [`TestRunner`](crate::test_utils::TestRunner)'s
    /// clock. Test-only: a node or guest build gives the time to [`new`](Self::new).
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn with_block_timestamp(mut self, block_timestamp: u64) -> Self {
        self.block_timestamp = block_timestamp;
        self
    }

    /// The time of the block the transaction runs in, in seconds since the Unix epoch (see
    /// [`new`](Self::new)).
    pub fn block_timestamp(&self) -> u64 {
        self.block_timestamp
    }

    /// This context with the transaction's tip. The state transition function always sets it
    /// (from the transaction's details); it is zero in a context that was not given it.
    #[must_use]
    pub fn with_priority_fee_bips(mut self, max_priority_fee_bips: PriorityFeeBips) -> Self {
        self.max_priority_fee_bips = max_priority_fee_bips;
        self
    }

    /// The transaction's tip, in basis points of the base fee
    /// ([`with_priority_fee_bips`](Self::with_priority_fee_bips)).
    pub fn max_priority_fee_bips(&self) -> PriorityFeeBips {
        self.max_priority_fee_bips
    }

    /// This context with the transaction's uniqueness data. The transaction authorizer always
    /// sets it; a context built by hand (tests) may leave it unset.
    #[must_use]
    pub fn with_uniqueness(mut self, uniqueness: UniquenessData) -> Self {
        self.uniqueness = Some(uniqueness);
        self
    }

    /// How the transaction is kept unique, if the context was given it: always, when the
    /// authorizer built the context; `None` only for a context built by hand with
    /// [`new`](Self::new).
    pub fn uniqueness(&self) -> Option<UniquenessData> {
        self.uniqueness
    }

    /// This context with the hash of the transaction as received. The transaction authorizer
    /// always sets it; a context built by hand (tests) may leave it unset.
    #[must_use]
    pub fn with_tx_hash(mut self, tx_hash: TxHash) -> Self {
        self.tx_hash = Some(tx_hash);
        self
    }

    /// The hash of the transaction as received (its envelope's bytes, what the sequencer and the
    /// ledger report), if the context was given it: always, when the authorizer built the
    /// context; `None` only for a context built by hand with [`new`](Self::new).
    pub fn tx_hash(&self) -> Option<TxHash> {
        self.tx_hash
    }

    /// The account that sent the transaction.
    pub fn sender(&self) -> &S::Address {
        &self.sender
    }

    /// The credential that authenticated the transaction.
    pub fn sender_credential(&self) -> &Credential {
        &self.sender_credential
    }

    /// The rollup account of the sequencer that included the transaction.
    pub fn sequencer(&self) -> &S::Address {
        &self.sequencer
    }

    /// The DA-layer address of the sequencer that included the transaction.
    pub fn sequencer_da_address(&self) -> &<S::Da as DaSpec>::Address {
        &self.sequencer_da_address
    }

    /// Where the transaction runs.
    pub fn execution_context(&self) -> ExecutionContext {
        self.execution_context
    }

    /// Whether the preferred sequencer included the transaction.
    pub fn sequencer_is_preferred(&self) -> bool {
        self.sequencer_type == SequencerType::Preferred
    }

    /// The kind of sequencer that included the transaction.
    pub fn sequencer_type(&self) -> SequencerType {
        self.sequencer_type
    }
}
