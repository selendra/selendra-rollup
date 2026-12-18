//! [`EvmBlockEnv`]: the environment an EVM block executes against.

use borsh::{BorshDeserialize, BorshSerialize};
use schemars::JsonSchema;
use selendra_modules_api::ConsensusType;
use selendra_primitives::EthereumAddress;
use serde::{Deserialize, Serialize};

use super::{CreationPolicy, EvmFork, EvmHash, PrecompileSet};

/// The environment of one EVM block: a snapshot the begin-block hook takes of everything
/// execution reads, so a block never sees two values of anything (an admin change applies from
/// the next block).
///
/// One exception: the creators list is not part of the snapshot (a map cannot be copied in
/// O(1)), so `UpdateCreators` applies immediately, to the transactions after it in the same
/// block. The creation *policy* is snapshotted ([`creation_policy`](Self::creation_policy)).
///
/// borsh: the fields in declaration order (`u64`s and `u32` little-endian, hashes and the
/// address as bytes, `fork` and `creation_policy` as their tags, `precompiles` as its `u32`
/// bits, little-endian, between `creation_policy` and `parent_hash`). JSON: the fields by name, no
/// other accepted.
#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
    Hash,
    BorshSerialize,
    BorshDeserialize,
    Serialize,
    Deserialize,
    JsonSchema,
    ConsensusType,
)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[serde(deny_unknown_fields)]
pub struct EvmBlockEnv {
    /// The block number (`NUMBER`): the rollup height.
    pub number: u64,
    /// The block's time in seconds (`TIMESTAMP`); never before the parent's.
    pub timestamp: u64,
    /// The beneficiary (`COINBASE`).
    pub coinbase: EthereumAddress,
    /// The base fee per EVM gas (`BASEFEE`).
    pub base_fee: u64,
    /// The block's EVM gas limit (`GASLIMIT`). `0` whenever any input is unavailable (the chain
    /// info's base fee or time, the fee parameters, the configuration, the fork schedule) or
    /// the EVM base fee does not fit a `u64`: the other fields then hold their fallbacks (the
    /// parent's time and base fee), so a zero gas limit marks a fallback environment and no EVM
    /// transaction fits. The native per-dimension price (D1-B), not only
    /// [`base_fee`](Self::base_fee), is what a transaction is validated and charged against: the
    /// fee enforcer reserves and settles at it (S6).
    pub gas_limit: u64,
    /// The most EVM gas one transaction may use: `min(`[`MAX_EVM_TX_GAS`](crate::MAX_EVM_TX_GAS)`,
    /// ⌊max_tx_gas[d] / ratio[d]⌋ over the dimensions)`, from the block's fee parameters (D12).
    /// `0` in a fallback environment, like [`gas_limit`](Self::gas_limit).
    pub tx_gas_cap: u64,
    /// `PREVRANDAO`: the user state root visible when the block began. The sequencer can predict
    /// it: it is not random (Phase 7, D13).
    pub prevrandao: EvmHash,
    /// The fork whose rules the block runs.
    pub fork: EvmFork,
    /// The largest contract code deployed, in bytes (EIP-170).
    pub max_code_size: u32,
    /// Who may deploy contracts, as of the block's start (S4's deploy check reads it here, not
    /// from the configuration). The creators list itself is live.
    pub creation_policy: CreationPolicy,
    /// Which Selendra precompiles are switched on, as of the block's start (S8: the provider is
    /// built from this, never from the live configuration, so a `SetPrecompile` applies from the
    /// next block).
    pub precompiles: PrecompileSet,
    /// The hash of the parent block's header (`BLOCKHASH(number - 1)`); zero if none was sealed.
    pub parent_hash: EvmHash,
}
