//! The records of the EVM block history (Phase 7 S9): where a transaction or a chunk is, the range
//! of blocks kept, a block and a transaction as stored.
//!
//! They live in **accessory state** (node storage, never in the state root or the zk guest), so
//! their decoders are total and their encodings canonical, but they are not consensus data.
//! `docs/serialization.md`, "EVM block records (Phase 7 S9)".

use core::fmt;
use core::str::FromStr;
use std::io::{Error, ErrorKind, Read, Result as IoResult};

use borsh::{BorshDeserialize, BorshSerialize};
use selendra_modules_api::ConsensusType;
use selendra_primitives::EthereumAddress;

use super::{EvmHash, EvmHeader};

/// Parses `s` as a `u64` in its canonical decimal form (no sign, no leading zeros).
fn canonical_u64(s: &str) -> anyhow::Result<u64> {
    let value: u64 = s.parse()?;
    anyhow::ensure!(value.to_string() == s, "`{s}` is not a canonical number");
    Ok(value)
}

/// Where a transaction of the block history is: its block and its index in the block.
///
/// borsh: `block` then `index`, `u64`s little-endian (16 bytes). Text: `block:index`.
#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
    Hash,
    PartialOrd,
    Ord,
    BorshSerialize,
    BorshDeserialize,
    ConsensusType,
)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct TxPosition {
    /// The block number.
    pub block: u64,
    /// The transaction's index in the block.
    pub index: u64,
}

impl fmt::Display for TxPosition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.block, self.index)
    }
}

impl FromStr for TxPosition {
    type Err = anyhow::Error;

    /// `block:index`, each in canonical decimal.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (block, index) = s
            .split_once(':')
            .ok_or_else(|| anyhow::anyhow!("a transaction position is `block:index`"))?;
        Ok(Self {
            block: canonical_u64(block)?,
            index: canonical_u64(index)?,
        })
    }
}

/// Where one chunk of a transaction's leaves is: its block, its index and the chunk's number.
///
/// borsh: `block` and `index` (`u64`s) then `chunk` (a `u32`), all little-endian (20 bytes).
/// Text: `block:index:chunk`.
#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
    Hash,
    PartialOrd,
    Ord,
    BorshSerialize,
    BorshDeserialize,
    ConsensusType,
)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct ChunkPosition {
    /// The block number.
    pub block: u64,
    /// The transaction's index in the block.
    pub index: u64,
    /// The chunk's number, from 0.
    pub chunk: u32,
}

impl fmt::Display for ChunkPosition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}:{}", self.block, self.index, self.chunk)
    }
}

impl FromStr for ChunkPosition {
    type Err = anyhow::Error;

    /// `block:index:chunk`, each in canonical decimal.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut parts = s.split(':');
        let (Some(block), Some(index), Some(chunk), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            anyhow::bail!("a chunk position is `block:index:chunk`");
        };
        Ok(Self {
            block: canonical_u64(block)?,
            index: canonical_u64(index)?,
            chunk: u32::try_from(canonical_u64(chunk)?)?,
        })
    }
}

/// The sealed blocks whose records are kept: `first..=last`, `first <= last`.
///
/// borsh: `first` then `last`, `u64`s little-endian (16 bytes); the decoder refuses
/// `first > last`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, BorshSerialize, ConsensusType)]
pub struct BlockRange {
    /// The oldest block kept.
    pub first: u64,
    /// The newest block sealed.
    pub last: u64,
}

impl BorshDeserialize for BlockRange {
    fn deserialize_reader<R: Read>(reader: &mut R) -> IoResult<Self> {
        let first = u64::deserialize_reader(reader)?;
        let last = u64::deserialize_reader(reader)?;
        if first > last {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "a block range's first block is above its last",
            ));
        }
        Ok(Self { first, last })
    }
}

/// A sealed (or, until the finalize hook, unsealed) block as stored: its header and how many
/// transactions it has. Its hash is [`header.hash()`](EvmHeader::hash), not stored.
///
/// borsh: the header (its own encoding), then `tx_count`, a `u64` little-endian.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, Hash, BorshSerialize, BorshDeserialize, ConsensusType,
)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct EvmBlockRecord {
    /// The header: its state root is zero while the block is unsealed.
    pub header: EvmHeader,
    /// How many transactions the block has.
    pub tx_count: u64,
}

/// One transaction of a block as stored, with what is derived from its leaves once, in the end
/// hook (the transaction and its receipt themselves are the chunks).
///
/// borsh: the fields in declaration order (`hash`, `from`, `contract_address` as an `Option`: a
/// `0` byte or a `1` and the address, `gas_used`, `effective_gas_price` (a `u128`),
/// `log_index_start`, `tx_len`, `receipt_len`; integers little-endian).
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, Hash, BorshSerialize, BorshDeserialize, ConsensusType,
)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct EvmTxRecord {
    /// The Ethereum transaction hash: keccak-256 of the transaction leaf (for an `Rlp` call, the
    /// authenticator's hash).
    pub hash: EvmHash,
    /// The sender: recovered from the signature for an `Rlp` call, the Selendra transaction's
    /// `from` for an `Execute`; zero if the leaf could not be read (unreachable).
    pub from: EthereumAddress,
    /// The address a creation made (`from.create(nonce)`), whatever its status; `None` for a
    /// call.
    pub contract_address: Option<EthereumAddress>,
    /// The EVM gas the transaction used: its receipt's cumulative gas less the previous one's.
    pub gas_used: u64,
    /// The price the transaction paid per gas: Ethereum's effective gas price for an `Rlp` call,
    /// the call's `GASPRICE` (base fee plus tip, not the leaf's `gas_price`) for an `Execute`. The
    /// SEL actually charged is not recorded.
    pub effective_gas_price: u128,
    /// The index, in the block, of the transaction's first log.
    pub log_index_start: u64,
    /// The length of the transaction leaf.
    pub tx_len: u64,
    /// The length of the receipt leaf.
    pub receipt_len: u64,
}
