//! [`EvmHash`]: a keccak-256 hash.

use alloy_primitives::B256;
use borsh::{BorshDeserialize, BorshSerialize};
use selendra_interface::common::hex_string_serde;
use selendra_modules_api::ConsensusType;
use serde::{Deserialize, Serialize};

use super::impl_hex32;

/// A keccak-256 hash: of code, of a block or of a transaction.
///
/// The borsh encoding is its 32 bytes; in JSON it is `0x` and 64 lowercase hex digits.
#[derive(
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Default,
    BorshSerialize,
    BorshDeserialize,
    Serialize,
    Deserialize,
    ConsensusType,
)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[serde(transparent)]
pub struct EvmHash(#[serde(with = "hex_string_serde")] [u8; 32]);

impl EvmHash {
    /// The keccak-256 hash of `data`: `alloy-primitives`' `keccak256`, whose `tiny-keccak`
    /// backend is the one the SP1 guest patches.
    pub fn keccak256(data: &[u8]) -> Self {
        Self(alloy_primitives::keccak256(data).0)
    }

    /// The hash with these bytes.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The hash's bytes.
    pub const fn to_bytes(self) -> [u8; 32] {
        self.0
    }
}

impl From<B256> for EvmHash {
    fn from(hash: B256) -> Self {
        Self(hash.0)
    }
}

impl From<EvmHash> for B256 {
    fn from(hash: EvmHash) -> Self {
        Self::new(hash.0)
    }
}

impl_hex32!(
    EvmHash,
    "EvmHash",
    "A keccak-256 hash: 32 bytes in lowercase hexadecimal, with `0x` prefix."
);
