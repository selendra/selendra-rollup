//! [`Word`]: a 256-bit EVM word.

use alloy_primitives::U256;
use borsh::{BorshDeserialize, BorshSerialize};
use selendra_interface::common::hex_string_serde;
use selendra_modules_api::ConsensusType;
use serde::{Deserialize, Serialize};

use super::impl_hex32;

/// A 256-bit EVM word: a storage slot or a storage value.
///
/// Held as its 32 bytes in **big-endian** order, Ethereum's: the borsh encoding is those 32
/// bytes, so the storage keys of one contract (address, then slot) sort by slot value, and the
/// derived `Ord` is the numeric order. In JSON it is `0x` and 64 lowercase hex digits (not
/// Ethereum's quantity form: a fixed width, so there is one string per value).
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
#[cfg_attr(feature = "borsh-schema", derive(borsh::BorshSchema))]
pub struct Word(#[serde(with = "hex_string_serde")] [u8; 32]);

impl Word {
    /// The zero word.
    pub const ZERO: Self = Self([0; 32]);

    /// The word with these big-endian bytes.
    pub const fn from_be_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The word's big-endian bytes.
    pub const fn to_be_bytes(self) -> [u8; 32] {
        self.0
    }
}

impl From<U256> for Word {
    fn from(value: U256) -> Self {
        Self(value.to_be_bytes::<32>())
    }
}

impl From<Word> for U256 {
    fn from(word: Word) -> Self {
        Self::from_be_bytes(word.0)
    }
}

impl_hex32!(
    Word,
    "Word",
    "A 256-bit EVM word: 32 big-endian bytes in lowercase hexadecimal, with `0x` prefix."
);
