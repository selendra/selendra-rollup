//! [`StorageKey`]: the key of a contract's storage slot.

use std::io::Write;

use borsh::{BorshDeserialize, BorshSerialize};
use schemars::JsonSchema;
use selendra_modules_api::ConsensusType;
use selendra_primitives::EthereumAddress;
use selendra_state::{BorshCodec, EncodeLike};
use serde::{Deserialize, Serialize};

use super::Word;

/// The key of one storage slot: the contract's address and the slot (the `account_storage`
/// state map's key).
///
/// The borsh encoding is 52 bytes: the address's 20 bytes, then the slot's 32 (big-endian). In
/// JSON it is `{"address": "0x…", "slot": "0x…"}` and no other field is accepted.
#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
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
pub struct StorageKey {
    /// The contract that owns the slot.
    pub address: EthereumAddress,
    /// The slot in that contract's storage.
    pub slot: Word,
}

impl StorageKey {
    /// The key of `slot` in the storage of `address`.
    pub const fn new(address: EthereumAddress, slot: Word) -> Self {
        Self { address, slot }
    }
}

/// Looks a slot up with the address and slot by reference, without building the key: the bytes
/// are those of [`StorageKey`]'s borsh encoding (address, then slot).
impl EncodeLike<(&EthereumAddress, &Word), StorageKey> for BorshCodec {
    fn encode_like(&self, borrowed: &(&EthereumAddress, &Word), writer: &mut impl Write) {
        // The state containers pass an in-memory buffer, whose writes cannot fail; the trait
        // has no way to return an error.
        let _ = borsh::to_writer(&mut *writer, borrowed.0);
        let _ = borsh::to_writer(writer, borrowed.1);
    }
}

/// `{address}/{slot}`: the address (`0x` and 40 hex digits, as `EthereumAddress` writes it) and
/// the slot (`0x` and 64 lowercase digits). A state map's key is displayed and parsed like this
/// (the REST API, Phase 13).
impl std::fmt::Display for StorageKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.address, self.slot)
    }
}

/// Parses what `Display` writes (the address in any form `EthereumAddress` accepts).
impl std::str::FromStr for StorageKey {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (address, slot) = s
            .split_once('/')
            .ok_or_else(|| anyhow::anyhow!("a storage key is `{{address}}/{{slot}}`"))?;
        Ok(Self {
            address: address.parse()?,
            slot: slot.parse()?,
        })
    }
}
