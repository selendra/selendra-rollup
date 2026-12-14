//! [`Code`]: deployed contract bytecode.

use std::io::{Error, ErrorKind, Read, Write};

use alloy_primitives::Bytes;
use borsh::{BorshDeserialize, BorshSerialize};
use revm::bytecode::Bytecode;
use selendra_interface::common::{SafeVec, hex_string_serde};
use selendra_modules_api::ConsensusType;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::EvmHash;

/// The most bytes a [`Code`] holds: 128 KiB, the cap governance may raise the code size limit
/// to (Phase 7, D12). The limits that apply to a deployment (24,576 bytes at genesis, EIP-170)
/// are smaller and are checked where code is deployed.
pub const MAX_CODE_BYTES: usize = 131_072;

/// Why bytes are not a valid [`Code`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CodeError {
    /// There are no bytes: an account with no code has no entry.
    #[error("code is empty: an account with no code has no entry")]
    Empty,
    /// There are more than [`MAX_CODE_BYTES`] bytes.
    #[error("code is {len} bytes, more than the maximum of {MAX_CODE_BYTES}")]
    TooLong {
        /// The length of the rejected code.
        len: u64,
    },
    /// The first byte is `0xEF`, which EIP-3541 reserves. EIP-7702 delegation designators
    /// start with it too, and are not supported (Phase 7, D3).
    #[error("code starts with 0xEF (EIP-3541; EIP-7702 designators are not supported)")]
    StartsWithEf,
}

/// The raw bytecode of a deployed contract (not its analysis).
///
/// A value is never empty, never longer than [`MAX_CODE_BYTES`] and never starts with `0xEF`
/// (EIP-3541): the constructor and both decoders (borsh and JSON) enforce the same rules, so
/// what encodes also decodes. The borsh encoding is that of `SafeVec<u8, MAX_CODE_BYTES>`: a
/// `u32` little-endian length, then the bytes; the length is checked before anything is
/// allocated. In JSON it is `0x` and lowercase hex.
#[derive(Debug, Clone, PartialEq, Eq, Hash, ConsensusType)]
pub struct Code(SafeVec<u8, MAX_CODE_BYTES>);

impl Code {
    /// The code with these bytes, or why they are not valid code.
    pub fn new(bytes: Vec<u8>) -> Result<Self, CodeError> {
        Self::check(&bytes)?;
        let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        // `check` bounded the length, so this cannot fail; if it did, report the real length.
        SafeVec::try_from(bytes)
            .map(Self)
            .map_err(|_| CodeError::TooLong { len })
    }

    /// The rules of valid code, in the order the errors are reported.
    fn check(bytes: &[u8]) -> Result<(), CodeError> {
        if bytes.len() > MAX_CODE_BYTES {
            return Err(CodeError::TooLong {
                len: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
            });
        }
        match bytes.first() {
            None => Err(CodeError::Empty),
            Some(0xEF) => Err(CodeError::StartsWithEf),
            Some(_) => Ok(()),
        }
    }

    /// The raw bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The keccak-256 hash of the bytes (the account's code hash).
    pub fn code_hash(&self) -> EvmHash {
        EvmHash::keccak256(self.as_bytes())
    }

    /// The code as revm's `Bytecode` (`Bytecode::new_raw`), which analyses the jump table. The
    /// analysis is work that grows with the code: whoever calls this charges for it first
    /// (Phase 7 S4 charges it per byte on load).
    pub fn to_revm(&self) -> Bytecode {
        Bytecode::new_raw(Bytes::copy_from_slice(self.as_bytes()))
    }
}

impl TryFrom<Vec<u8>> for Code {
    type Error = CodeError;

    fn try_from(bytes: Vec<u8>) -> Result<Self, Self::Error> {
        Self::new(bytes)
    }
}

impl TryFrom<&[u8]> for Code {
    type Error = CodeError;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        // Checked before copying, so an over-long slice is never copied (`new` checks again).
        Self::check(bytes)?;
        Self::new(bytes.to_vec())
    }
}

impl AsRef<[u8]> for Code {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl BorshSerialize for Code {
    fn serialize<W: Write>(&self, writer: &mut W) -> std::io::Result<()> {
        BorshSerialize::serialize(&self.0, writer)
    }
}

impl BorshDeserialize for Code {
    fn deserialize_reader<R: Read>(reader: &mut R) -> std::io::Result<Self> {
        // The `SafeVec` rejects a length over the cap before allocating.
        let bytes = SafeVec::<u8, MAX_CODE_BYTES>::deserialize_reader(reader)?;
        Self::check(&bytes).map_err(|e| Error::new(ErrorKind::InvalidData, e))?;
        Ok(Self(bytes))
    }
}

impl Serialize for Code {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        hex_string_serde::serialize(self.as_bytes(), serializer)
    }
}

impl<'de> Deserialize<'de> for Code {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        // The hex decoder rejects a string over the cap before decoding it.
        let bytes: SafeVec<u8, MAX_CODE_BYTES> = hex_string_serde::deserialize(deserializer)?;
        Self::check(&bytes).map_err(serde::de::Error::custom)?;
        Ok(Self(bytes))
    }
}

impl schemars::JsonSchema for Code {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "EvmCode".into()
    }

    fn json_schema(_generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            // At least one byte, at most `MAX_CODE_BYTES` (a bounded repeat count is rejected by
            // many regex engines, so the bound is `maxLength`). The first byte is not `0xef`,
            // which the pattern cannot say without lookahead; the decoder enforces it.
            "pattern": "^0x(?:[a-f0-9]{2})+$",
            "minLength": 4,
            "maxLength": 2 + 2 * MAX_CODE_BYTES,
            "description": format!("Contract code: 1 to {MAX_CODE_BYTES} bytes in lowercase hexadecimal format, with `0x` prefix, not starting with `0xef`."),
        })
    }
}

#[cfg(feature = "arbitrary")]
impl<'a> arbitrary::Arbitrary<'a> for Code {
    /// Random bytes made valid: never empty, the first byte never `0xEF`.
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        let mut bytes = Vec::<u8>::arbitrary(u)?;
        bytes.truncate(MAX_CODE_BYTES);
        if bytes.is_empty() {
            bytes.push(0);
        }
        if let Some(first) = bytes.first_mut().filter(|first| **first == 0xEF) {
            *first = 0;
        }
        Self::new(bytes).map_err(|_| arbitrary::Error::IncorrectFormat)
    }
}
