//! The types of the `Execute` call and its event: [`CallData`], [`AccessListItem`],
//! [`ExecutionStatus`] and the limits that bound them.

use borsh::{BorshDeserialize, BorshSerialize};
use schemars::JsonSchema;
use selendra_interface::common::{SafeVec, hex_string_serde};
use selendra_modules_api::ConsensusType;
use selendra_primitives::EthereumAddress;
use serde::{Deserialize, Deserializer, Serialize};

use super::Word;

/// The most gas one EVM transaction may use, on every fork: 16,777,216 (2^24), EIP-7825's cap
/// (Phase 7, D12, plan §8 answer 3). It bounds memory without revm's feature-gated memory limit
/// (the guest allows no revm feature): memory costs gas, quadratically.
pub const MAX_EVM_TX_GAS: u64 = 16_777_216;

// The same number as revm's `tx_gas_limit_cap` default for Osaka, which is what the executor
// sets for every fork.
const _: () = assert!(MAX_EVM_TX_GAS == revm::primitives::eip7825::TX_GAS_LIMIT_CAP);

/// The most bytes of call data an `Execute` call holds: 262,144, twice the largest code size
/// limit ([`MAX_CODE_SIZE_LIMIT`](crate::MAX_CODE_SIZE_LIMIT)), which is the largest init code
/// (EIP-3860).
pub const MAX_CALL_DATA_BYTES: usize = 262_144;

const _: () = assert!(MAX_CALL_DATA_BYTES == 2 * crate::MAX_CODE_SIZE_LIMIT as usize);

/// The most addresses an `Execute` call's access list holds. A decode-time bound: gas (2,400
/// per address) bounds the rest.
pub const MAX_ACCESS_LIST_ADDRESSES: usize = 256;

/// The most storage keys one access list entry holds (1,900 gas each bound the rest).
pub const MAX_ACCESS_LIST_KEYS: usize = 256;

/// More than [`MAX_CALL_DATA_BYTES`] bytes of call data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("call data is {len} bytes, more than the maximum of {MAX_CALL_DATA_BYTES}")]
pub struct CallDataTooLong {
    /// The length of the rejected data.
    pub len: u64,
}

/// The call data of an `Execute` call: the input of a call, or the init code of a creation.
///
/// At most [`MAX_CALL_DATA_BYTES`] bytes. The borsh encoding is that of the `SafeVec`: a `u32`
/// little-endian length, then the bytes (checked before anything is allocated). In JSON it is
/// `0x` and lowercase hex (the length is checked before the string is decoded).
#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    Hash,
    Default,
    BorshSerialize,
    BorshDeserialize,
    Serialize,
    Deserialize,
    ConsensusType,
)]
#[serde(transparent)]
#[cfg_attr(feature = "borsh-schema", derive(borsh::BorshSchema))]
pub struct CallData(#[serde(with = "hex_string_serde")] SafeVec<u8, MAX_CALL_DATA_BYTES>);

impl CallData {
    /// The call data with these bytes, or `None` if there are more than [`MAX_CALL_DATA_BYTES`].
    pub fn new(bytes: Vec<u8>) -> Option<Self> {
        SafeVec::try_from(bytes).ok().map(Self)
    }

    /// The bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for CallData {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl TryFrom<Vec<u8>> for CallData {
    type Error = CallDataTooLong;

    fn try_from(bytes: Vec<u8>) -> Result<Self, Self::Error> {
        let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        SafeVec::try_from(bytes)
            .map(Self)
            .map_err(|_| CallDataTooLong { len })
    }
}

impl JsonSchema for CallData {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "EvmCallData".into()
    }

    fn json_schema(_generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "pattern": "^0x(?:[a-f0-9]{2})*$",
            "maxLength": 2 + 2 * MAX_CALL_DATA_BYTES,
            "description": format!("Call data: 0 to {MAX_CALL_DATA_BYTES} bytes in lowercase hexadecimal format, with `0x` prefix."),
        })
    }
}

#[cfg(feature = "arbitrary")]
impl<'a> arbitrary::Arbitrary<'a> for CallData {
    /// Random bytes, small (the cap has its own tests).
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        let mut bytes = Vec::<u8>::arbitrary(u)?;
        bytes.truncate(1024);
        Ok(Self::new(bytes).unwrap_or_default())
    }
}

/// One entry of an `Execute` call's access list (EIP-2930): an address and some of its storage
/// slots, which start warm.
///
/// The borsh encoding is the address's 20 bytes, then the keys (a `u32` little-endian count of
/// at most [`MAX_ACCESS_LIST_KEYS`], then 32 bytes each). In JSON it is
/// `{"address": "0x…", "storage_keys": ["0x…", …]}`, no other field accepted.
#[derive(
    Debug,
    Clone,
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
#[cfg_attr(feature = "borsh-schema", derive(borsh::BorshSchema))]
pub struct AccessListItem {
    /// The account.
    pub address: EthereumAddress,
    /// The storage slots of the account.
    pub storage_keys: SafeVec<Word, MAX_ACCESS_LIST_KEYS>,
}

/// How an `Execute` call ended in the EVM. An EVM failure is not a module error (D10): the call
/// returns `Ok` with its gas charged, and the status says what happened.
///
/// The borsh encoding is the tag, one byte (`0` `Success`, `1` `Revert`, `2` `Halt`; tags are
/// never reused). In JSON it is the lowercase name, a string only (serde's derived decoder also
/// takes the map form `{"success":null}`, which is refused here: one JSON form per value).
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
    JsonSchema,
    ConsensusType,
)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[borsh(use_discriminant = true)]
#[serde(rename_all = "lowercase")]
#[repr(u8)]
pub enum ExecutionStatus {
    /// The transaction ran to completion (a `STOP`, a `RETURN` or a `SELFDESTRUCT`); its effects
    /// were committed.
    Success = 0,
    /// The transaction executed `REVERT`: its effects were discarded, the gas it used was
    /// charged.
    Revert = 1,
    /// The transaction halted (out of gas, an invalid opcode, a stack error, a code size or
    /// create collision failure, and so on): its effects were discarded and its gas charged.
    Halt = 2,
}

impl<'de> Deserialize<'de> for ExecutionStatus {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "lowercase")]
        enum Repr {
            Success,
            Revert,
            Halt,
        }

        const VARIANTS: &[&str] = &["success", "revert", "halt"];
        if deserializer.is_human_readable() {
            let name = <String as Deserialize>::deserialize(deserializer)?;
            match name.as_str() {
                "success" => Ok(Self::Success),
                "revert" => Ok(Self::Revert),
                "halt" => Ok(Self::Halt),
                other => Err(serde::de::Error::unknown_variant(other, VARIANTS)),
            }
        } else {
            Ok(match Repr::deserialize(deserializer)? {
                Repr::Success => Self::Success,
                Repr::Revert => Self::Revert,
                Repr::Halt => Self::Halt,
            })
        }
    }
}
