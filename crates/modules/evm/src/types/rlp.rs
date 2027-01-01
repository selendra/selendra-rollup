//! [`RlpTransaction`]: the payload of the `Rlp` call, an Ethereum transaction the RLP
//! authenticator (envelope tag `3`) has authenticated. Only that authenticator makes one.

use borsh::{BorshDeserialize, BorshSerialize};
use selendra_interface::common::{SafeVec, hex_string_serde};
use selendra_modules_api::{Amount, ConsensusType};
use selendra_primitives::EthereumAddress;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::{AccessListItem, CallData, EvmHash, MAX_ACCESS_LIST_ADDRESSES};

/// The Ethereum transaction types an Ethereum authenticator accepts (D3): legacy with EIP-155,
/// EIP-2930 and EIP-1559. EIP-4844, EIP-7702, the Selendra type `0x53` and any other are
/// refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum EthereumTxType {
    /// A legacy transaction (no type byte), with the chain ID in `v` (EIP-155).
    Legacy = 0,
    /// EIP-2930 (type byte `0x01`).
    Eip2930 = 1,
    /// EIP-1559 (type byte `0x02`).
    Eip1559 = 2,
}

impl EthereumTxType {
    /// The EIP-2718 type byte: `None` for a legacy transaction, which has none.
    pub const fn type_byte(self) -> Option<u8> {
        match self {
            Self::Legacy => None,
            Self::Eip2930 => Some(1),
            Self::Eip1559 => Some(2),
        }
    }
}

/// The message of a codec that does not exist (an `Rlp` call is never decoded).
const NO_WIRE_FORM: &str = "an Rlp call has no wire form: only the RLP authenticator (envelope \
                            tag 3) makes one";

/// An Ethereum transaction as the EVM runs it: what the signed bytes say, checked by the RLP
/// authenticator (type, chain ID, the bounds of `docs/serialization.md`, "`Rlp` (Phase 7 S5)"),
/// with the signed EIP-2718 bytes and their keccak-256 hash (the Ethereum transaction hash).
///
/// **It has no wire form to decode** (M7): its borsh and JSON decoders always fail, so a
/// transaction of another authenticator (native tag 0/1, later EIP-712) cannot carry an `Rlp`
/// call: its call does not decode. The fields are private and the constructor crate-private:
/// only the authenticator builds one. The encoding is write-only: borsh is a `Vec<u8>` of the
/// signed bytes, JSON their `0x…` hex.
///
/// The sender is not a field: the authenticator recovered it, and the call's context holds it
/// (the credential and its `Vm(0x…)` account).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RlpTransaction {
    tx_type: EthereumTxType,
    chain_id: u64,
    nonce: u64,
    gas_limit: u64,
    max_fee_per_gas: u128,
    max_priority_fee_per_gas: u128,
    to: Option<EthereumAddress>,
    value: Amount,
    data: CallData,
    access_list: SafeVec<AccessListItem, MAX_ACCESS_LIST_ADDRESSES>,
    hash: EvmHash,
    encoded: Vec<u8>,
}

/// The fields of an [`RlpTransaction`] (what its crate-private constructor takes).
pub(crate) struct RlpParts {
    pub(crate) tx_type: EthereumTxType,
    pub(crate) chain_id: u64,
    pub(crate) nonce: u64,
    pub(crate) gas_limit: u64,
    pub(crate) max_fee_per_gas: u128,
    pub(crate) max_priority_fee_per_gas: u128,
    pub(crate) to: Option<EthereumAddress>,
    pub(crate) value: Amount,
    pub(crate) data: CallData,
    pub(crate) access_list: SafeVec<AccessListItem, MAX_ACCESS_LIST_ADDRESSES>,
    pub(crate) hash: EvmHash,
    pub(crate) encoded: Vec<u8>,
}

impl RlpTransaction {
    /// The transaction of `parts`. Crate-private: only the RLP authenticator makes one.
    pub(crate) fn new(parts: RlpParts) -> Self {
        let RlpParts {
            tx_type,
            chain_id,
            nonce,
            gas_limit,
            max_fee_per_gas,
            max_priority_fee_per_gas,
            to,
            value,
            data,
            access_list,
            hash,
            encoded,
        } = parts;
        Self {
            tx_type,
            chain_id,
            nonce,
            gas_limit,
            max_fee_per_gas,
            max_priority_fee_per_gas,
            to,
            value,
            data,
            access_list,
            hash,
            encoded,
        }
    }

    /// The fields, moved out (no clone of the data or the access list).
    pub(crate) fn into_parts(self) -> RlpParts {
        RlpParts {
            tx_type: self.tx_type,
            chain_id: self.chain_id,
            nonce: self.nonce,
            gas_limit: self.gas_limit,
            max_fee_per_gas: self.max_fee_per_gas,
            max_priority_fee_per_gas: self.max_priority_fee_per_gas,
            to: self.to,
            value: self.value,
            data: self.data,
            access_list: self.access_list,
            hash: self.hash,
            encoded: self.encoded,
        }
    }

    /// The transaction's type.
    pub const fn tx_type(&self) -> EthereumTxType {
        self.tx_type
    }

    /// The chain ID the transaction signed (the authenticator checked it is the chain's).
    pub const fn chain_id(&self) -> u64 {
        self.chain_id
    }

    /// The sender's nonce (also the uniqueness nonce of the Selendra transaction).
    pub const fn nonce(&self) -> u64 {
        self.nonce
    }

    /// The gas limit the sender signed (at most `MAX_EVM_TX_GAS`).
    pub const fn gas_limit(&self) -> u64 {
        self.gas_limit
    }

    /// `max_fee_per_gas` (EIP-1559), or the `gas_price` of a legacy or EIP-2930 transaction.
    pub const fn max_fee_per_gas(&self) -> u128 {
        self.max_fee_per_gas
    }

    /// `max_priority_fee_per_gas` (EIP-1559), or the `gas_price` of a legacy or EIP-2930
    /// transaction.
    pub const fn max_priority_fee_per_gas(&self) -> u128 {
        self.max_priority_fee_per_gas
    }

    /// The recipient; `None` creates a contract.
    pub const fn to(&self) -> Option<EthereumAddress> {
        self.to
    }

    /// The value sent, in wei.
    pub const fn value(&self) -> Amount {
        self.value
    }

    /// The call data, or the init code of a creation.
    pub const fn data(&self) -> &CallData {
        &self.data
    }

    /// The access list (EIP-2930; empty for a legacy transaction).
    pub const fn access_list(&self) -> &SafeVec<AccessListItem, MAX_ACCESS_LIST_ADDRESSES> {
        &self.access_list
    }

    /// The Ethereum transaction hash: keccak-256 of [`encoded`](Self::encoded).
    pub const fn hash(&self) -> EvmHash {
        self.hash
    }

    /// The signed EIP-2718 bytes as received: the leaf of the EVM block's transactions trie.
    pub fn encoded(&self) -> &[u8] {
        &self.encoded
    }
}

/// Every field is a consensus type. Written by hand: `encoded` is a `Vec<u8>` (at most the
/// envelope's `MAX_RAW_TX_SIZE`, which the authenticator's input already bounds) and the codec
/// is write-only, so no derive fits; no field is a `usize`, a float or a hash map.
impl ConsensusType for RlpTransaction {}

impl BorshSerialize for RlpTransaction {
    fn serialize<W: borsh::io::Write>(&self, writer: &mut W) -> borsh::io::Result<()> {
        BorshSerialize::serialize(&self.encoded, writer)
    }
}

impl BorshDeserialize for RlpTransaction {
    fn deserialize_reader<R: borsh::io::Read>(_reader: &mut R) -> borsh::io::Result<Self> {
        Err(borsh::io::Error::new(
            borsh::io::ErrorKind::InvalidData,
            NO_WIRE_FORM,
        ))
    }
}

impl Serialize for RlpTransaction {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        hex_string_serde::serialize(&self.encoded, serializer)
    }
}

impl<'de> Deserialize<'de> for RlpTransaction {
    fn deserialize<D: Deserializer<'de>>(_deserializer: D) -> Result<Self, D::Error> {
        Err(serde::de::Error::custom(NO_WIRE_FORM))
    }
}

impl schemars::JsonSchema for RlpTransaction {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "EvmRlpTransaction".into()
    }

    fn json_schema(_generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "pattern": "^0x(?:[a-f0-9]{2})*$",
            "readOnly": true,
            "description": "A signed Ethereum transaction (EIP-2718 bytes, lowercase hexadecimal \
                            with `0x` prefix). Output only (the codec is write-only): it is made by \
                            the Ethereum RLP authenticator (envelope tag 3) and cannot be decoded \
                            from a call.",
        })
    }
}

/// The borsh encoding is that of the signed EIP-2718 bytes: a `u32` length, then the bytes.
#[cfg(feature = "borsh-schema")]
impl borsh::BorshSchema for RlpTransaction {
    fn declaration() -> borsh::schema::Declaration {
        "RlpTransaction".into()
    }

    fn add_definitions_recursively(
        definitions: &mut std::collections::BTreeMap<
            borsh::schema::Declaration,
            borsh::schema::Definition,
        >,
    ) {
        u8::add_definitions_recursively(definitions);
        borsh::schema::add_definition(
            Self::declaration(),
            borsh::schema::Definition::Sequence {
                length_width: borsh::schema::Definition::DEFAULT_LENGTH_WIDTH,
                length_range: borsh::schema::Definition::DEFAULT_LENGTH_RANGE,
                elements: u8::declaration(),
            },
            definitions,
        );
    }
}
