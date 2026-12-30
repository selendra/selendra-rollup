//! The EVM block's transactions and receipts (Phase 7 S4b): the Selendra transaction type an
//! `Execute` call is shown as, and the receipt leaf. Both are the leaves of the header's tries,
//! so their encodings are consensus-critical (`docs/serialization.md`, "EVM block: transactions
//! and receipts (Phase 7 S4b)").

use alloy_consensus::{Receipt, RlpEncodableReceipt};
use alloy_primitives::{Bloom, Log};
use alloy_rlp::{BufMut, Encodable, Header};
use selendra_interface::TxHash;
use selendra_interface::common::SafeVec;
use selendra_modules_api::Amount;
use selendra_modules_api::transaction::UniquenessData;
use selendra_primitives::EthereumAddress;

use super::{
    AccessListItem, EvmHash, MAX_ACCESS_LIST_ADDRESSES, MAX_ACCESS_LIST_KEYS, MAX_CALL_DATA_BYTES,
    Word,
};

/// The EIP-2718 type byte of a Selendra transaction: `0x53`, ASCII `S`.
///
/// EIP-2718 types are `0x00..=0x7f`. Ethereum uses `0x00` to `0x04` and grows upward from there;
/// the known L2 types are `0x64` to `0x6a` (Arbitrum), `0x71` (zkSync) and `0x7b` to `0x7e`
/// (Celo, OP and Scroll deposits). `0x53` is in none of those ranges. It is fixed by the first
/// public network.
pub const SELENDRA_TX_TYPE: u8 = 0x53;

/// An `Execute` call as a transaction of the EVM block: an **unsigned** EIP-2718 transaction of
/// the Selendra-only type [`SELENDRA_TX_TYPE`] (Phase 7, plan §8 answer 4).
///
/// It carries the sender, the transaction's uniqueness (kind and value), the destination, the
/// value, the input, the gas limit, the access list and the rollup transaction hash, so that
/// every Ethereum transaction hash is unique and the block says who sent what. There is no
/// signature: the rollup transaction's was checked by the authenticator.
///
/// The leaf is `0x53 || rlp([chain_id, rollup_tx_hash, from, uniqueness_kind, uniqueness_value,
/// gas_price, gas_limit, to, value, input, access_list])` (see [`encode_2718`](Self::encode_2718)).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SelendraTransaction<'a> {
    /// The chain ID.
    pub chain_id: u64,
    /// The hash of the rollup transaction as received (`AuthorizationData::tx_hash`).
    pub rollup_tx_hash: TxHash,
    /// The sender.
    pub from: EthereumAddress,
    /// How the rollup transaction is kept unique: its kind is the encoded kind (`0` nonce, `1`
    /// generation, `2` window) and its value the encoded value.
    pub uniqueness: UniquenessData,
    /// The block's EVM base fee. `GASPRICE` also holds the tip.
    pub gas_price: u128,
    /// The effective gas limit revm ran with.
    pub gas_limit: u64,
    /// The destination; `None` for a creation (encoded as the empty string).
    pub to: Option<EthereumAddress>,
    /// The value in wei (the SEL amount, D5).
    pub value: Amount,
    /// The call data, or the init code of a creation.
    pub input: &'a [u8],
    /// The access list.
    pub access_list: &'a [AccessListItem],
}

/// A Selendra transaction decoded from its leaf: the owned form of [`SelendraTransaction`]
/// (which stays the encoder), what the block records and the read functions (Phase 13) show.
///
/// [`decode`](Self::decode) is exact: the type byte `0x53`, canonical RLP of the eleven fields,
/// nothing after, and `decode(encode(t)) == t`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedSelendraTransaction {
    /// The chain ID.
    pub chain_id: u64,
    /// The hash of the rollup transaction as received.
    pub rollup_tx_hash: TxHash,
    /// The sender.
    pub from: EthereumAddress,
    /// How the rollup transaction is kept unique.
    pub uniqueness: UniquenessData,
    /// The block's EVM base fee. `GASPRICE` also holds the tip.
    pub gas_price: u128,
    /// The effective gas limit revm ran with.
    pub gas_limit: u64,
    /// The destination; `None` for a creation.
    pub to: Option<EthereumAddress>,
    /// The value in wei.
    pub value: Amount,
    /// The call data, or the init code of a creation (at most [`MAX_CALL_DATA_BYTES`] bytes).
    pub input: Vec<u8>,
    /// The access list (at most [`MAX_ACCESS_LIST_ADDRESSES`] entries of at most
    /// [`MAX_ACCESS_LIST_KEYS`] keys).
    pub access_list: Vec<AccessListItem>,
}

/// Why a leaf is not a Selendra transaction ([`OwnedSelendraTransaction::decode`]).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SelendraTransactionError {
    /// The first byte is not [`SELENDRA_TX_TYPE`] (or there is none).
    #[error("not a Selendra transaction: the first byte is not 0x53")]
    WrongType,
    /// The RLP is malformed or not canonical (a field of the wrong shape, a length that does not
    /// fit, bytes after the list).
    #[error("malformed Selendra transaction: {0}")]
    Rlp(alloy_rlp::Error),
    /// A byte string has the wrong length (the rollup hash, `from`, `to`, an address, a key).
    #[error("malformed Selendra transaction: the field `{field}` has the wrong length")]
    Length {
        /// The field.
        field: &'static str,
    },
    /// The uniqueness kind is not `0` (nonce), `1` (generation) or `2` (window).
    #[error("malformed Selendra transaction: unknown uniqueness kind {kind}")]
    UniquenessKind {
        /// The kind found.
        kind: u64,
    },
    /// The input, the access list or one of its entries is above its cap.
    #[error("malformed Selendra transaction: the field `{field}` is above its cap")]
    TooLong {
        /// The field.
        field: &'static str,
    },
    /// The bytes are not the encoding of the transaction they decode to.
    #[error("malformed Selendra transaction: not the canonical encoding")]
    NotCanonical,
}

impl From<alloy_rlp::Error> for SelendraTransactionError {
    fn from(error: alloy_rlp::Error) -> Self {
        Self::Rlp(error)
    }
}

/// `bytes` as an array of `N` bytes, or the length error of `field`.
fn fixed<const N: usize>(
    bytes: &[u8],
    field: &'static str,
) -> Result<[u8; N], SelendraTransactionError> {
    bytes
        .try_into()
        .map_err(|_| SelendraTransactionError::Length { field })
}

impl OwnedSelendraTransaction {
    /// The borrowed form, the encoder's.
    pub fn as_transaction(&self) -> SelendraTransaction<'_> {
        SelendraTransaction {
            chain_id: self.chain_id,
            rollup_tx_hash: self.rollup_tx_hash,
            from: self.from,
            uniqueness: self.uniqueness,
            gas_price: self.gas_price,
            gas_limit: self.gas_limit,
            to: self.to,
            value: self.value,
            input: &self.input,
            access_list: &self.access_list,
        }
    }

    /// Decodes a leaf exactly: `0x53 || rlp([chain_id, rollup_tx_hash, from, uniqueness_kind,
    /// uniqueness_value, gas_price, gas_limit, to, value, input, access_list])`, with nothing
    /// after the list. The input and the access list are bounded by the caps of an `Execute`
    /// call. Total: it never panics.
    ///
    /// # Errors
    /// The leaf is not the canonical encoding of a Selendra transaction.
    pub fn decode(leaf: &[u8]) -> Result<Self, SelendraTransactionError> {
        let Some((&SELENDRA_TX_TYPE, rest)) = leaf.split_first() else {
            return Err(SelendraTransactionError::WrongType);
        };
        let mut rest = rest;
        let mut list = Header::decode_bytes(&mut rest, true)?;
        if !rest.is_empty() {
            return Err(alloy_rlp::Error::UnexpectedLength.into());
        }
        let buf = &mut list;
        let chain_id = <u64 as alloy_rlp::Decodable>::decode(buf)?;
        let rollup_tx_hash =
            TxHash::new(fixed(Header::decode_bytes(buf, false)?, "rollup_tx_hash")?);
        let from = EthereumAddress::new(fixed(Header::decode_bytes(buf, false)?, "from")?);
        let kind = <u64 as alloy_rlp::Decodable>::decode(buf)?;
        let number = <u64 as alloy_rlp::Decodable>::decode(buf)?;
        let uniqueness = match kind {
            0 => UniquenessData::Nonce(number),
            1 => UniquenessData::Generation(number),
            2 => UniquenessData::Window(number),
            kind => return Err(SelendraTransactionError::UniquenessKind { kind }),
        };
        let gas_price = <u128 as alloy_rlp::Decodable>::decode(buf)?;
        let gas_limit = <u64 as alloy_rlp::Decodable>::decode(buf)?;
        let to = match Header::decode_bytes(buf, false)? {
            [] => None,
            bytes => Some(EthereumAddress::new(fixed(bytes, "to")?)),
        };
        let value = Amount::new(<u128 as alloy_rlp::Decodable>::decode(buf)?);
        let input = Header::decode_bytes(buf, false)?;
        if input.len() > MAX_CALL_DATA_BYTES {
            return Err(SelendraTransactionError::TooLong { field: "input" });
        }
        let input = input.to_vec();

        let mut items = Header::decode_bytes(buf, true)?;
        if !buf.is_empty() {
            return Err(alloy_rlp::Error::UnexpectedLength.into());
        }
        let mut access_list = Vec::new();
        while !items.is_empty() {
            if access_list.len() >= MAX_ACCESS_LIST_ADDRESSES {
                return Err(SelendraTransactionError::TooLong {
                    field: "access_list",
                });
            }
            let mut entry = Header::decode_bytes(&mut items, true)?;
            let address =
                EthereumAddress::new(fixed(Header::decode_bytes(&mut entry, false)?, "address")?);
            let mut keys_buf = Header::decode_bytes(&mut entry, true)?;
            if !entry.is_empty() {
                return Err(alloy_rlp::Error::UnexpectedLength.into());
            }
            let mut keys = Vec::new();
            while !keys_buf.is_empty() {
                if keys.len() >= MAX_ACCESS_LIST_KEYS {
                    return Err(SelendraTransactionError::TooLong {
                        field: "storage_keys",
                    });
                }
                keys.push(Word::from_be_bytes(fixed(
                    Header::decode_bytes(&mut keys_buf, false)?,
                    "storage_key",
                )?));
            }
            let storage_keys =
                SafeVec::try_from(keys).map_err(|_| SelendraTransactionError::TooLong {
                    field: "storage_keys",
                })?;
            access_list.push(AccessListItem {
                address,
                storage_keys,
            });
        }
        let decoded = Self {
            chain_id,
            rollup_tx_hash,
            from,
            uniqueness,
            gas_price,
            gas_limit,
            to,
            value,
            input,
            access_list,
        };
        // Whatever the RLP decoder let through, the bytes must be the encoding of what they
        // decode to: one encoding per transaction.
        let mut encoded = Vec::with_capacity(leaf.len());
        decoded.as_transaction().encode_2718(&mut encoded);
        if encoded != leaf {
            return Err(SelendraTransactionError::NotCanonical);
        }
        Ok(decoded)
    }
}

/// The length of the RLP list whose payload is `payload_length` bytes (header and payload).
fn list_length(payload_length: usize) -> usize {
    Header {
        list: true,
        payload_length,
    }
    .length_with_payload()
}

/// The kind and value of a uniqueness data, as encoded (M5).
fn uniqueness_parts(uniqueness: UniquenessData) -> (u64, u64) {
    match uniqueness {
        UniquenessData::Nonce(value) => (0, value),
        UniquenessData::Generation(value) => (1, value),
        UniquenessData::Window(value) => (2, value),
    }
}

/// The length of the RLP payload of an access list entry.
fn item_payload_length(item: &AccessListItem) -> usize {
    let keys = item.storage_keys.len().saturating_mul(33);
    // The address (1 + 20) and the list of 32-byte keys.
    21usize.saturating_add(list_length(keys))
}

fn access_list_payload_length(list: &[AccessListItem]) -> usize {
    list.iter().fold(0usize, |sum, item| {
        sum.saturating_add(list_length(item_payload_length(item)))
    })
}

impl SelendraTransaction<'_> {
    /// The length of the RLP list's payload (all eleven fields).
    fn payload_length(&self) -> usize {
        let (kind, value) = uniqueness_parts(self.uniqueness);
        [
            self.chain_id.length(),
            self.rollup_tx_hash.0.as_slice().length(),
            self.from.as_bytes().as_slice().length(),
            kind.length(),
            value.length(),
            self.gas_price.length(),
            self.gas_limit.length(),
            self.to
                .as_ref()
                .map_or(&[][..], |to| to.as_bytes().as_slice())
                .length(),
            self.value.get().length(),
            self.input.length(),
            list_length(access_list_payload_length(self.access_list)),
        ]
        .into_iter()
        .fold(0usize, usize::saturating_add)
    }

    /// The length of the EIP-2718 encoding: the type byte, the list header and the fields.
    pub fn encoded_len(&self) -> usize {
        1usize.saturating_add(list_length(self.payload_length()))
    }

    /// Appends the EIP-2718 encoding, the leaf of the transactions trie:
    /// `0x53 || rlp([chain_id, rollup_tx_hash, from, uniqueness_kind, uniqueness_value,
    /// gas_price, gas_limit, to, value, input, access_list])`.
    ///
    /// Integers are canonical RLP (big-endian, no leading zeros, zero is `0x80`). The rollup
    /// transaction hash is a 32-byte string and `from` a 20-byte string. `to` is a 20-byte
    /// string, or the empty string `0x80` for a creation (as in Ethereum's typed transactions).
    /// The input is a byte string. The access list is EIP-2930's: `[[address, [key, …]], …]`,
    /// with 32-byte keys.
    pub fn encode_2718(&self, out: &mut Vec<u8>) {
        let (kind, value) = uniqueness_parts(self.uniqueness);
        out.reserve(self.encoded_len());
        out.put_u8(SELENDRA_TX_TYPE);
        Header {
            list: true,
            payload_length: self.payload_length(),
        }
        .encode(out);
        self.chain_id.encode(out);
        self.rollup_tx_hash.0.as_slice().encode(out);
        self.from.as_bytes().as_slice().encode(out);
        kind.encode(out);
        value.encode(out);
        self.gas_price.encode(out);
        self.gas_limit.encode(out);
        self.to
            .as_ref()
            .map_or(&[][..], |to| to.as_bytes().as_slice())
            .encode(out);
        self.value.get().encode(out);
        self.input.encode(out);
        Header {
            list: true,
            payload_length: access_list_payload_length(self.access_list),
        }
        .encode(out);
        for item in self.access_list {
            Header {
                list: true,
                payload_length: item_payload_length(item),
            }
            .encode(out);
            item.address.as_bytes().as_slice().encode(out);
            Header {
                list: true,
                payload_length: item.storage_keys.len().saturating_mul(33),
            }
            .encode(out);
            for key in item.storage_keys.iter() {
                key.to_be_bytes().as_slice().encode(out);
            }
        }
    }

    /// The Ethereum transaction hash: keccak-256 of the EIP-2718 encoding.
    pub fn hash(&self) -> EvmHash {
        let mut leaf = Vec::with_capacity(self.encoded_len());
        self.encode_2718(&mut leaf);
        EvmHash::keccak256(&leaf)
    }
}

/// The receipt leaf of one `Execute` transaction and its logs bloom (the unit tests' shorthand
/// for [`receipt_leaf_typed`] with the Selendra type): `0x53 || rlp([status,
/// cumulative_gas_used, logs_bloom, logs])`, exactly alloy's `ReceiptWithBloom<Receipt<Log>>`
/// RLP (`rlp_encode_with_bloom`) behind the type byte. The status is `1` for `success` and `0`
/// otherwise; `logs` are `[address, [topics], data]` in the order given.
#[cfg(test)]
pub(crate) fn receipt_leaf(
    success: bool,
    cumulative_gas_used: u64,
    logs: &[Log],
) -> (Vec<u8>, Bloom) {
    receipt_leaf_typed(Some(SELENDRA_TX_TYPE), success, cumulative_gas_used, logs)
}

/// The receipt leaf of one transaction of type byte `tx_type` (`None`: a legacy transaction's
/// receipt, which has no type byte: `rlp([status, cumulative_gas_used, logs_bloom, logs])`) and
/// its logs bloom. [`receipt_leaf`] is the `Execute` transaction's (`Some(0x53)`).
pub(crate) fn receipt_leaf_typed(
    tx_type: Option<u8>,
    success: bool,
    cumulative_gas_used: u64,
    logs: &[Log],
) -> (Vec<u8>, Bloom) {
    let receipt = Receipt {
        status: success.into(),
        cumulative_gas_used,
        logs: logs.to_vec(),
    };
    let bloom = receipt.bloom_slow();
    let mut leaf =
        Vec::with_capacity(1usize.saturating_add(receipt.rlp_encoded_length_with_bloom(&bloom)));
    if let Some(tx_type) = tx_type {
        leaf.put_u8(tx_type);
    }
    receipt.rlp_encode_with_bloom(&bloom, &mut leaf);
    (leaf, bloom)
}
