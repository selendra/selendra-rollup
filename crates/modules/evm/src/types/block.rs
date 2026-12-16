//! The EVM block's transactions and receipts (Phase 7 S4b): the Selendra transaction type an
//! `Execute` call is shown as, and the receipt leaf. Both are the leaves of the header's tries,
//! so their encodings are consensus-critical (`docs/serialization.md`, "EVM block: transactions
//! and receipts (Phase 7 S4b)").

use alloy_consensus::{Receipt, RlpEncodableReceipt};
use alloy_primitives::{Bloom, Log};
use alloy_rlp::{BufMut, Encodable, Header};
use selendra_interface::TxHash;
use selendra_modules_api::Amount;
use selendra_modules_api::transaction::UniquenessData;
use selendra_primitives::EthereumAddress;

use super::{AccessListItem, EvmHash};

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
    /// The EVM gas price the transaction ran at (`GASPRICE`).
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
