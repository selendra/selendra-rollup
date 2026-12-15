//! [`EvmHeader`]: the Ethereum-shaped header of an EVM block.

use alloy_consensus::{EMPTY_OMMER_ROOT_HASH, EMPTY_ROOT_HASH, Header};
use alloy_primitives::{B64, B256, Bloom, Bytes, U256};
use borsh::{BorshDeserialize, BorshSerialize};
use schemars::JsonSchema;
use selendra_interface::common::{HexString, hex_string_serde};
use selendra_modules_api::ConsensusType;
use selendra_primitives::EthereumAddress;
use serde::{Deserialize, Serialize};

use super::EvmHash;

/// The length of a header's logs bloom, in bytes.
pub const LOGS_BLOOM_BYTES: usize = 256;

/// The requests hash of a block with no EIP-7685 requests: `sha256("")` (Prague's header field;
/// Selendra has no requests).
pub const EMPTY_REQUESTS_HASH: EvmHash = EvmHash::from_bytes([
    0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
    0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
]);

/// The header of an EVM block: the fields that vary, in Ethereum's shape (Prague; Osaka adds no
/// header field), so `BLOCKHASH(n)` is the keccak-256 hash of the header's RLP like on Ethereum
/// (Phase 7, D8).
///
/// Fixed, and not stored: ommers hash = the hash of the empty list, difficulty `0`, extra data
/// empty, nonce `0`, withdrawals root = the empty trie root, blob gas used `0`, excess blob gas
/// `0`, parent beacon block root zero, requests hash = [`EMPTY_REQUESTS_HASH`].
///
/// borsh: the fields in declaration order (`u64`s little-endian, hashes, the address and the
/// 256 bloom bytes as bytes). JSON: the fields by name, hashes and the bloom as `0x` and
/// lowercase hex; no other field is accepted.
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
pub struct EvmHeader {
    /// The hash of the parent's header (zero for block 0).
    pub parent_hash: EvmHash,
    /// The beneficiary (`COINBASE`).
    pub coinbase: EthereumAddress,
    /// The user state root after the block. Zero until the next block's begin hook seals the
    /// header: a zero state root means "not sealed yet" (a real user root is a hash, never
    /// zero), and the hook seals only an unsealed header, so a sealed header never changes.
    pub state_root: EvmHash,
    /// The root of the block's transactions trie.
    pub transactions_root: EvmHash,
    /// The root of the block's receipts trie.
    pub receipts_root: EvmHash,
    /// The block's logs bloom.
    #[serde(with = "hex_string_serde")]
    #[schemars(with = "HexString<[u8; LOGS_BLOOM_BYTES]>")]
    pub logs_bloom: [u8; LOGS_BLOOM_BYTES],
    /// The block number.
    pub number: u64,
    /// The block's EVM gas limit.
    pub gas_limit: u64,
    /// The EVM gas the block's transactions used.
    pub gas_used: u64,
    /// The block's time, in seconds.
    pub timestamp: u64,
    /// The mix hash (`PREVRANDAO`).
    pub prevrandao: EvmHash,
    /// The base fee per EVM gas.
    pub base_fee: u64,
}

impl EvmHeader {
    /// The header's hash: keccak-256 of the Ethereum RLP of the full header (the stored fields
    /// and the fixed ones), built with `alloy-consensus`.
    pub fn hash(&self) -> EvmHash {
        let header = Header {
            parent_hash: self.parent_hash.into(),
            ommers_hash: EMPTY_OMMER_ROOT_HASH,
            beneficiary: self.coinbase.into(),
            state_root: self.state_root.into(),
            transactions_root: self.transactions_root.into(),
            receipts_root: self.receipts_root.into(),
            logs_bloom: Bloom::new(self.logs_bloom),
            difficulty: U256::ZERO,
            number: self.number,
            gas_limit: self.gas_limit,
            gas_used: self.gas_used,
            timestamp: self.timestamp,
            extra_data: Bytes::new(),
            mix_hash: self.prevrandao.into(),
            nonce: B64::ZERO,
            base_fee_per_gas: Some(self.base_fee),
            withdrawals_root: Some(EMPTY_ROOT_HASH),
            blob_gas_used: Some(0),
            excess_blob_gas: Some(0),
            parent_beacon_block_root: Some(B256::ZERO),
            requests_hash: Some(EMPTY_REQUESTS_HASH.into()),
            block_access_list_hash: None,
            slot_number: None,
        };
        header.hash_slow().into()
    }
}

/// The root of an empty transactions or receipts trie (keccak-256 of the RLP of the empty
/// string).
pub const EMPTY_TRIE_ROOT: EvmHash = EvmHash::from_bytes(EMPTY_ROOT_HASH.0);
