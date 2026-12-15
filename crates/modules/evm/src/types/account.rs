//! [`EvmAccount`]: a contract's record in state.

use borsh::{BorshDeserialize, BorshSerialize};
use schemars::JsonSchema;
use selendra_modules_api::ConsensusType;
use serde::{Deserialize, Serialize};

use super::EvmHash;

/// The code hash of an account with no code: keccak-256 of the empty string
/// (`0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470`), Ethereum's value.
pub const KECCAK_EMPTY: EvmHash = EvmHash::from_bytes([
    0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c, 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7, 0x03, 0xc0,
    0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82, 0x27, 0x3b, 0x7b, 0xfa, 0xd8, 0x04, 0x5d, 0x85, 0xa4, 0x70,
]);

/// What the EVM keeps of a contract: its nonce (the next `CREATE` it makes) and its code hash.
///
/// There is no balance: the bank holds every EVM balance (Phase 7, D5). There is no record for
/// an account without code (an externally owned account's nonce is the uniqueness module's,
/// D4). A contract whose constructor returned nothing has a record with `code_hash` =
/// [`KECCAK_EMPTY`] and no `code` entry.
///
/// The borsh encoding is the nonce (`u64`, little-endian) then the 32 bytes of the code hash;
/// in JSON it is `{"nonce": …, "code_hash": "0x…"}` and no other field is accepted.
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
pub struct EvmAccount {
    /// The number of contracts this account has created (EIP-161).
    pub nonce: u64,
    /// The keccak-256 hash of the account's code ([`KECCAK_EMPTY`]: it has none).
    pub code_hash: EvmHash,
}
