//! The EVM's types: the base types [`Word`], [`EvmHash`], [`StorageKey`], [`Code`] and
//! [`EvmFork`], and the stored records [`EvmAccount`], [`EvmConfig`], [`EvmBlockEnv`] and
//! [`EvmHeader`], each with a canonical borsh and JSON encoding (`docs/serialization.md`, "EVM
//! types (Phase 7)" and "EVM module (Phase 7 S3)").

mod account;
mod block;
mod block_env;
mod code;
mod config;
mod execute;
mod fork;
mod hash;
mod header;
mod precompile;
mod rlp;
mod storage_key;
mod word;

pub use account::{EvmAccount, KECCAK_EMPTY};
#[cfg(test)]
pub(crate) use block::receipt_leaf;
pub(crate) use block::receipt_leaf_typed;
pub use block::{SELENDRA_TX_TYPE, SelendraTransaction};
pub use block_env::EvmBlockEnv;
pub use code::{Code, CodeError, MAX_CODE_BYTES};
pub use config::{CreationPolicy, EvmConfig};
pub use execute::{
    AccessListItem, CallData, CallDataTooLong, ExecutionStatus, MAX_ACCESS_LIST_ADDRESSES,
    MAX_ACCESS_LIST_KEYS, MAX_CALL_DATA_BYTES, MAX_EVM_TX_GAS,
};
pub use fork::EvmFork;
pub use hash::EvmHash;
pub use header::{EMPTY_REQUESTS_HASH, EMPTY_TRIE_ROOT, EvmHeader, LOGS_BLOOM_BYTES};
pub use precompile::{
    BANK_BALANCE_GAS, BANK_BALANCE_INPUT_BYTES, BANK_BALANCE_PRECOMPILE, PrecompileSet,
    SelendraPrecompile,
};
pub(crate) use rlp::RlpParts;
pub use rlp::{EthereumTxType, RlpTransaction};
pub use storage_key::StorageKey;
pub use word::Word;

/// What a 32-byte hex type shares: `Debug` and `Display` as `0x` and 64 lowercase digits,
/// `FromStr` of that canonical form only, and its JSON schema.
macro_rules! impl_hex32 {
    ($ty:ident, $schema_name:literal, $what:literal) => {
        impl ::core::fmt::Display for $ty {
            fn fmt(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
                ::core::fmt::Display::fmt(&selendra_interface::common::HexHash::new(self.0), f)
            }
        }

        impl ::core::fmt::Debug for $ty {
            fn fmt(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
                ::core::fmt::Display::fmt(self, f)
            }
        }

        impl ::core::str::FromStr for $ty {
            type Err = anyhow::Error;

            /// Requires `0x` and exactly 64 lowercase hex digits: the form `Display` writes.
            fn from_str(s: &str) -> Result<Self, Self::Err> {
                selendra_interface::common::HexHash::from_str(s).map(|hash| Self(hash.0))
            }
        }

        impl schemars::JsonSchema for $ty {
            fn schema_name() -> ::std::borrow::Cow<'static, str> {
                $schema_name.into()
            }

            fn json_schema(_generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
                schemars::json_schema!({
                    "type": "string",
                    "pattern": "^0x[a-f0-9]{64}$",
                    "description": $what,
                })
            }
        }

        impl AsRef<[u8]> for $ty {
            fn as_ref(&self) -> &[u8] {
                &self.0
            }
        }
    };
}
pub(crate) use impl_hex32;
