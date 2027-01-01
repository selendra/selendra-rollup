//! [`EvmConfig`] and [`CreationPolicy`]: what the governance admin configures.

use borsh::{BorshDeserialize, BorshSerialize};
use schemars::JsonSchema;
use selendra_modules_api::ConsensusType;
use selendra_primitives::EthereumAddress;
use serde::{Deserialize, Deserializer, Serialize};

use super::PrecompileSet;

/// Who may deploy contracts (Phase 7, D9).
///
/// The borsh encoding is the tag, one byte (`0` `Everyone`, `1` `Allowlist`; tags are never
/// reused); in JSON it is the lowercase name, a string only (serde's derived decoder also takes
/// the map form `{"everyone":null}`, which is refused here: one JSON form per value).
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
#[cfg_attr(feature = "borsh-schema", derive(borsh::BorshSchema))]
pub enum CreationPolicy {
    /// Any account may deploy a contract.
    Everyone = 0,
    /// Only the accounts of the creators list may deploy a contract.
    Allowlist = 1,
}

impl<'de> Deserialize<'de> for CreationPolicy {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "lowercase")]
        enum Repr {
            Everyone,
            Allowlist,
        }

        const VARIANTS: &[&str] = &["everyone", "allowlist"];
        if deserializer.is_human_readable() {
            let name = <String as Deserialize>::deserialize(deserializer)?;
            match name.as_str() {
                "everyone" => Ok(Self::Everyone),
                "allowlist" => Ok(Self::Allowlist),
                other => Err(serde::de::Error::unknown_variant(other, VARIANTS)),
            }
        } else {
            Ok(match Repr::deserialize(deserializer)? {
                Repr::Everyone => Self::Everyone,
                Repr::Allowlist => Self::Allowlist,
            })
        }
    }
}

/// The EVM settings the governance admin changes, from the next block on (the begin-block hook
/// copies them into the block's environment).
///
/// borsh: `coinbase` (20 bytes), `max_code_size` (`u32`, little-endian), `creation_policy`
/// (one byte), `precompiles` (a `u32`, little-endian: the [`PrecompileSet`]'s bits). JSON: the
/// four fields by name, no other accepted.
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
pub struct EvmConfig {
    /// The block's beneficiary (`COINBASE`). The zero address by default: value sent to it is
    /// stuck (Phase 7, D13).
    pub coinbase: EthereumAddress,
    /// The largest contract code deployed, in bytes (EIP-170); the largest init code is twice
    /// it (EIP-3860), derived, not stored.
    pub max_code_size: u32,
    /// Who may deploy contracts.
    pub creation_policy: CreationPolicy,
    /// Which Selendra precompiles are switched on (S8, M4); the devnet and the testnet enable
    /// `bank_balance`. The switch is the governance admin's, a kill switch.
    pub precompiles: PrecompileSet,
}
