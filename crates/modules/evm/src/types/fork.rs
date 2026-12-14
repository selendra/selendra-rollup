//! [`EvmFork`]: the EVM forks Selendra can schedule.

use borsh::{BorshDeserialize, BorshSerialize};
use revm::primitives::hardfork::SpecId;
use schemars::JsonSchema;
use selendra_modules_api::ConsensusType;
use serde::{Deserialize, Serialize};

/// A fork of the EVM's rules that Selendra can schedule (Phase 7, D3): the genesis fork is
/// `Prague`, and a later fork is scheduled by the governance admin.
///
/// The borsh encoding is the tag, one byte, and tags are never reused; in JSON it is the
/// lowercase name. The order is chronological: a later fork is greater. The pinned revm must
/// support a fork for it to be listed here.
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
#[borsh(use_discriminant = true)]
#[serde(rename_all = "lowercase")]
#[repr(u8)]
pub enum EvmFork {
    /// Prague (Pectra), the fork at genesis.
    Prague = 0,
    /// Osaka (Fusaka).
    Osaka = 1,
}

impl EvmFork {
    /// The revm specification of this fork.
    pub const fn spec_id(self) -> SpecId {
        match self {
            Self::Prague => SpecId::PRAGUE,
            Self::Osaka => SpecId::OSAKA,
        }
    }
}
