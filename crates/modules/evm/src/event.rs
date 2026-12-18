//! [`Event`]: what the EVM's admin calls did. Block hooks emit none (the framework has none for
//! hooks).

use borsh::{BorshDeserialize, BorshSerialize};
use selendra_governance::Activation;
use selendra_interface::common::{RollupHeight, SafeVec};
use selendra_modules_api::{ConsensusType, ModuleEvent, required_option};
use selendra_primitives::EthereumAddress;
use serde::{Deserialize, Serialize};

use crate::{CreationPolicy, EvmFork, ExecutionStatus, MAX_CREATOR_UPDATES, SelendraPrecompile};

/// The module's events (keys `evm/ForkScheduled`, `evm/ForkCancelled`, `evm/CreationPolicySet`,
/// `evm/CreatorsUpdated`, `evm/MaxCodeSizeSet`, `evm/CoinbaseSet`, `evm/Executed` and
/// `evm/PrecompileSet`).
#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    BorshSerialize,
    BorshDeserialize,
    Serialize,
    Deserialize,
    schemars::JsonSchema,
    ConsensusType,
    ModuleEvent,
)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
#[schemars(rename = "EvmEvent")]
pub enum Event {
    /// The admin scheduled a fork.
    ForkScheduled {
        /// The fork.
        fork: EvmFork,
        /// The first rollup height at which it is in effect.
        activate_at: RollupHeight,
        /// The fork pending that this one replaced, if any.
        #[serde(deserialize_with = "required_option")]
        replaced: Option<Activation<EvmFork>>,
    },
    /// The admin cancelled the pending fork.
    ForkCancelled {
        /// The fork that was pending.
        fork: EvmFork,
        /// The activation height it had.
        activate_at: RollupHeight,
    },
    /// The admin set the contract creation policy.
    CreationPolicySet {
        /// The policy, from the next block on.
        policy: CreationPolicy,
    },
    /// The admin updated the creators list (the call's lists, whether or not each entry
    /// changed anything).
    CreatorsUpdated {
        /// The addresses to add.
        added: SafeVec<EthereumAddress, MAX_CREATOR_UPDATES>,
        /// The addresses to remove.
        removed: SafeVec<EthereumAddress, MAX_CREATOR_UPDATES>,
    },
    /// The admin set the code size limit.
    MaxCodeSizeSet {
        /// The limit in bytes, from the next block on.
        bytes: u32,
    },
    /// The admin set the coinbase.
    CoinbaseSet {
        /// The beneficiary, from the next block on.
        coinbase: EthereumAddress,
    },
    /// An `Execute` or `Rlp` call ran in the EVM (the EVM's own logs are S4b's).
    Executed {
        /// The sender.
        sender: EthereumAddress,
        /// The recipient; `None` for a contract creation.
        #[serde(deserialize_with = "required_option")]
        to: Option<EthereumAddress>,
        /// The created contract's address: a top-level creation that succeeded, else `None`.
        #[serde(deserialize_with = "required_option")]
        created: Option<EthereumAddress>,
        /// How the transaction ended.
        status: ExecutionStatus,
        /// The **EVM** gas used (after refunds), not the meter's: the call charged
        /// `gas_used × EVM_GAS_RATIO[d]` in each gas dimension `d`.
        gas_used: u64,
    },
    /// The admin switched a Selendra precompile on or off (appended after `Executed`: the
    /// existing tags are unchanged).
    PrecompileSet {
        /// The precompile.
        precompile: SelendraPrecompile,
        /// Whether it is on, from the next block on.
        enabled: bool,
    },
}

#[cfg(feature = "arbitrary")]
impl<'a> arbitrary::Arbitrary<'a> for Event {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(match u.int_in_range(0..=7)? {
            0 => Self::ForkScheduled {
                fork: u.arbitrary()?,
                activate_at: RollupHeight::new(u.arbitrary()?),
                replaced: u.arbitrary()?,
            },
            1 => Self::ForkCancelled {
                fork: u.arbitrary()?,
                activate_at: RollupHeight::new(u.arbitrary()?),
            },
            2 => Self::CreationPolicySet {
                policy: u.arbitrary()?,
            },
            3 => Self::CreatorsUpdated {
                added: u.arbitrary()?,
                removed: u.arbitrary()?,
            },
            4 => Self::MaxCodeSizeSet {
                bytes: u.arbitrary()?,
            },
            5 => Self::CoinbaseSet {
                coinbase: u.arbitrary()?,
            },
            7 => Self::PrecompileSet {
                precompile: u.arbitrary()?,
                enabled: u.arbitrary()?,
            },
            _ => Self::Executed {
                sender: u.arbitrary()?,
                to: u.arbitrary()?,
                created: u.arbitrary()?,
                status: u.arbitrary()?,
                gas_used: u.arbitrary()?,
            },
        })
    }
}
