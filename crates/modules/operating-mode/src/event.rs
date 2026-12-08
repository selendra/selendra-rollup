//! [`Event`]: what the module's calls did. The begin-block hook emits none (block hooks cannot):
//! its outcome is the `last_outcome` item.

use borsh::{BorshDeserialize, BorshSerialize};
use selendra_interface::common::RollupHeight;
use selendra_modules_api::{ConsensusType, ModuleEvent, OperatingMode};
use serde::{Deserialize, Serialize};

/// The module's events (keys `operating_mode/SwitchScheduled` and `operating_mode/SwitchCancelled`).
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
#[schemars(rename = "OperatingModeEvent")]
pub enum Event {
    /// The admin scheduled a switch.
    SwitchScheduled {
        /// The mode to switch to (always Zk).
        mode: OperatingMode,
        /// The first rollup height at which it is in effect.
        activate_at: RollupHeight,
        /// The activation height of the pending switch this one replaced, if any.
        replaced: Option<RollupHeight>,
    },
    /// The admin cancelled the pending switch.
    SwitchCancelled {
        /// The activation height it had.
        activate_at: RollupHeight,
    },
}

#[cfg(feature = "arbitrary")]
impl<'a> arbitrary::Arbitrary<'a> for Event {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(if u.arbitrary()? {
            Self::SwitchScheduled {
                mode: u.arbitrary()?,
                activate_at: RollupHeight::new(u.arbitrary()?),
                replaced: if u.arbitrary()? {
                    Some(RollupHeight::new(u.arbitrary()?))
                } else {
                    None
                },
            }
        } else {
            Self::SwitchCancelled {
                activate_at: RollupHeight::new(u.arbitrary()?),
            }
        })
    }
}
