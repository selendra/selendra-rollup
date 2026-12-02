//! [`Scheduled`]: a value that changes at a rollup height chosen in advance.

use borsh::{BorshDeserialize, BorshSerialize};
use selendra_interface::common::RollupHeight;
use selendra_modules_api::{ConsensusType, ErrorContext, ErrorDetail, to_json_object};
use serde::{Deserialize, Serialize};

/// A value that changes at a rollup height chosen in advance: its current value, and at most
/// one next value with the height it takes effect at. Stored whole in one state value, so
/// reading it at a height ([`get_at`](Self::get_at)) is one state read and needs no hook: the
/// next value is in effect from its activation height on, whether or not anything wrote the
/// value since. A write folds an activated next value into the current one first
/// ([`schedule`](Self::schedule), [`cancel`](Self::cancel)).
///
/// A change is scheduled at least one block ahead ([`schedule`](Self::schedule)'s `lead`), so a
/// block never sees two values: everything that reads the value at the block's height (the
/// kernel at the block's start, the block's transactions, its hooks) reads the same one.
///
/// Governance's parameters use it: the fee parameters (Phase 6 `fee_params`), the sequencing
/// parameters (Phase 11).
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
)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[serde(deny_unknown_fields)]
pub struct Scheduled<T> {
    current: T,
    next: Option<Activation<T>>,
}

/// A value scheduled to take effect at a rollup height ([`Scheduled`]).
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
)]
#[serde(deny_unknown_fields)]
pub struct Activation<T> {
    /// The first rollup height at which the value is in effect.
    pub at: RollupHeight,
    /// The value.
    pub value: T,
}

#[cfg(feature = "arbitrary")]
impl<'a, T: arbitrary::Arbitrary<'a>> arbitrary::Arbitrary<'a> for Activation<T> {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(Self {
            at: RollupHeight::new(u.arbitrary()?),
            value: u.arbitrary()?,
        })
    }
}

/// Why a value cannot be scheduled ([`Scheduled::schedule`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error, Serialize)]
#[serde(tag = "error_code", rename_all = "snake_case")]
pub enum ScheduleError {
    /// The activation height is before the earliest allowed.
    #[error("the activation height {at} is too early: the earliest is {earliest}")]
    TooEarly {
        /// The activation height asked for.
        at: u64,
        /// The earliest allowed: the current height plus the lead.
        earliest: u64,
    },
    /// The current height plus the lead does not fit a `u64`.
    #[error("no activation height is far enough ahead of {height}")]
    NoHeightLeft {
        /// The current height.
        height: u64,
    },
}

/// `{"error_code": "too_early", "at": …, "earliest": …}` or
/// `{"error_code": "no_height_left", "height": …}`.
impl ErrorDetail for ScheduleError {
    fn error_detail(&self) -> Result<ErrorContext, Box<dyn std::error::Error + Send + Sync>> {
        Ok(to_json_object(self)?)
    }
}

impl<T> Scheduled<T> {
    /// `current`, with no change scheduled.
    pub const fn new(current: T) -> Self {
        Self {
            current,
            next: None,
        }
    }

    /// The value in effect at `height`: the next value from its activation height on, the
    /// current one before.
    pub fn get_at(&self, height: RollupHeight) -> &T {
        match &self.next {
            Some(next) if next.at <= height => &next.value,
            _ => &self.current,
        }
    }

    /// The change scheduled after `height` (not yet in effect at `height`), if any.
    pub fn pending_at(&self, height: RollupHeight) -> Option<&Activation<T>> {
        self.next.as_ref().filter(|next| next.at > height)
    }

    /// Schedules `value` to take effect at `at`, read at `height` (the current block's): `at`
    /// must be at least `lead` blocks after `height`, and always after it (a `lead` of `0`
    /// counts as `1`), so the change never applies to the block that schedules it. Replaces the
    /// change pending at `height`, if any, and returns it.
    ///
    /// # Errors
    /// `at` is too early (nothing changes then).
    pub fn schedule(
        &mut self,
        value: T,
        at: RollupHeight,
        height: RollupHeight,
        lead: u64,
    ) -> Result<Option<Activation<T>>, ScheduleError> {
        let earliest = height
            .checked_add(lead.max(1))
            .ok_or(ScheduleError::NoHeightLeft {
                height: height.get(),
            })?;
        if at < earliest {
            return Err(ScheduleError::TooEarly {
                at: at.get(),
                earliest: earliest.get(),
            });
        }
        self.fold(height);
        Ok(self.next.replace(Activation { at, value }))
    }

    /// Cancels the change pending at `height`, if any, and returns it. A change already in effect
    /// at `height` is not pending: it becomes the current value.
    pub fn cancel(&mut self, height: RollupHeight) -> Option<Activation<T>> {
        self.fold(height);
        self.next.take()
    }

    /// Makes a next value that is in effect at `height` the current one.
    fn fold(&mut self, height: RollupHeight) {
        if let Some(next) = self.next.take_if(|next| next.at <= height) {
            self.current = next.value;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn h(height: u64) -> RollupHeight {
        RollupHeight::new(height)
    }

    /// Before its activation height the current value is in effect, from it on the next one;
    /// nothing needs to write the value for the change to apply.
    #[test]
    fn value_changes_at_its_activation_height() {
        let mut value = Scheduled::new(1u32);
        assert_eq!(value.schedule(2, h(10), h(5), 1), Ok(None));
        assert_eq!(*value.get_at(h(5)), 1);
        assert_eq!(*value.get_at(h(9)), 1);
        assert_eq!(*value.get_at(h(10)), 2);
        assert_eq!(*value.get_at(h(1_000)), 2);
        assert_eq!(
            value.pending_at(h(9)),
            Some(&Activation {
                at: h(10),
                value: 2
            })
        );
        assert_eq!(value.pending_at(h(10)), None);
    }

    /// The lead: the activation height must be at least `lead` blocks ahead, and always after
    /// the current block (`0` counts as `1`). A rejected schedule changes nothing.
    #[test]
    fn schedule_rejects_an_early_height() {
        let mut value = Scheduled::new(1u32);
        assert_eq!(
            value.schedule(2, h(14), h(5), 10),
            Err(ScheduleError::TooEarly {
                at: 14,
                earliest: 15
            })
        );
        assert_eq!(value.schedule(2, h(15), h(5), 10), Ok(None));
        for lead in [0, 1] {
            let mut value = Scheduled::new(1u32);
            assert_eq!(
                value.schedule(2, h(5), h(5), lead),
                Err(ScheduleError::TooEarly { at: 5, earliest: 6 })
            );
            assert_eq!(
                value.schedule(2, h(4), h(5), lead),
                Err(ScheduleError::TooEarly { at: 4, earliest: 6 })
            );
            assert_eq!(value, Scheduled::new(1));
        }
        assert_eq!(
            value.schedule(3, h(u64::MAX), h(u64::MAX), 1),
            Err(ScheduleError::NoHeightLeft { height: u64::MAX })
        );
        assert_eq!(
            ScheduleError::TooEarly {
                at: 14,
                earliest: 15
            }
            .to_string(),
            "the activation height 14 is too early: the earliest is 15"
        );
        let detail = ScheduleError::TooEarly {
            at: 14,
            earliest: 15,
        }
        .error_detail()
        .unwrap();
        assert_eq!(detail["error_code"], "too_early");
        assert_eq!(detail["earliest"], 15);
    }

    /// A new schedule replaces the pending change (and returns it); one already in effect is
    /// folded into the current value first, so it stays in effect.
    #[test]
    fn schedule_replaces_the_pending_change_and_keeps_an_active_one() {
        let mut value = Scheduled::new(1u32);
        value.schedule(2, h(10), h(5), 1).unwrap();
        assert_eq!(
            value.schedule(3, h(20), h(6), 1),
            Ok(Some(Activation {
                at: h(10),
                value: 2
            }))
        );
        assert_eq!(*value.get_at(h(15)), 1);
        assert_eq!(*value.get_at(h(20)), 3);

        // At height 25 the change to 3 is in effect: scheduling 4 folds it first.
        assert_eq!(value.schedule(4, h(30), h(25), 1), Ok(None));
        assert_eq!(*value.get_at(h(25)), 3);
        assert_eq!(*value.get_at(h(30)), 4);
        assert_eq!(
            value,
            Scheduled {
                current: 3,
                next: Some(Activation {
                    at: h(30),
                    value: 4
                }),
            }
        );
    }

    /// Cancelling drops the pending change only: a change in effect stays.
    #[test]
    fn cancel_drops_only_a_pending_change() {
        let mut value = Scheduled::new(1u32);
        value.schedule(2, h(10), h(5), 1).unwrap();
        assert_eq!(
            value.cancel(h(9)),
            Some(Activation {
                at: h(10),
                value: 2
            })
        );
        assert_eq!(*value.get_at(h(10)), 1);
        assert_eq!(value.cancel(h(9)), None);

        value.schedule(2, h(10), h(5), 1).unwrap();
        assert_eq!(value.cancel(h(10)), None);
        assert_eq!(value, Scheduled::new(2));
    }

    /// The encodings: borsh is the current value then the optional next one; JSON names the
    /// fields and rejects unknown ones.
    #[test]
    fn encodings() {
        let mut value = Scheduled::new(1u8);
        assert_eq!(borsh::to_vec(&value).unwrap(), [1, 0]);
        value.schedule(2, h(10), h(5), 1).unwrap();
        assert_eq!(
            borsh::to_vec(&value).unwrap(),
            [1, 1, 10, 0, 0, 0, 0, 0, 0, 0, 2]
        );
        let json = serde_json::to_string(&value).unwrap();
        assert_eq!(json, r#"{"current":1,"next":{"at":10,"value":2}}"#);
        assert_eq!(serde_json::from_str::<Scheduled<u8>>(&json).unwrap(), value);
        assert!(
            serde_json::from_str::<Scheduled<u8>>(r#"{"current":1,"next":null,"x":0}"#).is_err()
        );
        selendra_modules_api::test_utils::assert_consensus_roundtrip(&value);
    }
}
