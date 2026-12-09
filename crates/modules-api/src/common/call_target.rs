//! [`CallTarget`]: what a transaction calls.

use borsh::{BorshDeserialize, BorshSerialize};
use serde::{Deserialize, Serialize};

use crate::ConsensusType;

/// What a transaction calls, for a fee sponsorship's target check (a sponsorship stores the
/// targets it pays for).
///
/// borsh: a tag byte then the payload (`Module` = `0`, then the module's `u8`). JSON: an object
/// with the variant's name in `snake_case`, `{"module": 6}`; unknown fields are rejected. A
/// consensus type. Phase 7 adds `Contract(…) = 1`.
///
/// The state transition function builds it from the decoded call's `module_discriminant()`
/// (Phase 8).
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    BorshSerialize,
    BorshDeserialize,
    Serialize,
    Deserialize,
    schemars::JsonSchema,
    ConsensusType,
)]
#[cfg_attr(
    feature = "arbitrary",
    derive(arbitrary::Arbitrary, proptest_derive::Arbitrary)
)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum CallTarget {
    /// A call to a module, by the module's discriminant in the runtime's call enum.
    Module(u8) = 0,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// borsh and JSON known answers; unknown tags, fields and variants are rejected.
    #[test]
    fn call_target_known_answers() {
        let target = CallTarget::Module(6);
        let bytes = borsh::to_vec(&target).unwrap();
        assert_eq!(bytes, [0, 6]);
        assert_eq!(borsh::from_slice::<CallTarget>(&bytes).unwrap(), target);
        assert!(borsh::from_slice::<CallTarget>(&[1, 6]).is_err());
        assert!(borsh::from_slice::<CallTarget>(&[0]).is_err());
        assert!(borsh::from_slice::<CallTarget>(&[0, 6, 0]).is_err());

        let json = serde_json::to_string(&target).unwrap();
        assert_eq!(json, r#"{"module":6}"#);
        assert_eq!(serde_json::from_str::<CallTarget>(&json).unwrap(), target);
        for rejected in [
            r#"{"module":256}"#,
            r#"{"module":-1}"#,
            r#"{"contract":6}"#,
            r#"{"module":6,"x":0}"#,
            r#""module""#,
            "6",
        ] {
            assert!(
                serde_json::from_str::<CallTarget>(rejected).is_err(),
                "{rejected}"
            );
        }
    }
}
