//! Runtime-wide types: [`OperatingMode`].

use borsh::{BorshDeserialize, BorshSerialize};
use serde::{Deserialize, Deserializer, Serialize};

use crate::ConsensusType;

/// How the rollup is secured: zk proofs, or a trusted operator (launch).
///
/// borsh: one byte, the explicit tag (`1` = `Zk`, `2` = `Operator`); `0` is never assigned
/// (upstream's first variant was `Optimistic`, not ported). JSON: `"zk"` / `"operator"`, as a
/// string only (P7-09: serde's derived decoder also takes the map form `{"zk":null}`).
#[derive(
    BorshSerialize,
    BorshDeserialize,
    Serialize,
    schemars::JsonSchema,
    Debug,
    PartialEq,
    Eq,
    Copy,
    Clone,
    Hash,
    ConsensusType,
)]
#[cfg_attr(
    feature = "arbitrary",
    derive(arbitrary::Arbitrary, proptest_derive::Arbitrary)
)]
#[borsh(use_discriminant = true)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum OperatingMode {
    /// Every state transition is proven with zk proofs.
    Zk = 1,
    /// A trusted operator runs the rollup (launch, before provers).
    Operator = 2,
}

/// JSON accepts only the variant name as a string, so each mode has one JSON encoding (serde's
/// derived decoder also takes the map form `{"zk":null}`); binary formats keep serde's derived
/// encoding (the variant index), which the derived `Serialize` writes. The same approach as
/// `selendra-state`'s namespaces and the EVM's `EvmFork`.
impl<'de> Deserialize<'de> for OperatingMode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "snake_case")]
        enum Repr {
            Zk,
            Operator,
        }

        const VARIANTS: &[&str] = &["zk", "operator"];
        if deserializer.is_human_readable() {
            let name = <String as Deserialize>::deserialize(deserializer)?;
            match name.as_str() {
                "zk" => Ok(Self::Zk),
                "operator" => Ok(Self::Operator),
                other => Err(serde::de::Error::unknown_variant(other, VARIANTS)),
            }
        } else {
            Ok(match Repr::deserialize(deserializer)? {
                Repr::Zk => Self::Zk,
                Repr::Operator => Self::Operator,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn operating_mode_tags_are_pinned() {
        assert_eq!(borsh::to_vec(&OperatingMode::Zk).unwrap(), [1]);
        assert_eq!(borsh::to_vec(&OperatingMode::Operator).unwrap(), [2]);
        assert_eq!(
            borsh::from_slice::<OperatingMode>(&[1]).unwrap(),
            OperatingMode::Zk
        );
        assert_eq!(
            borsh::from_slice::<OperatingMode>(&[2]).unwrap(),
            OperatingMode::Operator
        );
        for rejected in [&[0][..], &[3], &[255], &[], &[1, 0]] {
            assert!(borsh::from_slice::<OperatingMode>(rejected).is_err());
        }
        assert_eq!(serde_json::to_string(&OperatingMode::Zk).unwrap(), "\"zk\"");
        assert_eq!(
            serde_json::to_string(&OperatingMode::Operator).unwrap(),
            "\"operator\""
        );
        for rejected in ["\"Zk\"", "\"optimistic\"", "1", "null"] {
            assert!(serde_json::from_str::<OperatingMode>(rejected).is_err());
        }
    }

    /// P7-09: JSON takes the variant name as a string only, not serde's map form.
    #[test]
    fn operating_mode_json_refuses_the_map_form() {
        assert_eq!(
            serde_json::from_str::<OperatingMode>("\"zk\"").unwrap(),
            OperatingMode::Zk
        );
        assert_eq!(
            serde_json::from_str::<OperatingMode>("\"operator\"").unwrap(),
            OperatingMode::Operator
        );
        for rejected in [
            "{\"zk\":null}",
            "{\"operator\":null}",
            "{\"zk\":{}}",
            "{}",
            "[\"zk\"]",
        ] {
            assert!(
                serde_json::from_str::<OperatingMode>(rejected).is_err(),
                "{rejected}"
            );
        }
    }
}
