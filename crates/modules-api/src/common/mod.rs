//! Types shared by modules: token amounts, 32-byte ids (modules, tokens, sponsorships), call
//! targets, fee-token conversion rates, `mul_div`, errors, the module system's key and
//! signature bounds, and the sequencer kinds.

mod amount;
mod call_target;
mod conversion_rate;
mod crypto;
mod error;
mod hash32_id;
mod module_id;
mod module_utils;
mod mul_div;
mod percent;
mod sponsorship_id;
mod token_id;

use borsh::{BorshDeserialize, BorshSerialize};
use serde::{Deserialize, Deserializer, Serialize};

use crate::ConsensusType;

pub use amount::{Amount, MAX_U128_DECIMAL_PLACES, ParseAmountError};
pub use call_target::CallTarget;
pub use conversion_rate::ConversionRate;
#[cfg(feature = "native")]
pub use crypto::PrivateKeyExt;
pub use crypto::{PublicKeyExt, SignatureExt};
pub use error::{
    CoreModuleError, ErrorContext, ErrorDetail, ErrorDetailError, ModuleError, to_json_object,
};
#[doc(hidden)]
pub use hash32_id::{__encode, __is_valid_prefix, __json_schema, __parse};
pub use hash32_id::{InvalidIdLength, MAX_HASH32_ID_PREFIX_LEN};
pub use module_id::ModuleId;
pub use module_utils::NotInstantiable;
pub use mul_div::{mul_div_ceil, mul_div_floor};
pub use percent::{Percent, PercentOutOfRange};
pub use sponsorship_id::SponsorshipId;
pub use token_id::TokenId;

/// The kind of sequencer that published a blob.
///
/// borsh: one tag byte, `0` = `Preferred`, `1` = `NonPreferred`. JSON: `"Preferred"` /
/// `"NonPreferred"`, as a string only (P7-18: serde's derived decoder also takes the map form
/// `{"Preferred":null}`).
#[derive(
    Debug,
    PartialEq,
    Eq,
    Copy,
    Clone,
    Hash,
    BorshSerialize,
    BorshDeserialize,
    Serialize,
    ConsensusType,
)]
#[cfg_attr(
    feature = "arbitrary",
    derive(arbitrary::Arbitrary, proptest_derive::Arbitrary)
)]
pub enum SequencerType {
    /// The preferred sequencer, whose batches are not deferred.
    Preferred,
    /// Any other sequencer: registered normally, or through an emergency registration.
    NonPreferred,
}

/// JSON accepts only the variant name as a string, so each kind has one JSON encoding (serde's
/// derived decoder also takes the map form `{"Preferred":null}`); binary formats keep serde's
/// derived encoding (the variant index), which the derived `Serialize` writes. The same approach
/// as [`OperatingMode`](crate::OperatingMode).
impl<'de> Deserialize<'de> for SequencerType {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        enum Repr {
            Preferred,
            NonPreferred,
        }

        const VARIANTS: &[&str] = &["Preferred", "NonPreferred"];
        if deserializer.is_human_readable() {
            let name = <String as Deserialize>::deserialize(deserializer)?;
            match name.as_str() {
                "Preferred" => Ok(Self::Preferred),
                "NonPreferred" => Ok(Self::NonPreferred),
                other => Err(serde::de::Error::unknown_variant(other, VARIANTS)),
            }
        } else {
            Ok(match Repr::deserialize(deserializer)? {
                Repr::Preferred => Self::Preferred,
                Repr::NonPreferred => Self::NonPreferred,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// P7-18: JSON takes the variant name as a string only, not serde's map form; every name is
    /// accepted, and a binary format still takes the variant index.
    #[test]
    fn sequencer_type_json_refuses_the_map_form() {
        for (name, kind) in [
            ("Preferred", SequencerType::Preferred),
            ("NonPreferred", SequencerType::NonPreferred),
        ] {
            assert_eq!(
                serde_json::from_str::<SequencerType>(&format!("\"{name}\"")).unwrap(),
                kind
            );
            assert!(
                serde_json::from_str::<SequencerType>(&format!("{{\"{name}\":null}}")).is_err()
            );
            assert!(
                serde_json::from_str::<SequencerType>(&format!("{{\"{name}\":{{}}}}")).is_err()
            );
        }
        for rejected in ["\"preferred\"", "\"Other\"", "0", "null", "[]"] {
            assert!(serde_json::from_str::<SequencerType>(rejected).is_err());
        }
        // A binary format (not human readable) takes the variant index, as before.
        assert_eq!(
            postcard::from_bytes::<SequencerType>(&[0]).unwrap(),
            SequencerType::Preferred
        );
        assert!(postcard::from_bytes::<SequencerType>(&[2]).is_err());
        assert_eq!(
            postcard::from_bytes::<SequencerType>(&[1]).unwrap(),
            SequencerType::NonPreferred
        );
    }

    #[test]
    fn sequencer_type_tags_are_pinned() {
        assert_eq!(borsh::to_vec(&SequencerType::Preferred).unwrap(), [0]);
        assert_eq!(borsh::to_vec(&SequencerType::NonPreferred).unwrap(), [1]);
        assert!(borsh::from_slice::<SequencerType>(&[2]).is_err());
        assert!(borsh::from_slice::<SequencerType>(&[0, 0]).is_err());
        assert_eq!(
            serde_json::to_string(&SequencerType::NonPreferred).unwrap(),
            "\"NonPreferred\""
        );
    }
}
