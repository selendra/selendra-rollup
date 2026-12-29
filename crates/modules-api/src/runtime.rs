//! What the state transition function needs of a runtime ([`Runtime`]), and runtime-wide types
//! ([`OperatingMode`]).

use borsh::{BorshDeserialize, BorshSerialize};
use serde::{Deserialize, Deserializer, Serialize};

use crate::authenticator::RuntimeVersions;
use crate::capabilities::{HasCapabilities, TransactionAuthenticator};
use crate::{
    BlockHooks, ConsensusType, DispatchCall, FinalizeHook, Genesis, HasKernel,
    RuntimeEventProcessor, Spec, TxHooks,
};

/// A runtime: everything the state transition function needs of it.
///
/// - [`DispatchCall`]: its call type, dispatch and layout;
/// - [`Genesis`]: its genesis;
/// - [`TxHooks`], [`BlockHooks`], [`FinalizeHook`]: its hooks ([`FinalizeHook`] is in every
///   build, though only the native one calls it);
/// - [`RuntimeEventProcessor`]: its event type;
/// - [`HasCapabilities`]: gas enforcement, authorization, the sequencer's authorization and pay,
///   proof processing;
/// - [`HasKernel`]: the kernel, its chain state and blob selector;
/// - [`RuntimeVersions`]: the transaction versions it accepts;
/// - [`Default`]: the state transition function builds the runtime for each slot.
///
/// Not here, unlike upstream: the chain ID comes from genesis, node configuration is Phase 10's,
/// APIs Phase 13's, the sequencer's hooks Phase 11's, and the operating mode lives in its
/// module. There is no call wrapper: an authenticator decodes the runtime's call type itself.
///
/// The authenticator must check the runtime's own version table ([`RuntimeVersions`]), e.g.
/// `type Auth = SelendraAuthenticator<S, Self, Self, _>`, so the table the chain advertises is
/// the one it enforces; nothing in this trait forces it.
///
/// [`DispatchCall::MODULES`] lists the modules in the order their hooks run (see there).
pub trait Runtime<S: Spec>:
    DispatchCall<Spec = S>
    + Genesis<Spec = S>
    + TxHooks<Spec = S>
    + BlockHooks<Spec = S>
    + FinalizeHook<Spec = S>
    + RuntimeEventProcessor
    + HasCapabilities<S>
    + HasKernel<S>
    + RuntimeVersions
    + Default
    + Send
    + Sync
    + 'static
{
    /// The runtime's authenticator, which decodes its call type and checks its version table
    /// ([`RuntimeVersions`]).
    type Auth: TransactionAuthenticator<S, Decodable = <Self as DispatchCall>::Decodable>;
}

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
