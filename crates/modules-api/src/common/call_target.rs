//! [`CallTarget`]: what a transaction calls.

use borsh::{BorshDeserialize, BorshSerialize};
use selendra_primitives::EthereumAddress;
use serde::{Deserialize, Serialize};

use crate::ConsensusType;

/// A strategy for a contract's address (`EthereumAddress` has `arbitrary` but no proptest
/// strategy of its own).
#[cfg(feature = "arbitrary")]
fn any_address() -> impl proptest::strategy::Strategy<Value = EthereumAddress> {
    use proptest::strategy::Strategy as _;
    proptest::array::uniform20(proptest::prelude::any::<u8>()).prop_map(EthereumAddress::from)
}

/// What a transaction calls, for a fee sponsorship's target check (a sponsorship stores the
/// targets it pays for).
///
/// borsh: a tag byte then the payload: `Module` = `0` then the module's `u8` (2 bytes), `Contract`
/// = `1` then the 20 address bytes (21 bytes). JSON: an object with the variant's name in
/// `snake_case`, `{"module": 6}` or `{"contract": "0x…"}` (the address in
/// [`EthereumAddress`]'s text form: EIP-55 when written, lowercase, uppercase or checksummed when
/// read); unknown fields are rejected, and so is an object with both keys. A consensus type.
///
/// `Contract` is the EVM's (Phase 7 S6): a call to the contract at that address, which a
/// sponsorship lists to pay for direct calls to that contract only. `Module(n)` is module-wide, so
/// for the EVM (`Module(15)`) it is any EVM work, not a limit: creations and administration
/// directly, and through a creation's init code (which can `CALL` any contract) any contract's
/// code, though not a direct call to a contract. To limit a sponsorship to contracts, list only
/// `Contract(..)` targets. The order is by tag: every `Module` is below every `Contract`.
///
/// The state transition function builds it from the decoded call (Phase 8): a module's own
/// `call_target` where it has one (the EVM's), else `Module(module_discriminant())`.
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
#[cfg_attr(feature = "borsh-schema", derive(borsh::BorshSchema))]
pub enum CallTarget {
    /// A call to a module, by the module's discriminant in the runtime's call enum.
    Module(u8) = 0,
    /// A call to the EVM contract at this address (Phase 7 S6). The address need not hold code:
    /// a plain transfer to an externally owned account is a `Contract` target too.
    Contract(
        #[cfg_attr(feature = "arbitrary", proptest(strategy = "any_address()"))] EthereumAddress,
    ) = 1,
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
        assert!(borsh::from_slice::<CallTarget>(&[2, 6]).is_err());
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

    /// The address with every byte `0xab` (a mixed-case EIP-55 form).
    fn contract() -> (CallTarget, EthereumAddress) {
        let address = EthereumAddress::new([0xab; 20]);
        (CallTarget::Contract(address), address)
    }

    /// `Contract`: borsh is the tag `1` and the 20 bytes, JSON `{"contract":"0x…"}` in the
    /// address's EIP-55 form; every malformed encoding is rejected.
    #[test]
    fn contract_known_answers() {
        let (target, address) = contract();
        let mut expected = vec![1];
        expected.extend([0xab; 20]);
        let bytes = borsh::to_vec(&target).unwrap();
        assert_eq!(bytes, expected);
        assert_eq!(bytes.len(), 21);
        assert_eq!(borsh::from_slice::<CallTarget>(&bytes).unwrap(), target);
        // Tag 2, a short address, trailing bytes.
        let mut bad_tag = expected.clone();
        bad_tag[0] = 2;
        assert!(borsh::from_slice::<CallTarget>(&bad_tag).is_err());
        assert!(borsh::from_slice::<CallTarget>(&expected[..20]).is_err());
        let mut trailing = expected.clone();
        trailing.push(0);
        assert!(borsh::from_slice::<CallTarget>(&trailing).is_err());

        // The checksummed form of `0xabab…ab` (alloy's EIP-55): digits and letters mixed.
        let json = serde_json::to_string(&target).unwrap();
        assert_eq!(json, format!(r#"{{"contract":"{address}"}}"#));
        assert_eq!(
            json,
            r#"{"contract":"0xABaBaBaBABabABabAbAbABAbABabababaBaBABaB"}"#
        );
        assert_eq!(serde_json::from_str::<CallTarget>(&json).unwrap(), target);
        // Lowercase and uppercase carry no checksum and are accepted.
        for accepted in [
            r#"{"contract":"0xabababababababababababababababababababab"}"#,
            r#"{"contract":"0xABABABABABABABABABABABABABABABABABABABAB"}"#,
        ] {
            assert_eq!(
                serde_json::from_str::<CallTarget>(accepted).unwrap(),
                target,
                "{accepted}"
            );
        }
        for rejected in [
            // Short, long, no prefix, non-hex, null, a number.
            r#"{"contract":"0xabababababababababababababababababababab00"}"#,
            r#"{"contract":"0xababababababababababababababababababab"}"#,
            r#"{"contract":"abababababababababababababababababababab"}"#,
            r#"{"contract":"0xzzabababababababababababababababababababab"}"#,
            r#"{"contract":"0xabababababababababababababababababababzz"}"#,
            r#"{"contract":null}"#,
            r#"{"contract":171}"#,
            // A wrong EIP-55 checksum (one letter's case flipped).
            r#"{"contract":"0xabaBaBaBABabABabAbAbABAbABabababaBaBABaB"}"#,
            // Both keys; an unknown key.
            r#"{"module":6,"contract":"0xabababababababababababababababababababab"}"#,
            r#"{"contract":"0xabababababababababababababababababababab","x":0}"#,
        ] {
            assert!(
                serde_json::from_str::<CallTarget>(rejected).is_err(),
                "{rejected}"
            );
        }
    }

    /// `Module < Contract`, by tag, whatever the payloads; contracts order by address.
    #[test]
    fn modules_order_below_contracts() {
        let low = EthereumAddress::new([0; 20]);
        let high = EthereumAddress::new([0xff; 20]);
        assert!(CallTarget::Module(255) < CallTarget::Contract(low));
        assert!(CallTarget::Module(0) < CallTarget::Module(1));
        assert!(CallTarget::Contract(low) < CallTarget::Contract(high));
        let set: std::collections::BTreeSet<_> = [
            CallTarget::Contract(high),
            CallTarget::Module(15),
            CallTarget::Contract(low),
            CallTarget::Module(2),
        ]
        .into();
        assert_eq!(
            set.into_iter().collect::<Vec<_>>(),
            [
                CallTarget::Module(2),
                CallTarget::Module(15),
                CallTarget::Contract(low),
                CallTarget::Contract(high),
            ]
        );
    }
}
