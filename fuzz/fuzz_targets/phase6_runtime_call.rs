//! The runtime call codec on a test runtime that holds every Phase 6 module and the EVM with its
//! real types (accounts, bank, fee parameters, fee sponsor, fee tokens, governance, operating mode,
//! operator incentives, price oracle, prover incentives, sequencer registry, uniqueness, evm):
//! `{Runtime}Call` (`DispatchCall`) and its `CallMessage`s. An `Rlp` call has no wire form, so its
//! tag never decodes (the oracle agrees). To add a module, add a line to the
//! `runtime!` list below, its `use` line and its path dependency in `fuzz/Cargo.toml`.
//!
//! - borsh, against an independent oracle: a value decodes exactly when the first byte is the
//!   discriminant of a module that has calls (read from its `ModuleInfo`) and the rest decodes,
//!   fully consumed, as that module's `CallMessage` by itself (the same strict borsh); a tag that
//!   is no module's, a module's without calls (uniqueness: `NotInstantiable`) and trailing bytes
//!   never decode; whatever decodes re-encodes to exactly the input and equals the oracle's
//!   message in the module's variant;
//! - JSON (keyed by module name) and postcard (tagged by discriminant): whatever borsh decoded
//!   round trips, and its JSON is canonical (decoding and encoding it again gives the same text);
//! - JSON from the fuzz bytes: whatever decodes as JSON re-encodes (borsh) to a value that
//!   decodes back to an equal one.
#![no_main]

use libfuzzer_sys::fuzz_target;
use selendra_modules_api::test_utils::TestSpec;
use selendra_modules_api::*;

/// The test runtime and its oracle, from one list: the field, its variant in `{Runtime}Call`,
/// and its module's type. Each module stays at top level, once.
macro_rules! runtime {
    ($(($field:ident, $variant:ident, $module:ident)),+ $(,)?) => {
        #[derive(Clone, Default, DispatchCall, Event)]
        struct Fuzzed<S: Spec> {
            $($field: $module<S>,)+
        }

        type Rt = Fuzzed<TestSpec>;
        type Call = FuzzedCall<TestSpec>;

        /// The module's discriminant, from its `ModuleInfo`.
        fn discriminants() -> Vec<u8> {
            vec![$(<$module<TestSpec> as ModuleInfo>::DISCRIMINANT),+]
        }

        /// The call's tag and message bytes, independently of the derived codec.
        fn call_parts(call: &Call) -> (u8, Vec<u8>) {
            match call {
                $(Call::$variant(message) => (
                    <$module<TestSpec> as ModuleInfo>::DISCRIMINANT,
                    borsh::to_vec(message).unwrap(),
                ),)+
            }
        }

        /// What the runtime must decode `data` as: the module's own decoder on the rest.
        fn oracle(data: &[u8]) -> Option<Call> {
            let (&tag, rest) = data.split_first()?;
            $(
                if tag == <$module<TestSpec> as ModuleInfo>::DISCRIMINANT {
                    return borsh::from_slice::<<$module<TestSpec> as Module>::CallMessage>(rest)
                        .ok()
                        .map(Call::$variant);
                }
            )+
            None
        }
    };
}

use selendra_accounts::Accounts;
use selendra_bank::Bank;
use selendra_evm::test_utils::TestChainInfo;
use selendra_fee_params::FeeParamsModule;
use selendra_fee_sponsor::FeeSponsor;
use selendra_fee_tokens::FeeTokens;
use selendra_governance::Governance;
use selendra_operating_mode::OperatingModeModule;
use selendra_operator_incentives::OperatorIncentives;
use selendra_price_oracle::PriceOracle;
use selendra_prover_incentives::ProverIncentives;
use selendra_sequencer_registry::SequencerRegistry;
use selendra_uniqueness::Uniqueness;

/// The EVM with one type parameter, as the macro takes a module.
type Evm<S> = selendra_evm::Evm<S, TestChainInfo<S>>;

runtime! {
    (governance, Governance, Governance),
    (bank, Bank, Bank),
    (accounts, Accounts, Accounts),
    (uniqueness, Uniqueness, Uniqueness),
    (fee_params, FeeParams, FeeParamsModule),
    (sequencer_registry, SequencerRegistry, SequencerRegistry),
    (operator_incentives, OperatorIncentives, OperatorIncentives),
    (prover_incentives, ProverIncentives, ProverIncentives),
    (operating_mode, OperatingMode, OperatingModeModule),
    (price_oracle, PriceOracle, PriceOracle),
    (fee_tokens, FeeTokens, FeeTokens),
    (fee_sponsor, FeeSponsor, FeeSponsor),
    // The EVM depends on the module its chain info comes from.
    (test_chain_info, TestChainInfo, TestChainInfo),
    (evm, Evm, Evm),
}

/// Uniqueness has no calls: its message type is uninstantiable, so its tag never decodes.
const NO_CALLS: [u8; 1] = [<Uniqueness<TestSpec> as ModuleInfo>::DISCRIMINANT];

/// Every encoding of `call` decodes to `call`, and JSON is canonical.
fn round_trips(call: &Call) {
    let (tag, message) = call_parts(call);
    let bytes = borsh::to_vec(call).unwrap();
    assert_eq!(bytes[0], tag);
    assert_eq!(bytes[1..], message);
    assert_eq!(call.module_discriminant(), tag);
    assert_eq!(&borsh::from_slice::<Call>(&bytes).unwrap(), call);

    let json = serde_json::to_string(call).unwrap();
    let from_json = serde_json::from_str::<Call>(&json).unwrap();
    assert_eq!(&from_json, call);
    assert_eq!(serde_json::to_string(&from_json).unwrap(), json);
    let value = serde_json::to_value(call).unwrap();
    let object = value.as_object().unwrap();
    assert_eq!(object.len(), 1);
    assert!(object.contains_key(call.module_name()));

    let binary = postcard::to_allocvec(call).unwrap();
    assert_eq!(&postcard::from_bytes::<Call>(&binary).unwrap(), call);
}

/// The fuzz bytes as a call (borsh), against the oracle.
fn borsh_bytes(data: &[u8]) {
    let expected = oracle(data);
    if let Some(&tag) = data.first()
        && (NO_CALLS.contains(&tag) || !discriminants().contains(&tag))
    {
        assert!(expected.is_none());
    }
    let call = Rt::decode(data).ok();
    assert_eq!(call, expected);
    assert_eq!(borsh::from_slice::<Call>(data).ok(), expected);
    if let Some(call) = call {
        assert_eq!(
            Rt::encode(&call).unwrap(),
            data,
            "non-canonical call accepted"
        );
        round_trips(&call);
        // Trailing bytes never decode.
        let mut longer = data.to_vec();
        longer.push(0);
        assert!(borsh::from_slice::<Call>(&longer).is_err());
    }
}

/// The fuzz bytes as JSON: whatever decodes has a borsh encoding that decodes back to it.
fn json_bytes(data: &[u8]) {
    if let Ok(call) = serde_json::from_slice::<Call>(data) {
        let bytes = borsh::to_vec(&call).unwrap();
        assert_eq!(borsh::from_slice::<Call>(&bytes).unwrap(), call);
    }
}

fuzz_target!(|data: &[u8]| {
    borsh_bytes(data);
    json_bytes(data);
});
