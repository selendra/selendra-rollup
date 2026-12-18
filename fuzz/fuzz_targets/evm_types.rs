//! `selendra-evm`'s stored and signed types: borsh decoding never panics and a value that decodes
//! re-encodes to the same bytes; JSON decoding never panics and what it accepts round-trips
//! (decode, encode, decode gives the same value; the textual form may differ, e.g. an address in
//! lowercase).
#![no_main]

use libfuzzer_sys::fuzz_target;
use selendra_evm::{
    AccessListItem, CallData, CallMessage, Code, CreationPolicy, EvmAccount, EvmBlockEnv,
    EvmConfig, EvmFork, EvmHash, EvmHeader, Event, ExecutionStatus, PrecompileSet,
    SelendraPrecompile, StorageKey, Word,
};
use selendra_governance::Scheduled;

/// Borsh: no panic, and anything accepted re-encodes to the input.
fn borsh_canonical<T>(data: &[u8])
where
    T: borsh::BorshDeserialize + borsh::BorshSerialize,
{
    if let Ok(value) = borsh::from_slice::<T>(data) {
        assert_eq!(
            borsh::to_vec(&value).unwrap(),
            data,
            "non-canonical borsh accepted"
        );
    }
}

/// JSON: no panic, and anything accepted encodes to JSON that decodes to the same value, and to
/// the same bytes in borsh.
fn json_round_trips<T>(text: &str)
where
    T: serde::de::DeserializeOwned
        + serde::Serialize
        + borsh::BorshSerialize
        + PartialEq
        + std::fmt::Debug,
{
    if let Ok(value) = serde_json::from_str::<T>(text) {
        let json = serde_json::to_string(&value).unwrap();
        let again = serde_json::from_str::<T>(&json).expect("encoded JSON must decode");
        assert_eq!(again, value, "JSON round trip changed the value");
        assert_eq!(borsh::to_vec(&again).unwrap(), borsh::to_vec(&value).unwrap());
    }
}

fuzz_target!(|data: &[u8]| {
    borsh_canonical::<Word>(data);
    borsh_canonical::<EvmHash>(data);
    borsh_canonical::<StorageKey>(data);
    borsh_canonical::<Code>(data);
    borsh_canonical::<EvmFork>(data);
    borsh_canonical::<EvmAccount>(data);
    borsh_canonical::<EvmConfig>(data);
    borsh_canonical::<CreationPolicy>(data);
    borsh_canonical::<SelendraPrecompile>(data);
    borsh_canonical::<PrecompileSet>(data);
    borsh_canonical::<EvmBlockEnv>(data);
    borsh_canonical::<EvmHeader>(data);
    borsh_canonical::<Scheduled<EvmFork>>(data);
    borsh_canonical::<CallMessage>(data);
    borsh_canonical::<Event>(data);
    borsh_canonical::<CallData>(data);
    borsh_canonical::<AccessListItem>(data);
    borsh_canonical::<ExecutionStatus>(data);

    if let Ok(text) = std::str::from_utf8(data) {
        json_round_trips::<Word>(text);
        json_round_trips::<EvmHash>(text);
        json_round_trips::<StorageKey>(text);
        json_round_trips::<Code>(text);
        json_round_trips::<EvmFork>(text);
        json_round_trips::<EvmAccount>(text);
        json_round_trips::<EvmConfig>(text);
        json_round_trips::<CreationPolicy>(text);
        json_round_trips::<SelendraPrecompile>(text);
        json_round_trips::<PrecompileSet>(text);
        json_round_trips::<EvmBlockEnv>(text);
        json_round_trips::<EvmHeader>(text);
        json_round_trips::<Scheduled<EvmFork>>(text);
        json_round_trips::<CallMessage>(text);
        json_round_trips::<Event>(text);
        json_round_trips::<CallData>(text);
        json_round_trips::<AccessListItem>(text);
        json_round_trips::<ExecutionStatus>(text);
    }
});
