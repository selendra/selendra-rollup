//! `init_chain`: the genesis root, its errors and [`GenesisParams`](selendra_stf::GenesisParams).

mod common;

#[cfg(feature = "native")]
use common::probe::GENESIS_NOTE;
use common::*;
use selendra_interface::stf::GenesisParams as _;
use selendra_modules_api::test_utils::TestRunner;
use selendra_state::StateCheckpoint;
use selendra_state::test_storage::TestStorage;
use selendra_stf::{GenesisError, GenesisParams};

#[test]
fn the_genesis_root_is_the_test_runners() {
    let (root, storage) = init_chain(TestStorage::default(), CHAIN_ID).unwrap();
    let runner = TestRunner::with_genesis_header(Rt::default(), &header(0), &config(CHAIN_ID));
    assert_eq!(root, runner.unwrap().root());
    assert_eq!(storage.root(), root);
}

/// P8-58: genesis's Accessory writes are in the change set.
#[cfg(feature = "native")]
#[test]
fn genesis_accessory_writes_are_in_the_change_set() {
    use selendra_state::{NativeStorage, SlotValue};

    let (_, storage) = init_chain(TestStorage::default(), CHAIN_ID).unwrap();
    let key = Rt::<S>::default().probe.genesis_note;
    let stored = storage.get_accessory(&key.slot_key());
    let expected = borsh::to_vec(&GENESIS_NOTE).unwrap();
    assert_eq!(stored, Some(SlotValue::from(expected)));
}

#[test]
fn the_first_slot_records_the_genesis_root() {
    let mut chain = Chain::genesis();
    let genesis_root = chain.root;
    chain.next(Blobs::default());
    let mut checkpoint = StateCheckpoint::new(chain.storage.clone());
    let recorded = Rt::<S>::default().chain_state.genesis_root(&mut checkpoint);
    assert_eq!(recorded, Some(genesis_root));
}

#[test]
fn a_bad_config_is_an_error() {
    let error = init_chain(TestStorage::default(), 0).unwrap_err();
    assert!(matches!(error, GenesisError::Runtime(_)), "{error}");
}

#[test]
fn a_pre_state_past_genesis_is_refused() {
    let mut chain = Chain::genesis();
    chain.next(Blobs::default());
    let error = init_chain(chain.storage, CHAIN_ID).unwrap_err();
    assert!(matches!(error, GenesisError::NotAtGenesis), "{error}");
}

#[test]
fn genesis_params_json_is_a_strict_object() {
    let decode = serde_json::from_str::<GenesisParams<u8>>;
    let params = decode(r#"{"runtime":1,"genesis_slot_number":7}"#).unwrap();
    assert_eq!(params.genesis_slot_number(), 7);
    assert_eq!(params.runtime, 1);
    for bad in [
        r#"[1,7]"#,
        r#"{"runtime":1}"#,
        r#"{"genesis_slot_number":7}"#,
        r#"{"runtime":1,"genesis_slot_number":7,"extra":0}"#,
    ] {
        assert!(decode(bad).is_err(), "{bad}");
    }
}
