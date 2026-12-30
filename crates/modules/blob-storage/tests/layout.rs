//! The module's identity and layout, its place in a runtime, and the encodings of the preferred
//! formats and the stored types.

mod common;

use common::*;
use selendra_bank::Bank;
use selendra_blob_storage::BlobStorage;
use selendra_blob_storage::{
    DeferredBlob, DeferredKey, DeferredPayload, DeferredSequencer, PreferredBatchData,
    PreferredData, PreferredProofData, PreferredSequence, SavedPreferredBlob,
};
use selendra_chain_state::ChainStateModule;
use selendra_interface::common::SlotNumber;
use selendra_modules_api::test_utils::assert_module_layout;
use selendra_modules_api::{LayoutError, ModuleDescriptor, StateItem, check_layout};
use selendra_sequencer_registry::SequencerRegistry;

/// §2.15: discriminant 14, name `blob_storage`, four state items, holding the registry (6), chain-state
/// (13) and the bank (2).
#[test]
fn module_layout_known_answer() {
    assert_module_layout::<BlobStorage<S>>(
        14,
        "blob_storage",
        &[
            StateItem::new(0, "deferred_count"),
            StateItem::new(1, "deferred_blobs"),
            StateItem::new(2, "preferred_sequence"),
            StateItem::new(3, "saved_preferred_blobs"),
        ],
        &[(6, "sequencer_registry"), (13, "chain_state"), (2, "bank")],
    );
}

#[test]
fn what_it_holds_is_listed_before_it() {
    use selendra_fee_params::FeeParamsModule;
    use selendra_governance::Governance;

    let governance = ModuleDescriptor::of::<Governance<S>>();
    let bank = ModuleDescriptor::of::<Bank<S>>();
    let registry = ModuleDescriptor::of::<SequencerRegistry<S>>();
    let fee_params = ModuleDescriptor::of::<FeeParamsModule<S>>();
    let chain_state = ModuleDescriptor::of::<ChainStateModule<S>>();
    let blobs = ModuleDescriptor::of::<BlobStorage<S>>();
    let order = [governance, bank, registry, fee_params, chain_state, blobs];
    assert_eq!(check_layout(&order), Ok(()));
    let early = [governance, bank, registry, fee_params, blobs, chain_state];
    assert!(matches!(
        check_layout(&early),
        Err(LayoutError::DependencyAfterHolder { .. })
    ));
}

fn encodes<T>(value: &T, expected: &[u8])
where
    T: borsh::BorshSerialize + borsh::BorshDeserialize + PartialEq + std::fmt::Debug,
{
    assert_eq!(borsh::to_vec(value).unwrap(), expected);
    assert_eq!(&borsh::from_slice::<T>(expected).unwrap(), value);
    let mut trailing = expected.to_vec();
    trailing.push(0);
    assert!(borsh::from_slice::<T>(&trailing).is_err());
}

/// §2.15: the preferred sequencer's two payloads, field by field.
#[test]
fn preferred_payload_encodings_known_answer() {
    let batch = PreferredBatchData {
        sequence_number: 5,
        visible_slots_to_advance: 0,
        timestamp: 0x0102,
        txs: vec![tx(2)],
    };
    let bytes = [
        &[5, 0, 0, 0, 0, 0, 0, 0][..],
        &[0],
        &[2, 1, 0, 0, 0, 0, 0, 0],
        // One transaction of two bytes, with no sequencing data.
        &[1, 0, 0, 0, 2, 0, 0, 0, 7, 7, 0],
    ]
    .concat();
    encodes(&batch, &bytes);
    let proof = PreferredProofData {
        sequence_number: 6,
        proof: vec![9, 8],
    };
    let proof_bytes = [&[6, 0, 0, 0, 0, 0, 0, 0][..], &[2, 0, 0, 0, 9, 8]].concat();
    encodes(&proof, &proof_bytes);
}

/// §2.15: the stored values.
#[test]
fn stored_encodings_known_answer() {
    let proof = PreferredProofData {
        sequence_number: 6,
        proof: vec![9],
    };
    let proof_bytes = [&[6, 0, 0, 0, 0, 0, 0, 0][..], &[1, 0, 0, 0, 9]].concat();
    let saved = SavedPreferredBlob {
        id: [3; 32],
        data: PreferredData::Proof(proof),
    };
    encodes(&saved, &[&[3; 32][..], &[1], &proof_bytes].concat());

    let sequence = PreferredSequence {
        next: 2,
        saved: [7, 4].into(),
    };
    let bytes = [
        &[2, 0, 0, 0, 0, 0, 0, 0][..],
        &[2, 0, 0, 0],
        &[4, 0, 0, 0, 0, 0, 0, 0],
        &[7, 0, 0, 0, 0, 0, 0, 0],
    ]
    .concat();
    encodes(&sequence, &bytes);

    let key = DeferredKey {
        slot: SlotNumber::new(3),
        index: 2,
    };
    encodes(&key, &[3, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0]);
    assert_eq!(key.to_string(), "3/2");
    assert_eq!("3/2".parse(), Ok(key));
    assert!("3".parse::<DeferredKey>().is_err());

    let registration = DeferredBlob::<S> {
        id: [1; 32],
        sender: da(5),
        sequencer: None,
        payload: DeferredPayload::EmergencyRegistration(tx(1)),
    };
    let bytes = [&[1; 32][..], &[5; 32], &[0], &[2], &[1, 0, 0, 0, 7, 0]].concat();
    encodes(&registration, &bytes);

    let escrow = selendra_bank::DerivedHolder::from([4; 32]);
    let batch = DeferredBlob::<S> {
        id: [1; 32],
        sender: da(5),
        sequencer: Some(DeferredSequencer {
            address: addr(U),
            escrow,
        }),
        payload: DeferredPayload::Batch(Vec::new()),
    };
    let bytes = [
        &[1; 32][..],
        &[5; 32],
        &[1],
        &borsh::to_vec(&addr(U)).unwrap(),
        &[4; 32],
        &[0],
        &[0, 0, 0, 0],
    ]
    .concat();
    encodes(&batch, &bytes);
}

#[cfg(feature = "arbitrary")]
selendra_modules_api::consensus_roundtrip_tests! {
    preferred_batch_data_round_trips: PreferredBatchData,
    preferred_proof_data_round_trips: PreferredProofData,
    preferred_data_round_trips: PreferredData,
    saved_preferred_blob_round_trips: SavedPreferredBlob,
    preferred_sequence_round_trips: PreferredSequence,
    deferred_payload_round_trips: DeferredPayload,
    deferred_blob_round_trips: DeferredBlob<S>,
    deferred_key_round_trips: DeferredKey,
}
