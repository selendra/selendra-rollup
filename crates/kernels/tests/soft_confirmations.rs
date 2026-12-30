//! `SoftConfirmationsKernel`'s blob selection is blob-storage's. Blob-storage's tests cover the
//! selection itself, the state transition function's the whole flow.

mod common;

use common::*;
use selendra_blob_storage::PreferredBatchData;
use selendra_interface::da::RelevantBlobIters;
use selendra_kernels::SoftConfirmationsKernel;
use selendra_mock_da::{MockBlob, MockBlockHeader};
use selendra_modules_api::{BlobSelector, ChainState, Kernel};

/// A preferred batch makes a block with its increase and time; another sequencer's batch, its
/// slot not yet visible, is deferred.
#[test]
fn the_selection_is_blob_storages() {
    let mut runner = runner();
    register(&mut runner, BOND);
    let preferred = borsh::to_vec(&PreferredBatchData {
        sequence_number: 0,
        visible_slots_to_advance: 0,
        timestamp: 7,
        txs: Vec::new(),
    })
    .unwrap();
    let mut batches = vec![blob(1, 0, preferred), blob(2, 5, batch(1))];
    let mut proofs: Vec<MockBlob> = Vec::new();
    let (output, discarded) = runner.with_kernel_state(|rt, state| {
        let mut kernel = SoftConfirmationsKernel::new(
            &mut rt.chain_state,
            &mut rt.blob_storage,
            &rt.operating_mode,
        );
        kernel.synchronize_chain(&MockBlockHeader::from_height(1), &root(1), state);
        state.refresh_versions(|reader| kernel.read_versions(reader));
        let blobs = RelevantBlobIters {
            proof_blobs: proofs.as_mut_slice(),
            batch_blobs: batches.as_mut_slice(),
        };
        kernel.get_blobs_for_this_slot(blobs, state)
    });
    assert!(discarded.is_empty());
    let [block] = &output.blocks[..] else {
        panic!("{output:?}")
    };
    assert_eq!(block.info.visible_slot_number_increase, 0);
    assert_eq!(block.info.timestamp, Some(7));
    assert_eq!(block.blobs.iter().map(id).collect::<Vec<_>>(), [1]);
}
