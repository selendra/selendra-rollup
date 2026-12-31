//! Slots under `SoftConfirmationsKernel` (Phase 8 S7 §2): what preferred, deferred and recovery
//! blocks do to the chain, and how a deferred blob's escrow is settled. Blob-storage's tests
//! cover the selection's rules.

mod common;

use common::soft::*;
use common::*;
use selendra_interface::da::BlobReaderTrait;
use selendra_interface::stf::{BlobDiscardReason, TxEffect};
use selendra_modules_api::{ChainState, KernelStateAccessor};
use selendra_state::StateCheckpoint;
use selendra_state::test_storage::TestStorage;

const GENESIS_SECS: u64 = 1_700_000_000;

fn chain() -> Chain {
    set_soft_confirmations(true);
    Chain::genesis()
}

fn visible(chain: &Chain) -> u64 {
    visible_slot_number(&chain.storage).unwrap().get()
}

fn block_time(storage: &TestStorage) -> u64 {
    let mut checkpoint = StateCheckpoint::new(storage.clone());
    let runtime = Rt::<S>::default();
    let mut state = KernelStateAccessor::<S>::new(&mut checkpoint);
    ChainState::block_timestamp(&runtime.chain_state, &mut state).unwrap()
}

/// The ids and the transaction effects of a slot's batches.
fn batches(output: &Output) -> Vec<(u8, bool)> {
    output
        .batch_receipts
        .iter()
        .map(|receipt| {
            let ran = receipt
                .tx_receipts
                .iter()
                .all(|tx| matches!(tx.receipt, TxEffect::Successful(_)));
            (receipt.batch_hash[0], ran)
        })
        .collect()
}

/// §2.1: each preferred batch is a rollup block, whose time reaches chain-state, and the visible
/// slot advances by their increases.
#[test]
fn preferred_batches_make_blocks_with_their_time() {
    let mut chain = chain();
    chain.next(Blobs::default());
    chain.next(Blobs::default());
    let tx = user(A).tx(transfer(addr(T), 5), 0, details());
    let output = chain.next(Blobs::batches(vec![
        preferred_blob_at(1, 0, 1, GENESIS_SECS + 25, vec![tx]),
        preferred_blob_at(2, 1, 1, GENESIS_SECS + 41, Vec::new()),
    ]));
    assert_eq!(batches(&output), [(1, true), (2, true)]);
    assert_eq!(output.rollup_height.get(), 2);
    assert_eq!(visible(&chain), 2);
    assert_eq!(block_time(&chain.storage), GENESIS_SECS + 41);
    assert_eq!(balance(&chain.storage, addr(T)), 5);
}

/// §2.7: a deferred batch's reservation is twice its check's cost; it changes no user state, and
/// runs after the batch that makes its slot visible, where what it did not use returns to the
/// sequencer's stake: it has paid its decoding only.
#[test]
fn a_deferred_batch_runs_and_its_escrow_is_settled() {
    let mut chain = chain();
    register_non_preferred(&mut chain);
    let registry = holding(&chain.storage, registry_account());
    let data = non_preferred_blob(2, 0);
    let len = u128::try_from(data.total_len()).unwrap();
    let output = chain.next(Blobs::batches(vec![data]));
    assert!(output.batch_receipts.is_empty());
    assert_eq!(balance(&chain.storage, addr(T)), 0);
    assert_eq!(holding(&chain.storage, registry_account()), registry);

    // The stake fell by the decoding charge and the reservation, at one price.
    let taken = OTHER_BOND - sequencer_stake(&chain.storage, OTHER).unwrap();
    let price = taken / (2 * len + 4_000_000_000);
    assert!(price > 0);
    assert_eq!(taken, 2 * price * len + 4_000_000_000 * price);

    let output = chain.next(Blobs::batches(vec![preferred_blob(3, 1, 2, Vec::new())]));
    assert_eq!(batches(&output), [(3, true), (2, true)]);
    // Slot 1's two blocks, then the batch's and the released blobs'.
    assert_eq!(output.rollup_height.get(), 4);
    assert_eq!(balance(&chain.storage, addr(T)), 5);
    let stake = sequencer_stake(&chain.storage, OTHER).unwrap();
    assert_eq!(stake, OTHER_BOND - 2 * price * len);
}

/// P8-86: a release block takes its batch's time, so the next batch's claimed time stands.
#[test]
fn a_release_block_keeps_the_claimed_time() {
    let mut chain = chain();
    register_non_preferred(&mut chain);
    chain.next(Blobs::batches(vec![non_preferred_blob(2, 0)]));
    // The slot's DA time is 60 s after genesis; visible slot 2's is 40.
    let output = chain.next(Blobs::batches(vec![
        preferred_blob_at(3, 1, 1, GENESIS_SECS + 45, Vec::new()),
        preferred_blob_at(4, 2, 0, GENESIS_SECS + 50, Vec::new()),
    ]));
    assert_eq!(batches(&output), [(3, true), (2, true), (4, true)]);
    assert_eq!(block_time(&chain.storage), GENESIS_SECS + 50);
}

/// §2.10: a sequencer slashed after its blob was deferred: the blob still runs, and what was
/// reserved for it is burned like the rest of its stake.
#[test]
fn a_slashed_sequencers_deferred_batch_runs() {
    let mut chain = chain();
    register_non_preferred(&mut chain);
    let registry_before = holding(&chain.storage, registry_account());
    let preferred_before = sequencer_stake(&chain.storage, 0).unwrap();
    chain.next(Blobs::batches(vec![non_preferred_blob(2, 0)]));
    let output = chain.next(Blobs::batches(vec![blob(3, OTHER, vec![1; 3])]));
    assert_eq!(
        output.discarded_blobs[0].reason,
        BlobDiscardReason::SenderInsufficientStake
    );
    assert_eq!(sequencer_stake(&chain.storage, OTHER), None);

    let output = chain.next(Blobs::batches(vec![preferred_blob(4, 1, 3, Vec::new())]));
    assert_eq!(batches(&output), [(4, true), (2, true)]);
    assert_eq!(balance(&chain.storage, addr(T)), 5);
    // The escrow came back through the path for unregistered senders: owed to a burn, which the
    // next block makes.
    chain.next(Blobs::batches(vec![preferred_blob(5, 2, 1, Vec::new())]));
    assert_eq!(owed_burn(&chain.storage), 0);
    let preferred_charges = preferred_before - sequencer_stake(&chain.storage, 0).unwrap();
    // The registry holds stakes and what is owed: both left it.
    assert_eq!(
        registry_before - holding(&chain.storage, registry_account()),
        OTHER_BOND + preferred_charges
    );
}

/// §2.11: an emergency registration that waits for its slot registers once it is visible.
#[test]
fn a_deferred_registration_runs_when_visible() {
    let mut chain = chain();
    chain.next(Blobs::batches(vec![registration_blob(1)]));
    assert_eq!(sequencer_stake(&chain.storage, OTHER), None);
    chain.next(Blobs::batches(vec![preferred_blob(2, 0, 2, Vec::new())]));
    assert_eq!(sequencer_stake(&chain.storage, OTHER), Some(OTHER_BOND));
}

/// §2.12: a slashed preferred sequencer: the visible slot catches up by 2 per slot, the deferred
/// batch runs, then each slot is based.
#[test]
fn a_slashed_preferred_sequencer_leaves_recovery() {
    let mut chain = chain();
    register_non_preferred(&mut chain);
    chain.next(Blobs::batches(vec![non_preferred_blob(2, 0)]));
    chain.next(Blobs::default());
    chain.next(Blobs::default());
    // A plain batch is no preferred one.
    chain.next(Blobs::batches(vec![blob(3, 0, batch(1))]));
    assert_eq!(sequencer_stake(&chain.storage, 0), None);
    assert_eq!(visible(&chain), 1);

    let output = chain.next(Blobs::default());
    assert_eq!(batches(&output), [(2, true)]);
    assert_eq!(visible(&chain), 3);
    chain.next(Blobs::default());
    chain.next(Blobs::default());
    chain.next(Blobs::default());
    assert_eq!((chain.slot, visible(&chain)), (9, 9));
    let output = chain.next(Blobs::batches(vec![non_preferred_blob(4, 1)]));
    assert_eq!(batches(&output), [(4, true)]);
    assert_eq!(visible(&chain), 10);
}
