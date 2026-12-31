//! Selection in DA order: what runs, what it pays, and what is discarded.

mod common;

use common::*;
use selendra_interface::stf::BlobDiscardReason as Reason;
use selendra_modules_api::{
    Amount, BlobDataWithId, BlockGasInfo, ChainState, GasUnit, RollupBlockInfo,
};
use selendra_state::{BorshCodec, KernelStateValue, Prefix, ProvableNamespace, StateRoot};

/// A registered sender's batch: its id, the sender's rollup address, the escrow of one check per
/// transaction moved to the bank module's account, the decoding charge owed to a burn.
#[test]
fn a_batch_is_selected_and_pays_first() {
    let mut runner = runner();
    let before = funds(&mut runner);
    let data = batch(3);
    let len = u128::try_from(data.len()).unwrap();
    let (selected, discarded) = select(&mut runner, vec![blob(1, 0, data)], vec![]);
    assert!(discarded.is_empty());
    let [selected] = &selected[..] else {
        panic!("{selected:?}")
    };
    assert_eq!(selected.sender, da(0));
    assert_eq!(selected.reserved_gas_tokens, Some(Amount::new(3 * CHECK)));
    let BlobDataWithId::Batch(run) = &selected.blob_data else {
        panic!("{selected:?}")
    };
    assert_eq!(run.id, [1; 32]);
    assert_eq!(run.sequencer_address, addr(SEQ));
    assert_eq!(*run.batch, vec![tx(1); 3]);

    let after = funds(&mut runner);
    let charge = len * PER_BYTE;
    assert_eq!(after.seq, Some(BOND - charge - 3 * CHECK));
    assert_eq!(after.owed_burn, charge);
    assert_eq!(after.bank_account, before.bank_account + 3 * CHECK);
    assert_eq!(after.registry, before.registry - 3 * CHECK);
    assert_eq!(after.supply, before.supply);
}

/// An empty batch needs no check: it is selected with nothing escrowed.
#[test]
fn an_empty_batch_is_selected_with_no_escrow() {
    let mut runner = runner();
    let (selected, discarded) = select(&mut runner, vec![blob(1, 0, batch(0))], vec![]);
    assert!(discarded.is_empty());
    assert_eq!(selected[0].reserved_gas_tokens, Some(Amount::ZERO));
}

/// The batch namespace first, then the proofs, each in DA order.
#[test]
fn batches_come_before_proofs_each_in_da_order() {
    let mut runner = runner();
    let (selected, discarded) = select(
        &mut runner,
        vec![blob(1, 0, batch(1)), blob(2, 0, batch(1))],
        vec![blob(3, 0, proof(10)), blob(4, 0, proof(20))],
    );
    assert!(discarded.is_empty());
    let ids: Vec<u8> = selected
        .iter()
        .map(|blob| match &blob.blob_data {
            BlobDataWithId::Batch(batch) => batch.id[0],
            BlobDataWithId::Proof { id, .. } | BlobDataWithId::EmergencyRegistration { id, .. } => {
                id[0]
            }
        })
        .collect();
    assert_eq!(ids, [1, 2, 3, 4]);
}

/// A proof of an allowed sender is selected with one check escrowed; one of an unknown sender is
/// discarded, and nothing is charged.
#[test]
fn a_proof_needs_an_allowed_sender() {
    let mut runner = runner();
    let (selected, discarded) = select(&mut runner, vec![], vec![blob(1, 0, proof(10))]);
    assert!(discarded.is_empty());
    assert_eq!(selected[0].reserved_gas_tokens, Some(Amount::new(CHECK)));
    let BlobDataWithId::Proof {
        proof: bytes,
        id,
        sequencer_address,
    } = &selected[0].blob_data
    else {
        panic!("{selected:?}")
    };
    assert_eq!(
        (&bytes[..], id, sequencer_address),
        (&[9; 10][..], &[1; 32], &addr(SEQ))
    );

    let before = funds(&mut runner);
    let (selected, discarded) = select(&mut runner, vec![], vec![blob(2, 9, proof(10))]);
    assert!(selected.is_empty());
    assert_eq!(reasons(&discarded), [(2, Reason::SenderInsufficientStake)]);
    assert_eq!(funds(&mut runner), before);
}

/// A stake below the decoding charge: discarded, nothing charged, no slash.
#[test]
fn a_stake_below_the_decoding_charge_is_neither_charged_nor_slashed() {
    let mut runner = runner();
    register(&mut runner, MINIMUM_BOND);
    let before = funds(&mut runner);
    // 100 bytes of proof cost more than 500 to decode, and these are not even a proof.
    let (selected, discarded) = select(
        &mut runner,
        vec![blob(1, 5, vec![0xff; 100])],
        vec![blob(2, 5, proof(100))],
    );
    assert!(selected.is_empty());
    assert_eq!(
        reasons(&discarded),
        [
            (1, Reason::SenderInsufficientStake),
            (2, Reason::SenderInsufficientStake)
        ]
    );
    assert_eq!(funds(&mut runner), before);
}

/// Upstream's outcome for a stake that covers the charge but not the escrow: the blob is
/// discarded, the decoding charge stays charged, nothing is escrowed and nobody is slashed.
#[test]
fn a_stake_below_the_escrow_is_charged_the_decoding_only() {
    let mut runner = runner();
    register(&mut runner, MINIMUM_BOND);
    let before = funds(&mut runner);
    let data = batch(1);
    let charge = u128::try_from(data.len()).unwrap() * PER_BYTE;
    let (selected, discarded) = select(&mut runner, vec![blob(1, 5, data)], vec![]);
    assert!(selected.is_empty());
    assert_eq!(reasons(&discarded), [(1, Reason::SenderInsufficientStake)]);
    let after = funds(&mut runner);
    assert_eq!(after.u, Some(MINIMUM_BOND - charge));
    assert_eq!(after.owed_burn, before.owed_burn + charge);
    assert_eq!(after.bank_account, before.bank_account);
}

/// P8-37: the charge and the escrow are priced at the next block's base fee, which after a full
/// parent is above the parent's.
#[test]
fn a_blob_pays_the_next_blocks_base_fee() {
    let mut runner = runner();
    runner.with_kernel_state(|rt, state| {
        let info = RollupBlockInfo {
            visible_slot_number_increase: 0,
            timestamp: None,
        };
        rt.chain_state.begin_rollup_block(&info, state);
        rt.chain_state
            .end_rollup_block(&GasUnit::from([100_000_000_000; 2]), state);
    });
    let before = funds(&mut runner);
    let data = batch(1);
    let len = u128::try_from(data.len()).unwrap();
    let (selected, _) = select(&mut runner, vec![blob(1, 0, data)], vec![]);
    // The parent's fee is `PRICE`; a full block raises it by the least step, 1.
    let next = PRICE + 1;
    let escrow = 2 * 1_000_000_000 * next;
    assert_eq!(selected[0].reserved_gas_tokens, Some(Amount::new(escrow)));
    let after = funds(&mut runner);
    assert_eq!(after.owed_burn, 2 * next * len);
    assert_eq!(after.bank_account, before.bank_account + escrow);
}

/// P8-43: a slash does not undo the escrow of the sender's blob selected before it in the slot.
#[test]
fn a_slash_keeps_the_escrow_of_an_earlier_blob() {
    let mut runner = runner();
    register(&mut runner, BOND);
    let before = funds(&mut runner);
    let (valid, garbage) = (batch(1), vec![0xff; 100]);
    let first_charge = u128::try_from(valid.len()).unwrap() * PER_BYTE;
    let second_charge = u128::try_from(garbage.len()).unwrap() * PER_BYTE;
    let (selected, discarded) = select(
        &mut runner,
        vec![blob(1, 5, valid), blob(2, 5, garbage)],
        vec![],
    );
    assert_eq!(selected.len(), 1);
    assert_eq!(selected[0].reserved_gas_tokens, Some(Amount::new(CHECK)));
    assert_eq!(reasons(&discarded), [(2, Reason::SenderInsufficientStake)]);

    let after = funds(&mut runner);
    let remaining = BOND - first_charge - CHECK - second_charge;
    assert_eq!(after.u, None);
    assert_eq!(
        after.owed_burn,
        before.owed_burn + first_charge + second_charge + remaining
    );
    assert_eq!(after.bank_account, before.bank_account + CHECK);
    assert_eq!(after.registry, before.registry - CHECK);
    assert_eq!(after.supply, before.supply);
}

/// P8-43: a proof whose sender's stake covers the decoding charge but not the escrow has the
/// batch's outcome.
#[test]
fn a_proof_with_a_stake_below_the_escrow_is_charged_the_decoding_only() {
    let mut runner = runner();
    register(&mut runner, MINIMUM_BOND);
    let before = funds(&mut runner);
    let data = proof(1);
    let charge = u128::try_from(data.len()).unwrap() * PER_BYTE;
    let (selected, discarded) = select(&mut runner, vec![], vec![blob(1, 5, data)]);
    assert!(selected.is_empty());
    assert_eq!(reasons(&discarded), [(1, Reason::SenderInsufficientStake)]);
    let after = funds(&mut runner);
    assert_eq!(after.u, Some(MINIMUM_BOND - charge));
    assert_eq!(after.owed_burn, before.owed_burn + charge);
    assert_eq!(after.bank_account, before.bank_account);
    assert_eq!(after.supply, before.supply);
}

/// A price whose product with the gas overflows discards a registered sender's blob.
#[test]
fn an_overflowing_price_discards_without_a_panic() {
    let mut runner = runner();
    runner.with_kernel_state(|_, state| {
        let mut block_gas = KernelStateValue::<BlockGasInfo<GasUnit<2>>>::with_codec(
            Prefix::new(13, 6),
            BorshCodec,
        );
        let info = BlockGasInfo::new(GasUnit::from([1; 2]), price(u128::MAX));
        let Ok(()) = block_gas.set(&info, state);
    });
    let before = funds(&mut runner);
    let (selected, discarded) = select(
        &mut runner,
        vec![blob(1, 0, batch(1))],
        vec![blob(2, 0, proof(1))],
    );
    assert!(selected.is_empty());
    assert_eq!(
        reasons(&discarded),
        [
            (1, Reason::SenderInsufficientStake),
            (2, Reason::SenderInsufficientStake)
        ]
    );
    assert_eq!(funds(&mut runner), before);
}

/// The emergency registration bytes: one transaction.
fn registration(len: usize) -> Vec<u8> {
    borsh::to_vec(&tx(len)).unwrap()
}

/// At most five emergency registrations are decoded per slot; they pay nothing and escrow
/// nothing.
#[test]
fn five_emergency_registrations_per_slot() {
    let mut runner = runner();
    let before = funds(&mut runner);
    let blobs = (1..=7).map(|id| blob(id, 9, registration(3))).collect();
    let (selected, discarded) = select(&mut runner, blobs, vec![]);
    assert_eq!(selected.len(), 5);
    for (selected, id) in selected.iter().zip(1..) {
        assert_eq!(selected.reserved_gas_tokens, None);
        assert_eq!(
            selected.blob_data,
            BlobDataWithId::EmergencyRegistration {
                tx: tx(3),
                id: [id; 32]
            }
        );
    }
    assert_eq!(
        reasons(&discarded),
        [
            (6, Reason::MaxAllowedUnregisteredBlobs),
            (7, Reason::MaxAllowedUnregisteredBlobs)
        ]
    );
    assert_eq!(funds(&mut runner), before);
}

/// Above 1000 bytes it is not decoded and does not count; an invalid one counts, and is neither
/// charged nor slashed. The count is checked before the size (upstream).
#[test]
fn emergency_registrations_too_large_or_invalid() {
    let mut runner = runner();
    let before = funds(&mut runner);
    // `len` bytes of data encode to `len + 5`.
    let mut blobs = vec![blob(1, 9, registration(996)), blob(2, 9, registration(995))];
    blobs.extend((3..=6).map(|id| blob(id, 9, vec![0xff; 20])));
    blobs.push(blob(7, 9, registration(996)));
    let (selected, discarded) = select(&mut runner, blobs, vec![]);
    assert_eq!(selected.len(), 1);
    assert_eq!(
        reasons(&discarded),
        [
            (1, Reason::EmergencyRegistrationTooLarge),
            (3, Reason::InvalidSerialization),
            (4, Reason::InvalidSerialization),
            (5, Reason::InvalidSerialization),
            (6, Reason::InvalidSerialization),
            (7, Reason::MaxAllowedUnregisteredBlobs),
        ]
    );
    assert_eq!(funds(&mut runner), before);
}

/// A sender with a pending withdrawal counts as unregistered (upstream): its batch blob can only
/// be an emergency registration, its proof is refused, and it is never charged or slashed.
#[test]
fn an_inactive_sender_counts_as_unregistered() {
    let mut runner = runner();
    register(&mut runner, BOND);
    start_withdrawal(&mut runner);
    let before = funds(&mut runner);
    let (selected, discarded) = select(
        &mut runner,
        vec![blob(1, 5, batch(3)), blob(2, 5, registration(3))],
        vec![blob(3, 5, proof(10))],
    );
    assert_eq!(selected.len(), 1);
    assert_eq!(selected[0].reserved_gas_tokens, None);
    assert_eq!(
        reasons(&discarded),
        [
            (1, Reason::InvalidSerialization),
            (3, Reason::SenderInsufficientStake)
        ]
    );
    assert_eq!(funds(&mut runner), before);
}

/// The slot's bytes: a blob of exactly what is left runs, one more byte is out of capacity, and
/// such a blob is neither read nor charged.
#[test]
fn a_blob_past_the_size_budget_is_out_of_capacity_and_costs_nothing() {
    let mut runner = runner();
    let before = funds(&mut runner);
    let (selected, discarded) = select(
        &mut runner,
        vec![blob(1, 0, vec![0; BUDGET + 1])],
        vec![blob(2, 9, vec![0; BUDGET + 1])],
    );
    assert!(selected.is_empty());
    assert_eq!(
        reasons(&discarded),
        [(1, Reason::OutOfCapacity), (2, Reason::OutOfCapacity)]
    );
    assert_eq!(funds(&mut runner), before);

    let exact = proof(REGISTERED_BUDGET - 4);
    assert_eq!(exact.len(), REGISTERED_BUDGET);
    let (selected, discarded) = select(
        &mut runner,
        vec![],
        vec![blob(1, 0, exact), blob(2, 0, vec![0])],
    );
    assert_eq!(selected.len(), 1);
    assert_eq!(reasons(&discarded), [(2, Reason::OutOfCapacity)]);
}

/// A blob discarded for another reason takes nothing from the slot's bytes.
#[test]
fn a_discarded_blob_takes_no_size() {
    let mut runner = runner();
    register(&mut runner, MINIMUM_BOND);
    let (selected, discarded) = select(
        &mut runner,
        vec![],
        vec![
            blob(1, 5, proof(REGISTERED_BUDGET - 4)),
            blob(2, 0, proof(REGISTERED_BUDGET - 4)),
        ],
    );
    assert_eq!(reasons(&discarded), [(1, Reason::SenderInsufficientStake)]);
    assert_eq!(selected.len(), 1);
}

/// V23: the penalties are kernel records. A slot that only charges and slashes leaves the user
/// state root as it was; a selected blob changes it by its escrow.
#[test]
fn penalties_leave_the_user_state_as_it_was() {
    let user_root = |runner: &mut Runner| {
        runner.next_block();
        runner.root().namespace_root(ProvableNamespace::User)
    };
    let mut runner = runner();
    register(&mut runner, MINIMUM_BOND);
    let root = user_root(&mut runner);
    assert_eq!(
        user_root(&mut runner),
        root,
        "an empty block writes no user state"
    );
    let before = funds(&mut runner);

    // A charge without escrow (`da(5)`), then a slash (`da(0)`).
    let (selected, _) = select(
        &mut runner,
        vec![blob(1, 5, batch(1)), blob(2, 0, vec![0xff; 100])],
        vec![],
    );
    assert!(selected.is_empty());
    let after = funds(&mut runner);
    assert_eq!(after.seq, None);
    // The whole of `da(0)`'s bond, and `da(5)`'s decoding charge.
    let charge = u128::try_from(batch(1).len()).unwrap() * PER_BYTE;
    assert_eq!(after.owed_burn, BOND + charge);
    assert_eq!(
        (after.registry, after.bank_account, after.supply),
        (before.registry, before.bank_account, before.supply)
    );
    assert_eq!(user_root(&mut runner), root);

    // The control: an escrow is a user write.
    deposit(&mut runner, 2 * CHECK);
    let root = user_root(&mut runner);
    let (selected, _) = select(&mut runner, vec![blob(3, 5, batch(1))], vec![]);
    assert_eq!(selected.len(), 1);
    assert_ne!(user_root(&mut runner), root);
}
