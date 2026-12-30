//! The burn of `owed_burn` (D6): what is charged in true slot `T` is burned at the first block
//! whose visible slot is at least `T`.

mod common;

use common::*;
use selendra_mock_da::MockBlob;
use selendra_modules_api::{Amount, BlockState, Spec};
use selendra_state::StateCheckpoint;

const BOND_7: u128 = 1_000_000_000_000;

/// A chain whose sequencers `da(7)`, `da(8)` and `da(9)` bonded `BOND_7`, twice and three times
/// that, by forced registrations in slot 1.
fn chain() -> Chain {
    let mut chain = Chain::genesis();
    let register = |sequencer: u8, nonce: u64| {
        let bond = BOND_7 * u128::from(sequencer - 6);
        let tx = user(B).tx(register_call(sequencer, bond), nonce, details());
        forced_blob(sequencer, sequencer, &tx)
    };
    chain.next(Blobs::batches(vec![
        register(7, 0),
        register(8, 1),
        register(9, 2),
    ]));
    assert_eq!(sequencer_stake(&chain.storage, 9), Some(3 * BOND_7));
    assert_eq!(owed_burn(&chain.storage), 0);
    chain
}

/// A batch blob that does not decode: its sender is slashed.
fn junk(id: u8, sender: u8) -> MockBlob {
    blob(id, sender, vec![0xff; 10])
}

/// Holds the visible slot back and slashes `da(sender)` in the next slot.
fn slash(chain: &mut Chain, sender: u8) {
    set_visible_increase(Some(0));
    chain.next(Blobs::batches(vec![junk(sender, sender)]));
    assert_eq!(sequencer_stake(&chain.storage, sender), None);
}

/// The registry's balance, SEL's supply and `owed_burn`.
fn totals(chain: &Chain) -> (u128, u128, u128) {
    (
        holding(&chain.storage, registry_account()),
        supply(&chain.storage),
        owed_burn(&chain.storage),
    )
}

/// The next empty slot, whose block advances the visible slot by `increase`.
fn advance(chain: &mut Chain, increase: Option<u64>) {
    set_visible_increase(increase);
    chain.next(Blobs::default());
    set_visible_increase(None);
}

#[test]
fn a_slash_is_burned_when_the_visible_slot_reaches_its_slot() {
    let mut chain = chain();
    let (registry, supply_before, owed) = totals(&chain);
    assert_eq!(owed, 0);
    slash(&mut chain, 7);
    // The stake and the decoding charge, out of it: one slot's charges.
    assert_eq!(totals(&chain), (registry, supply_before, BOND_7));
    advance(&mut chain, Some(0));
    assert_eq!(totals(&chain), (registry, supply_before, BOND_7));
    advance(&mut chain, Some(1));
    assert_eq!(
        totals(&chain),
        (registry - BOND_7, supply_before - BOND_7, 0)
    );
}

#[test]
fn charges_of_several_slots_are_burned_in_order() {
    let mut chain = chain();
    let (registry, supply_before, _) = totals(&chain);
    // Slots T0+1, T0+2 and T0+3, with the visible slot held at T0.
    for sender in [7, 8, 9] {
        slash(&mut chain, sender);
    }
    assert_eq!(owed_burn(&chain.storage), 6 * BOND_7);
    advance(&mut chain, Some(1));
    assert_eq!(
        totals(&chain),
        (registry - BOND_7, supply_before - BOND_7, 5 * BOND_7)
    );
    advance(&mut chain, Some(2));
    assert_eq!(
        totals(&chain),
        (registry - 6 * BOND_7, supply_before - 6 * BOND_7, 0)
    );
}

/// The escrow of a batch whose sequencer was slashed meanwhile comes back at the end of its
/// block, and is burned in a later one.
#[test]
fn an_absorbed_escrow_is_burned() {
    let mut chain = chain();
    let tx = user(A).tx(transfer(addr(T), 5), 0, details());
    let output = chain.next(Blobs::batches(vec![blob(1, 7, txs(vec![tx])), junk(2, 7)]));
    assert_eq!(output.batch_receipts.len(), 1);
    assert_eq!(sequencer_stake(&chain.storage, 7), None);
    // The slot's block burned what selection charged; the escrow is still owed.
    let (registry, supply_before, owed) = totals(&chain);
    assert!(owed > 0);
    advance(&mut chain, None);
    assert_eq!(totals(&chain), (registry - owed, supply_before - owed, 0));
}

/// D8: a burn the bank refuses burns nothing and leaves the queue, which a later block burns.
#[test]
fn a_failing_burn_burns_nothing() {
    let mut chain = chain();
    slash(&mut chain, 7);
    let (registry, supply_before, owed) = totals(&chain);
    let sink = selendra_bank::TokenHolder::User(addr(T));
    let move_sel = |chain: &mut Chain, from, to, amount| {
        chain.storage = chain.storage.clone().commit_with(|checkpoint| {
            move_between(checkpoint, from, to, amount);
        });
        chain.root = chain.storage.root();
    };
    move_sel(&mut chain, registry_account(), sink, registry);
    advance(&mut chain, None);
    assert_eq!(totals(&chain), (0, supply_before, owed));
    move_sel(&mut chain, sink, registry_account(), registry);
    advance(&mut chain, None);
    assert_eq!(totals(&chain), (registry - owed, supply_before - owed, 0));
}

fn move_between(
    checkpoint: &mut StateCheckpoint<<S as Spec>::Storage>,
    from: selendra_bank::TokenHolder<S>,
    to: selendra_bank::TokenHolder<S>,
    amount: u128,
) {
    let coins = selendra_bank::Coins {
        amount: Amount::new(amount),
        token_id: selendra_bank::GAS_TOKEN_ID,
    };
    Rt::<S>::default()
        .bank
        .transfer_from(from, to, coins, &mut BlockState::<S>::new(checkpoint))
        .unwrap();
}

/// A slot with no block queues what selection charged, with its slot: the next block burns it.
#[test]
fn a_slot_without_a_block_queues_its_charges() {
    let mut chain = chain();
    let (registry, supply_before, _) = totals(&chain);
    chain.next(Blobs::batches(vec![
        junk(7, 7),
        blob(2, NO_BLOCKS, batch(1)),
    ]));
    assert_eq!(totals(&chain), (registry, supply_before, BOND_7));
    // The visible slot moves to the slashing slot, one after the last block's.
    advance(&mut chain, Some(1));
    assert_eq!(
        totals(&chain),
        (registry - BOND_7, supply_before - BOND_7, 0)
    );
}
