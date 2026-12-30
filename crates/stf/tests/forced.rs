//! Forced registrations: a sender that is not a registered sequencer posts its own `Register`.

mod common;

use common::probe::{ProbeCall, set_forced_record};
use common::*;
use selendra_fee_params::FeeParams;
use selendra_interface::stf::{BatchReceipt, FullyBakedTx, TransactionReceipt};
use selendra_modules_api::transaction::{PriorityFeeBips, TxDetails};
use selendra_modules_api::{
    Amount, BatchSequencerReceipt, BlockState, GasUnit, Percent, Spec, TxEffect, TxProcessingError,
    TxReceiptContents,
};
use selendra_state::{BorshCodec, Prefix, StateValue};

/// The block's base fee, per dimension.
const PRICE: u128 = 10;
const BOND_7: u128 = 1_000_000;

type Receipt = TransactionReceipt<TxReceiptContents<S>>;
type Batch = BatchReceipt<BatchSequencerReceipt<S>, TxReceiptContents<S>>;

/// The one blob of `da(sender)` holding `tx`, run in the chain's next slot.
fn run(chain: &mut Chain, sender: u8, tx: &FullyBakedTx) -> Batch {
    let id = u8::try_from(chain.slot).unwrap() + 1;
    let mut output = chain.next(Blobs::batches(vec![forced_blob(id, sender, tx)]));
    assert_eq!(output.batch_receipts.len(), 1);
    let receipt = output.batch_receipts.remove(0);
    assert_eq!(receipt.batch_hash, [id; 32]);
    assert_eq!(receipt.inner.da_address, da(sender));
    assert_eq!(receipt.inner.outcome.rewards.accumulated_reward().0, 0);
    assert_eq!(receipt.inner.outcome.rewards.accumulated_penalty().0, 0);
    receipt
}

fn value(gas: GasUnit<2>) -> u128 {
    let [a, b]: [u64; 2] = gas.into();
    (u128::from(a) + u128::from(b)) * PRICE
}

/// The receipt of the one transaction.
fn only(receipt: &Batch) -> &Receipt {
    assert!(receipt.ignored_tx_receipts.is_empty());
    assert_eq!(receipt.tx_receipts.len(), 1);
    &receipt.tx_receipts[0]
}

fn gas_used(receipt: &Receipt) -> GasUnit<2> {
    match &receipt.receipt {
        TxEffect::Successful(contents) => contents.gas_used,
        TxEffect::Reverted(contents) => contents.gas_used,
        TxEffect::Skipped(contents) => contents.gas_used,
    }
}

fn skip_reason(receipt: &Batch) -> &TxProcessingError {
    match &only(receipt).receipt {
        TxEffect::Skipped(contents) => &contents.error,
        other => panic!("not skipped: {other:?}"),
    }
}

fn assert_ignored(receipt: &Batch) {
    assert!(receipt.tx_receipts.is_empty());
    assert_eq!(receipt.ignored_tx_receipts.len(), 1);
    assert_eq!(receipt.ignored_tx_receipts[0].ignored.index, 0);
}

/// Nobody paid anything, and `payer`'s nonce is unused.
fn assert_untouched(chain: &Chain, payer: &User) {
    assert_eq!(balance(&chain.storage, user(B).address()), FUNDS);
    assert_eq!(balance(&chain.storage, addr(OP)), 0);
    assert!(!marked(&chain.storage, payer));
    assert_eq!(sequencer_stake(&chain.storage, 7), None);
}

fn registration(details: TxDetails<S>) -> FullyBakedTx {
    user(B).tx(register_call(7, BOND_7), 0, details)
}

#[test]
fn a_forced_registration_registers_and_pays_for_itself() {
    let mut chain = Chain::genesis();
    let mut tipping = details();
    tipping.max_priority_fee_bips = PriorityFeeBips(1_000);
    let receipt = run(&mut chain, 7, &registration(tipping));

    let tx = only(&receipt);
    assert!(
        matches!(tx.receipt, TxEffect::Successful(_)),
        "{:?}",
        tx.receipt
    );
    let gas = gas_used(tx);
    assert_eq!(receipt.inner.gas_used, gas);
    assert_eq!(receipt.inner.gas_price, price(PRICE));
    assert_eq!(sequencer_stake(&chain.storage, 7), Some(BOND_7));
    // The base fee; the tip is refunded.
    let fee = value(gas);
    assert_eq!(
        balance(&chain.storage, user(B).address()),
        FUNDS - BOND_7 - fee
    );
    assert_eq!(balance(&chain.storage, addr(OP)), fee - fee / 10);
    assert!(marked(&chain.storage, &user(B)));
}

/// P8-71: the victim's signed `Register`, posted first from another DA address, costs the victim
/// nothing and does not stop its own blob.
#[test]
fn a_registration_front_run_on_the_forced_path_still_succeeds_for_its_owner() {
    let mut chain = Chain::genesis();
    let tx = registration(details());
    let copy = run(&mut chain, 8, &tx);
    assert!(
        matches!(
            skip_reason(&copy),
            TxProcessingError::ForcedRegistrationNotFromSender(_)
        ),
        "{:?}",
        only(&copy).receipt
    );
    assert_untouched(&chain, &user(B));
    assert_eq!(sequencer_stake(&chain.storage, 8), None);

    let own = run(&mut chain, 7, &tx);
    assert!(
        matches!(only(&own).receipt, TxEffect::Successful(_)),
        "{:?}",
        only(&own).receipt
    );
    assert_eq!(sequencer_stake(&chain.storage, 7), Some(BOND_7));
}

/// P8-71: a `Register` copied into a registered sequencer's batch is the sequencer's fault.
#[test]
fn a_registration_front_run_in_a_batch_penalizes_the_sequencer_only() {
    let mut chain = Chain::genesis();
    let tx = registration(details());
    let stake_before = stake(&chain.storage);
    let output = chain.next(Blobs::batches(vec![blob(1, 0, txs(vec![tx.clone()]))]));
    let batch = &output.batch_receipts[0];
    let copy = &batch.tx_receipts[0];
    assert!(
        matches!(
            &copy.receipt,
            TxEffect::Skipped(contents)
                if matches!(contents.error, TxProcessingError::RegistrationInBatch(_))
        ),
        "{:?}",
        copy.receipt
    );
    let penalty = batch.inner.outcome.rewards.accumulated_penalty().0;
    assert_eq!(penalty, value(gas_used(copy)));
    assert!(stake(&chain.storage) < stake_before - penalty);
    assert_eq!(balance(&chain.storage, user(B).address()), FUNDS);
    assert!(!marked(&chain.storage, &user(B)));

    let own = run(&mut chain, 7, &tx);
    assert!(
        matches!(only(&own).receipt, TxEffect::Successful(_)),
        "{:?}",
        only(&own).receipt
    );
    assert_eq!(sequencer_stake(&chain.storage, 7), Some(BOND_7));
}

/// Gives the bank's account 1 SEL, as `burns.rs` moves SEL: an empty balance is cheaper to read
/// than a stored one, and a batch's escrow would fill it.
fn fund_bank_account(chain: &mut Chain) {
    chain.storage = chain.storage.clone().commit_with(|checkpoint| {
        let mut bank = Rt::<S>::default().bank;
        let from = selendra_bank::TokenHolder::User(user(A).address());
        let to = bank.module_account();
        let coins = selendra_bank::Coins {
            amount: Amount::new(1),
            token_id: selendra_bank::GAS_TOKEN_ID,
        };
        bank.transfer_from(from, to, coins, &mut BlockState::<S>::new(checkpoint))
            .unwrap();
    });
    chain.root = chain.storage.root();
}

/// P8-67, P8-74: the payer pays the settlement charge, as a batch's sender does: one
/// transaction uses the same gas on both paths.
#[test]
fn a_forced_transaction_pays_the_settlement_charge() {
    let tx = user(B).tx(probe_call(ProbeCall::Record), 0, details());

    let mut chain = Chain::genesis();
    fund_bank_account(&mut chain);
    set_forced_record(Some(7));
    let receipt = run(&mut chain, 7, &tx);
    set_forced_record(None);
    let forced = only(&receipt);
    assert!(
        matches!(forced.receipt, TxEffect::Successful(_)),
        "{:?}",
        forced.receipt
    );

    let mut chain = Chain::genesis();
    fund_bank_account(&mut chain);
    let output = chain.next(Blobs::batches(vec![blob(1, 0, txs(vec![tx]))]));
    let batched = &output.batch_receipts[0].tx_receipts[0];
    assert!(
        matches!(batched.receipt, TxEffect::Successful(_)),
        "{:?}",
        batched.receipt
    );
    assert_eq!(gas_used(forced), gas_used(batched));
}

/// P8-73: the slot is charged what a forced transaction used. The block's gas is exactly one
/// `max_forced_tx_gas`, so the second registration is ignored only because of the first.
#[test]
fn a_forced_registration_uses_the_slots_gas() {
    const BLOCK_GAS: u64 = 10_000_000;
    let mut config = config(CHAIN_ID);
    let gas = |value| GasUnit::from([value; 2]);
    config.fee_params.params = FeeParams::new(
        gas(BLOCK_GAS),
        gas(BLOCK_GAS),
        gas(BLOCK_GAS),
        price(1),
        48,
        2,
        Percent::new(10).unwrap(),
    )
    .unwrap();
    let first = forced_blob(1, 7, &registration(details()));
    let second = user(A).tx(register_call(8, BOND_7), 0, details());

    let mut alone = Chain::with_config(config.clone());
    only(&run(&mut alone, 8, &second));
    assert_eq!(sequencer_stake(&alone.storage, 8), Some(BOND_7));

    let mut chain = Chain::with_config(config);
    let output = chain.next(Blobs::batches(vec![first, forced_blob(2, 8, &second)]));
    assert!(matches!(
        only(&output.batch_receipts[0]).receipt,
        TxEffect::Successful(_)
    ));
    assert_ignored(&output.batch_receipts[1]);
    assert_eq!(sequencer_stake(&chain.storage, 8), None);
}

/// P8-76, D8: the settlement cannot pay the base fee (the operator's reward address is gone,
/// corrupt state): the registration is dropped, and nobody pays.
#[test]
fn a_failed_settlement_drops_the_forced_registration() {
    let mut chain = Chain::genesis();
    chain.storage = chain.storage.clone().commit_with(|state| {
        // `operator_incentives`' `reward_address`.
        let Ok(()) = StateValue::<<S as Spec>::Address>::with_codec(Prefix::new(7, 0), BorshCodec)
            .delete(state);
    });
    chain.root = chain.storage.root();
    let receipt = run(&mut chain, 7, &registration(details()));
    assert!(
        matches!(
            skip_reason(&receipt),
            TxProcessingError::SettlementFailed(_)
        ),
        "{:?}",
        only(&receipt).receipt
    );
    assert_untouched(&chain, &user(B));
    // The slot is still charged the call's gas, not only the checks' (P8-63).
    let [slot, checks]: [[u64; 2]; 2] =
        [receipt.inner.gas_used, gas_used(only(&receipt))].map(Into::into);
    assert!(
        slot[0] > checks[0] && slot[1] > checks[1],
        "{slot:?} {checks:?}"
    );
}

#[test]
fn a_forced_call_that_is_no_registration_is_skipped() {
    let mut chain = Chain::genesis();
    let tx = user(B).tx(transfer(addr(T), 5), 0, details());
    let receipt = run(&mut chain, 7, &tx);
    assert!(matches!(
        skip_reason(&receipt),
        TxProcessingError::NotForcedRegistration(_)
    ));
    assert_eq!(balance(&chain.storage, addr(T)), 0);
    assert_untouched(&chain, &user(B));
}

#[test]
fn a_forced_registration_that_does_not_authenticate_costs_nobody() {
    let mut chain = Chain::genesis();
    // A byte of the signature, after the tag, the length and the version.
    let mut raw = borsh::to_vec(&registration(details())).unwrap();
    raw[10] ^= 1;
    let receipt = run(&mut chain, 7, &borsh::from_slice(&raw).unwrap());
    assert!(matches!(
        skip_reason(&receipt),
        TxProcessingError::AuthenticationFailed(_)
    ));
    assert_untouched(&chain, &user(B));

    // An Ethereum transaction cannot be a registration: ignored.
    assert_ignored(&run(&mut chain, 7, &legacy_transfer()));
    assert_untouched(&chain, &user(B));
}

/// Only a registration that did not register can be replayed to here: it reverted (the bond is
/// too small) and was marked, and another DA address may not post it (P8-71).
#[test]
fn a_replayed_forced_registration_is_refused() {
    let mut chain = Chain::genesis();
    let tx = user(B).tx(register_call(7, 1), 0, details());
    let first = run(&mut chain, 7, &tx);
    assert!(matches!(only(&first).receipt, TxEffect::Reverted(_)));
    let paid = balance(&chain.storage, user(B).address());
    assert_eq!(paid, FUNDS - value(gas_used(only(&first))));
    let receipt = run(&mut chain, 7, &tx);
    assert!(matches!(
        skip_reason(&receipt),
        TxProcessingError::CheckUniquenessFailed(_)
    ));
    assert_eq!(balance(&chain.storage, user(B).address()), paid);
}

#[test]
fn a_payer_who_cannot_reserve_the_fee_is_skipped_and_not_marked() {
    let mut chain = Chain::genesis();
    let poor = user(3);
    let tx = poor.tx(register_call(7, BOND_7), 0, details());
    let receipt = run(&mut chain, 7, &tx);
    assert!(matches!(
        skip_reason(&receipt),
        TxProcessingError::CannotReserveGas(_)
    ));
    assert_untouched(&chain, &poor);
}

/// The preferred sequencer's batch, run first in DA order, leaves less of the slot than
/// `max_forced_tx_gas`.
#[test]
fn a_slot_without_the_forced_gas_ignores_the_registration() {
    const BLOCK_GAS: u64 = 2_000_000_000;
    let mut config = config(CHAIN_ID);
    let gas = |value| GasUnit::from([value; 2]);
    config.fee_params.params = FeeParams::new(
        gas(BLOCK_GAS),
        gas(1_000_000_000),
        gas(1_000_000_000),
        price(1),
        48,
        2,
        Percent::new(10).unwrap(),
    )
    .unwrap();
    let burn = user(A).tx(
        probe_call(ProbeCall::Burn {
            gas: [1_200_000_000; 2],
        }),
        0,
        TxDetails {
            max_fee: Amount::new(100_000_000_000),
            ..details()
        },
    );
    let tx = registration(details());

    let mut alone = Chain::with_config(config.clone());
    only(&run(&mut alone, 7, &tx));
    assert_eq!(sequencer_stake(&alone.storage, 7), Some(BOND_7));

    let mut chain = Chain::with_config(config);
    let output = chain.next(Blobs::batches(vec![
        blob(1, 0, txs(vec![burn])),
        forced_blob(2, 7, &tx),
    ]));
    assert!(matches!(
        output.batch_receipts[0].tx_receipts[0].receipt,
        TxEffect::Successful(_)
    ));
    let receipt = &output.batch_receipts[1];
    assert_ignored(receipt);
    assert_eq!(receipt.inner.gas_used, gas(0));
    assert_eq!(receipt.ignored_tx_receipts[0].ignored.gas_used, gas(0));
    assert_eq!(balance(&chain.storage, user(B).address()), FUNDS);
    assert!(!marked(&chain.storage, &user(B)));
    assert_eq!(sequencer_stake(&chain.storage, 7), None);
}

/// A gas limit at the authenticator's static bound covers authentication and settlement only:
/// the payer pays what the meter could take, and nobody pays the rest.
#[test]
fn a_forced_gas_limit_at_the_static_bound_runs_out_of_gas() {
    let limited = |limit| {
        registration(TxDetails {
            gas_limit: Some(limit),
            ..details()
        })
    };
    let refused = run(&mut Chain::genesis(), 7, &limited(GasUnit::from([1; 2])));
    let TxProcessingError::AuthenticationFailed(error) = skip_reason(&refused) else {
        panic!("not refused at authentication");
    };
    let needed = error.split("needs, GasUnit[").nth(1).unwrap();
    let mut needed = needed
        .split(']')
        .next()
        .unwrap()
        .split(", ")
        .map(|gas| gas.parse::<u64>().unwrap());
    let needed = GasUnit::from([needed.next().unwrap(), needed.next().unwrap()]);

    let mut chain = Chain::genesis();
    let receipt = run(&mut chain, 7, &limited(needed));
    assert!(
        matches!(skip_reason(&receipt), TxProcessingError::OutOfGas(_)),
        "{:?}",
        receipt.tx_receipts[0].receipt
    );
    assert!(value(gas_used(only(&receipt))) > value(needed));
    let paid = FUNDS - balance(&chain.storage, user(B).address());
    assert!(paid > 0 && paid <= value(needed), "{paid}");
    // Only the payer's share reached the operator: nobody made up the shortfall.
    assert_eq!(balance(&chain.storage, addr(OP)), paid - paid / 10);
    assert_eq!(stake(&chain.storage), BOND);
    assert!(marked(&chain.storage, &user(B)));
}

/// P8-47, P8-76.
#[test]
fn a_forced_registration_is_ignored_without_a_fact_of_the_chain() {
    for fact in [Fact::ChainId, Fact::BlockTime, Fact::ForcedGas] {
        let mut chain = Chain::genesis();
        set_missing(Some(fact));
        let receipt = run(&mut chain, 7, &registration(details()));
        set_missing(None);
        assert_ignored(&receipt);
        assert_untouched(&chain, &user(B));
    }
}

/// The registered sequencer can sequence from the next slot on.
#[test]
fn the_new_sequencer_posts_batches() {
    let mut chain = Chain::genesis();
    run(
        &mut chain,
        7,
        &user(B).tx(register_call(7, BOND), 0, details()),
    );
    let tx = user(A).tx(transfer(addr(T), 5), 0, details());
    let output = chain.next(Blobs::batches(vec![blob(2, 7, txs(vec![tx]))]));
    assert!(matches!(
        output.batch_receipts[0].tx_receipts[0].receipt,
        TxEffect::Successful(_)
    ));
    assert_eq!(balance(&chain.storage, addr(T)), 5);
}
