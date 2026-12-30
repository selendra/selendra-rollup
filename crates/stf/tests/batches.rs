//! A registered sequencer's batches: each transaction's receipt, what it costs whom, and the
//! escrow's return (the sequencer's stake).

mod common;

use std::cell::Cell;

use common::probe::{ProbeCall, take_contexts};
use common::*;
#[cfg(feature = "native")]
use selendra_bank::{Bank, Coins, GAS_TOKEN_ID, TokenHolder};
#[cfg(feature = "native")]
use selendra_interface::stf::StoredEvent;
use selendra_interface::stf::{BatchReceipt, FullyBakedTx, TransactionReceipt};
#[cfg(feature = "native")]
use selendra_modules_api::ModuleInfo;
use selendra_modules_api::transaction::{PriorityFeeBips, TxDetails};
use selendra_modules_api::{
    Amount, BatchSequencerReceipt, ChainInfo, GasUnit, KernelStateAccessor,
    MAX_SEQUENCER_EXEC_GAS_PER_TX, SlotGasMeter, Spec, TxEffect, TxProcessingError,
    TxReceiptContents,
};
use selendra_state::test_storage::TestStorage;
use selendra_state::{BorshCodec, Prefix, StateCheckpoint, StateValue};

/// The block's base fee, per dimension.
const PRICE: u128 = 10;

type Receipt = TransactionReceipt<TxReceiptContents<S>>;
type Batch = BatchReceipt<BatchSequencerReceipt<S>, TxReceiptContents<S>>;

thread_local! {
    /// What blob selection charged the last [`run`]'s blob for its decoding.
    static DECODING: Cell<u128> = const { Cell::new(0) };
}

/// The decoding charge of the last [`run`]'s blob. The sequencer's stake paid it, and the same
/// slot's block burned it (D6), so it is no longer in [`stake`].
fn decoding() -> u128 {
    DECODING.get()
}

/// The one batch of `txs`, run in the chain's next slot.
fn run(chain: &mut Chain, list: Vec<FullyBakedTx>) -> Batch {
    let id = u8::try_from(chain.slot).unwrap() + 1;
    let data = txs(list);
    let per_byte = value(<S as Spec>::GAS_SCHEDULE.state.decode_per_byte);
    DECODING.set(per_byte * u128::try_from(data.len()).unwrap());
    let mut output = chain.next(Blobs::batches(vec![blob(id, 0, data)]));
    assert_eq!(output.batch_receipts.len(), 1);
    output.batch_receipts.remove(0)
}

/// The SEL the gas of `gas` costs at the block's price.
fn value(gas: GasUnit<2>) -> u128 {
    let [a, b]: [u64; 2] = gas.into();
    (u128::from(a) + u128::from(b)) * PRICE
}

fn gas_used(receipt: &Receipt) -> GasUnit<2> {
    match &receipt.receipt {
        TxEffect::Successful(contents) => contents.gas_used,
        TxEffect::Reverted(contents) => contents.gas_used,
        TxEffect::Skipped(contents) => contents.gas_used,
    }
}

fn skip_reason(receipt: &Receipt) -> &TxProcessingError {
    match &receipt.receipt {
        TxEffect::Skipped(contents) => &contents.error,
        other => panic!("not skipped: {other:?}"),
    }
}

fn is_successful(receipt: &Receipt) -> bool {
    matches!(receipt.receipt, TxEffect::Successful(_))
}

fn calls(storage: &TestStorage) -> u64 {
    let mut checkpoint = StateCheckpoint::new(storage.clone());
    Rt::<S>::default()
        .probe
        .calls
        .get(&mut checkpoint)
        .unwrap()
        .unwrap_or(0)
}

/// Asserts that the transaction was skipped, that the sequencer paid exactly its gas, and that the
/// operator got its share (90 %: 10 % is burned); returns the penalty.
fn assert_penalized(before: &Chain, after: &Chain, receipt: &Batch) -> u128 {
    let tx = &receipt.tx_receipts[0];
    let penalty = value(gas_used(tx));
    assert!(penalty > 0);
    assert_eq!(
        receipt.inner.outcome.rewards.accumulated_penalty().0,
        penalty
    );
    assert_eq!(receipt.inner.outcome.rewards.accumulated_reward().0, 0);
    assert_eq!(
        stake(&after.storage) + decoding(),
        stake(&before.storage) - penalty
    );
    assert_eq!(
        balance(&after.storage, addr(OP)) - balance(&before.storage, addr(OP)),
        penalty - penalty / 10
    );
    penalty
}

fn snapshot(chain: &Chain) -> Chain {
    Chain {
        root: chain.root,
        storage: chain.storage.clone(),
        slot: chain.slot,
    }
}

#[test]
fn a_valid_transaction_pays_its_fee_and_tips_the_sequencer() {
    let mut chain = Chain::genesis();
    let before = snapshot(&chain);
    let mut details = details();
    details.max_priority_fee_bips = PriorityFeeBips(1_000);
    let tx = user(A).tx(transfer(addr(T), 5), 0, details);
    let receipt = run(&mut chain, vec![tx.clone()]);

    let tx_receipt = &receipt.tx_receipts[0];
    assert!(is_successful(tx_receipt), "{:?}", tx_receipt.receipt);
    // Only a node keeps the events (the transfer emits one).
    assert_eq!(!tx_receipt.events.is_empty(), cfg!(feature = "native"));
    assert!(receipt.ignored_tx_receipts.is_empty());
    let gas = gas_used(tx_receipt);
    let fee = value(gas);
    let tip = fee / 10;
    assert_eq!(
        balance(&chain.storage, user(A).address()),
        FUNDS - 5 - fee - tip
    );
    assert_eq!(balance(&chain.storage, addr(T)), 5);
    assert_eq!(
        balance(&chain.storage, addr(OP)) - balance(&before.storage, addr(OP)),
        fee - fee / 10
    );
    // The escrow came back in full, with the tip.
    assert_eq!(
        stake(&chain.storage) + decoding(),
        stake(&before.storage) + tip
    );
    assert!(marked(&chain.storage, &user(A)));

    assert_eq!(receipt.inner.da_address, da(0));
    assert_eq!(receipt.inner.gas_price, price(PRICE));
    assert_eq!(receipt.inner.gas_used, gas);
    assert_eq!(receipt.inner.outcome.rewards.accumulated_reward().0, tip);
    assert_eq!(receipt.inner.outcome.rewards.accumulated_penalty().0, 0);
}

#[test]
fn a_bad_signature_is_penalized() {
    let mut chain = Chain::genesis();
    let before = snapshot(&chain);
    let good = user(A).tx(transfer(addr(T), 5), 0, details());
    // A byte of the signature, after the tag, the length and the version.
    let mut raw = borsh::to_vec(&good).unwrap();
    raw[10] ^= 1;
    let bad: FullyBakedTx = borsh::from_slice(&raw).unwrap();
    let receipt = run(&mut chain, vec![bad]);
    assert!(matches!(
        skip_reason(&receipt.tx_receipts[0]),
        TxProcessingError::AuthenticationFailed(_)
    ));
    assert_penalized(&before, &chain, &receipt);
    assert_eq!(balance(&chain.storage, user(A).address()), FUNDS);
    assert!(!marked(&chain.storage, &user(A)));
}

/// P8-70, D8: the penalty cannot be paid (here the operator's reward address is gone, corrupt
/// state): the transaction is skipped, no penalty is recorded and nobody's balance moves.
#[test]
fn a_failed_penalty_payment_records_no_penalty() {
    let mut chain = Chain::genesis();
    chain.storage = chain.storage.clone().commit_with(|state| {
        // `operator_incentives`' `reward_address`.
        let Ok(()) = StateValue::<<S as Spec>::Address>::with_codec(Prefix::new(7, 0), BorshCodec)
            .delete(state);
    });
    chain.root = chain.storage.root();
    let before = snapshot(&chain);
    let good = user(A).tx(transfer(addr(T), 5), 0, details());
    let mut raw = borsh::to_vec(&good).unwrap();
    raw[10] ^= 1;
    let receipt = run(&mut chain, vec![borsh::from_slice(&raw).unwrap()]);
    let tx = &receipt.tx_receipts[0];
    assert!(
        matches!(skip_reason(tx), TxProcessingError::SettlementFailed(_)),
        "{:?}",
        tx.receipt
    );
    assert_eq!(receipt.inner.outcome.rewards.accumulated_penalty().0, 0);
    assert_eq!(receipt.inner.gas_used, gas_used(tx));
    assert_eq!(stake(&chain.storage) + decoding(), stake(&before.storage));
    assert_eq!(
        balance(&chain.storage, addr(OP)),
        balance(&before.storage, addr(OP))
    );
}

/// P8-70: a successful transaction's receipt holds its events' keys and encodings (natively).
#[cfg(feature = "native")]
#[test]
fn a_receipt_stores_the_events_key_and_value() {
    let tx = user(A).tx(transfer(addr(T), 5), 0, details());
    let receipt = run(&mut Chain::genesis(), vec![tx]);
    let tx_receipt = &receipt.tx_receipts[0];
    // The runtime's event: the module's discriminant, then its event.
    let mut value = vec![<Bank<S> as ModuleInfo>::DISCRIMINANT];
    let event = selendra_bank::Event::<S>::TokenTransferred {
        from: TokenHolder::User(user(A).address()),
        to: TokenHolder::User(addr(T)),
        coins: Coins {
            amount: Amount::new(5),
            token_id: GAS_TOKEN_ID,
        },
        memo: None,
    };
    value.extend(borsh::to_vec(&event).unwrap());
    assert_eq!(
        tx_receipt.events,
        [StoredEvent::new(
            b"bank/TokenTransferred",
            &value,
            tx_receipt.tx_hash.0
        )]
    );
}

#[test]
fn a_replayed_transaction_is_penalized() {
    let mut chain = Chain::genesis();
    let tx = user(A).tx(transfer(addr(T), 5), 0, details());
    assert!(is_successful(
        &run(&mut chain, vec![tx.clone()]).tx_receipts[0]
    ));
    let before = snapshot(&chain);
    let receipt = run(&mut chain, vec![tx]);
    assert!(matches!(
        skip_reason(&receipt.tx_receipts[0]),
        TxProcessingError::CheckUniquenessFailed(_)
    ));
    assert_penalized(&before, &chain, &receipt);
    assert_eq!(balance(&chain.storage, addr(T)), 5);
}

#[test]
fn an_unfunded_sender_is_penalized_and_not_marked() {
    let mut chain = Chain::genesis();
    let before = snapshot(&chain);
    let poor = user(3);
    let tx = poor.tx(transfer(addr(T), 5), 0, details());
    let receipt = run(&mut chain, vec![tx.clone()]);
    assert!(matches!(
        skip_reason(&receipt.tx_receipts[0]),
        TxProcessingError::CannotReserveGas(_)
    ));
    assert_penalized(&before, &chain, &receipt);
    assert!(!marked(&chain.storage, &poor));

    // Funded, it runs.
    let fund = user(A).tx(transfer(poor.address(), 2_000_000_000), 0, details());
    let receipt = run(&mut chain, vec![fund, tx]);
    assert!(receipt.tx_receipts.iter().all(is_successful));
    assert_eq!(balance(&chain.storage, addr(T)), 5);
}

#[test]
fn a_failing_call_is_reverted_and_charged() {
    let mut chain = Chain::genesis();
    let before = snapshot(&chain);
    let tx = user(A).tx(probe_call(ProbeCall::Fail), 0, details());
    let receipt = run(&mut chain, vec![tx]);
    let tx_receipt = &receipt.tx_receipts[0];
    assert!(matches!(tx_receipt.receipt, TxEffect::Reverted(_)));
    assert!(tx_receipt.events.is_empty());
    assert_eq!(calls(&chain.storage), 0);
    let fee = value(gas_used(tx_receipt));
    assert_eq!(balance(&chain.storage, user(A).address()), FUNDS - fee);
    assert_eq!(stake(&chain.storage) + decoding(), stake(&before.storage));
    assert!(marked(&chain.storage, &user(A)));
}

/// D8: the settlement cannot pay, so the transaction's writes are dropped, and nobody pays.
/// P8-63: the slot is still charged the call's gas, not only the pre-execution gas.
#[test]
fn a_failed_settlement_drops_the_transaction() {
    let mut chain = Chain::genesis();
    let before = snapshot(&chain);
    let tx = user(A).tx(probe_call(ProbeCall::Drain), 0, details());
    let next = user(B).tx(probe_call(ProbeCall::Record), 0, details());
    let receipt = run(&mut chain, vec![tx, next]);
    assert!(matches!(
        skip_reason(&receipt.tx_receipts[0]),
        TxProcessingError::SettlementFailed(_)
    ));
    assert!(is_successful(&receipt.tx_receipts[1]));
    // The skipped transaction's receipt holds its pre-execution gas; the batch's holds all its
    // meter used.
    let [batch, pre_exec, next]: [[u64; 2]; 3] = [
        receipt.inner.gas_used,
        gas_used(&receipt.tx_receipts[0]),
        gas_used(&receipt.tx_receipts[1]),
    ]
    .map(Into::into);
    for d in 0..2 {
        assert!(batch[d] > pre_exec[d] + next[d]);
    }
    assert_eq!(receipt.inner.outcome.rewards.accumulated_penalty().0, 0);
    assert_eq!(calls(&chain.storage), 1);
    assert_eq!(balance(&chain.storage, user(A).address()), FUNDS);
    assert!(!marked(&chain.storage, &user(A)));
    assert_eq!(stake(&chain.storage) + decoding(), stake(&before.storage));
}

/// A genesis whose preferred sequencer's budget is a little above what one transaction may use.
fn small_blocks() -> Chain {
    let mut config = config(CHAIN_ID);
    config.fee_params.params = fee_params(BLOCK_GAS);
    Chain::with_config(config)
}

const BLOCK_GAS: u64 = 2_000_000_000;

/// P8-62: a transaction starts only if the sequencer's remaining slot gas is at least
/// `MAX_SEQUENCER_EXEC_GAS_PER_TX` in every dimension. Below it in one, the rest of the batch is
/// ignored, without a penalty.
#[test]
fn a_slot_below_a_transactions_worst_case_ignores_the_rest_of_the_batch() {
    let budget: [u64; 2] = SlotGasMeter::<S>::new(GasUnit::from([BLOCK_GAS; 2]), Some(da(0)))
        .remaining_slot_gas(&da(0))
        .into();
    let max = MAX_SEQUENCER_EXEC_GAS_PER_TX;
    let burn = |gas| {
        let details = TxDetails {
            max_fee: Amount::new(100_000_000_000),
            ..details()
        };
        user(A).tx(probe_call(ProbeCall::Burn { gas }), 0, details)
    };
    // What the transaction uses besides what it burns.
    let base: [u64; 2] =
        gas_used(&run(&mut small_blocks(), vec![burn([0; 2])]).tx_receipts[0]).into();
    // The burn that leaves exactly `max` in both dimensions.
    let exact = [0, 1].map(|d| budget[d] - max[d] - base[d]);
    let later = |nonce| user(B).tx(probe_call(ProbeCall::Record), nonce, details());

    let receipt = run(&mut small_blocks(), vec![burn(exact), later(0)]);
    assert_eq!(receipt.tx_receipts.len(), 2);
    assert!(receipt.tx_receipts.iter().all(is_successful));

    let mut chain = small_blocks();
    let before = snapshot(&chain);
    let first = burn([exact[0] + 1, exact[1]]);
    let receipt = run(&mut chain, vec![first, later(0), later(1)]);

    assert_eq!(receipt.tx_receipts.len(), 1);
    assert!(is_successful(&receipt.tx_receipts[0]));
    let ignored: Vec<_> = receipt
        .ignored_tx_receipts
        .iter()
        .map(|receipt| (receipt.ignored.index, receipt.ignored.gas_used))
        .collect();
    assert_eq!(
        ignored,
        [(1, GasUnit::from([0; 2])), (2, GasUnit::from([0; 2]))]
    );
    assert_eq!(receipt.inner.outcome.rewards.accumulated_penalty().0, 0);
    assert_eq!(stake(&chain.storage) + decoding(), stake(&before.storage));
    assert!(!marked(&chain.storage, &user(B)));
}

#[test]
fn receipts_are_in_order_and_the_rewards_add_up() {
    let mut chain = Chain::genesis();
    let before = snapshot(&chain);
    let mut tipping = details();
    tipping.max_priority_fee_bips = PriorityFeeBips(1_000);
    let list = vec![
        user(A).tx(transfer(addr(T), 1), 0, tipping.clone()),
        user(A).tx(transfer(addr(T), 2), 7, details()),
        user(B).tx(transfer(addr(T), 3), 0, tipping),
    ];
    let receipt = run(&mut chain, list);
    let receipts = &receipt.tx_receipts;
    assert_eq!(receipts.len(), 3);
    assert!(is_successful(&receipts[0]) && is_successful(&receipts[2]));
    assert!(matches!(
        skip_reason(&receipts[1]),
        TxProcessingError::CheckUniquenessFailed(_)
    ));
    let tips = value(gas_used(&receipts[0])) / 10 + value(gas_used(&receipts[2])) / 10;
    let penalty = value(gas_used(&receipts[1]));
    let rewards = receipt.inner.outcome.rewards;
    assert_eq!(rewards.accumulated_reward().0, tips);
    assert_eq!(rewards.accumulated_penalty().0, penalty);
    assert_eq!(
        stake(&chain.storage) + decoding(),
        stake(&before.storage) + tips - penalty
    );
    let [a, b, c]: [[u64; 2]; 3] = [0, 1, 2].map(|i| gas_used(&receipts[i]).into());
    assert_eq!(
        receipt.inner.gas_used,
        GasUnit::from([a[0] + b[0] + c[0], a[1] + b[1] + c[1]])
    );
    assert_eq!(balance(&chain.storage, addr(T)), 4);
}

#[test]
fn a_call_sees_the_block_time_and_the_tip() {
    let mut chain = Chain::genesis();
    let mut details = details();
    details.max_priority_fee_bips = PriorityFeeBips(321);
    let tx = user(A).tx(probe_call(ProbeCall::Record), 0, details);
    assert!(is_successful(&run(&mut chain, vec![tx]).tx_receipts[0]));

    let mut checkpoint = StateCheckpoint::new(chain.storage.clone());
    let time = ChainInfo::block_timestamp(
        &Rt::<S>::default().chain_state,
        &mut KernelStateAccessor::<S>::new(&mut checkpoint),
    )
    .unwrap();
    assert_eq!(take_contexts(), [(time, 321)]);
}

/// P8-47: without the chain ID or the block time no transaction runs, and the escrow is returned
/// in full.
#[test]
fn a_batch_does_not_run_without_the_chain_id_or_the_block_time() {
    for fact in [Fact::ChainId, Fact::BlockTime] {
        let mut chain = Chain::genesis();
        let before = snapshot(&chain);
        set_missing(Some(fact));
        let tx = user(A).tx(probe_call(ProbeCall::Record), 0, details());
        let receipt = run(&mut chain, vec![tx]);
        set_missing(None);
        assert!(receipt.tx_receipts.is_empty());
        assert!(receipt.ignored_tx_receipts.is_empty());
        assert_eq!(receipt.inner.outcome.rewards.accumulated_penalty().0, 0);
        assert_eq!(stake(&chain.storage) + decoding(), stake(&before.storage));
        assert_eq!(calls(&chain.storage), 0);
    }
}

/// The reservation pays for less than the transaction's own checks used: the call does not run,
/// the user pays what its reservation covers and the sequencer pays the rest of the checks
/// (P8-66).
#[test]
fn a_refused_pre_execution_charge_is_penalized() {
    let mut chain = Chain::genesis();
    let before = snapshot(&chain);
    let tx = user(A).tx(
        probe_call(ProbeCall::Record),
        0,
        TxDetails {
            max_fee: Amount::new(100),
            ..details()
        },
    );
    let receipt = run(&mut chain, vec![tx]);
    assert!(matches!(
        skip_reason(&receipt.tx_receipts[0]),
        TxProcessingError::OutOfGas(_)
    ));
    let shortfall = value(gas_used(&receipt.tx_receipts[0])) - 100;
    assert!(shortfall > 0);
    assert_eq!(
        receipt.inner.outcome.rewards.accumulated_penalty().0,
        shortfall
    );
    assert_eq!(
        stake(&chain.storage) + decoding(),
        stake(&before.storage) - shortfall
    );
    assert_eq!(calls(&chain.storage), 0);
    assert_eq!(balance(&chain.storage, user(A).address()), FUNDS - 100);
}

/// D1 through the whole path: an Ethereum transfer with gas limit exactly 21,000 passes R3's
/// check and, its pre-execution gas charged to the call's meter first, succeeds and pays for
/// exactly 21,000.
#[test]
fn an_ethereum_transfer_with_gas_limit_21000_succeeds() {
    let sender = eth_address("0x7e5f4552091a69125d5dfcb7b8c2659029395bdf");
    let funds = 10_000_000_000_000_000_000;
    let mut config = config(CHAIN_ID);
    config
        .bank
        .gas_token_balances
        .push((sender, Amount::new(funds)));
    let mut chain = Chain::with_config(config);
    let receipt = run(&mut chain, vec![legacy_transfer()]);
    let tx = &receipt.tx_receipts[0];
    assert!(is_successful(tx), "{:?}", tx.receipt);
    assert_eq!(gas_used(tx), GasUnit::from([21_000; 2]));
    // A legacy transaction pays its gas price, 1 gwei: the base fee and the tip.
    assert_eq!(
        balance(&chain.storage, sender),
        funds - 1_000_000_000_000_000_000 - 21_000 * 1_000_000_000
    );
}

/// P8-66: a gas limit exactly at the authenticator's static bound covers authentication and
/// settlement, not the authorizer's metered checks. The user pays everything its limit covers,
/// and the sequencer only the shortfall: it cannot be made to pay for the whole pre-execution.
#[test]
fn a_gas_limit_at_the_static_bound_makes_the_user_pay_the_bound() {
    let limited = |limit| {
        let details = TxDetails {
            gas_limit: Some(limit),
            ..details()
        };
        user(A).tx(probe_call(ProbeCall::Record), 0, details)
    };
    // The bound, from the refusal of a gas limit below it.
    let refused = run(&mut Chain::genesis(), vec![limited(GasUnit::from([1; 2]))]);
    let TxProcessingError::AuthenticationFailed(error) = skip_reason(&refused.tx_receipts[0])
    else {
        panic!("not refused at authentication");
    };
    let needed = error.split("needs, GasUnit[").nth(1).unwrap();
    let mut needed = needed
        .split(']')
        .next()
        .unwrap()
        .split(", ")
        .map(|gas| gas.parse().unwrap());
    let bound = GasUnit::<2>::from([needed.next().unwrap(), needed.next().unwrap()]);

    let mut chain = Chain::genesis();
    let before = snapshot(&chain);
    let receipt = run(&mut chain, vec![limited(bound)]);
    let tx = &receipt.tx_receipts[0];
    assert!(
        matches!(skip_reason(tx), TxProcessingError::OutOfGas(_)),
        "{:?}",
        tx.receipt
    );
    let paid = value(bound);
    let shortfall = value(gas_used(tx)) - paid;
    assert!(shortfall > 0);
    let rewards = receipt.inner.outcome.rewards;
    assert_eq!(rewards.accumulated_penalty().0, shortfall);
    assert_eq!(rewards.accumulated_reward().0, 0);
    assert_eq!(balance(&chain.storage, user(A).address()), FUNDS - paid);
    assert_eq!(
        stake(&chain.storage) + decoding(),
        stake(&before.storage) - shortfall
    );
    let share = |value: u128| value - value / 10;
    assert_eq!(
        balance(&chain.storage, addr(OP)) - balance(&before.storage, addr(OP)),
        share(paid) + share(shortfall)
    );
    assert_eq!(receipt.inner.gas_used, gas_used(tx));
    assert!(marked(&chain.storage, &user(A)));
    assert_eq!(calls(&chain.storage), 0);
}
