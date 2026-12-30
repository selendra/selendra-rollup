//! The switch from Operator to Zk mode, end to end: the admin schedules it in a batch, the hook
//! applies it at its height, and the base fee goes to the provers' reward pool from that block on.

mod common;

use common::*;
use selendra_interface::common::RollupHeight;
use selendra_interface::stf::FullyBakedTx;
use selendra_modules_api::{Amount, EncodeCall, OperatingMode, TxEffect};
use selendra_operating_mode::{MIN_MODE_SWITCH_LEAD, OperatingModeModule};
use selendra_prover_incentives::ProverIncentives;
use selendra_state::StateCheckpoint;

/// The height the switch is scheduled for: the schedule runs in the block of slot 2.
const ACTIVATE_AT: u64 = MIN_MODE_SWITCH_LEAD + 10;

/// `A` is the governance admin.
fn chain() -> Chain {
    let mut config = config(CHAIN_ID);
    config.governance.admin = user(A).address();
    Chain::with_config(config)
}

fn prover_call(message: selendra_prover_incentives::CallMessage) -> Call {
    <Rt<S> as EncodeCall<ProverIncentives<S>>>::to_decodable(message)
}

/// The one batch of `list`, all of whose transactions succeed, in the next slot; the block's
/// base fee paid for them.
fn run(chain: &mut Chain, list: Vec<FullyBakedTx>) -> u128 {
    let id = u8::try_from(chain.slot % 200).unwrap() + 1;
    let output = chain.next(Blobs::batches(vec![blob(id, 0, txs(list))]));
    let receipt = &output.batch_receipts[0];
    let price: [Amount; 2] = receipt.inner.gas_price.into();
    receipt
        .tx_receipts
        .iter()
        .map(|tx| match &tx.receipt {
            TxEffect::Successful(contents) => {
                let gas: [u64; 2] = contents.gas_used.into();
                u128::from(gas[0]) * price[0].0 + u128::from(gas[1]) * price[1].0
            }
            other => panic!("not successful: {other:?}"),
        })
        .sum()
}

/// Slot 1 bonds `B` as a prover, slot 2 schedules the switch.
fn schedule(chain: &mut Chain) {
    run(
        chain,
        vec![user(B).tx(
            prover_call(selendra_prover_incentives::CallMessage::Register {
                amount: Amount::new(1_000),
            }),
            0,
            details(),
        )],
    );
    let switch = <Rt<S> as EncodeCall<OperatingModeModule<S>>>::to_decodable(
        selendra_operating_mode::CallMessage::ScheduleSwitch {
            activate_at: RollupHeight::new(ACTIVATE_AT),
        },
    );
    run(chain, vec![user(A).tx(switch, 0, details())]);
}

/// Empty slots up to and including slot `last` (a slot is a rollup block here).
fn advance_to(chain: &mut Chain, last: u64) {
    while chain.slot < last {
        chain.next(Blobs::default());
    }
}

fn mode(chain: &Chain) -> OperatingMode {
    let mut checkpoint = StateCheckpoint::new(chain.storage.clone());
    Rt::<S>::default()
        .operating_mode
        .mode(&mut checkpoint)
        .unwrap()
}

/// The operator's and the reward pool's balances.
fn shares(chain: &Chain) -> (u128, u128) {
    let pool = Rt::<S>::default().prover_incentives.reward_pool();
    (
        balance(&chain.storage, addr(OP)),
        holding(&chain.storage, pool),
    )
}

/// Runs a transfer in the next slot: what the operator and the pool got of its base fee.
fn transfer_shares(chain: &mut Chain, nonce: u64) -> (u128, u128, u128) {
    let (operator, pool) = shares(chain);
    let fee = run(
        chain,
        vec![user(B).tx(transfer(addr(T), 1), nonce, details())],
    );
    let (operator_after, pool_after) = shares(chain);
    (operator_after - operator, pool_after - pool, fee - fee / 10)
}

#[test]
fn the_switch_sends_the_base_fee_to_the_reward_pool() {
    let mut chain = chain();
    schedule(&mut chain);
    advance_to(&mut chain, ACTIVATE_AT - 2);
    let (operator, pool, share) = transfer_shares(&mut chain, 1);
    assert_eq!(mode(&chain), OperatingMode::Operator);
    assert_eq!((operator, pool), (share, 0));

    // The block of height `ACTIVATE_AT`.
    let (operator, pool, share) = transfer_shares(&mut chain, 2);
    assert_eq!(chain.slot, ACTIVATE_AT);
    assert_eq!(mode(&chain), OperatingMode::Zk);
    assert_eq!((operator, pool), (0, share));
}

#[test]
fn a_switch_without_a_bonded_prover_is_aborted() {
    let mut chain = chain();
    schedule(&mut chain);
    let exit = prover_call(selendra_prover_incentives::CallMessage::Exit {});
    run(&mut chain, vec![user(B).tx(exit, 1, details())]);
    advance_to(&mut chain, ACTIVATE_AT - 1);
    let (operator, pool, share) = transfer_shares(&mut chain, 2);
    assert_eq!(mode(&chain), OperatingMode::Operator);
    assert_eq!((operator, pool), (share, 0));

    let mut checkpoint = StateCheckpoint::new(chain.storage.clone());
    let module = Rt::<S>::default().operating_mode;
    assert_eq!(module.pending_switch(&mut checkpoint).unwrap(), None);
}
