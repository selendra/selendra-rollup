//! Two slots through the state transition function from the devnet genesis (with test accounts
//! funded): a native SEL transfer and an Ethereum transfer, carried by the preferred sequencer.
//! Native execution only; `stf_replay.rs` and `stf_tx.rs` replay slots from their witnesses.

mod common;

use common::*;
use selendra_bank::{Bank, Coins, GAS_TOKEN_ID};
use selendra_blob_storage::PreferredBatchData;
use selendra_interface::da::{RelevantBlobIters, Time};
use selendra_interface::stf::{ExecutionContext, FullyBakedTx, StateTransitionFunction};
use selendra_mock_da::{MockAddress, MockBlob, MockBlockHeader};
use selendra_modules_api::{
    Amount, ChainInfo, EncodeCall, GasPrice, KernelStateAccessor, TxEffect,
};
use selendra_state::test_storage::TestStorage;
use selendra_state::{ArrayWitness, StateCheckpoint, Storage};
use selendra_stf::{GenesisParams, StfBlueprint};

type Stf = StfBlueprint<S, Rt>;

const FUNDS: u128 = 100 * SEL;

fn header(number: u64) -> MockBlockHeader {
    let millis = 1_700_000_000_000 + i64::try_from(number).unwrap() * 20_000;
    MockBlockHeader::new(number, Time::from_millis(millis))
}

struct Chain {
    root: <TestStorage as Storage>::Root,
    storage: TestStorage,
    slot: u64,
}

impl Chain {
    /// Runs one slot holding the preferred sequencer's batch of `txs`, and returns the gas of
    /// each transaction, which must all succeed.
    fn run(&mut self, txs: Vec<FullyBakedTx>) -> Vec<[u64; 2]> {
        let data = PreferredBatchData {
            sequence_number: self.slot,
            visible_slots_to_advance: 1,
            timestamp: 0,
            txs,
        };
        self.slot += 1;
        // The devnet genesis' sequencer DA address.
        let mut blob = MockBlob::new(
            borsh::to_vec(&data).unwrap(),
            MockAddress::new([0; 32]),
            [u8::try_from(self.slot).unwrap(); 32],
        );
        blob.advance_all();
        let mut batches = [blob];
        let output = Stf::new().apply_slot(
            &self.root,
            self.storage.clone(),
            ArrayWitness::default(),
            &header(self.slot),
            RelevantBlobIters {
                proof_blobs: &mut [],
                batch_blobs: &mut batches[..],
            },
            ExecutionContext::Node,
        );
        self.root = output.state_root;
        self.storage = output.change_set.clone();
        output
            .batch_receipts
            .iter()
            .flat_map(|batch| &batch.tx_receipts)
            .map(|receipt| match &receipt.receipt {
                TxEffect::Successful(contents) => contents.gas_used.into(),
                other => panic!("the transaction failed: {other:?}"),
            })
            .collect()
    }

    fn base_fee(&self) -> [u128; 2] {
        let mut checkpoint = StateCheckpoint::new(self.storage.clone());
        let mut state = KernelStateAccessor::<S>::new(&mut checkpoint);
        let price: GasPrice<2> =
            ChainInfo::base_fee_per_gas(&Rt::default().chain_state, &mut state).unwrap();
        <[Amount; 2]>::from(price).map(|amount| amount.0)
    }
}

/// The fee of a transaction without a tip: the gas used at the block's base fee.
fn fee(gas: [u64; 2], price: [u128; 2]) -> u128 {
    u128::from(gas[0]) * price[0] + u128::from(gas[1]) * price[1]
}

#[test]
fn a_native_and_an_ethereum_transfer_run_from_the_devnet_genesis() {
    let sender = user(7);
    let recipient = user(8).address();
    let eth_recipient = [0x22; 20];
    let eth_recipient_address = format!("0x{}", "22".repeat(20)).parse().unwrap();
    let mut config = devnet();
    for account in [sender.address(), eth_sender()] {
        config
            .bank
            .gas_token_balances
            .push((account, Amount::new(FUNDS)));
    }
    let (root, storage) = Stf::new()
        .init_chain(
            &header(0),
            TestStorage::default(),
            GenesisParams {
                runtime: config,
                genesis_slot_number: 0,
            },
        )
        .unwrap();
    let mut chain = Chain {
        root,
        storage,
        slot: 0,
    };
    let initial_supply = supply(&chain.storage);
    let initial_stake = sequencer_stake(&chain.storage);
    // What has been burned: 10% of the base fees and the sequencer's blob decoding charges.
    let burned = |chain: &Chain, fees: &[u128]| {
        fees.iter().map(|fee| fee / 10).sum::<u128>()
            + (initial_stake - sequencer_stake(&chain.storage))
    };

    let call = <Rt as EncodeCall<Bank<S>>>::to_decodable(selendra_bank::CallMessage::Transfer {
        to: recipient,
        coins: Coins {
            amount: Amount::new(5 * SEL),
            token_id: GAS_TOKEN_ID,
        },
    });
    let gas = chain.run(vec![sender.tx(call)]);
    let [gas] = gas[..] else {
        panic!("one receipt: {gas:?}");
    };
    let native_fee = fee(gas, chain.base_fee());
    assert!(native_fee > 0);
    assert_eq!(balance(&chain.storage, recipient), 5 * SEL);
    assert_eq!(
        balance(&chain.storage, sender.address()),
        FUNDS - 5 * SEL - native_fee
    );
    assert_eq!(
        supply(&chain.storage),
        initial_supply - burned(&chain, &[native_fee])
    );

    let gas = chain.run(vec![eth_transfer(eth_recipient, SEL)]);
    let [gas] = gas[..] else {
        panic!("one receipt: {gas:?}");
    };
    let eth_fee = fee(gas, chain.base_fee());
    assert!(eth_fee > 0);
    assert_eq!(balance(&chain.storage, eth_recipient_address), SEL);
    assert_eq!(balance(&chain.storage, eth_sender()), FUNDS - SEL - eth_fee);
    assert_eq!(
        supply(&chain.storage),
        initial_supply - burned(&chain, &[native_fee, eth_fee])
    );
}
