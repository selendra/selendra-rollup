//! A chain on a [`TestStorage`], each slot run natively and then replayed from its witness alone
//! on the verifier storage, as the zk guest runs it.

use selendra_interface::da::{RelevantBlobIters, Time};
use selendra_interface::stf::{ApplySlotOutput, ExecutionContext, StateTransitionFunction};
use selendra_mock_da::{MockBlob, MockBlockHeader};
use selendra_modules_api::TxEffect;
use selendra_state::test_storage::TestStorage;
use selendra_state::{ArrayWitness, Storage};
use selendra_stf::{GenesisParams, StfBlueprint};

use super::*;

pub type Stf = StfBlueprint<S, Rt>;
pub type Root = <TestStorage as Storage>::Root;
pub type Output = ApplySlotOutput<<S as Spec>::Da, Stf>;

/// The header of DA slot `number` (genesis: 0), 20 s apart.
pub fn header(number: u64) -> MockBlockHeader {
    let millis = 1_700_000_000_000 + i64::try_from(number).unwrap() * 20_000;
    MockBlockHeader::new(number, Time::from_millis(millis))
}

pub fn apply(
    number: u64,
    pre_state_root: Root,
    pre_state: TestStorage,
    witness: ArrayWitness,
    mut blobs: Vec<MockBlob>,
) -> Output {
    Stf::new().apply_slot(
        &pre_state_root,
        pre_state,
        witness,
        &header(number),
        RelevantBlobIters {
            proof_blobs: &mut [],
            batch_blobs: blobs.as_mut_slice(),
        },
        ExecutionContext::Node,
    )
}

pub struct Chain {
    pub root: Root,
    pub storage: TestStorage,
    pub slot: u64,
}

impl Chain {
    pub fn new(config: Config) -> Self {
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
        Self {
            root,
            storage,
            slot: 0,
        }
    }

    /// Runs the next slot natively. The witness is left in the output, for a replay.
    pub fn run(&mut self, blobs: Vec<MockBlob>) -> Output {
        self.slot += 1;
        let output = apply(
            self.slot,
            self.root,
            self.storage.clone(),
            ArrayWitness::default(),
            blobs,
        );
        self.root = output.state_root;
        self.storage = output.change_set.clone();
        output
    }

    /// [`run`](Self::run), then replays the slot from its witness alone: the same root and
    /// receipts, and no hint left.
    pub fn next(&mut self, blobs: Vec<MockBlob>) -> Output {
        let pre_state_root = self.root;
        let mut output = self.run(blobs.clone());
        let witness = std::mem::take(&mut output.witness);
        let replayed = apply(
            self.slot,
            pre_state_root,
            TestStorage::Verifier,
            witness,
            blobs,
        );
        assert_same(&output, &replayed);
        output
    }
}

/// Everything a replay must reproduce. The chains here send no proof blobs, so the proof receipts
/// compared are empty; `selendra-stf`'s `a_slot_with_proofs_replays` compares real ones (P8-104).
fn assert_same(native: &Output, replayed: &Output) {
    assert_eq!(replayed.state_root, native.state_root);
    assert_eq!(json(replayed), json(native));
    assert_eq!(
        format!("{:?}", replayed.proof_receipts),
        format!("{:?}", native.proof_receipts)
    );
    assert_eq!(replayed.discarded_blobs, native.discarded_blobs);
    assert_eq!(replayed.rollup_height, native.rollup_height);
    assert_eq!(replayed.slot_number, native.slot_number);
    assert_eq!(
        replayed.refused_unmetered_writes,
        native.refused_unmetered_writes
    );
    assert!(replayed.witness.is_empty());
}

/// The batch receipts, every field.
fn json(output: &Output) -> serde_json::Value {
    serde_json::to_value(&output.batch_receipts).unwrap()
}

/// The effects of the slot's transactions, in order.
pub fn effects(output: &Output) -> Vec<TxEffect<S>> {
    output
        .batch_receipts
        .iter()
        .flat_map(|batch| &batch.tx_receipts)
        .map(|receipt| receipt.receipt.clone())
        .collect()
}
