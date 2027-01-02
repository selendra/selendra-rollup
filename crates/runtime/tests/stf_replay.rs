//! The production runtime's slots replayed from their witnesses (Phase 8 S13): mixed blobs,
//! random sequences of them, [`StateTransitionVerifier::run_block`] through the mock zkVM's
//! guest, and the switch to Zk mode.

mod common;

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

use common::chain::*;
use common::slots::*;
use common::*;
use proptest::prelude::*;
use selendra_bank::GAS_TOKEN_ID;
use selendra_interface::common::RollupHeight;
use selendra_interface::da::{BlockHeaderTrait, DaProof, RelevantBlobs, RelevantProofs};
use selendra_interface::stf::StateTransitionVerifier;
use selendra_interface::zk::{
    StateTransitionPublicData, StateTransitionWitness, StateTransitionWitnessWithAddress, ZkvmGuest,
};
use selendra_mock_da::{MockBlob, MockDaSpec, MockDaVerifier};
use selendra_mock_zkvm::{MockZkGuest, MockZkVerifier};
use selendra_modules_api::{EncodeCall, OperatingMode, TxEffect};
use selendra_operating_mode::{MIN_MODE_SWITCH_LEAD, OperatingModeModule};
use selendra_state::test_storage::TestStorage;
use selendra_state::{ArrayWitness, StateCheckpoint};

fn chain() -> Chain {
    let mut config = devnet();
    fund(&mut config);
    Chain::new(config)
}

fn assert_successful(output: &Output) {
    let effects = effects(output);
    assert!(
        matches!(effects[..], [TxEffect::Successful(_)]),
        "{effects:?}"
    );
}

/// Every kind of blob, replayed with equal receipts.
#[test]
fn mixed_slots_replay_with_equal_receipts() {
    let mut chain = chain();
    let mut workload = Workload::default();
    assert_successful(&chain.next(workload.blobs(Kind::Transfer)));
    assert_successful(&chain.next(workload.blobs(Kind::EthTransfer)));
    let registration = chain.next(workload.blobs(Kind::ForcedRegister));
    assert_successful(&registration);
    chain.next(workload.blobs(Kind::Empty));
    chain.next(workload.blobs(Kind::Garbage));
    let bad = chain.next(workload.blobs(Kind::BadSignature));
    assert!(matches!(effects(&bad)[..], [TxEffect::Skipped(_)]));
    assert_successful(&chain.next(workload.blobs(Kind::Transfer)));
    assert_eq!(balance(&chain.storage, user(8).address()), 2 * SEL);
}

/// P8-101: a slot without a batch leaves the visible slot behind; the next batch catches it up,
/// so the forced registration runs in its own slot.
#[test]
fn a_forced_registration_runs_after_a_slot_without_a_batch() {
    let mut chain = chain();
    let mut workload = Workload::default();
    chain.next(workload.blobs(Kind::Empty));
    assert_successful(&chain.next(workload.blobs(Kind::ForcedRegister)));
}

fn kinds() -> impl Strategy<Value = Vec<Kind>> {
    let kind = prop_oneof![
        Just(Kind::Transfer),
        Just(Kind::EthTransfer),
        Just(Kind::BadSignature),
        Just(Kind::ForcedRegister),
        Just(Kind::Garbage),
        Just(Kind::Empty),
    ];
    proptest::collection::vec(kind, 1..6)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(16))]

    /// Native root == the root of a replay from the witness alone, slot by slot, for random
    /// slots; receipts equal.
    #[test]
    fn random_slots_replay_from_their_witnesses(kinds in kinds()) {
        let mut chain = chain();
        let mut workload = Workload::default();
        for kind in kinds {
            chain.next(workload.blobs(kind));
        }
    }
}

type Hint = StateTransitionWitnessWithAddress<Address_, Root, ArrayWitness, MockDaSpec>;

/// The mock guest behind a handle, so that its committed output can be read after
/// `run_block`, which takes the guest by value.
struct SharedGuest(Arc<MockZkGuest>);

impl ZkvmGuest for SharedGuest {
    type Verifier = MockZkVerifier;

    fn read_from_host<T: serde::de::DeserializeOwned>(&self) -> T {
        self.0.read_from_host()
    }

    fn commit<T: borsh::BorshSerialize>(&self, item: &T) {
        self.0.commit(item);
    }
}

/// Runs `hint` through the verifier; the guest's committed output.
fn run_block(hint: &Hint) -> Vec<u8> {
    let guest = Arc::new(MockZkGuest::with_hint(hint).unwrap());
    StateTransitionVerifier::new(Stf::new(), MockDaVerifier)
        .run_block(SharedGuest(guest.clone()), TestStorage::Verifier)
        .unwrap();
    guest.take_committed_bytes()
}

/// The witness's hints.
fn hints(witness: &ArrayWitness) -> Vec<Vec<u8>> {
    borsh::from_slice(&borsh::to_vec(witness).unwrap()).unwrap()
}

#[test]
fn run_block_commits_the_native_state_transition() {
    let mut chain = chain();
    let mut workload = Workload::default();
    chain.next(workload.blobs(Kind::EthTransfer));
    let blobs: Vec<MockBlob> = workload.blobs(Kind::Transfer);
    let initial_state_root = chain.root;
    let native = chain.run(blobs.clone());
    assert_successful(&native);
    let header = header(chain.slot);
    let proof = || DaProof {
        inclusion_proof: [0; 32],
        completeness_proof: (),
    };
    let hint = |witness: Vec<Vec<u8>>, final_state_root: Root| Hint {
        stf_witness: StateTransitionWitness {
            initial_state_root,
            final_state_root,
            da_block_header: header.clone(),
            relevant_proofs: RelevantProofs {
                batch: proof(),
                proof: proof(),
            },
            relevant_blobs: RelevantBlobs {
                proof_blobs: Vec::new(),
                batch_blobs: blobs.clone(),
            },
            witness: ArrayWitness::from_hints(witness),
            slot_number: native.slot_number,
        },
        prover_address: user(9).address(),
    };
    let witness = hints(&native.witness);

    let committed = run_block(&hint(witness.clone(), native.state_root));
    let public: StateTransitionPublicData<Address_, MockDaSpec, Root> =
        borsh::from_slice(&committed).unwrap();
    assert_eq!(
        public,
        StateTransitionPublicData {
            initial_state_root,
            final_state_root: native.state_root,
            slot_number: native.slot_number,
            slot_hash: header.hash(),
            prover_address: user(9).address(),
        }
    );
    // The hint's `final_state_root` is not checked: the committed root is the computed one.
    assert_eq!(
        run_block(&hint(witness.clone(), initial_state_root)),
        committed
    );

    // A hint short of one witness entry is refused by a panic: no proof.
    let mut short = witness;
    short.pop();
    let short = hint(short, native.state_root);
    let panic = catch_unwind(AssertUnwindSafe(|| run_block(&short))).unwrap_err();
    let message = panic.downcast_ref::<String>().cloned().unwrap_or_default();
    assert!(message.contains("invalid witness"), "{message}");
}

/// The Operator to Zk switch, scheduled by the admin and applied at its height. The slots that
/// schedule it and those around its activation are replayed.
#[test]
fn the_mode_switch_replays() {
    let admin = user(7);
    let mut config = devnet();
    fund(&mut config);
    config.governance.admin = admin.address();
    let mut chain = Chain::new(config);
    let mut workload = Workload::default();
    let activate_at = MIN_MODE_SWITCH_LEAD + 10;
    let call = <Rt as EncodeCall<OperatingModeModule<S>>>::to_decodable(
        selendra_operating_mode::CallMessage::ScheduleSwitch {
            activate_at: RollupHeight::new(activate_at),
        },
    );
    chain.next(workload.blobs(Kind::Empty));
    let scheduled = chain.next(vec![preferred_blob(1, 0, vec![admin.tx(call)])]);
    assert_successful(&scheduled);

    let pool = Rt::default().prover_incentives.reward_pool();
    let shares = |chain: &Chain| {
        let mut checkpoint = StateCheckpoint::new(chain.storage.clone());
        let rt = Rt::default();
        (
            rt.bank
                .balance_of(pool, &GAS_TOKEN_ID, &mut checkpoint)
                .unwrap()
                .0,
            rt.operating_mode.mode(&mut checkpoint).unwrap(),
        )
    };
    // One rollup block per preferred batch, so the height follows the sequence number.
    let mut sequence_number = 1;
    let mut nonce = 1;
    while scheduled.rollup_height.get() + sequence_number < activate_at + 1 {
        let height = scheduled.rollup_height.get() + sequence_number;
        let id = u8::try_from(sequence_number % 200).unwrap();
        // The blocks around the switch run a transfer, whose base fee shows who is paid.
        if height + 2 >= activate_at {
            let tx = admin.tx_at(transfer(user(8).address(), 1), details(), nonce);
            nonce += 1;
            let (before, _) = shares(&chain);
            let output = chain.next(vec![preferred_blob(id, sequence_number, vec![tx])]);
            assert_successful(&output);
            let (after, mode) = shares(&chain);
            if output.rollup_height.get() < activate_at {
                assert_eq!((mode, after - before), (OperatingMode::Operator, 0));
            } else {
                assert_eq!(mode, OperatingMode::Zk);
                assert!(after > before);
            }
        } else {
            chain.run(vec![preferred_blob(id, sequence_number, Vec::new())]);
        }
        sequence_number += 1;
    }
    assert_eq!(shares(&chain).1, OperatingMode::Zk);
}
