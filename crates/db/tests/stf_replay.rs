//! Native root == guest root through the state transition function (Phase 8 S13): random slots of
//! the production runtime, executed natively on [`NomtProverStorage`] and committed slot after
//! slot, each replayed on [`NomtVerifierStorage`] from its witness alone.

// The runtime tests' genesis, keys and slots (their transactions do not depend on the storage).
#[path = "../../runtime/tests/common/mod.rs"]
mod common;

use common::chain::header;
use common::slots::{Kind, Workload, fund};
use common::{Address_, DEVNET};
use proptest::prelude::*;
use selendra_db::NomtProverStorage;
use selendra_db::harness::{TestDbs, TestStorage as Prover};
use selendra_interface::common::SlotNumber;
use selendra_interface::da::RelevantBlobIters;
use selendra_interface::stf::{ApplySlotOutput, ExecutionContext, StateTransitionFunction};
use selendra_mock_da::{MockAddress, MockBlob, MockDaSpec};
use selendra_mock_zkvm::MockZkvm;
use selendra_modules_api::{KernelStateAccessor, SelendraSpec, Spec, TxEffect};
use selendra_runtime::{SelendraRuntime, SelendraRuntimeGenesisConfig};
use selendra_state::namespaces::{CompileTimeNamespace, ProvableCompileTimeNamespace};
use selendra_state::{
    ArrayWitness, NativeStorage, NodeLeafAndMaybeValue, NomtVerifierStorage, ProofOutput, SlotKey,
    SlotValue, StateAccesses, StateCheckpoint, StateStorageSpec, Storage, StorageProof,
    StorageRoot,
};
use selendra_stf::{GenesisParams, StfBlueprint};

type Native = SelendraSpec<MockDaSpec, MockZkvm, MockZkvm, Prover<StateStorageSpec>>;
type Replay = SelendraSpec<MockDaSpec, MockZkvm, MockZkvm, ReplayStorage>;
type Verifier = NomtVerifierStorage<StateStorageSpec>;
type Root = StorageRoot<StateStorageSpec>;
type Output<S> = ApplySlotOutput<<S as Spec>::Da, StfBlueprint<S, SelendraRuntime<S>>>;

/// [`NomtVerifierStorage`] as a [`NativeStorage`], which the state transition function asks of a
/// storage in a native build (P8-54). Test only: every native read panics, so a replay that
/// passes has read no Accessory and no historical state.
#[derive(Clone, Debug)]
struct ReplayStorage(Verifier);

impl Storage for ReplayStorage {
    type Hasher = <Verifier as Storage>::Hasher;
    type Witness = <Verifier as Storage>::Witness;
    type Proof = <Verifier as Storage>::Proof;
    type Root = <Verifier as Storage>::Root;
    type StateUpdate = <Verifier as Storage>::StateUpdate;
    type ChangeSet = <Verifier as Storage>::ChangeSet;

    const PRE_GENESIS_ROOT: Self::Root = <Verifier as Storage>::PRE_GENESIS_ROOT;

    fn put_in_witness(&self, value: Option<SlotValue>, witness: &Self::Witness) {
        self.0.put_in_witness(value, witness);
    }

    fn get_leaf<N: ProvableCompileTimeNamespace>(
        &self,
        key: &SlotKey,
        witness: &Self::Witness,
    ) -> Option<NodeLeafAndMaybeValue> {
        self.0.get_leaf::<N>(key, witness)
    }

    fn get<N: ProvableCompileTimeNamespace>(
        &self,
        key: &SlotKey,
        witness: &Self::Witness,
    ) -> Option<SlotValue> {
        self.0.get::<N>(key, witness)
    }

    fn compute_state_update(
        &self,
        state_accesses: StateAccesses,
        witness: &Self::Witness,
        prev_state_root: Self::Root,
    ) -> anyhow::Result<(Self::Root, Self::StateUpdate)> {
        self.0
            .compute_state_update(state_accesses, witness, prev_state_root)
    }

    fn materialize_changes(self, state_update: Self::StateUpdate) -> Self::ChangeSet {
        self.0.materialize_changes(state_update);
    }

    fn open_proof(
        state_root: Self::Root,
        proof: StorageProof<Self::Proof>,
    ) -> anyhow::Result<(SlotKey, Option<SlotValue>)> {
        Verifier::open_proof(state_root, proof)
    }
}

fn no_native<T>() -> T {
    panic!("a replay reads no native state")
}

type Pairs = std::iter::Empty<(SlotKey, SlotValue)>;

impl NativeStorage for ReplayStorage {
    fn latest_version(&self) -> SlotNumber {
        no_native()
    }

    fn latest_version_unbound(&self) -> SlotNumber {
        no_native()
    }

    fn get_historical<N: ProvableCompileTimeNamespace>(
        &self,
        _key: &SlotKey,
        _version: Option<SlotNumber>,
        _witness: &Self::Witness,
    ) -> anyhow::Result<Option<SlotValue>> {
        no_native()
    }

    fn get_leaf_historical<N: ProvableCompileTimeNamespace>(
        &self,
        _key: &SlotKey,
        _version: Option<SlotNumber>,
        _witness: &Self::Witness,
    ) -> anyhow::Result<Option<NodeLeafAndMaybeValue>> {
        no_native()
    }

    fn get_accessory(&self, _key: &SlotKey) -> Option<SlotValue> {
        no_native()
    }

    fn get_accessory_historical(
        &self,
        _key: &SlotKey,
        _version: Option<SlotNumber>,
    ) -> anyhow::Result<Option<SlotValue>> {
        no_native()
    }

    fn get_with_proof<N: ProvableCompileTimeNamespace>(
        &self,
        _key: SlotKey,
    ) -> anyhow::Result<ProofOutput<Self>> {
        no_native()
    }

    fn get_root_hash(&self, _version: SlotNumber) -> Option<Self::Root> {
        no_native()
    }

    fn get_root_hash_unbound(&self, _version: SlotNumber) -> Option<Self::Root> {
        no_native()
    }

    fn get_unbound<N: CompileTimeNamespace>(&self, _key: SlotKey) -> Option<SlotValue> {
        no_native()
    }

    fn get_accessory_unbound(
        &self,
        _key: SlotKey,
        _max_version: Option<SlotNumber>,
    ) -> anyhow::Result<Option<SlotValue>> {
        no_native()
    }

    fn maybe_iter_user_values_with_prefix(
        &self,
        _prefix: SlotKey,
        _cursor: Option<SlotKey>,
    ) -> anyhow::Result<Option<impl Iterator<Item = (SlotKey, SlotValue)>>> {
        no_native::<anyhow::Result<Option<Pairs>>>()
    }

    fn maybe_iter_kernel_values_with_prefix(
        &self,
        _prefix: SlotKey,
        _cursor: Option<SlotKey>,
    ) -> anyhow::Result<Option<impl Iterator<Item = (SlotKey, SlotValue)>>> {
        no_native::<anyhow::Result<Option<Pairs>>>()
    }
}

fn apply<S>(
    number: u64,
    pre_state_root: Root,
    pre_state: S::Storage,
    witness: ArrayWitness,
    mut blobs: Vec<MockBlob>,
) -> Output<S>
where
    S: Spec<Da = MockDaSpec, Address = Address_>,
    S::Storage: NativeStorage<Root = Root, Witness = ArrayWitness>,
    SelendraRuntime<S>: selendra_modules_api::Runtime<S>,
{
    StfBlueprint::<S, SelendraRuntime<S>>::new().apply_slot(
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

/// Runs `kinds` slot after slot, committing each, and replays each from its witness. Returns
/// the databases and each slot's transaction effects.
fn run(kinds: &[Kind]) -> (TestDbs<StateStorageSpec>, Vec<Vec<TxEffect<Native>>>) {
    let mut dbs = TestDbs::<StateStorageSpec>::new();
    let mut config: SelendraRuntimeGenesisConfig<Native> = serde_json::from_str(DEVNET).unwrap();
    fund(&mut config);
    let (genesis_root, change_set) = StfBlueprint::<Native, SelendraRuntime<Native>>::new()
        .init_chain(
            &header(0),
            dbs.storage(selendra_db::WitnessMode::Off),
            GenesisParams {
                runtime: config,
                genesis_slot_number: 0,
            },
        )
        .unwrap();
    dbs.commit(change_set);
    assert_eq!(dbs.root(), genesis_root);

    let mut workload = Workload::default();
    let mut effects = Vec::new();
    for (number, kind) in (1..).zip(kinds) {
        let blobs = workload.blobs(*kind);
        let pre_state_root = dbs.root();
        let storage: NomtProverStorage<_, _> = dbs.storage(selendra_db::WitnessMode::On);
        let native = apply::<Native>(
            number,
            pre_state_root,
            storage,
            ArrayWitness::default(),
            blobs.clone(),
        );
        assert!(!native.witness.is_empty());
        let replayed = apply::<Replay>(
            number,
            pre_state_root,
            ReplayStorage(Verifier::new()),
            native.witness,
            blobs,
        );
        assert_eq!(
            replayed.state_root, native.state_root,
            "slot {number}, {kind:?}"
        );
        assert!(replayed.witness.is_empty());
        assert_eq!(
            serde_json::to_value(&replayed.batch_receipts).unwrap(),
            serde_json::to_value(&native.batch_receipts).unwrap()
        );
        effects.push(
            native
                .batch_receipts
                .iter()
                .flat_map(|batch| &batch.tx_receipts)
                .map(|receipt| receipt.receipt.clone())
                .collect(),
        );
        dbs.commit(native.change_set);
        assert_eq!(dbs.root(), native.state_root);
    }
    (dbs, effects)
}

/// P8-102: the slots' transactions run, the forced registration included, so the replays compare
/// more than skipped transactions.
#[test]
fn successful_transactions_replay_on_the_nomt_verifier() {
    let (dbs, effects) = run(&[
        Kind::Transfer,
        Kind::EthTransfer,
        Kind::ForcedRegister,
        Kind::Transfer,
    ]);
    for (slot, effects) in (1..).zip(&effects) {
        assert!(
            matches!(effects[..], [TxEffect::Successful(_)]),
            "slot {slot}: {effects:?}"
        );
    }
    let mut checkpoint = StateCheckpoint::new(dbs.storage(selendra_db::WitnessMode::Off));
    let mut state = KernelStateAccessor::<Native>::new(&mut checkpoint);
    // The first forced registration's sequencer.
    let registered = SelendraRuntime::<Native>::default()
        .sequencer_registry
        .known_sequencer(&MockAddress::new([100; 32]), &mut state)
        .unwrap();
    assert!(registered.is_some());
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

    #[test]
    fn random_slots_replay_on_the_nomt_verifier(kinds in kinds()) {
        run(&kinds);
    }
}
