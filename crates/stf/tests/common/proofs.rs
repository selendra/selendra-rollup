//! A chain whose roots are recorded, and the mock proofs built from them. The sequencer `SEQ`
//! is the prover: its proofs are blobs of `da(0)`.

use selendra_interface::common::SlotNumber;
use selendra_interface::da::BlockHeaderTrait;
use selendra_interface::stf::{InvalidProofError, ProofOutcome};
use selendra_interface::zk::CodeCommitmentTrait;
use selendra_interface::zk::aggregated_proof::{
    AggregatedProofPublicData, SerializedAggregatedProof,
};
use selendra_mock_da::{MockBlob, MockDaSpec};
use selendra_mock_zkvm::{MockCodeCommitment, MockProof};
use selendra_modules_api::transaction::TxDetails;
use selendra_modules_api::{Amount, Gas, OperatingMode, ProofBlob, ProofType, Spec};
use selendra_prover_incentives::ProverIncentives;
use selendra_state::StateCheckpoint;

use super::*;

/// The genesis prover's bond, the minimum bond and the proving penalty.
pub const PROVER_BOND: u128 = 1_000;
pub const MINIMUM_BOND: u128 = 500;
pub const PENALTY: u128 = 100;

pub type PublicData = AggregatedProofPublicData<<S as Spec>::Address, MockDaSpec, Root>;

pub type ProofResult = ProofOutcome<<S as Spec>::Address, <S as Spec>::Da, Root>;

/// [`config`] with `SEQ` bonded as a prover.
pub fn prover_config(bond: u128) -> RtGenesisConfig<S> {
    let mut config = config(CHAIN_ID);
    config.prover_incentives.initial_provers = vec![(addr(SEQ), Amount::new(bond))];
    config.prover_incentives.proving_penalty = Amount::new(PENALTY);
    config
}

/// A chain in Zk mode which keeps the root after each slot.
pub struct Rollup {
    pub chain: Chain,
    /// The root after slot `i` (`0`: genesis).
    pub roots: Vec<Root>,
    nonce: u64,
}

impl Rollup {
    pub fn new() -> Self {
        Self::with_config(prover_config(PROVER_BOND))
    }

    pub fn with_config(config: RtGenesisConfig<S>) -> Self {
        set_mode(Some(OperatingMode::Zk));
        let chain = Chain::with_config(config);
        let roots = vec![chain.root];
        Self {
            chain,
            roots,
            nonce: 0,
        }
    }

    pub fn next(&mut self, blobs: Blobs) -> Output {
        let output = self.chain.next(blobs);
        self.roots.push(output.state_root);
        output
    }

    /// The batch blob of one transfer of `A`'s, whose base fee pays the reward pool.
    pub fn traffic_blob(&mut self) -> MockBlob {
        let tx = user(A).tx(transfer(addr(T), 1), self.nonce, details());
        self.nonce += 1;
        blob(200, 0, txs(vec![tx]))
    }

    /// `count` slots with one transfer each.
    pub fn traffic(&mut self, count: u64) {
        for _ in 0..count {
            let batch = self.traffic_blob();
            self.next(Blobs::batches(vec![batch]));
        }
    }

    /// The true public data of the slots `initial` to `end`, which have run.
    pub fn public_data(&self, initial: u64, end: u64) -> PublicData {
        let root = |slot: u64| self.roots[usize::try_from(slot).unwrap()];
        AggregatedProofPublicData {
            initial_slot_number: SlotNumber::new(initial),
            final_slot_number: SlotNumber::new(end),
            origin_slot_number: SlotNumber::GENESIS,
            origin_state_root: root(0),
            initial_state_root: root(initial.saturating_sub(1)),
            final_state_root: root(end),
            initial_slot_hash: header(initial).hash(),
            final_slot_hash: header(end).hash(),
            inner_vkey_hash: MockCodeCommitment([1; 32]).to_hash(),
            outer_vk_hash: MockCodeCommitment([2; 32]).to_hash(),
            rewarded_addresses: vec![addr(SEQ)],
        }
    }

    /// Runs `blobs` as the next slot's proofs: their receipts.
    pub fn prove(&mut self, proofs: Vec<MockBlob>) -> Output {
        self.next(Blobs {
            batches: Vec::new(),
            proofs,
        })
    }

    /// Runs the one proof of the slots `initial` to `end`.
    pub fn prove_range(&mut self, initial: u64, end: u64) -> ProofResult {
        let proof = mock_proof(&self.public_data(initial, end));
        outcome(self.prove(vec![proof_blob(1, &proof, details())]))
    }

    pub fn bond(&self) -> Option<u128> {
        let mut checkpoint = StateCheckpoint::new(self.chain.storage.clone());
        provers()
            .bond_of(&addr(SEQ), &mut checkpoint)
            .unwrap()
            .map(Amount::get)
    }

    pub fn prover_count(&self) -> u32 {
        let mut checkpoint = StateCheckpoint::new(self.chain.storage.clone());
        provers().bonded_prover_count(&mut checkpoint).unwrap()
    }

    pub fn last_claimed(&self) -> u64 {
        let mut checkpoint = StateCheckpoint::new(self.chain.storage.clone());
        provers()
            .last_claimed_reward(&mut checkpoint)
            .unwrap()
            .get()
    }

    pub fn income_through(&self, slot: u64) -> Option<u128> {
        let mut checkpoint = StateCheckpoint::new(self.chain.storage.clone());
        provers()
            .income_through(SlotNumber::new(slot), &mut checkpoint)
            .unwrap()
            .map(Amount::get)
    }

    pub fn pool(&self) -> u128 {
        holding(&self.chain.storage, provers().reward_pool())
    }
}

pub fn provers() -> ProverIncentives<S> {
    Rt::<S>::default().prover_incentives
}

/// A valid mock proof of `data`, by the chain's outer program.
pub fn mock_proof(data: &PublicData) -> SerializedAggregatedProof {
    claimed(true, data, MockCodeCommitment([2; 32]))
}

pub fn claimed(
    is_valid: bool,
    data: &PublicData,
    program: MockCodeCommitment,
) -> SerializedAggregatedProof {
    SerializedAggregatedProof {
        raw_aggregated_proof: MockProof::with_public_data(is_valid, data, program)
            .unwrap()
            .to_bytes()
            .unwrap(),
    }
}

/// The bytes of a proof blob's `Vec<u8>`: the borsh [`ProofBlob`].
pub fn proof_bytes(proof: &SerializedAggregatedProof, details: TxDetails<S>) -> Vec<u8> {
    borsh::to_vec(&ProofBlob {
        proof: ProofType::ZkAggregatedProof(proof.clone()),
        details,
    })
    .unwrap()
}

/// The proof blob of the genesis sequencer holding `bytes`.
pub fn raw_proof_blob(id: u8, bytes: &[u8]) -> MockBlob {
    blob(id, 0, borsh::to_vec(&bytes.to_vec()).unwrap())
}

pub fn proof_blob(id: u8, proof: &SerializedAggregatedProof, details: TxDetails<S>) -> MockBlob {
    raw_proof_blob(id, &proof_bytes(proof, details))
}

/// The one proof receipt's outcome.
pub fn outcome(mut output: Output) -> ProofResult {
    assert_eq!(output.proof_receipts.len(), 1);
    output.proof_receipts.remove(0).outcome
}

/// What `gas` costs at `gas_price`.
pub fn value(gas: <S as Spec>::Gas, gas_price: <<S as Spec>::Gas as Gas>::Price) -> u128 {
    gas.checked_value(gas_price).unwrap().get()
}

/// The error of an invalid proof, and whether its bytes were kept.
pub fn invalid(outcome: &ProofResult) -> (&InvalidProofError, bool) {
    match outcome {
        ProofOutcome::Invalid(error, proof) => (error, proof.is_some()),
        other => panic!("not invalid: {other:?}"),
    }
}
