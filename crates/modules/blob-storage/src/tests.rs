//! In-crate tests: what the mock DA's blob cannot express, an adapter that reports
//! `rollup_decode_failed` and (in the guest) a blob that was not fully verified.

use selendra_bank::{Bank, BankConfig};
use selendra_chain_state::{ChainStateConfig, ChainStateModule};
use selendra_fee_params::{FeeParams, FeeParamsConfig, FeeParamsModule};
use selendra_governance::{Governance, GovernanceConfig};
use selendra_interface::da::BlobReaderTrait;
use selendra_interface::stf::FullyBakedTx;
use selendra_mock_da::{MockAddress, MockHash};
use selendra_mock_zkvm::MockCodeCommitment;
use selendra_modules_api::test_utils::{TestRunner, TestSpec, standard_address};
use selendra_modules_api::{
    Amount, DispatchCall, GasPrice, GasUnit, Genesis, Hooks, MessageCodec, Percent, Spec,
};
use selendra_sequencer_registry::{SequencerRegistry, SequencerRegistryConfig};
use serde::{Deserialize, Serialize};

use crate::BlobStorage;

type S = TestSpec;

#[derive(Clone, Default, DispatchCall, MessageCodec, Genesis, Hooks)]
struct Rt<S: Spec> {
    governance: Governance<S>,
    bank: Bank<S>,
    sequencer_registry: SequencerRegistry<S>,
    fee_params: FeeParamsModule<S>,
    chain_state: ChainStateModule<S>,
    blob_storage: BlobStorage<S>,
}

#[derive(Serialize, Deserialize)]
struct TestBlob {
    data: Vec<u8>,
    verified: usize,
    decode_failed: bool,
}

impl BlobReaderTrait for TestBlob {
    type Address = MockAddress;
    type BlobHash = MockHash;

    fn sender(&self) -> MockAddress {
        da()
    }

    fn hash(&self) -> MockHash {
        MockHash([0; 32])
    }

    fn verified_data(&self) -> &[u8] {
        &self.data[..self.verified]
    }

    fn total_len(&self) -> usize {
        self.data.len()
    }

    fn rollup_decode_failed(&self) -> bool {
        self.decode_failed
    }

    #[cfg(feature = "native")]
    fn advance(&mut self, num_bytes: usize) -> &[u8] {
        self.verified = self.verified.saturating_add(num_bytes).min(self.data.len());
        self.verified_data()
    }
}

fn da() -> MockAddress {
    MockAddress::new([0; 32])
}

/// Charges and decodes `blob` as the genesis sequencer's batch, and returns the result and
/// whether the sequencer is still registered.
fn decode(mut blob: TestBlob) -> (Option<Vec<FullyBakedTx>>, bool) {
    let gas = |value| GasUnit::<2>::from([value; 2]);
    let price = |value| GasPrice::<2>::from([Amount::new(value); 2]);
    let admin = standard_address::<S>(1);
    let config = RtGenesisConfig {
        governance: GovernanceConfig { admin },
        bank: BankConfig {
            gas_token_balances: vec![(admin, Amount::new(1_000_000))],
            tokens: Vec::new(),
        },
        sequencer_registry: SequencerRegistryConfig {
            seq_rollup_address: admin,
            seq_da_address: da(),
            seq_bond: Amount::new(1_000_000),
            minimum_bond: Amount::new(1),
            is_preferred_sequencer: false,
        },
        fee_params: FeeParamsConfig {
            params: FeeParams::new(
                gas(100_000_000_000),
                gas(1_000_000_000),
                gas(500_000),
                price(1),
                48,
                2,
                Percent::new(10).unwrap(),
            )
            .unwrap(),
            initial_base_fee_per_gas: price(1),
        },
        chain_state: ChainStateConfig {
            chain_id: 1961,
            inner_code_commitment: MockCodeCommitment([1; 32]),
            outer_code_commitment: MockCodeCommitment([2; 32]),
        },
        blob_storage: (),
    };
    let mut runner = TestRunner::<S, Rt<S>>::new(Rt::default(), &config).unwrap();
    runner.with_kernel_state(|rt, state| {
        let value = rt
            .blob_storage
            .charge_and_decode(&mut blob, price(1), state);
        let known = rt.sequencer_registry.is_sender_known(&da(), state).unwrap();
        (value, known)
    })
}

fn batch() -> TestBlob {
    let data = borsh::to_vec(&vec![FullyBakedTx::new(vec![1, 2].into()).unwrap()]).unwrap();
    TestBlob {
        verified: data.len(),
        data,
        decode_failed: false,
    }
}

#[test]
fn a_complete_blob_decodes() {
    let (value, known) = decode(batch());
    assert_eq!(value.map(|batch| batch.len()), Some(1));
    assert!(known);
}

/// Upstream's `deser_gate_decode_failure_slashes_first`: the adapter's verdict comes before the
/// bytes, even ones that decode, and before the length.
#[test]
fn a_rollup_decode_failure_slashes() {
    for verified in [0, batch().data.len()] {
        let blob = TestBlob {
            verified,
            decode_failed: true,
            ..batch()
        };
        assert_eq!(decode(blob), (None, false));
    }
}

/// A node verifies the whole blob itself.
#[cfg(feature = "native")]
#[test]
fn a_node_reads_the_whole_blob() {
    let blob = TestBlob {
        verified: 0,
        ..batch()
    };
    let (value, known) = decode(blob);
    assert!(value.is_some());
    assert!(known);
}

/// The guest fails on a blob the prover did not fully verify: it neither slashes the sender nor
/// runs what a prefix decodes to (upstream's `deser_gate_ok_prefix_with_bytes_remaining`).
#[cfg(not(feature = "native"))]
#[test]
#[should_panic(expected = "not fully verified")]
fn the_guest_fails_on_a_blob_not_fully_verified() {
    let _ = decode(TestBlob {
        verified: 3,
        ..batch()
    });
}
