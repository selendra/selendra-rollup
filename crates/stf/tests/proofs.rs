//! Proofs through the STF (Phase 8 S11b).

mod common;

use common::proofs::*;
use common::*;
use selendra_interface::da::{BlobReaderTrait, BlockHeaderTrait};
use selendra_interface::stf::{InvalidProofError, ProofOutcome, ProofReceiptContents};
use selendra_interface::zk::CodeCommitmentTrait;
use selendra_mock_zkvm::MockCodeCommitment;
use selendra_modules_api::transaction::PriorityFeeBips;
use selendra_modules_api::{
    Amount, BlockGasInfo, GasArray, GasUnit, KernelStateAccessor, OperatingMode, Spec,
    SponsorshipId, TokenId,
};
use selendra_prover_incentives::{FIXED_GAS_TO_CHARGE_PER_PROOF, GAS_TO_CHARGE_PER_PROOF_BYTE};
use selendra_state::{BorshCodec, KernelStateValue, Prefix, StateCheckpoint};

/// The share of `fee` that is not burned.
fn share(fee: u128) -> u128 {
    fee * 90 / 100
}

fn assert_valid(outcome: &ProofResult, data: &PublicData) {
    match outcome {
        ProofOutcome::Valid(ProofReceiptContents::AggregateProof(public_data, _)) => {
            assert_eq!(public_data, data);
        }
        other => panic!("not valid: {other:?}"),
    }
}

fn assert_refused(outcome: &ProofResult) {
    let (error, kept) = invalid(outcome);
    assert!(
        matches!(error, InvalidProofError::PreconditionNotMet(_)),
        "{error}"
    );
    assert!(!kept);
}

/// The rollup block's used gas, as chain-state holds it.
fn block_gas_used(chain: &Chain) -> GasUnit<2> {
    let mut checkpoint = StateCheckpoint::new(chain.storage.clone());
    let item =
        KernelStateValue::<BlockGasInfo<GasUnit<2>>>::with_codec(Prefix::new(13, 6), BorshCodec);
    let Ok(info) = item.get(&mut KernelStateAccessor::<S>::new(&mut checkpoint));
    *info.unwrap().gas_used()
}

/// The blob's decoding charge, which blob selection takes from the stake.
fn decoding_charge(
    blob: &selendra_mock_da::MockBlob,
    price: <<S as Spec>::Gas as selendra_modules_api::Gas>::Price,
) -> u128 {
    let len = u64::try_from(blob.total_len()).unwrap();
    let per_byte = <S as Spec>::GAS_SCHEDULE.state.decode_per_byte;
    value(per_byte.checked_scalar_product(len).unwrap(), price)
}

/// §2.1: a valid proof pays its prover exactly the pool's income over its slots.
#[test]
fn a_valid_proof_is_paid_the_pool_income_of_its_slots() {
    let mut rollup = Rollup::new();
    rollup.traffic(3);
    let income = rollup.income_through(3).unwrap();
    assert!(income > 0);
    assert_eq!(rollup.pool(), income);
    let before = balance(&rollup.chain.storage, addr(SEQ));

    let data = rollup.public_data(1, 3);
    let output = rollup.prove(vec![proof_blob(1, &mock_proof(&data), details())]);
    let receipt = &output.proof_receipts[0];
    assert_eq!(receipt.blob_hash, [1; 32]);
    assert_valid(&receipt.outcome, &data);
    let fee = value(receipt.gas_used, receipt.gas_price);

    assert_eq!(
        balance(&rollup.chain.storage, addr(SEQ)),
        before - fee + income
    );
    assert_eq!(rollup.pool(), share(fee));
    assert_eq!(rollup.income_through(4), Some(income + share(fee)));
    assert_eq!(rollup.last_claimed(), 3);
    assert_eq!(rollup.bond(), Some(PROVER_BOND));
}

/// §2.2: a proof of slots already claimed burns the penalty.
#[test]
fn a_proof_of_claimed_slots_is_penalized() {
    let mut rollup = Rollup::new();
    rollup.traffic(3);
    assert!(matches!(rollup.prove_range(1, 3), ProofOutcome::Valid(_)));
    let supply_before = supply(&rollup.chain.storage);
    let stake_before = stake(&rollup.chain.storage);
    let balance_before = balance(&rollup.chain.storage, addr(SEQ));

    let proof = mock_proof(&rollup.public_data(1, 3));
    let output = rollup.prove(vec![proof_blob(1, &proof, details())]);
    let receipt = &output.proof_receipts[0];
    let (error, kept) = invalid(&receipt.outcome);
    assert!(
        matches!(error, InvalidProofError::ProverPenalized(_)),
        "{error}"
    );
    assert!(kept);

    let fee = value(receipt.gas_used, receipt.gas_price);
    let decoding = stake_before - stake(&rollup.chain.storage);
    assert_eq!(rollup.bond(), Some(PROVER_BOND - PENALTY));
    assert_eq!(rollup.last_claimed(), 3);
    assert_eq!(
        balance(&rollup.chain.storage, addr(SEQ)),
        balance_before - fee
    );
    assert_eq!(
        supply_before - supply(&rollup.chain.storage),
        PENALTY + (fee - share(fee)) + decoding
    );
}

/// §2.3: a proof that overlaps a claimed range is paid for the new slots only.
#[test]
fn an_overlapping_proof_is_paid_for_the_new_slots() {
    let mut rollup = Rollup::new();
    rollup.traffic(3);
    assert!(matches!(rollup.prove_range(1, 3), ProofOutcome::Valid(_)));
    rollup.traffic(2);
    let income = rollup.income_through(6).unwrap() - rollup.income_through(3).unwrap();
    assert!(income > 0);
    let before = balance(&rollup.chain.storage, addr(SEQ));

    let data = rollup.public_data(2, 6);
    let output = rollup.prove(vec![proof_blob(1, &mock_proof(&data), details())]);
    let receipt = &output.proof_receipts[0];
    assert_valid(&receipt.outcome, &data);
    let fee = value(receipt.gas_used, receipt.gas_price);
    assert_eq!(
        balance(&rollup.chain.storage, addr(SEQ)),
        before - fee + income
    );
    assert_eq!(rollup.last_claimed(), 6);
}

/// §2.4: each wrong output, a proof marked invalid and a proof of another outer program burn the
/// bond, and the writes are kept although an error is reported.
#[test]
fn a_wrong_proof_is_slashed() {
    type Wrong = (
        &'static str,
        fn(&mut Rollup) -> (bool, PublicData, [u8; 32]),
    );
    fn truth(rollup: &mut Rollup) -> PublicData {
        rollup.public_data(2, 2)
    }
    let cases: [Wrong; 9] = [
        ("origin root", |rollup| {
            let mut data = truth(rollup);
            data.origin_state_root = rollup.roots[1];
            (true, data, [2; 32])
        }),
        ("inner vkey", |rollup| {
            let mut data = truth(rollup);
            data.inner_vkey_hash = MockCodeCommitment([9; 32]).to_hash();
            (true, data, [2; 32])
        }),
        ("initial root", |rollup| {
            let mut data = truth(rollup);
            data.initial_state_root = rollup.roots[0];
            (true, data, [2; 32])
        }),
        ("initial hash", |rollup| {
            let mut data = truth(rollup);
            data.initial_slot_hash = header(1).hash();
            (true, data, [2; 32])
        }),
        ("final hash", |rollup| {
            let mut data = truth(rollup);
            data.final_slot_hash = header(1).hash();
            (true, data, [2; 32])
        }),
        ("final root", |rollup| {
            let mut data = truth(rollup);
            data.final_state_root = rollup.roots[1];
            (true, data, [2; 32])
        }),
        // Everything else is true of the slots it names.
        ("initial above final", |rollup| {
            (true, rollup.public_data(3, 2), [2; 32])
        }),
        ("marked invalid", |rollup| (false, truth(rollup), [2; 32])),
        ("outer program", |rollup| (true, truth(rollup), [9; 32])),
    ];
    for (name, wrong) in cases {
        let mut rollup = Rollup::new();
        rollup.traffic(3);
        let (is_valid, data, program) = wrong(&mut rollup);
        let proof = claimed(is_valid, &data, MockCodeCommitment(program));
        let supply_before = supply(&rollup.chain.storage);
        let stake_before = stake(&rollup.chain.storage);

        let output = rollup.prove(vec![proof_blob(1, &proof, details())]);
        let receipt = &output.proof_receipts[0];
        let (error, kept) = invalid(&receipt.outcome);
        assert!(
            matches!(error, InvalidProofError::ProverSlashed(_)),
            "{name}: {error}"
        );
        assert!(kept, "{name}");
        assert_eq!(rollup.bond(), None, "{name}");
        assert_eq!(rollup.prover_count(), 0, "{name}");
        let fee = value(receipt.gas_used, receipt.gas_price);
        let decoding = stake_before - stake(&rollup.chain.storage);
        assert_eq!(
            supply_before - supply(&rollup.chain.storage),
            PROVER_BOND + (fee - share(fee)) + decoding,
            "{name}"
        );
    }
}

/// §2.5: a proof whose slots are not visible yet is refused without a slash, and accepted once
/// they are.
#[test]
fn a_proof_of_slots_not_yet_visible_is_refused_without_a_slash() {
    let mut rollup = Rollup::new();
    rollup.traffic(3);
    let data = rollup.public_data(1, 3);
    let proof = mock_proof(&data);
    // Slot 4's block sees slot 3 only: the root after slot 3 is past it.
    set_visible_increase(Some(0));
    let refused = outcome(rollup.prove(vec![proof_blob(1, &proof, details())]));
    set_visible_increase(None);
    assert_refused(&refused);
    assert_eq!(rollup.bond(), Some(PROVER_BOND));
    assert_eq!(rollup.last_claimed(), 0);

    let accepted = outcome(rollup.prove(vec![proof_blob(1, &proof, details())]));
    assert_valid(&accepted, &data);
    assert_eq!(rollup.last_claimed(), 3);

    // Slot 0 has no transition.
    let refused = rollup.prove_range(0, 1);
    assert_refused(&refused);
    assert_eq!(rollup.bond(), Some(PROVER_BOND));
}

/// §2.6: outside Zk mode a proof is refused; the sequencer pays its gas and nothing else
/// changes.
#[test]
fn a_proof_in_operator_mode_is_refused_and_paid_for() {
    let mut rollup = Rollup::new();
    rollup.traffic(2);
    set_mode(Some(OperatingMode::Operator));
    let before = balance(&rollup.chain.storage, addr(SEQ));
    let (pool, operator) = (rollup.pool(), balance(&rollup.chain.storage, addr(OP)));

    let proof = mock_proof(&rollup.public_data(1, 2));
    let output = rollup.prove(vec![proof_blob(1, &proof, details())]);
    let receipt = &output.proof_receipts[0];
    assert_refused(&receipt.outcome);
    let fee = value(receipt.gas_used, receipt.gas_price);
    assert!(fee > 0);
    assert_eq!(balance(&rollup.chain.storage, addr(SEQ)), before - fee);
    assert_eq!(rollup.pool(), pool);
    assert_eq!(
        balance(&rollup.chain.storage, addr(OP)),
        operator + share(fee)
    );
    assert_eq!(rollup.bond(), Some(PROVER_BOND));
    assert_eq!(rollup.last_claimed(), 0);
}

/// §2.7: a prover that is not bonded, or whose bond a penalty took below the minimum, is refused
/// without a slash.
#[test]
fn an_unbonded_prover_is_refused_without_a_slash() {
    let mut rollup = Rollup::with_config({
        let mut config = prover_config(PROVER_BOND);
        config.prover_incentives.initial_provers.clear();
        config
    });
    rollup.traffic(2);
    let outcome = rollup.prove_range(1, 2);
    assert_refused(&outcome);
    assert_eq!((rollup.bond(), rollup.prover_count()), (None, 0));

    let mut rollup = Rollup::with_config(prover_config(MINIMUM_BOND));
    rollup.traffic(2);
    assert!(matches!(rollup.prove_range(1, 2), ProofOutcome::Valid(_)));
    let (error, _) = {
        let outcome = rollup.prove_range(1, 2);
        let (error, kept) = invalid(&outcome);
        (error.clone(), kept)
    };
    assert!(matches!(error, InvalidProofError::ProverPenalized(_)));
    assert_eq!(rollup.bond(), Some(MINIMUM_BOND - PENALTY));
    // Below the minimum: not even a wrong proof is verified.
    let mut data = rollup.public_data(1, 3);
    data.final_state_root = rollup.roots[0];
    let outcome = outcome_of(&mut rollup, &data);
    assert_refused(&outcome);
    assert_eq!(rollup.bond(), Some(MINIMUM_BOND - PENALTY));
    assert_eq!(rollup.prover_count(), 1);
}

fn outcome_of(rollup: &mut Rollup, data: &PublicData) -> ProofResult {
    outcome(rollup.prove(vec![proof_blob(1, &mock_proof(data), details())]))
}

/// Runs a proof blob that pre-execution refuses, and checks the sequencer paid the pre-execution
/// gas from its escrow, the rest of which came back.
fn assert_penalized_before_processing(rollup: &mut Rollup, blob: selendra_mock_da::MockBlob) {
    let before = balance(&rollup.chain.storage, addr(SEQ));
    let stake_before = stake(&rollup.chain.storage);
    let pool = rollup.pool();
    let bank = holding(&rollup.chain.storage, bank_account());

    let decoding_of = blob.clone();
    let output = rollup.prove(vec![blob]);
    let receipt = &output.proof_receipts[0];
    assert_refused(&receipt.outcome);
    let penalty = value(receipt.gas_used, receipt.gas_price);
    assert!(penalty > 0);
    assert_eq!(balance(&rollup.chain.storage, addr(SEQ)), before);
    assert_eq!(
        stake_before - stake(&rollup.chain.storage),
        decoding_charge(&decoding_of, receipt.gas_price) + penalty
    );
    assert_eq!(rollup.pool(), pool + share(penalty));
    assert_eq!(holding(&rollup.chain.storage, bank_account()), bank);
    assert_eq!(rollup.bond(), Some(PROVER_BOND));
}

fn bank_account() -> selendra_bank::TokenHolder<S> {
    Rt::<S>::default().bank.module_account()
}

/// §2.8: a bad encoding, or a fee token or sponsorship, is penalized before the processing.
#[test]
fn a_bad_proof_blob_is_paid_for_from_the_escrow() {
    let mut rollup = Rollup::new();
    rollup.traffic(2);
    let proof = mock_proof(&rollup.public_data(1, 2));

    let mut trailing = proof_bytes(&proof, details());
    trailing.push(0);
    assert_penalized_before_processing(&mut rollup, raw_proof_blob(1, &trailing));
    assert_penalized_before_processing(&mut rollup, raw_proof_blob(2, &[1, 2, 3]));

    let mut fee_token = details();
    fee_token.fee_token = Some(TokenId::new([3; 32]));
    assert_penalized_before_processing(&mut rollup, proof_blob(3, &proof, fee_token));
    let mut sponsored = details();
    sponsored.fee_sponsorship = Some(SponsorshipId::new([3; 32]));
    assert_penalized_before_processing(&mut rollup, proof_blob(4, &proof, sponsored));
}

/// §2.9: a sequencer that cannot cover `max_fee` is refused and pays the pre-execution gas; so
/// is one whose gas limit does not cover it, which pays what the proof's meter cannot take.
#[test]
fn a_reservation_that_fails_is_paid_for_from_the_escrow() {
    let mut rollup = Rollup::new();
    rollup.traffic(2);
    let proof = mock_proof(&rollup.public_data(1, 2));
    let mut too_much = details();
    too_much.max_fee = Amount::new(2 * FUNDS);
    assert_penalized_before_processing(&mut rollup, proof_blob(1, &proof, too_much));

    let mut too_little_gas = details();
    too_little_gas.gas_limit = Some(GasUnit::from([1; 2]));
    let before = balance(&rollup.chain.storage, addr(SEQ));
    let stake_before = stake(&rollup.chain.storage);
    let blob = proof_blob(2, &proof, too_little_gas);
    let decoding_of = blob.clone();
    let output = rollup.prove(vec![blob]);
    let receipt = &output.proof_receipts[0];
    assert_refused(&receipt.outcome);
    let checks = value(receipt.gas_used, receipt.gas_price);
    // The one unit per dimension the meter takes is paid by the reservation.
    let taken = value(GasUnit::from([1; 2]), receipt.gas_price);
    assert_eq!(balance(&rollup.chain.storage, addr(SEQ)), before - taken);
    assert_eq!(
        stake_before - stake(&rollup.chain.storage),
        decoding_charge(&decoding_of, receipt.gas_price) + checks - taken
    );
    assert_eq!(rollup.last_claimed(), 0);
}

/// §2.10: the settlement is exact: the base fee is split, the tip goes back to the payer, the
/// rest of `max_fee` too, and the slot is charged the gas.
#[test]
fn a_proof_is_settled_exactly() {
    let mut rollup = Rollup::new();
    rollup.traffic(2);
    let income = rollup.income_through(2).unwrap();
    let mut tipping = details();
    tipping.max_priority_fee_bips = PriorityFeeBips(1_000);
    let before = balance(&rollup.chain.storage, addr(SEQ));
    let supply_before = supply(&rollup.chain.storage);
    let stake_before = stake(&rollup.chain.storage);
    let bank = holding(&rollup.chain.storage, bank_account());

    let proof = mock_proof(&rollup.public_data(1, 2));
    let output = rollup.prove(vec![proof_blob(1, &proof, tipping)]);
    let receipt = &output.proof_receipts[0];
    assert!(matches!(receipt.outcome, ProofOutcome::Valid(_)));
    let fee = value(receipt.gas_used, receipt.gas_price);
    let decoding = stake_before - stake(&rollup.chain.storage);

    assert_eq!(
        balance(&rollup.chain.storage, addr(SEQ)),
        before - fee + income
    );
    assert_eq!(rollup.pool(), share(fee));
    assert_eq!(
        supply_before - supply(&rollup.chain.storage),
        fee - share(fee) + decoding
    );
    assert_eq!(holding(&rollup.chain.storage, bank_account()), bank);
    assert_eq!(block_gas_used(&rollup.chain), receipt.gas_used);
}

/// §2.11: with less slot gas than a proof's check may take, the proof is ignored and its escrow
/// returned whole.
#[test]
fn a_proof_without_slot_gas_is_ignored() {
    let mut config = prover_config(PROVER_BOND);
    config.fee_params.params = fee_params(500_000_000);
    let mut rollup = Rollup::with_config(config);
    rollup.next(Blobs::default());
    let proof = mock_proof(&rollup.public_data(1, 1));
    let before = balance(&rollup.chain.storage, addr(SEQ));
    let stake_before = stake(&rollup.chain.storage);
    let blob = proof_blob(1, &proof, details());
    let decoding_of = blob.clone();

    let output = rollup.prove(vec![blob]);
    let receipt = &output.proof_receipts[0];
    assert_eq!(receipt.outcome, ProofOutcome::Ignored);
    assert_eq!(receipt.gas_used, GasUnit::ZEROED);
    assert_eq!(balance(&rollup.chain.storage, addr(SEQ)), before);
    assert_eq!(
        stake_before - stake(&rollup.chain.storage),
        decoding_charge(&decoding_of, receipt.gas_price)
    );
}

/// §2.12: every slot, one without a block too, records the running pool income; slots in
/// Operator mode add nothing.
#[test]
fn the_income_is_recorded_at_every_slot_end() {
    let mut rollup = Rollup::new();
    let mut expected = vec![0];
    let mut run = |rollup: &mut Rollup, blobs: Blobs| {
        rollup.next(blobs);
        let slot = rollup.chain.slot;
        assert_eq!(rollup.income_through(slot), Some(rollup.pool()), "{slot}");
        expected.push(rollup.pool());
    };
    for mode in [
        OperatingMode::Zk,
        OperatingMode::Operator,
        OperatingMode::Zk,
    ] {
        set_mode(Some(mode));
        let traffic = rollup.traffic_blob();
        run(&mut rollup, Blobs::batches(vec![traffic]));
        run(&mut rollup, Blobs::default());
        run(
            &mut rollup,
            Blobs::batches(vec![blob(9, NO_BLOCKS, batch(1))]),
        );
    }
    // Zk slots add income, Operator ones do not.
    assert!(expected[1] > 0);
    assert_eq!(expected[3], expected[4]);
    assert_eq!(expected[4], expected[6]);
    assert!(expected[7] > expected[6]);
    for (slot, income) in (0..).zip(&expected) {
        assert_eq!(rollup.income_through(slot), Some(*income), "{slot}");
    }
    assert_eq!(rollup.income_through(rollup.chain.slot + 1), None);
}

/// P8-77: whatever gas limit a proof names, it is either refused before its verification or gets
/// its whole outcome: no limit verifies a proof and then runs out on the slash, the penalty or the
/// reward.
#[test]
fn too_little_gas_never_escapes_the_outcome_of_a_proof() {
    type Case = (fn(&mut Rollup) -> PublicData, fn(&ProofResult) -> bool);
    let cases: [Case; 3] = [
        (
            |rollup| {
                let mut data = rollup.public_data(1, 2);
                data.final_state_root = rollup.roots[0];
                data
            },
            |outcome| {
                matches!(
                    outcome,
                    ProofOutcome::Invalid(InvalidProofError::ProverSlashed(_), _)
                )
            },
        ),
        (
            |rollup| {
                assert!(matches!(rollup.prove_range(1, 2), ProofOutcome::Valid(_)));
                rollup.public_data(1, 2)
            },
            |outcome| {
                matches!(
                    outcome,
                    ProofOutcome::Invalid(InvalidProofError::ProverPenalized(_), _)
                )
            },
        ),
        (
            |rollup| rollup.public_data(1, 2),
            |outcome| matches!(outcome, ProofOutcome::Valid(_)),
        ),
    ];
    for (data, expected) in cases {
        let mut rollup = Rollup::new();
        rollup.traffic(2);
        let proof = mock_proof(&data(&mut rollup));
        let mut refused = 0;
        let outcome = loop {
            let mut limited = details();
            limited.gas_limit = Some(GasUnit::from([1_000 + 100 * refused; 2]));
            let outcome = outcome(rollup.prove(vec![proof_blob(1, &proof, limited)]));
            if !matches!(
                outcome,
                ProofOutcome::Invalid(InvalidProofError::PreconditionNotMet(_), _)
            ) {
                break outcome;
            }
            assert_eq!(rollup.bond(), Some(PROVER_BOND));
            refused += 1;
            assert!(refused < 1_000, "never processed");
        };

        assert!(refused > 0);
        assert!(expected(&outcome), "{refused}: {outcome:?}");
    }
}

/// P8-78: a proof that does not list the sequencer posting it is refused without a slash, so a
/// copy of another prover's proof earns nothing and its author is then paid, not penalized.
#[test]
fn a_copied_proof_is_refused_and_its_author_paid() {
    const COPIER: u8 = 5;
    let copier = user(B).address();
    let mut config = prover_config(PROVER_BOND);
    config
        .prover_incentives
        .initial_provers
        .push((copier, Amount::new(PROVER_BOND)));
    let mut rollup = Rollup::with_config(config);
    let register = user(B).tx(register_call(COPIER, BOND), 0, details());
    rollup.next(Blobs::batches(vec![forced_blob(8, COPIER, &register)]));
    assert!(sequencer_stake(&rollup.chain.storage, COPIER).is_some());
    rollup.traffic(2);
    let income = rollup.income_through(3).unwrap();
    assert!(income > 0);

    let data = rollup.public_data(1, 3);
    let proof = mock_proof(&data);
    let before = balance(&rollup.chain.storage, copier);
    let copy = common::blob(
        1,
        COPIER,
        borsh::to_vec(&proof_bytes(&proof, details())).unwrap(),
    );
    let output = rollup.prove(vec![copy]);
    let receipt = &output.proof_receipts[0];
    assert_refused(&receipt.outcome);
    let fee = value(receipt.gas_used, receipt.gas_price);
    assert_eq!(balance(&rollup.chain.storage, copier), before - fee);
    assert_eq!(rollup.prover_count(), 2);
    assert_eq!(rollup.last_claimed(), 0);

    let before = balance(&rollup.chain.storage, addr(SEQ));
    let output = rollup.prove(vec![proof_blob(2, &proof, details())]);
    let receipt = &output.proof_receipts[0];
    assert_valid(&receipt.outcome, &data);
    let fee = value(receipt.gas_used, receipt.gas_price);
    assert_eq!(
        balance(&rollup.chain.storage, addr(SEQ)),
        before - fee + income
    );
    assert_eq!(rollup.bond(), Some(PROVER_BOND));
}

/// P8-82: a proof that does not list the sequencer posting it is refused before it is verified:
/// it is not charged the verification, only the decoding of its bytes.
#[test]
fn a_copied_proof_is_not_charged_for_a_verification() {
    let gas_of = |listed: Vec<<S as Spec>::Address>| {
        let mut rollup = Rollup::new();
        rollup.traffic(2);
        let mut data = rollup.public_data(1, 2);
        data.rewarded_addresses = listed;
        let proof = mock_proof(&data);
        let len = u64::try_from(proof.raw_aggregated_proof.len()).unwrap();
        let output = rollup.prove(vec![proof_blob(1, &proof, details())]);
        (len, output, rollup.bond())
    };
    let copy_of = |listed: usize| {
        let (len, output, bond) = gas_of(vec![user(B).address(); listed]);
        let receipt = &output.proof_receipts[0];
        assert_refused(&receipt.outcome);
        assert_eq!(bond, Some(PROVER_BOND));
        (len, receipt.gas_used)
    };
    let ((short, short_gas), (long, long_gas)) = (copy_of(1), copy_of(9));
    let decoding = <S as Spec>::GAS_SCHEDULE
        .state
        .decode_per_byte
        .checked_scalar_product(long - short)
        .unwrap();
    assert_eq!(short_gas.checked_combine(decoding), Some(long_gas));

    let (len, output, _) = gas_of(vec![addr(SEQ)]);
    let original = &output.proof_receipts[0];
    assert!(matches!(original.outcome, ProofOutcome::Valid(_)));
    assert_eq!(len, short);
    let verification = GasUnit::from(GAS_TO_CHARGE_PER_PROOF_BYTE)
        .checked_scalar_product(len)
        .and_then(|gas| gas.checked_combine(GasUnit::from(FIXED_GAS_TO_CHARGE_PER_PROOF)))
        .unwrap();
    let at_least = short_gas.checked_combine(verification).unwrap();
    assert!(original.gas_used.checked_sub(at_least).is_some());
}

/// P8-79: a proof that skips unrewarded slots is refused without a slash, so their income can
/// still be claimed.
#[test]
fn a_proof_that_skips_slots_is_refused() {
    let mut rollup = Rollup::new();
    rollup.traffic(4);
    let pool = rollup.pool();
    let outcome = rollup.prove_range(3, 4);
    assert_refused(&outcome);
    assert_eq!(rollup.bond(), Some(PROVER_BOND));
    assert_eq!(rollup.last_claimed(), 0);
    // Nothing was paid out: the pool only took in the refused proof's share.
    assert!(rollup.pool() > pool);

    let income = rollup.income_through(4).unwrap();
    let before = balance(&rollup.chain.storage, addr(SEQ));
    let data = rollup.public_data(1, 4);
    let output = rollup.prove(vec![proof_blob(1, &mock_proof(&data), details())]);
    let receipt = &output.proof_receipts[0];
    assert_valid(&receipt.outcome, &data);
    let fee = value(receipt.gas_used, receipt.gas_price);
    assert_eq!(
        balance(&rollup.chain.storage, addr(SEQ)),
        before - fee + income
    );
    assert_eq!(rollup.last_claimed(), 4);
}

/// P8-80: a proof's verification is charged per byte of the proof, on top of the blob's decoding.
#[test]
fn a_longer_proof_is_charged_more_for_its_verification() {
    let gas_of = |listed: usize| {
        let mut rollup = Rollup::new();
        rollup.traffic(2);
        let mut data = rollup.public_data(1, 2);
        data.rewarded_addresses = vec![addr(SEQ); listed];
        let proof = mock_proof(&data);
        let len = u64::try_from(proof.raw_aggregated_proof.len()).unwrap();
        let output = rollup.prove(vec![proof_blob(1, &proof, details())]);
        let receipt = &output.proof_receipts[0];
        assert!(matches!(receipt.outcome, ProofOutcome::Valid(_)));
        (len, receipt.gas_used)
    };
    let ((short, short_gas), (long, long_gas)) = (gas_of(1), gas_of(9));
    assert!(long > short);
    let per_byte = <S as Spec>::GAS_SCHEDULE
        .state
        .decode_per_byte
        .checked_combine(GasUnit::from(GAS_TO_CHARGE_PER_PROOF_BYTE))
        .unwrap();
    let extra = per_byte.checked_scalar_product(long - short).unwrap();
    assert_eq!(short_gas.checked_combine(extra), Some(long_gas));
}

/// P8-80: slots run in Operator mode paid the pool nothing: a proof of them is valid, pays
/// nothing and claims them, and the next proof is paid the later slots' income.
#[test]
fn operator_mode_slots_are_claimed_for_nothing() {
    let mut rollup = Rollup::new();
    rollup.traffic(2);
    set_mode(Some(OperatingMode::Operator));
    rollup.traffic(2);
    set_mode(Some(OperatingMode::Zk));
    assert!(matches!(rollup.prove_range(1, 2), ProofOutcome::Valid(_)));
    assert_eq!(rollup.income_through(4), rollup.income_through(2));

    let before = balance(&rollup.chain.storage, addr(SEQ));
    let data = rollup.public_data(3, 4);
    let output = rollup.prove(vec![proof_blob(1, &mock_proof(&data), details())]);
    let receipt = &output.proof_receipts[0];
    assert_valid(&receipt.outcome, &data);
    let fee = value(receipt.gas_used, receipt.gas_price);
    assert_eq!(balance(&rollup.chain.storage, addr(SEQ)), before - fee);
    assert_eq!(rollup.last_claimed(), 4);

    rollup.traffic(1);
    let income = rollup.income_through(7).unwrap() - rollup.income_through(4).unwrap();
    assert!(income > 0);
    let before = balance(&rollup.chain.storage, addr(SEQ));
    let data = rollup.public_data(5, 7);
    let output = rollup.prove(vec![proof_blob(1, &mock_proof(&data), details())]);
    let receipt = &output.proof_receipts[0];
    assert_valid(&receipt.outcome, &data);
    let fee = value(receipt.gas_used, receipt.gas_price);
    assert_eq!(
        balance(&rollup.chain.storage, addr(SEQ)),
        before - fee + income
    );
}
