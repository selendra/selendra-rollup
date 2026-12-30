//! The capabilities through `HasCapabilities`: the mock's rules, and a runtime overriding one
//! capability.

use selendra_interface::common::HexHash;
use selendra_interface::stf::ExecutionContext;
use selendra_primitives::crypto::Ed25519PublicKey;
use selendra_primitives::{Address, MultiAddressEvm};
use selendra_state::{ArrayWitness, TxScratchpad};

use super::*;
use crate::test_utils::{MockAddress, MockCapabilities, MockKernel, TestSpec, TestStorage};
use crate::transaction::{AuthenticatedTransactionData, AuthorizationData, UniquenessData};
use crate::transaction::{SequencerReward, TransactionConsumption};
use crate::{
    Amount, BasicGasMeter, CallTarget, Context, ConversionRate, Credential, Gas, GasArray,
    GasPrice, GasUnit, OperatingMode, PriorityFeeBips, SequencerType, SponsorshipId, StateAccessor,
    TokenId, TxDetails, WorkingSet,
};

type S = TestSpec;

fn key() -> Ed25519PublicKey {
    "0xd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        .parse()
        .unwrap()
}

fn auth_data(address_override: Option<MultiAddressEvm>) -> AuthorizationData<S> {
    AuthorizationData::new(
        UniquenessData::Nonce(0),
        HexHash::new([1; 32]),
        HexHash::new([2; 32]),
        Credential::Ed25519(key()),
        address_override,
    )
}

fn tx(max_fee: u128) -> AuthenticatedTransactionData<S> {
    tx_with(max_fee, None, None)
}

fn tx_with(
    max_fee: u128,
    fee_token: Option<TokenId>,
    fee_sponsorship: Option<SponsorshipId>,
) -> AuthenticatedTransactionData<S> {
    TxDetails {
        max_priority_fee_bips: PriorityFeeBips(0),
        max_fee: Amount::new(max_fee),
        gas_limit: None,
        fee_token,
        fee_sponsorship,
        runtime_version: 1,
    }
    .into()
}

fn working_set() -> WorkingSet<S> {
    let checkpoint = MockKernel::checkpoint(TestStorage::default(), ArrayWitness::default());
    WorkingSet::new(
        TxScratchpad::new(checkpoint),
        BasicGasMeter::new_with_gas(GasUnit::from([1_000_000; 2]), GasPrice::ZEROED),
    )
}

const SEQUENCER: MockAddress = MockAddress::new([7; 32]);

fn sequencer_address() -> MultiAddressEvm {
    MultiAddressEvm::Standard(Address::new([8; 28]))
}

fn resolve<H: HasCapabilities<S>>(
    runtime: &mut H,
    auth: &AuthorizationData<S>,
    state: &mut WorkingSet<S>,
) -> anyhow::Result<Context<S>> {
    runtime.transaction_authorizer().resolve_context(
        auth,
        &SEQUENCER,
        sequencer_address(),
        state,
        None,
        ExecutionContext::Node,
        SequencerType::NonPreferred,
        1_700_000_000,
    )
}

/// What the state transition function would do through any runtime: resolve the context, check
/// uniqueness, reserve the gas, mark the transaction attempted.
fn pre_execute<H: HasCapabilities<S>>(
    runtime: &mut H,
    auth: &AuthorizationData<S>,
    max_fee: u128,
) -> anyhow::Result<(Context<S>, GasReservation<S>)> {
    let mut state = working_set();
    let context = resolve(runtime, auth, &mut state)?;
    runtime.transaction_authorizer().check_uniqueness(
        auth,
        &context,
        &ExecutionContext::Node,
        &mut state,
    )?;
    let reservation = runtime.gas_enforcer().try_reserve_gas(
        &tx(max_fee),
        CallTarget::Module(0),
        <<S as crate::Spec>::Gas as Gas>::Price::ZEROED,
        &context,
        &mut state,
    )?;
    runtime
        .transaction_authorizer()
        .mark_tx_attempted(auth, &SEQUENCER, &mut state)?;
    Ok((context, reservation))
}

#[test]
fn mock_capabilities_rules() {
    let mut mock = MockCapabilities::<S>::new();
    let auth = auth_data(None);
    let sender = *auth.default_address();
    mock.set_balance(sender, Amount::new(100));

    // Not enough funds: nothing reserved.
    assert!(pre_execute(&mut mock, &auth, 101).is_err());
    assert_eq!(mock.balance(&sender), Amount::new(100));
    assert!(!mock.was_attempted(auth.non_malleable_hash()));

    let (context, reservation) = pre_execute(&mut mock, &auth, 60).unwrap();
    assert_eq!(reservation.payer(), &FeePayer::Account(sender));
    assert_eq!(reservation.reserved(), Amount::new(60));
    assert_eq!(reservation.funds(), Amount::new(60));
    assert_eq!(reservation.token(), None);
    assert_eq!(context.sender(), &sender);
    assert_eq!(context.sender_credential(), &Credential::Ed25519(key()));
    assert_eq!(context.sequencer(), &sequencer_address());
    assert_eq!(mock.balance(&sender), Amount::new(40));
    assert_eq!(mock.reserved(&sender), Amount::new(60));
    assert!(mock.was_attempted(auth.non_malleable_hash()));
    // The same transaction again is not unique.
    assert!(pre_execute(&mut mock, &auth, 1).is_err());

    // An address override needs to be allowed for the credential.
    let other = MultiAddressEvm::Standard(Address::new([3; 28]));
    let overriding = AuthorizationData::<S>::new(
        UniquenessData::Nonce(1),
        HexHash::new([4; 32]),
        HexHash::new([5; 32]),
        Credential::Ed25519(key()),
        Some(other),
    );
    let mut state = working_set();
    assert!(resolve(&mut mock, &overriding, &mut state).is_err());
    mock.allow_override(other, *overriding.credential_id());
    assert_eq!(
        resolve(&mut mock, &overriding, &mut state)
            .unwrap()
            .sender(),
        &other
    );

    // The sequencer capabilities.
    let mut checkpoint = MockKernel::checkpoint(TestStorage::default(), ArrayWitness::default());
    let mut block = crate::BlockState::<S>::new(&mut checkpoint);
    assert!(
        !mock
            .sequencer_authorization()
            .is_preferred_sequencer(&SEQUENCER, &mut block)
    );
    mock.set_preferred_sequencer(SEQUENCER);
    assert!(
        mock.sequencer_authorization()
            .is_preferred_sequencer(&SEQUENCER, &mut block)
    );
    assert_eq!(
        mock.sequencer_remuneration()
            .preferred_sequencer(&mut block),
        Some(SEQUENCER)
    );
    assert!(
        mock.gas_enforcer()
            .reward_prover_from_sequencer_balance(
                Amount::new(1),
                &sequencer_address(),
                crate::OperatingMode::Zk,
                &mut block,
            )
            .is_err()
    );
    mock.set_balance(sequencer_address(), Amount::new(5));
    mock.gas_enforcer()
        .reward_prover_from_sequencer_balance(
            Amount::new(2),
            &sequencer_address(),
            crate::OperatingMode::Zk,
            &mut block,
        )
        .unwrap();
    assert_eq!(mock.balance(&sequencer_address()), Amount::new(3));
    assert_eq!(mock.prover_rewards(), Amount::new(2));
    mock.gas_enforcer()
        .return_escrowed_funds_to_sequencer(
            Amount::new(9),
            Rewards::new(Amount::new(1), Amount::ZERO),
            &SEQUENCER,
            &mut block,
        )
        .unwrap();
    assert_eq!(
        mock.returned_escrow(),
        [(
            SEQUENCER,
            Amount::new(9),
            Rewards::new(Amount::new(1), Amount::ZERO)
        )]
    );

    // No proofs.
    let mut state = working_set();
    assert!(
        mock.proof_processor()
            .process_aggregated_proof(
                selendra_interface::zk::aggregated_proof::SerializedAggregatedProof {
                    raw_aggregated_proof: Vec::new(),
                },
                &sender,
                OperatingMode::Zk,
                ExecutionContext::Node,
                &mut state,
            )
            .is_err()
    );
}

/// One unit of SEL per unit of gas, in each dimension.
fn unit_price() -> GasPrice<2> {
    GasPrice::from([Amount::new(1), Amount::new(1)])
}

/// Reserves `tx`'s gas through the mock, for the sender of `auth_data(None)`.
fn reserve(
    mock: &mut MockCapabilities<S>,
    tx: &AuthenticatedTransactionData<S>,
) -> anyhow::Result<(Context<S>, GasReservation<S>)> {
    let mut state = working_set();
    let context = resolve(mock, &auth_data(None), &mut state)?;
    let reservation = mock.gas_enforcer().try_reserve_gas(
        tx,
        CallTarget::Module(0),
        unit_price(),
        &context,
        &mut state,
    )?;
    Ok((context, reservation))
}

/// Runs a transaction that charges `gas` at price 1 per unit and tips `bips` of it, on a meter
/// built on `reservation`, and settles it through the mock, the tip to the context's sequencer.
fn run_and_settle(
    mock: &mut MockCapabilities<S>,
    tx: &AuthenticatedTransactionData<S>,
    context: &Context<S>,
    reservation: GasReservation<S>,
    gas: [u64; 2],
    bips: u64,
) -> anyhow::Result<crate::capabilities::SettleOutcome> {
    run_and_settle_to(
        mock,
        tx,
        reservation,
        TipTo::Sequencer(context.sequencer()),
        gas,
        bips,
    )
}

/// Like [`run_and_settle`], with the tip to `tip_to`.
fn run_and_settle_to(
    mock: &mut MockCapabilities<S>,
    tx: &AuthenticatedTransactionData<S>,
    reservation: GasReservation<S>,
    tip_to: TipTo<'_, S>,
    gas: [u64; 2],
    bips: u64,
) -> anyhow::Result<crate::capabilities::SettleOutcome> {
    let mut meter = tx.gas_meter(&reservation, GasUnit::from([u64::MAX; 2]));
    meter.charge_gas(GasUnit::from(gas)).unwrap();
    let consumption = TransactionConsumption::from_meter(&meter, PriorityFeeBips(bips));
    let mut checkpoint = MockKernel::checkpoint(TestStorage::default(), ArrayWitness::default());
    let mut state = crate::BlockState::<S>::new(&mut checkpoint);
    mock.gas_enforcer().settle(
        reservation,
        &consumption,
        tip_to,
        OperatingMode::Zk,
        &mut state,
    )
}

/// Wrap-up B R6: like the real enforcer, the mock refuses a gas limit whose value at the gas
/// price is above the reserved funds, in both reservation functions, and takes nothing.
#[test]
fn mock_refuses_a_gas_limit_above_the_funds() {
    let mut mock = MockCapabilities::<S>::new();
    let auth = auth_data(None);
    let sender = *auth.default_address();
    mock.set_balance(sender, Amount::new(1000));
    let context = resolve(&mut mock, &auth, &mut working_set()).unwrap();
    let limited = |limit: [u64; 2]| {
        let mut tx = tx(100);
        tx.0.gas_limit = Some(GasUnit::from(limit));
        tx
    };
    let mut state = working_set();
    // 60 + 41 = 101 of gas at a price of 1 per unit, against 100 of funds.
    let too_much = limited([60, 41]);
    assert!(
        mock.gas_enforcer()
            .try_reserve_gas(
                &too_much,
                CallTarget::Module(0),
                unit_price(),
                &context,
                &mut state
            )
            .is_err()
    );
    assert!(
        mock.gas_enforcer()
            .try_reserve_gas_for_proof(&too_much, unit_price(), &sender, &mut state)
            .is_err()
    );
    // A value that overflows is refused too.
    assert!(
        mock.gas_enforcer()
            .try_reserve_gas_for_proof(
                &limited([u64::MAX, u64::MAX]),
                GasPrice::from([Amount::MAX; 2]),
                &sender,
                &mut state
            )
            .is_err()
    );
    assert_eq!(mock.balance(&sender), Amount::new(1000));
    assert_eq!(mock.reserved(&sender), Amount::ZERO);
    // Exactly the funds is accepted.
    let exact = limited([60, 40]);
    let _first = mock
        .gas_enforcer()
        .try_reserve_gas(
            &exact,
            CallTarget::Module(0),
            unit_price(),
            &context,
            &mut state,
        )
        .unwrap();
    let _second = mock
        .gas_enforcer()
        .try_reserve_gas_for_proof(&exact, unit_price(), &sender, &mut state)
        .unwrap();
    assert_eq!(mock.balance(&sender), Amount::new(800));
}

/// SEL from an account: the reservation takes `max_fee`, settling refunds what was not used,
/// the prover gets the base fee and the SEL tip is the outcome's reward.
#[test]
fn mock_sel_round_trip() {
    let mut mock = MockCapabilities::<S>::new();
    let sender = *auth_data(None).default_address();
    mock.set_balance(sender, Amount::new(1000));
    let tx = tx(1000);
    let (context, reservation) = reserve(&mut mock, &tx).unwrap();
    assert_eq!(reservation.payer(), &FeePayer::Account(sender));
    assert_eq!(reservation.funds(), Amount::new(1000));
    assert_eq!(mock.balance(&sender), Amount::ZERO);

    // 300 of gas, a 10% tip of 30: 330 used.
    let outcome = run_and_settle(&mut mock, &tx, &context, reservation, [100, 200], 1_000).unwrap();
    assert_eq!(outcome.sequencer_reward().amount(), Amount::new(30));
    assert_eq!(mock.balance(&sender), Amount::new(670));
    assert_eq!(mock.prover_rewards(), Amount::new(300));
    assert_eq!(mock.balance(context.sequencer()), Amount::ZERO);
    assert_eq!(mock.settlements().len(), 1);
    assert_eq!(mock.settlements()[0].charge(), Amount::new(330));
    assert_eq!(mock.settlements()[0].refund(), Amount::new(670));
}

/// S13 review M1: a settlement only reads kernel state, so a transaction's `TxScratchpad` (which
/// cannot write it) is an accessor `settle` accepts: the state transition function settles on the
/// scratchpad of the finished transaction, before committing it. The test is the compile-level
/// proof (the call below does not compile with a read and write kernel bound) and runs it.
#[test]
fn settle_runs_on_a_transaction_scratchpad() {
    let mut mock = MockCapabilities::<S>::new();
    let sender = *auth_data(None).default_address();
    mock.set_balance(sender, Amount::new(1000));
    let tx = tx(1000);
    let (context, reservation) = reserve(&mut mock, &tx).unwrap();
    let mut meter = tx.gas_meter(&reservation, GasUnit::from([u64::MAX; 2]));
    meter.charge_gas(GasUnit::from([100, 200])).unwrap();
    let consumption = TransactionConsumption::from_meter(&meter, PriorityFeeBips(0));
    let checkpoint = MockKernel::checkpoint(TestStorage::default(), ArrayWitness::default());
    let mut scratchpad = TxScratchpad::new(checkpoint);
    let outcome = mock
        .gas_enforcer()
        .settle(
            reservation,
            &consumption,
            TipTo::Sequencer(context.sequencer()),
            OperatingMode::Zk,
            &mut scratchpad,
        )
        .unwrap();
    assert_eq!(outcome.sequencer_reward().amount(), Amount::ZERO);
    assert_eq!(mock.balance(&sender), Amount::new(700));
    // The prover's reward is read on the scratchpad as well.
    mock.gas_enforcer()
        .reward_prover_from_sequencer_balance(
            Amount::ZERO,
            context.sequencer(),
            OperatingMode::Zk,
            &mut scratchpad,
        )
        .unwrap();
    drop(scratchpad.commit());
}

/// A fee token from an account: the reservation is in the token, settling refunds the payer in
/// the token, pays the tip to the sequencer in the token and the base to the prover per token;
/// the outcome carries no SEL tip.
#[test]
fn mock_fee_token_round_trip() {
    let mut mock = MockCapabilities::<S>::new();
    let sender = *auth_data(None).default_address();
    let token = TokenId::new([9; 32]);
    mock.set_token_balance(sender, Some(token), Amount::new(1000));
    mock.set_balance(sender, Amount::new(5));
    mock.set_rate(token, ConversionRate::new(2, 1).unwrap());
    let tx = tx_with(1000, Some(token), None);
    let (context, reservation) = reserve(&mut mock, &tx).unwrap();
    assert_eq!(reservation.token(), Some(token));
    // 1000 tokens at 2 per SEL unit: 500 SEL units for the meter.
    assert_eq!(reservation.funds(), Amount::new(500));
    assert_eq!(mock.token_balance(&sender, Some(token)), Amount::ZERO);
    assert_eq!(mock.token_reserved(&sender, Some(token)), Amount::new(1000));

    // 200 of gas, a 10% tip of 20: 220 SEL units used, 440 tokens charged, 40 of them tip.
    let outcome = run_and_settle(&mut mock, &tx, &context, reservation, [100, 100], 1_000).unwrap();
    assert_eq!(outcome.sequencer_reward(), SequencerReward::ZERO);
    assert_eq!(mock.token_balance(&sender, Some(token)), Amount::new(560));
    assert_eq!(
        mock.token_balance(context.sequencer(), Some(token)),
        Amount::new(40)
    );
    assert_eq!(mock.prover_rewards_in(Some(token)), Amount::new(400));
    // SEL is untouched.
    assert_eq!(mock.balance(&sender), Amount::new(5));
    assert_eq!(mock.prover_rewards(), Amount::ZERO);
    assert_eq!(mock.balance(context.sequencer()), Amount::ZERO);
}

/// A sponsorship pays: its budget is reserved and refunded, the sender's balances are not
/// touched.
#[test]
fn mock_sponsorship_round_trip() {
    let mut mock = MockCapabilities::<S>::new();
    let sender = *auth_data(None).default_address();
    let id = SponsorshipId::new([4; 32]);
    let token = TokenId::new([9; 32]);
    mock.set_balance(sender, Amount::new(5000));
    mock.set_rate(token, ConversionRate::ONE);
    mock.fund_sponsorship(id, Some(token), Amount::new(1000));
    let tx = tx_with(600, Some(token), Some(id));
    let (context, reservation) = reserve(&mut mock, &tx).unwrap();
    assert_eq!(
        reservation.payer(),
        &FeePayer::Sponsorship {
            id,
            sender: *context.sender()
        }
    );
    assert_eq!(mock.sponsorship_balance(&id, Some(token)), Amount::new(400));
    assert_eq!(mock.balance(&sender), Amount::new(5000));

    // 100 of gas, no tip: 500 refunded to the sponsorship.
    let outcome = run_and_settle(&mut mock, &tx, &context, reservation, [50, 50], 0).unwrap();
    assert_eq!(outcome.sequencer_reward(), SequencerReward::ZERO);
    assert_eq!(mock.sponsorship_balance(&id, Some(token)), Amount::new(900));
    assert_eq!(mock.prover_rewards_in(Some(token)), Amount::new(100));
    assert_eq!(mock.balance(&sender), Amount::new(5000));
    assert_eq!(mock.token_balance(&sender, Some(token)), Amount::ZERO);
}

/// A named sponsorship without the budget refuses the transaction (the sender is not charged
/// instead), and so does a token without a rate; nothing is taken.
#[test]
fn mock_refuses_what_it_cannot_cover() {
    let mut mock = MockCapabilities::<S>::new();
    let sender = *auth_data(None).default_address();
    let id = SponsorshipId::new([4; 32]);
    let token = TokenId::new([9; 32]);
    mock.set_balance(sender, Amount::new(5000));
    mock.set_token_balance(sender, Some(token), Amount::new(5000));
    mock.set_rate(token, ConversionRate::ONE);
    mock.fund_sponsorship(id, None, Amount::new(10));

    // No budget in the token, too small a budget in SEL.
    assert!(reserve(&mut mock, &tx_with(100, Some(token), Some(id))).is_err());
    assert!(reserve(&mut mock, &tx_with(100, None, Some(id))).is_err());
    // No such sponsorship.
    assert!(
        reserve(
            &mut mock,
            &tx_with(1, None, Some(SponsorshipId::new([5; 32])))
        )
        .is_err()
    );
    assert_eq!(mock.sponsorship_balance(&id, None), Amount::new(10));
    assert_eq!(mock.balance(&sender), Amount::new(5000));
    assert_eq!(mock.token_balance(&sender, Some(token)), Amount::new(5000));

    // A token without a rate.
    let unpriced = TokenId::new([8; 32]);
    mock.set_token_balance(sender, Some(unpriced), Amount::new(5000));
    assert!(reserve(&mut mock, &tx_with(100, Some(unpriced), None)).is_err());
    assert_eq!(
        mock.token_balance(&sender, Some(unpriced)),
        Amount::new(5000)
    );
    // A token the sender has too little of.
    assert!(reserve(&mut mock, &tx_with(5001, Some(token), None)).is_err());
    assert_eq!(mock.token_reserved(&sender, Some(token)), Amount::ZERO);
}

/// A consumption of another reservation's meter is refused by `settle`, and nothing changes.
#[test]
fn mock_settle_refuses_another_meter() {
    let mut mock = MockCapabilities::<S>::new();
    let sender = *auth_data(None).default_address();
    mock.set_balance(sender, Amount::new(3000));
    let small = tx(1000);
    let large = tx(2000);
    let (context, reservation) = reserve(&mut mock, &small).unwrap();
    let (_, other) = reserve(&mut mock, &large).unwrap();
    // The meter of `other` (2000 of funds), settled against `reservation` (1000).
    let mut meter = large.gas_meter(&other, GasUnit::from([u64::MAX; 2]));
    meter.charge_gas(GasUnit::from([10, 10])).unwrap();
    let consumption = TransactionConsumption::from_meter(&meter, PriorityFeeBips::ZERO);
    let mut checkpoint = MockKernel::checkpoint(TestStorage::default(), ArrayWitness::default());
    let mut state = crate::BlockState::<S>::new(&mut checkpoint);
    assert!(
        mock.gas_enforcer()
            .settle(
                reservation,
                &consumption,
                TipTo::Sequencer(context.sequencer()),
                OperatingMode::Zk,
                &mut state
            )
            .is_err()
    );
    assert_eq!(mock.balance(&sender), Amount::ZERO);
    assert!(mock.settlements().is_empty());
}

/// A proof's reservation is in SEL from the sender (finding V1): a fee token or a sponsorship
/// is refused and nothing is taken, and the tip is refunded when it settles with `TipTo::Payer`.
#[test]
fn mock_proof_reservation_is_sel_and_refunds_the_tip() {
    let mut mock = MockCapabilities::<S>::new();
    let sender = *auth_data(None).default_address();
    let token = TokenId::new([9; 32]);
    let id = SponsorshipId::new([4; 32]);
    mock.set_balance(sender, Amount::new(1000));
    mock.set_token_balance(sender, Some(token), Amount::new(1000));
    mock.set_rate(token, ConversionRate::ONE);
    mock.fund_sponsorship(id, None, Amount::new(1000));
    let mut state = working_set();
    for refused in [
        tx_with(100, Some(token), None),
        tx_with(100, None, Some(id)),
        tx_with(100, Some(token), Some(id)),
    ] {
        assert!(
            mock.gas_enforcer()
                .try_reserve_gas_for_proof(&refused, unit_price(), &sender, &mut state)
                .is_err()
        );
    }
    assert_eq!(mock.balance(&sender), Amount::new(1000));
    assert_eq!(mock.token_balance(&sender, Some(token)), Amount::new(1000));
    assert_eq!(mock.sponsorship_balance(&id, None), Amount::new(1000));

    let tx = tx(1000);
    let reservation = mock
        .gas_enforcer()
        .try_reserve_gas_for_proof(&tx, unit_price(), &sender, &mut state)
        .unwrap();
    assert_eq!(reservation.payer(), &FeePayer::Account(sender));
    assert_eq!(reservation.token(), None);
    assert_eq!(reservation.rate(), ConversionRate::ONE);
    assert_eq!(reservation.funds(), Amount::new(1000));
    assert_eq!(mock.balance(&sender), Amount::ZERO);

    // 300 of gas, a 10% tip of 30: the tip goes back to the prover, no reward.
    let outcome =
        run_and_settle_to(&mut mock, &tx, reservation, TipTo::Payer, [100, 200], 1_000).unwrap();
    assert_eq!(outcome.sequencer_reward(), SequencerReward::ZERO);
    assert_eq!(mock.balance(&sender), Amount::new(700));
    assert_eq!(mock.prover_rewards(), Amount::new(300));
    assert_eq!(mock.settlements()[0].tip(), Amount::ZERO);
    assert_eq!(mock.settlements()[0].charge(), Amount::new(300));
}

/// A fee-token tip with `TipTo::Payer` is refunded in the token, not paid to anyone.
#[test]
fn mock_fee_token_tip_to_the_payer_is_refunded() {
    let mut mock = MockCapabilities::<S>::new();
    let sender = *auth_data(None).default_address();
    let token = TokenId::new([9; 32]);
    mock.set_token_balance(sender, Some(token), Amount::new(1000));
    mock.set_rate(token, ConversionRate::new(2, 1).unwrap());
    let tx = tx_with(1000, Some(token), None);
    let (context, reservation) = reserve(&mut mock, &tx).unwrap();
    // 220 SEL units used, 20 of them tip: 400 tokens of base, the 40 of tip come back.
    run_and_settle_to(&mut mock, &tx, reservation, TipTo::Payer, [100, 100], 1_000).unwrap();
    assert_eq!(mock.token_balance(&sender, Some(token)), Amount::new(600));
    assert_eq!(mock.prover_rewards_in(Some(token)), Amount::new(400));
    assert_eq!(
        mock.token_balance(context.sequencer(), Some(token)),
        Amount::ZERO
    );
}

/// A gas enforcer that lets every transaction through for free and counts its calls.
#[derive(Debug, Default)]
struct FreeGas {
    reservations: u32,
}

impl GasEnforcer<S> for FreeGas {
    fn try_reserve_gas(
        &mut self,
        tx: &AuthenticatedTransactionData<S>,
        _target: CallTarget,
        gas_price: <<S as crate::Spec>::Gas as Gas>::Price,
        context: &Context<S>,
        _state: &mut (impl StateAccessor + selendra_state::VersionReader),
    ) -> anyhow::Result<GasReservation<S>> {
        self.reservations += 1;
        GasReservation::new(
            FeePayer::Account(*context.sender()),
            None,
            tx.0.max_fee,
            ConversionRate::ONE,
            gas_price,
        )
        .ok_or_else(|| anyhow::anyhow!("no reservation"))
    }

    fn try_reserve_gas_for_proof(
        &mut self,
        tx: &AuthenticatedTransactionData<S>,
        gas_price: <<S as crate::Spec>::Gas as Gas>::Price,
        sender: &MultiAddressEvm,
        _state: &mut impl StateAccessor,
    ) -> anyhow::Result<GasReservation<S>> {
        self.reservations += 1;
        GasReservation::new(
            FeePayer::Account(*sender),
            None,
            tx.0.max_fee,
            ConversionRate::ONE,
            gas_price,
        )
        .ok_or_else(|| anyhow::anyhow!("no reservation"))
    }

    fn settle<
        A: crate::InfallibleStateAccessor
            + crate::InfallibleKernelStateReader
            + selendra_state::VersionReader,
    >(
        &mut self,
        _reservation: GasReservation<S>,
        _consumption: &TransactionConsumption<<S as crate::Spec>::Gas>,
        _tip_to: TipTo<'_, S>,
        _operating_mode: OperatingMode,
        _state: &mut A,
    ) -> anyhow::Result<SettleOutcome> {
        Ok(SettleOutcome::new(SequencerReward::ZERO))
    }

    fn reward_prover_from_sequencer_balance<
        A: crate::InfallibleStateAccessor
            + crate::InfallibleKernelStateReader
            + selendra_state::VersionReader,
    >(
        &mut self,
        _funds_used: Amount,
        _sequencer: &MultiAddressEvm,
        _operating_mode: crate::OperatingMode,
        _state: &mut A,
    ) -> anyhow::Result<()> {
        Ok(())
    }

    fn return_escrowed_funds_to_sequencer<
        A: crate::InfallibleStateAccessor
            + crate::InfallibleKernelStateAccessor
            + selendra_state::VersionReader,
    >(
        &mut self,
        _initial_escrow: Amount,
        _rewards: Rewards,
        _sequencer: &MockAddress,
        _state: &mut A,
    ) -> anyhow::Result<()> {
        Ok(())
    }
}

/// A runtime with the mock capabilities, except its gas enforcer.
#[derive(Debug, Default)]
struct OverridingRuntime {
    capabilities: MockCapabilities<S>,
    gas: FreeGas,
}

impl HasCapabilities<S> for OverridingRuntime {
    type Capabilities<'a> = &'a mut MockCapabilities<S>;

    fn capabilities(&mut self) -> Guard<Self::Capabilities<'_>> {
        Guard::new(&mut self.capabilities)
    }

    fn gas_enforcer(&mut self) -> impl GasEnforcer<S> {
        &mut self.gas
    }
}

/// An overridden capability is the one code reaching it through `HasCapabilities` uses: the
/// runtime's free gas enforcer reserves (the sender has no balance in the mock, so the mock's
/// enforcer would refuse), while the other capabilities are still the mock's.
#[test]
fn overridden_gas_enforcer_is_used() {
    let auth = auth_data(None);
    let mut runtime = OverridingRuntime::default();
    let _reservation = pre_execute(&mut runtime, &auth, 1_000).unwrap();
    assert_eq!(runtime.gas.reservations, 1);
    assert_eq!(
        runtime.capabilities.reserved(auth.default_address()),
        Amount::ZERO
    );
    // The authorizer is still the mock's: it marked the transaction attempted.
    assert!(
        runtime
            .capabilities
            .was_attempted(auth.non_malleable_hash())
    );
    assert!(pre_execute(&mut runtime, &auth, 1_000).is_err());
    assert_eq!(runtime.gas.reservations, 1);

    // Without the override, the mock's enforcer refuses.
    let mut mock = MockCapabilities::<S>::new();
    assert!(pre_execute(&mut mock, &auth, 1_000).is_err());
}
