//! [`SelendraCapabilities`]: every capability, over the real modules.

use selendra_accounts::Accounts;
use selendra_bank::Bank;
use selendra_chain_state::ChainStateModule;
use selendra_fee_params::FeeParamsModule;
use selendra_fee_sponsor::FeeSponsor;
use selendra_fee_tokens::FeeTokens;
use selendra_interface::Bytes;
use selendra_interface::common::SlotNumber;
use selendra_interface::da::DaSpec;
use selendra_interface::stf::InvalidProofError;
use selendra_interface::zk::aggregated_proof::SerializedAggregatedProof;
use selendra_modules_api::capabilities::{
    GasEnforcer, GasReservation, ProofProcessor, Rewards, SequencerAuthorization,
    SequencerRemuneration, SettleOutcome, SpecAggregatedProofPublicData, TipTo,
    TransactionAuthorizer,
};
use selendra_modules_api::transaction::{
    AuthenticatedTransactionData, AuthorizationData, TransactionConsumption,
};
use selendra_modules_api::{
    Amount, CallTarget, Context, ExecutionContext, Gas, InfallibleKernelStateAccessor,
    InfallibleKernelStateReader, InfallibleStateAccessor, OperatingMode, PrivilegedKernelAccessor,
    SequencerType, Spec, StateAccessor, TxState,
};
use selendra_operator_incentives::OperatorIncentives;
use selendra_prover_incentives::ProverIncentives;
use selendra_sequencer_registry::SequencerRegistry;
use selendra_state::{StateReader, User, VersionReader};
use selendra_uniqueness::Uniqueness;

use crate::{AccountsAuthorizer, FeeEnforcer};

/// Selendra's capabilities over the real modules: a runtime's
/// [`HasCapabilities::Capabilities`](selendra_modules_api::capabilities::HasCapabilities), built
/// from disjoint borrows of its modules.
///
/// - [`GasEnforcer`][]: [`FeeEnforcer`].
/// - [`TransactionAuthorizer`][]: [`AccountsAuthorizer`].
/// - [`SequencerAuthorization`] and [`SequencerRemuneration`]: the sequencer registry's preferred
///   sequencer; and its burn of what sequencers owe (D6).
/// - [`ProofProcessor`]: the prover incentives module's proof processing, checked against
///   chain-state; rewards are paid from the prover reward pool, without burning again.
///
/// It holds the modules rather than the delegates, and builds a delegate for each method: the
/// sequencer registry is written by the gas enforcer and read by the sequencer traits.
///
/// Coupled with the blob selector: blob storage moves the same escrow through the sequencer
/// registry.
///
/// Not ported from upstream's `StandardProvenRollupCapabilities`: the attester and optimistic
/// paths (there is no optimistic mode), the paymaster's `GasPayer` (Selendra's sponsorships are
/// inside [`FeeEnforcer`]) and `reward_sequencer_or_refund` (removed in Phase 5: the settlement
/// pays the tip).
pub struct SelendraCapabilities<'a, S: Spec> {
    /// Holds the reserved fees; moves, burns and pays them.
    pub bank: &'a mut Bank<S>,
    /// A fee token's rate, and the treasury.
    pub fee_tokens: &'a FeeTokens<S>,
    /// Reserves and refunds the fees of the transactions a sponsorship pays for.
    pub fee_sponsor: &'a mut FeeSponsor<S>,
    /// The burn percentage.
    pub fee_params: &'a FeeParamsModule<S>,
    /// The operator's reward address (Operator mode).
    pub operator_incentives: &'a OperatorIncentives<S>,
    /// The provers' bonds, their proofs and the reward pool (Zk mode).
    pub prover_incentives: &'a mut ProverIncentives<S>,
    /// What a proof is checked against.
    pub chain_state: &'a ChainStateModule<S>,
    /// The sequencers' stakes and escrow, and which one is preferred.
    pub sequencer_registry: &'a mut SequencerRegistry<S>,
    /// Who a transaction runs as.
    pub accounts: &'a Accounts<S>,
    /// Replay protection.
    pub uniqueness: &'a mut Uniqueness<S>,
}

impl<S: Spec> SelendraCapabilities<'_, S> {
    fn fee_enforcer(&mut self) -> FeeEnforcer<'_, S> {
        FeeEnforcer::new(
            &mut *self.bank,
            self.fee_tokens,
            &mut *self.fee_sponsor,
            self.fee_params,
            self.operator_incentives,
            &mut *self.prover_incentives,
            &mut *self.sequencer_registry,
        )
    }

    fn authorizer(&mut self) -> AccountsAuthorizer<'_, S> {
        AccountsAuthorizer::new(self.accounts, &mut *self.uniqueness)
    }
}

impl<S: Spec> GasEnforcer<S> for SelendraCapabilities<'_, S> {
    fn try_reserve_gas(
        &mut self,
        tx: &AuthenticatedTransactionData<S>,
        target: CallTarget,
        gas_price: <S::Gas as Gas>::Price,
        context: &Context<S>,
        state: &mut (impl StateAccessor + VersionReader),
    ) -> anyhow::Result<GasReservation<S>> {
        self.fee_enforcer()
            .try_reserve_gas(tx, target, gas_price, context, state)
    }

    fn try_reserve_gas_for_proof(
        &mut self,
        tx: &AuthenticatedTransactionData<S>,
        gas_price: <S::Gas as Gas>::Price,
        sender: &S::Address,
        state: &mut impl StateAccessor,
    ) -> anyhow::Result<GasReservation<S>> {
        self.fee_enforcer()
            .try_reserve_gas_for_proof(tx, gas_price, sender, state)
    }

    fn settle<A: InfallibleStateAccessor + InfallibleKernelStateReader + VersionReader>(
        &mut self,
        reservation: GasReservation<S>,
        consumption: &TransactionConsumption<S::Gas>,
        tip_to: TipTo<'_, S>,
        operating_mode: OperatingMode,
        state: &mut A,
    ) -> anyhow::Result<SettleOutcome> {
        self.fee_enforcer()
            .settle(reservation, consumption, tip_to, operating_mode, state)
    }

    fn reward_prover_from_sequencer_balance<
        A: InfallibleStateAccessor + InfallibleKernelStateReader + VersionReader,
    >(
        &mut self,
        funds_used: Amount,
        sequencer: &S::Address,
        operating_mode: OperatingMode,
        state: &mut A,
    ) -> anyhow::Result<()> {
        self.fee_enforcer().reward_prover_from_sequencer_balance(
            funds_used,
            sequencer,
            operating_mode,
            state,
        )
    }

    fn return_escrowed_funds_to_sequencer<
        A: InfallibleStateAccessor + InfallibleKernelStateAccessor + VersionReader,
    >(
        &mut self,
        initial_escrow: Amount,
        rewards: Rewards,
        sequencer: &<S::Da as DaSpec>::Address,
        state: &mut A,
    ) -> anyhow::Result<()> {
        self.fee_enforcer().return_escrowed_funds_to_sequencer(
            initial_escrow,
            rewards,
            sequencer,
            state,
        )
    }
}

impl<S: Spec> TransactionAuthorizer<S> for SelendraCapabilities<'_, S> {
    fn resolve_context(
        &mut self,
        auth_data: &AuthorizationData<S>,
        sequencer: &<S::Da as DaSpec>::Address,
        sequencer_rollup_address: S::Address,
        state: &mut impl StateReader<User>,
        sequencing_data: Option<Bytes>,
        execution_context: ExecutionContext,
        sequencer_type: SequencerType,
        block_timestamp: u64,
    ) -> anyhow::Result<Context<S>> {
        self.authorizer().resolve_context(
            auth_data,
            sequencer,
            sequencer_rollup_address,
            state,
            sequencing_data,
            execution_context,
            sequencer_type,
            block_timestamp,
        )
    }

    fn resolve_unregistered_context(
        &mut self,
        auth_data: &AuthorizationData<S>,
        sequencer: &<S::Da as DaSpec>::Address,
        state: &mut impl StateReader<User>,
        execution_context: ExecutionContext,
        block_timestamp: u64,
    ) -> anyhow::Result<Context<S>> {
        self.authorizer().resolve_unregistered_context(
            auth_data,
            sequencer,
            state,
            execution_context,
            block_timestamp,
        )
    }

    /// The authorizer takes `uniqueness` mutably, and this method only has `&self`: it gets a
    /// copy of the module, which is only the state's prefixes (the check writes nothing).
    fn check_uniqueness(
        &self,
        auth_data: &AuthorizationData<S>,
        context: &Context<S>,
        execution_context: &ExecutionContext,
        state: &mut impl StateReader<User>,
    ) -> anyhow::Result<()> {
        AccountsAuthorizer::new(self.accounts, &mut self.uniqueness.clone()).check_uniqueness(
            auth_data,
            context,
            execution_context,
            state,
        )
    }

    fn mark_tx_attempted(
        &mut self,
        auth_data: &AuthorizationData<S>,
        sequencer: &<S::Da as DaSpec>::Address,
        state: &mut impl StateAccessor,
    ) -> anyhow::Result<()> {
        self.authorizer()
            .mark_tx_attempted(auth_data, sequencer, state)
    }
}

impl<S: Spec> SequencerAuthorization<S> for SelendraCapabilities<'_, S> {
    /// `true` iff `sequencer` is the registry's active preferred sequencer (see
    /// [`preferred_sequencer`](SequencerRemuneration::preferred_sequencer)).
    fn is_preferred_sequencer(
        &self,
        sequencer: &<S::Da as DaSpec>::Address,
        state: &mut impl InfallibleKernelStateReader,
    ) -> bool {
        self.preferred_sequencer(state).as_ref() == Some(sequencer)
    }
}

impl<S: Spec> SequencerRemuneration<S> for SelendraCapabilities<'_, S> {
    fn queue_owed_burn<A: InfallibleKernelStateAccessor + PrivilegedKernelAccessor>(
        &mut self,
        state: &mut A,
    ) -> anyhow::Result<()> {
        Ok(self.sequencer_registry.queue_owed_burn(state)?)
    }

    fn burn_owed<A: InfallibleStateAccessor + InfallibleKernelStateAccessor + VersionReader>(
        &mut self,
        state: &mut A,
    ) -> anyhow::Result<()> {
        Ok(self.sequencer_registry.burn_owed(state)?)
    }

    /// The registry's preferred sequencer, if it is still active.
    ///
    /// The reads cannot fail: the accessor's error is `Infallible`. A stored value that does
    /// not decode (corrupt state) panics, as for every state read.
    fn preferred_sequencer(
        &self,
        state: &mut impl InfallibleKernelStateReader,
    ) -> Option<<S::Da as DaSpec>::Address> {
        self.sequencer_registry
            .preferred_sequencer(state)
            .ok()
            .flatten()
            .map(|(da_address, _)| da_address)
    }
}

impl<S: Spec> ProofProcessor<S> for SelendraCapabilities<'_, S> {
    fn process_aggregated_proof<ST: TxState<S>>(
        &mut self,
        proof: SerializedAggregatedProof,
        prover_address: &S::Address,
        operating_mode: OperatingMode,
        _execution_context: ExecutionContext,
        state: &mut ST,
    ) -> Result<(SpecAggregatedProofPublicData<S>, SerializedAggregatedProof), InvalidProofError>
    {
        let public_data = self.prover_incentives.process_proof(
            self.chain_state,
            &proof,
            prover_address,
            operating_mode,
            state,
        )?;
        Ok((public_data, proof))
    }

    fn record_slot_income<A: InfallibleStateAccessor>(
        &mut self,
        slot: SlotNumber,
        state: &mut A,
    ) -> anyhow::Result<()> {
        Ok(self.prover_incentives.record_slot_income(slot, state)?)
    }
}
