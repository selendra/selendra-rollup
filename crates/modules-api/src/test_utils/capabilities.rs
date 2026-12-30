//! [`MockCapabilities`]: every capability, over in-memory maps.

use std::collections::{BTreeMap, BTreeSet};

use selendra_interface::common::SlotNumber;
use selendra_interface::crypto::CredentialId;
use selendra_interface::da::DaSpec;
use selendra_interface::stf::{ExecutionContext, InvalidProofError};
use selendra_interface::zk::aggregated_proof::SerializedAggregatedProof;
use selendra_interface::{Bytes, TxHash};
use selendra_state::{StateReader, User, VersionReader};

use crate::capabilities::{
    FeePayer, GasEnforcer, GasReservation, Guard, HasCapabilities, ProofProcessor, Rewards,
    SequencerAuthorization, SequencerRemuneration, SettleOutcome, Settlement,
    SpecAggregatedProofPublicData, TipTo, TransactionAuthorizer,
};
use crate::transaction::{AuthenticatedTransactionData, AuthorizationData, TransactionConsumption};
use crate::{
    Amount, CallTarget, Context, ConversionRate, Gas, InfallibleKernelStateAccessor,
    InfallibleKernelStateReader, InfallibleStateAccessor, OperatingMode, PrivilegedKernelAccessor,
    SequencerType, Spec, SponsorshipId, StateAccessor, TokenId, TxState,
};

/// Every capability of a runtime, over in-memory maps instead of module state: balances,
/// reservations, fee-token rates, sponsorship budgets, the address overrides each credential may
/// use, and the transactions attempted. It touches no state, so the state accessors the capabilities receive are not read.
///
/// For tests of the code that drives the capabilities (the state transition function, Phase 8)
/// and of runtimes overriding one of them ([`HasCapabilities`] is implemented with
/// `Capabilities = &mut MockCapabilities`). Its rules are simple, not the standard ones (Phase
/// 6's bank, accounts and sequencer registry):
/// - [`GasEnforcer`]: reserving takes `max_fee` from the balance, in the fee token (SEL for
///   `None`), of the sender or, when the transaction names one, of the sponsorship's budget
///   ([`fund_sponsorship`](Self::fund_sponsorship)), and fails without it; a fee token needs a
///   rate ([`set_rate`](Self::set_rate)); it does not check the sponsorship's targets, nor that
///   a fee token is not SEL's id (it has no SEL id); a proof's reservation is in SEL from the
///   proof sender, and refused if the proof names a fee token or a sponsorship. Settling
///   credits the refund back to the payer, records the settlement and the prover's base share
///   per token, and pays a fee-token tip to the `TipTo::Sequencer` address in the token (a SEL
///   tip is the outcome's reward; a `TipTo::Payer` tip is refunded) The escrow returned to sequencers is recorded;
/// - [`TransactionAuthorizer`]: the sender is the credential's default address, or its address
///   override if [`allow_override`](Self::allow_override) allowed it for that credential; a
///   non-malleable hash marked attempted is not unique any more;
/// - [`SequencerAuthorization`]/[`SequencerRemuneration`]: one preferred sequencer, if set;
/// - [`ProofProcessor`]: every proof is rejected (`PreconditionNotMet`).
#[derive(Debug, Clone)]
pub struct MockCapabilities<S: Spec> {
    balances: BTreeMap<(S::Address, Option<TokenId>), Amount>,
    reserved: BTreeMap<(S::Address, Option<TokenId>), Amount>,
    rates: BTreeMap<TokenId, ConversionRate>,
    sponsorships: BTreeMap<(SponsorshipId, Option<TokenId>), Amount>,
    overrides: BTreeSet<(S::Address, CredentialId)>,
    attempted: BTreeSet<TxHash>,
    preferred_sequencer: Option<<S::Da as DaSpec>::Address>,
    prover_rewards: BTreeMap<Option<TokenId>, Amount>,
    settlements: Vec<Settlement>,
    returned_escrow: Vec<(<S::Da as DaSpec>::Address, Amount, Rewards)>,
}

impl<S: Spec> Default for MockCapabilities<S> {
    fn default() -> Self {
        Self {
            balances: BTreeMap::new(),
            reserved: BTreeMap::new(),
            rates: BTreeMap::new(),
            sponsorships: BTreeMap::new(),
            overrides: BTreeSet::new(),
            attempted: BTreeSet::new(),
            preferred_sequencer: None,
            prover_rewards: BTreeMap::new(),
            settlements: Vec::new(),
            returned_escrow: Vec::new(),
        }
    }
}

impl<S: Spec> MockCapabilities<S> {
    /// No balances, no preferred sequencer.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets `address`'s SEL balance.
    pub fn set_balance(&mut self, address: S::Address, amount: Amount) {
        self.balances.insert((address, None), amount);
    }

    /// `address`'s SEL balance (zero if it has none).
    pub fn balance(&self, address: &S::Address) -> Amount {
        self.token_balance(address, None)
    }

    /// Sets `address`'s balance of `token` (`None`: SEL).
    pub fn set_token_balance(
        &mut self,
        address: S::Address,
        token: Option<TokenId>,
        amount: Amount,
    ) {
        self.balances.insert((address, token), amount);
    }

    /// `address`'s balance of `token` (`None`: SEL; zero if it has none).
    pub fn token_balance(&self, address: &S::Address, token: Option<TokenId>) -> Amount {
        self.balances
            .get(&(*address, token))
            .copied()
            .unwrap_or(Amount::ZERO)
    }

    /// What was reserved in SEL from `address` so far (reservations are never released: refunds
    /// go to the balance).
    pub fn reserved(&self, address: &S::Address) -> Amount {
        self.token_reserved(address, None)
    }

    /// What was reserved in `token` (`None`: SEL) from `address` so far.
    pub fn token_reserved(&self, address: &S::Address, token: Option<TokenId>) -> Amount {
        self.reserved
            .get(&(*address, token))
            .copied()
            .unwrap_or(Amount::ZERO)
    }

    /// Sets `token`'s rate in SEL. A transaction paying in a token without a rate is refused.
    /// SEL (`None`) is always [`ConversionRate::ONE`].
    pub fn set_rate(&mut self, token: TokenId, rate: ConversionRate) {
        self.rates.insert(token, rate);
    }

    /// Sets the budget of the sponsorship `id` in `token` (`None`: SEL): what its transactions
    /// can still reserve.
    pub fn fund_sponsorship(&mut self, id: SponsorshipId, token: Option<TokenId>, amount: Amount) {
        self.sponsorships.insert((id, token), amount);
    }

    /// What is left of the budget of the sponsorship `id` in `token` (`None`: SEL; zero if it
    /// has none).
    pub fn sponsorship_balance(&self, id: &SponsorshipId, token: Option<TokenId>) -> Amount {
        self.sponsorships
            .get(&(*id, token))
            .copied()
            .unwrap_or(Amount::ZERO)
    }

    /// Lets `credential` run transactions as `address` (an address override).
    pub fn allow_override(&mut self, address: S::Address, credential: CredentialId) {
        self.overrides.insert((address, credential));
    }

    /// Makes `sequencer` the preferred sequencer.
    pub fn set_preferred_sequencer(&mut self, sequencer: <S::Da as DaSpec>::Address) {
        self.preferred_sequencer = Some(sequencer);
    }

    /// Whether the transaction with `non_malleable_hash` was marked attempted.
    pub fn was_attempted(&self, non_malleable_hash: &TxHash) -> bool {
        self.attempted.contains(non_malleable_hash)
    }

    /// The prover's rewards so far, in SEL.
    pub fn prover_rewards(&self) -> Amount {
        self.prover_rewards_in(None)
    }

    /// The prover's rewards so far in `token` (`None`: SEL): the base shares of the settled
    /// reservations, and what was paid from a sequencer's balance.
    pub fn prover_rewards_in(&self, token: Option<TokenId>) -> Amount {
        self.prover_rewards
            .get(&token)
            .copied()
            .unwrap_or(Amount::ZERO)
    }

    /// The settlements so far, in order.
    pub fn settlements(&self) -> &[Settlement] {
        &self.settlements
    }

    /// The escrows returned to sequencers so far, in order: the sequencer, the initial escrow
    /// and its batch's rewards.
    pub fn returned_escrow(&self) -> &[(<S::Da as DaSpec>::Address, Amount, Rewards)] {
        &self.returned_escrow
    }

    /// Takes `amount` of `token` from `payer`'s balance and counts it as reserved.
    fn reserve(
        &mut self,
        payer: S::Address,
        token: Option<TokenId>,
        amount: Amount,
    ) -> anyhow::Result<()> {
        let balance = self.token_balance(&payer, token);
        let Some(left) = balance.checked_sub(amount) else {
            anyhow::bail!("{payer} has {balance}, cannot reserve {amount}");
        };
        let reserved = self
            .token_reserved(&payer, token)
            .checked_add(amount)
            .ok_or_else(|| anyhow::anyhow!("the reservation of {payer} overflows"))?;
        self.balances.insert((payer, token), left);
        self.reserved.insert((payer, token), reserved);
        Ok(())
    }

    /// The real enforcer's rule: the transaction's gas limit, valued at `gas_price`, must be at
    /// most the reservation's funds (a value that overflows is refused too).
    fn check_gas_limit(
        tx: &AuthenticatedTransactionData<S>,
        gas_price: <S::Gas as Gas>::Price,
        reservation: &GasReservation<S>,
    ) -> anyhow::Result<()> {
        let Some(gas_limit) = tx.0.gas_limit else {
            return Ok(());
        };
        match gas_limit.checked_value(gas_price) {
            Some(value) if value <= reservation.funds() => Ok(()),
            Some(value) => anyhow::bail!(
                "the gas limit costs {value}, above the funds {}",
                reservation.funds()
            ),
            None => anyhow::bail!("the gas limit's value overflows"),
        }
    }

    fn sender(&self, auth_data: &AuthorizationData<S>) -> anyhow::Result<S::Address> {
        match auth_data.address_override() {
            None => Ok(*auth_data.default_address()),
            Some(address)
                if self
                    .overrides
                    .contains(&(*address, *auth_data.credential_id())) =>
            {
                Ok(*address)
            }
            Some(address) => anyhow::bail!("the credential may not act as {address}"),
        }
    }
}

impl<S: Spec> GasEnforcer<S> for MockCapabilities<S> {
    fn try_reserve_gas(
        &mut self,
        tx: &AuthenticatedTransactionData<S>,
        _target: CallTarget,
        gas_price: <S::Gas as Gas>::Price,
        context: &Context<S>,
        _state: &mut (impl StateAccessor + VersionReader),
    ) -> anyhow::Result<GasReservation<S>> {
        let token = tx.0.fee_token;
        let rate = match token {
            None => ConversionRate::ONE,
            Some(token) => *self
                .rates
                .get(&token)
                .ok_or_else(|| anyhow::anyhow!("{token} has no rate"))?,
        };
        let payer = tx.0.fee_sponsorship.map_or_else(
            || FeePayer::Account(*context.sender()),
            |id| FeePayer::Sponsorship {
                id,
                sender: *context.sender(),
            },
        );
        let reserved = tx.0.max_fee;
        let reservation = GasReservation::new(payer, token, reserved, rate, gas_price)
            .ok_or_else(|| anyhow::anyhow!("{reserved} converted to SEL overflows"))?;
        Self::check_gas_limit(tx, gas_price, &reservation)?;
        match reservation.payer() {
            FeePayer::Account(payer) => self.reserve(*payer, token, reserved)?,
            FeePayer::Sponsorship { id, .. } => {
                let budget = self.sponsorship_balance(id, token);
                let Some(left) = budget.checked_sub(reserved) else {
                    anyhow::bail!("{id} has {budget}, cannot cover {reserved}");
                };
                self.sponsorships.insert((*id, token), left);
            }
        }
        Ok(reservation)
    }

    fn try_reserve_gas_for_proof(
        &mut self,
        tx: &AuthenticatedTransactionData<S>,
        gas_price: <S::Gas as Gas>::Price,
        sender: &S::Address,
        _state: &mut impl StateAccessor,
    ) -> anyhow::Result<GasReservation<S>> {
        if tx.0.fee_token.is_some() || tx.0.fee_sponsorship.is_some() {
            anyhow::bail!("a proof pays in SEL from its sender: no fee token, no sponsorship");
        }
        let reserved = tx.0.max_fee;
        let reservation = GasReservation::new(
            FeePayer::Account(*sender),
            None,
            reserved,
            ConversionRate::ONE,
            gas_price,
        )
        .ok_or_else(|| anyhow::anyhow!("{reserved} converted to SEL overflows"))?;
        Self::check_gas_limit(tx, gas_price, &reservation)?;
        self.reserve(*sender, None, reserved)?;
        Ok(reservation)
    }

    fn settle<A: InfallibleStateAccessor + InfallibleKernelStateReader + VersionReader>(
        &mut self,
        reservation: GasReservation<S>,
        consumption: &TransactionConsumption<S::Gas>,
        tip_to: TipTo<'_, S>,
        _operating_mode: OperatingMode,
        _state: &mut A,
    ) -> anyhow::Result<SettleOutcome> {
        let to_sequencer = matches!(tip_to, TipTo::Sequencer(_));
        let settlement = reservation
            .settlement(consumption, to_sequencer)
            .ok_or_else(|| {
                anyhow::anyhow!("the consumption is not from a meter built on the reservation")
            })?;
        let token = settlement.token();
        // Everything is computed on copies, so a failure changes nothing.
        let mut balances = self.balances.clone();
        let mut sponsorships = self.sponsorships.clone();
        let credit = |held: Option<Amount>, amount: Amount| {
            held.unwrap_or(Amount::ZERO)
                .checked_add(amount)
                .ok_or_else(|| anyhow::anyhow!("a balance overflows"))
        };
        match reservation.payer() {
            FeePayer::Account(payer) => {
                let key = (*payer, token);
                let new = credit(balances.get(&key).copied(), settlement.refund())?;
                balances.insert(key, new);
            }
            FeePayer::Sponsorship { id, .. } => {
                let key = (*id, token);
                let new = credit(sponsorships.get(&key).copied(), settlement.refund())?;
                sponsorships.insert(key, new);
            }
        }
        if let (TipTo::Sequencer(sequencer), Some(_)) = (tip_to, token) {
            let key = (*sequencer, token);
            let new = credit(balances.get(&key).copied(), settlement.tip())?;
            balances.insert(key, new);
        }
        let prover = credit(self.prover_rewards.get(&token).copied(), settlement.base())?;
        self.balances = balances;
        self.sponsorships = sponsorships;
        self.prover_rewards.insert(token, prover);
        self.settlements.push(settlement);
        Ok(settlement.outcome())
    }

    fn reward_prover_from_sequencer_balance<
        A: InfallibleStateAccessor + InfallibleKernelStateReader + VersionReader,
    >(
        &mut self,
        funds_used: Amount,
        sequencer: &S::Address,
        _operating_mode: OperatingMode,
        _state: &mut A,
    ) -> anyhow::Result<()> {
        let balance = self.balance(sequencer);
        let Some(left) = balance.checked_sub(funds_used) else {
            anyhow::bail!("the sequencer {sequencer} has {balance}, cannot pay {funds_used}");
        };
        self.balances.insert((*sequencer, None), left);
        let rewards = self.prover_rewards_in(None).saturating_add(funds_used);
        self.prover_rewards.insert(None, rewards);
        Ok(())
    }

    fn return_escrowed_funds_to_sequencer<
        A: InfallibleStateAccessor + InfallibleKernelStateAccessor + VersionReader,
    >(
        &mut self,
        initial_escrow: Amount,
        rewards: Rewards,
        sequencer: &<S::Da as DaSpec>::Address,
        _state: &mut A,
    ) -> anyhow::Result<()> {
        self.returned_escrow
            .push((*sequencer, initial_escrow, rewards));
        Ok(())
    }
}

impl<S: Spec> TransactionAuthorizer<S> for MockCapabilities<S> {
    fn resolve_context(
        &mut self,
        auth_data: &AuthorizationData<S>,
        sequencer: &<S::Da as DaSpec>::Address,
        sequencer_rollup_address: S::Address,
        _state: &mut impl StateReader<User>,
        _sequencing_data: Option<Bytes>,
        execution_context: ExecutionContext,
        sequencer_type: SequencerType,
        block_timestamp: u64,
    ) -> anyhow::Result<Context<S>> {
        Ok(Context::new(
            self.sender(auth_data)?,
            auth_data.credential().clone(),
            sequencer_rollup_address,
            *sequencer,
            execution_context,
            sequencer_type,
            block_timestamp,
        ))
    }

    fn resolve_unregistered_context(
        &mut self,
        auth_data: &AuthorizationData<S>,
        sequencer: &<S::Da as DaSpec>::Address,
        _state: &mut impl StateReader<User>,
        execution_context: ExecutionContext,
        block_timestamp: u64,
    ) -> anyhow::Result<Context<S>> {
        let sender = self.sender(auth_data)?;
        Ok(Context::new(
            sender,
            auth_data.credential().clone(),
            sender,
            *sequencer,
            execution_context,
            SequencerType::NonPreferred,
            block_timestamp,
        ))
    }

    fn check_uniqueness(
        &self,
        auth_data: &AuthorizationData<S>,
        _context: &Context<S>,
        _execution_context: &ExecutionContext,
        _state: &mut impl StateReader<User>,
    ) -> anyhow::Result<()> {
        if self.was_attempted(auth_data.non_malleable_hash()) {
            anyhow::bail!("the transaction {} was attempted", auth_data.tx_hash());
        }
        Ok(())
    }

    fn mark_tx_attempted(
        &mut self,
        auth_data: &AuthorizationData<S>,
        _sequencer: &<S::Da as DaSpec>::Address,
        _state: &mut impl StateAccessor,
    ) -> anyhow::Result<()> {
        self.attempted.insert(*auth_data.non_malleable_hash());
        Ok(())
    }
}

impl<S: Spec> SequencerAuthorization<S> for MockCapabilities<S> {
    fn is_preferred_sequencer(
        &self,
        sequencer: &<S::Da as DaSpec>::Address,
        _state: &mut impl InfallibleKernelStateReader,
    ) -> bool {
        self.preferred_sequencer.as_ref() == Some(sequencer)
    }
}

impl<S: Spec> SequencerRemuneration<S> for MockCapabilities<S> {
    /// The mock has no registry: nothing is owed.
    fn queue_owed_burn<A: InfallibleKernelStateAccessor + PrivilegedKernelAccessor>(
        &mut self,
        _state: &mut A,
    ) -> anyhow::Result<()> {
        Ok(())
    }

    fn burn_owed<A: InfallibleStateAccessor + InfallibleKernelStateAccessor + VersionReader>(
        &mut self,
        _state: &mut A,
    ) -> anyhow::Result<()> {
        Ok(())
    }

    fn preferred_sequencer(
        &self,
        _state: &mut impl InfallibleKernelStateReader,
    ) -> Option<<S::Da as DaSpec>::Address> {
        self.preferred_sequencer
    }
}

impl<S: Spec> ProofProcessor<S> for MockCapabilities<S> {
    fn process_aggregated_proof<ST: TxState<S>>(
        &mut self,
        _proof: SerializedAggregatedProof,
        _prover_address: &S::Address,
        _operating_mode: OperatingMode,
        _execution_context: ExecutionContext,
        _state: &mut ST,
    ) -> Result<(SpecAggregatedProofPublicData<S>, SerializedAggregatedProof), InvalidProofError>
    {
        Err(InvalidProofError::PreconditionNotMet(
            "the mock capabilities process no proofs".to_owned(),
        ))
    }

    fn record_slot_income<A: InfallibleStateAccessor>(
        &mut self,
        _slot: SlotNumber,
        _state: &mut A,
    ) -> anyhow::Result<()> {
        Ok(())
    }
}

/// The mock is its own runtime's capabilities: every accessor returns it.
impl<S: Spec> HasCapabilities<S> for MockCapabilities<S> {
    type Capabilities<'a>
        = &'a mut Self
    where
        Self: 'a;

    fn capabilities(&mut self) -> Guard<&mut Self> {
        Guard::new(self)
    }
}
