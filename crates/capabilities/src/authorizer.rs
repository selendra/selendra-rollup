//! [`AccountsAuthorizer`]: the transaction authorizer over the accounts and uniqueness modules.

use selendra_accounts::Accounts;
use selendra_interface::Bytes;
use selendra_interface::da::DaSpec;
use selendra_modules_api::capabilities::TransactionAuthorizer;
use selendra_modules_api::transaction::AuthorizationData;
use selendra_modules_api::{Context, ExecutionContext, SequencerType, Spec, StateAccessor};
use selendra_state::{StateReader, User};
use selendra_uniqueness::Uniqueness;

/// Authorizes transactions with the accounts module (the sender) and the uniqueness module
/// (replay protection).
///
/// - **Who runs.** The sender is [`Accounts::resolve_sender`]: the credential's default address,
///   or the address override when an explicit entry allows it.
/// - **Context.** The context carries the transaction's uniqueness data
///   ([`Context::uniqueness`]): the EVM reads a nonce from it (Phase 7, D4); and the hash of the
///   transaction as received ([`Context::tx_hash`]): the EVM block carries it (Phase 7, S4b).
/// - **Once.** Uniqueness is keyed by the credential id (`auth_data.credential_id()`), for every
///   address the credential acts as, and by the non-malleable hash for the generation mode.
///
/// Errors are the modules' typed ones ([`selendra_accounts::AccountsError`],
/// [`selendra_uniqueness::UniquenessError`]) inside the `anyhow::Error`: downcast to tell them.
///
/// Not ported from upstream: its fee and gas handling and its sequencer rules (they are the fee
/// enforcer's and the sequencer registry's, Phase 6 later steps).
pub struct AccountsAuthorizer<'a, S: Spec> {
    accounts: &'a Accounts<S>,
    uniqueness: &'a mut Uniqueness<S>,
}

impl<'a, S: Spec> AccountsAuthorizer<'a, S> {
    /// An authorizer over `accounts` (read) and `uniqueness` (read and marked).
    pub fn new(accounts: &'a Accounts<S>, uniqueness: &'a mut Uniqueness<S>) -> Self {
        Self {
            accounts,
            uniqueness,
        }
    }
}

impl<S: Spec> TransactionAuthorizer<S> for AccountsAuthorizer<'_, S> {
    /// The sender is the admitted address; the sequencer's rollup address is the one given.
    /// `sequencing_data` is ignored: it belongs to the preferred-sequencer rules (Phase 11).
    fn resolve_context(
        &mut self,
        auth_data: &AuthorizationData<S>,
        sequencer: &<S::Da as DaSpec>::Address,
        sequencer_rollup_address: S::Address,
        state: &mut impl StateReader<User>,
        _sequencing_data: Option<Bytes>,
        execution_context: ExecutionContext,
        sequencer_type: SequencerType,
        block_timestamp: u64,
    ) -> anyhow::Result<Context<S>> {
        let sender = self.accounts.resolve_sender(auth_data, state)?;
        Ok(Context::new(
            sender,
            auth_data.credential().clone(),
            sequencer_rollup_address,
            *sequencer,
            execution_context,
            sequencer_type,
            block_timestamp,
        )
        .with_uniqueness(auth_data.uniqueness())
        .with_tx_hash(*auth_data.tx_hash()))
    }

    /// An unregistered sequencer's transaction pays for its own sequencing (upstream): the
    /// sender is also the sequencer's rollup address, and the sequencer is not preferred. With
    /// an address override both are the override.
    fn resolve_unregistered_context(
        &mut self,
        auth_data: &AuthorizationData<S>,
        sequencer: &<S::Da as DaSpec>::Address,
        state: &mut impl StateReader<User>,
        execution_context: ExecutionContext,
        block_timestamp: u64,
    ) -> anyhow::Result<Context<S>> {
        let address = self.accounts.resolve_sender(auth_data, state)?;
        Ok(Context::new(
            address,
            auth_data.credential().clone(),
            address,
            *sequencer,
            execution_context,
            SequencerType::NonPreferred,
            block_timestamp,
        )
        .with_uniqueness(auth_data.uniqueness())
        .with_tx_hash(*auth_data.tx_hash()))
    }

    /// `context` is unused (upstream): uniqueness depends on the credential, not the sender.
    fn check_uniqueness(
        &self,
        auth_data: &AuthorizationData<S>,
        _context: &Context<S>,
        execution_context: &ExecutionContext,
        state: &mut impl StateReader<User>,
    ) -> anyhow::Result<()> {
        self.uniqueness.check_uniqueness(
            auth_data.credential_id(),
            auth_data.uniqueness(),
            auth_data.non_malleable_hash(),
            execution_context,
            state,
        )?;
        Ok(())
    }

    /// `sequencer` is unused (upstream).
    fn mark_tx_attempted(
        &mut self,
        auth_data: &AuthorizationData<S>,
        _sequencer: &<S::Da as DaSpec>::Address,
        state: &mut impl StateAccessor,
    ) -> anyhow::Result<()> {
        self.uniqueness.mark_tx_attempted(
            auth_data.credential_id(),
            auth_data.uniqueness(),
            auth_data.non_malleable_hash(),
            state,
        )?;
        Ok(())
    }
}
