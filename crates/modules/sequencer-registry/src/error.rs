//! [`SequencerRegistryError`], [`AddToStakeError`] and [`NotAllowed`]: why a registry call, a
//! registry function another module called, or a read failed.

use std::fmt::Display;

use selendra_bank::BankError;
use selendra_modules_api::{Amount, ErrorContext, ErrorDetail, to_json_object};
use serde::Serialize;

/// Why a registry call, genesis, or a function another module called failed. A failed one changes
/// nothing: every check comes before the first write (upstream deleted a sequencer's entry and
/// then `expect`ed the payout, P6-11).
///
/// DA addresses, rollup addresses and holders are in their string form; slot numbers are `u64`s.
/// JSON: `{"error_code": "<variant in snake_case>", …fields}`; for [`Bank`](Self::Bank) the
/// bank error's own JSON is in `error`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize)]
#[serde(tag = "error_code", rename_all = "snake_case")]
pub enum SequencerRegistryError {
    /// `Register` names a DA address other than the one of the blob that carries the call: only
    /// the holder of a DA key registers it (P6-17; upstream took any address, so anyone could
    /// register someone else's DA address with their own rollup address and bond).
    #[error("{da_address} is not the DA address of the blob that carries the call ({blob_sender})")]
    DaAddressNotSender {
        /// The DA address the call names.
        da_address: String,
        /// The DA address of the blob's sender.
        blob_sender: String,
    },
    /// The DA address was slashed: it is banned and never registers again.
    #[error("{da_address} was slashed and cannot register again")]
    Slashed {
        /// The DA address.
        da_address: String,
    },
    /// `owed_burn` would exceed `Amount::MAX`. It cannot: the registry's account holds it beside
    /// the stakes, so the sum is at most the SEL supply.
    #[error("adding {amount} to the {owed} owed to a burn would overflow")]
    OwedBurnOverflow {
        /// What is owed to a burn now.
        owed: Amount,
        /// The amount to add.
        amount: Amount,
    },
    /// The queue of burns is not what the module wrote (corrupt state): an entry is missing, an
    /// index or a sum does not fit, or the queue holds more than `owed_burn`.
    #[error("the burn queue is corrupt at index {index}")]
    BurnQueueCorrupt {
        /// The index of the entry it was met at.
        index: u64,
    },
    /// The DA address is registered already.
    #[error("{da_address} is registered already, by {address}")]
    AlreadyRegistered {
        /// The DA address.
        da_address: String,
        /// The rollup address it is registered with.
        address: String,
    },
    /// The minimum bond is not set: genesis sets it and nothing removes it, so the state is
    /// corrupt (upstream's error was "no minimum bond set").
    #[error("the minimum bond is not set (genesis sets it): the state is corrupt")]
    MinimumBondUnset,
    /// The minimum bond in the genesis configuration is zero: `Register { amount: 0 }` would then
    /// make an active sequencer with no stake.
    #[error("the minimum bond must be at least 1")]
    MinimumBondZero,
    /// The bond is below the minimum (at registration, or at genesis).
    #[error("the bond {amount} is below the minimum {minimum_bond}")]
    BondTooSmall {
        /// The bond offered.
        amount: Amount,
        /// The minimum.
        minimum_bond: Amount,
    },
    /// The DA address is not registered.
    #[error("{da_address} is not registered")]
    NotRegistered {
        /// The DA address.
        da_address: String,
    },
    /// The sender is not the rollup address the DA address is registered with.
    #[error("{sender} is not the rollup address {registered} of the sequencer")]
    SenderMismatch {
        /// Who asked.
        sender: String,
        /// The rollup address the DA address is registered with.
        registered: String,
    },
    /// The deposit would bring the stake above `Amount::MAX`.
    #[error("depositing {amount} to the stake {balance} of {da_address} would overflow")]
    BalanceOverflow {
        /// The DA address.
        da_address: String,
        /// The stake.
        balance: Amount,
        /// The amount to add.
        amount: Amount,
    },
    /// The sequencer asked to withdraw in a batch it posted itself (its blobs may still be
    /// deferred).
    #[error("{da_address} may not withdraw during its own batch")]
    CannotWithdrawDuringOwnBatch {
        /// The DA address.
        da_address: String,
    },
    /// A withdrawal is pending already.
    #[error("{da_address} has a withdrawal pending already")]
    WithdrawalAlreadyPending {
        /// The DA address.
        da_address: String,
    },
    /// `Withdraw` without a pending withdrawal.
    #[error("{da_address} has no withdrawal pending")]
    NoPendingWithdrawal {
        /// The DA address.
        da_address: String,
    },
    /// `Withdraw` before the withdrawal is ready.
    #[error("the withdrawal is ready at visible slot {ready_at}")]
    WithdrawalNotReady {
        /// The visible slot number at which it is ready.
        ready_at: u64,
    },
    /// The visible slot number plus the withdrawal delay does not fit a `u64` (upstream's
    /// `advance` panicked).
    #[error("the visible slot number plus the withdrawal delay overflows")]
    SlotOverflow,
    /// The sequencer is registered but not active (a withdrawal is pending): its stake is not
    /// available for blobs.
    #[error("{da_address} is not active (a withdrawal is pending)")]
    NotActive {
        /// The DA address.
        da_address: String,
    },
    /// The stake is below the amount asked for.
    #[error("the stake {stake} of {da_address} is below {amount}")]
    StakeTooLow {
        /// The DA address.
        da_address: String,
        /// The stake.
        stake: Amount,
        /// The amount asked for.
        amount: Amount,
    },
    /// An escrow entry exists for the holder already (upstream `assert!`ed).
    #[error("an escrow entry exists for {holder} already")]
    EscrowHolderInUse {
        /// The derived holder.
        holder: String,
    },
    /// No escrow entry exists for the holder.
    #[error("no escrow entry for {holder}")]
    EscrowNotFound {
        /// The derived holder.
        holder: String,
    },
    /// More is needed from an escrow entry than it holds.
    #[error("{holder} has {escrowed} escrowed, less than the {needed} needed")]
    EscrowTooLow {
        /// The derived holder.
        holder: String,
        /// The escrowed amount.
        escrowed: Amount,
        /// The amount needed.
        needed: Amount,
    },
    /// The registry's own account was named as the payer or the payee of a stake movement: the
    /// transfer would move nothing, and the stake and the account would no longer match.
    #[error("the registry's own account cannot be a payer or a payee of a stake movement")]
    RegistryAccountAsHolder,
    /// The bank refused a transfer or a burn (not a failed state access, which is
    /// [`State`](Self::State)): upstream reported every such failure as "insufficient funds".
    #[error("bank: {error}")]
    Bank {
        /// The bank's error.
        error: BankError,
    },
    /// A state access failed (e.g. out of gas). The call is reverted whatever it returns.
    #[error("state access failed: {message}")]
    State {
        /// The access error.
        message: String,
    },
}

impl SequencerRegistryError {
    pub(crate) fn state(error: impl Display) -> Self {
        Self::State {
            message: error.to_string(),
        }
    }

    /// A bank error met while moving SEL: a failed state access stays one (so the transaction
    /// runs out of gas, instead of failing with a registry error), the others keep their cause.
    pub(crate) fn from_bank(error: BankError) -> Self {
        match error {
            BankError::State { message } => Self::State { message },
            other => Self::Bank { error: other },
        }
    }
}

/// `{"error_code": "stake_too_low", "da_address": …, …}` and so on.
impl ErrorDetail for SequencerRegistryError {
    fn error_detail(&self) -> Result<ErrorContext, Box<dyn std::error::Error + Send + Sync>> {
        Ok(to_json_object(self)?)
    }
}

/// Why [`SequencerRegistry::add_to_stake`](crate::SequencerRegistry::add_to_stake) (and
/// [`absorb_unregistered_escrow`](crate::SequencerRegistry::absorb_unregistered_escrow)) failed
/// (upstream's shape after cc4758a). A failed one changes nothing.
///
/// JSON: `{"error_code": "<variant in snake_case>", …fields}`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize)]
#[serde(tag = "error_code", rename_all = "snake_case")]
pub enum AddToStakeError {
    /// The sequencer is not registered (e.g. slashed after one of its blobs was queued).
    #[error("{da_address} is not registered")]
    SequencerNotRegistered {
        /// The DA address.
        da_address: String,
    },
    /// The stake would exceed `Amount::MAX`.
    #[error("adding {amount} to the stake {balance} of {da_address} would overflow")]
    BalanceOverflow {
        /// The DA address.
        da_address: String,
        /// The stake.
        balance: Amount,
        /// The amount to add.
        amount: Amount,
    },
    /// `owed_burn` would exceed `Amount::MAX` (only
    /// [`absorb_unregistered_escrow`](crate::SequencerRegistry::absorb_unregistered_escrow)).
    #[error("adding {amount} to the {owed} owed to a burn would overflow")]
    OwedBurnOverflow {
        /// What is owed to a burn now.
        owed: Amount,
        /// The amount to add.
        amount: Amount,
    },
    /// The payer is the registry's own account: the transfer would move nothing while the stake
    /// grew.
    #[error("the registry's own account cannot pay into a stake")]
    RegistryAccountAsPayer,
    /// The bank refused the transfer.
    #[error("bank: {error}")]
    Bank {
        /// The bank's error.
        error: BankError,
    },
    /// A state access failed (e.g. out of gas).
    #[error("state access failed: {message}")]
    State {
        /// The access error.
        message: String,
    },
}

impl AddToStakeError {
    pub(crate) fn state(error: impl Display) -> Self {
        Self::State {
            message: error.to_string(),
        }
    }

    pub(crate) fn from_bank(error: BankError) -> Self {
        match error {
            BankError::State { message } => Self::State { message },
            other => Self::Bank { error: other },
        }
    }
}

/// `{"error_code": "balance_overflow", "da_address": …, …}` and so on.
impl ErrorDetail for AddToStakeError {
    fn error_detail(&self) -> Result<ErrorContext, Box<dyn std::error::Error + Send + Sync>> {
        Ok(to_json_object(self)?)
    }
}

/// Why a sender is not allowed to sequence
/// ([`is_sender_allowed`](crate::SequencerRegistry::is_sender_allowed)): upstream's
/// `AllowedSequencerError`, with the failed read.
///
/// JSON: `{"error_code": "<variant in snake_case>", …fields}`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize)]
#[serde(tag = "error_code", rename_all = "snake_case")]
pub enum NotAllowed {
    /// The DA address is not registered.
    #[error("the sequencer is not registered")]
    NotRegistered,
    /// The sequencer is registered but not active (a withdrawal is pending).
    #[error("the sequencer is known but not active")]
    NotActive,
    /// A state access failed.
    #[error("state access failed: {message}")]
    State {
        /// The access error.
        message: String,
    },
}

/// `{"error_code": "not_registered"}` and so on.
impl ErrorDetail for NotAllowed {
    fn error_detail(&self) -> Result<ErrorContext, Box<dyn std::error::Error + Send + Sync>> {
        Ok(to_json_object(self)?)
    }
}
