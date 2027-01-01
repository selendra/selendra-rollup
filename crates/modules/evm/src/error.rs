//! [`EvmError`]: why an EVM call, or a read of the EVM's state, failed.

use std::fmt::Display;

use selendra_governance::{GovernanceError, ScheduleError};
use selendra_modules_api::{Amount, ErrorContext, ErrorDetail, to_json_object};
use selendra_primitives::EthereumAddress;
use serde::Serialize;

use crate::EvmFork;

/// Why an EVM call, a read of the EVM's state, or a hook's read failed. A failed call changes
/// nothing: every check comes before the first write.
///
/// JSON: `{"error_code": "<variant in snake_case>", …fields}`; for [`Schedule`](Self::Schedule)
/// the schedule error's own (`too_early` or `no_height_left`, with its fields).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize)]
#[serde(tag = "error_code", rename_all = "snake_case")]
pub enum EvmError {
    /// Only the governance admin may configure the EVM.
    #[error("`{sender}` is not the admin")]
    NotAdmin {
        /// Who asked.
        sender: String,
    },
    /// The governance module failed (reading the admin; not "not the admin", which is
    /// [`EvmError::NotAdmin`]).
    #[error("governance: {message}")]
    Governance {
        /// The governance error.
        message: String,
    },
    /// The fork asked for is not newer than the one in effect.
    #[error("the fork {requested:?} is not newer than the fork in effect, {current:?}")]
    ForkNotNewer {
        /// The fork in effect at the current height.
        current: EvmFork,
        /// The fork asked for.
        requested: EvmFork,
    },
    /// There is no pending fork to cancel.
    #[error("there is no pending fork")]
    NoPendingFork,
    /// The code size limit is outside the allowed range.
    #[error("the code size limit {bytes} is outside {min}..={max}")]
    MaxCodeSizeOutOfRange {
        /// The limit asked for.
        bytes: u32,
        /// The smallest allowed (EIP-170).
        min: u32,
        /// The largest allowed.
        max: u32,
    },
    /// An address is in both the list to add and the list to remove.
    #[error("{address} is in both the list to add and the list to remove")]
    CreatorInBothLists {
        /// The address.
        address: EthereumAddress,
    },
    /// Genesis only: the EVM's configured chain ID is not the chain's.
    #[error("the EVM chain ID {evm} is not the chain's chain ID {chain}")]
    ChainIdMismatch {
        /// The EVM's genesis chain ID.
        evm: u64,
        /// The chain's (the chain info's).
        chain: u64,
    },
    /// The chain ID is not set: genesis sets it, so the state is corrupt.
    #[error("the chain ID is not set (genesis sets it): the state is corrupt")]
    ChainIdUnset,
    /// The fork schedule is not set: genesis sets it, so the state is corrupt.
    #[error("the fork schedule is not set (genesis sets it): the state is corrupt")]
    ForksUnset,
    /// The configuration is not set: genesis sets it, so the state is corrupt.
    #[error("the EVM configuration is not set (genesis sets it): the state is corrupt")]
    ConfigUnset,
    /// The head header is not set: genesis sets it, so the state is corrupt.
    #[error("the head header is not set (genesis sets it): the state is corrupt")]
    HeadUnset,
    /// The block environment is not set: the begin-block hook sets it, so the state is corrupt
    /// (or no block has begun).
    #[error("the block environment is not set (the begin-block hook sets it)")]
    BlockEnvUnset,
    /// The sender of an `Execute` call is not an EVM account (`0x…`): a native `sel1…` account has
    /// no Ethereum address (D10). Nothing is charged.
    #[error("`{sender}` is not an EVM account: only `0x…` accounts can run EVM transactions")]
    SenderNotEvm {
        /// The sender.
        sender: String,
    },
    /// The context carries no transaction hash: the authorizer always sets it, so only a context
    /// built by hand lacks it. The EVM block's transaction carries the hash (Phase 7 S4b, M6).
    /// Nothing is charged.
    #[error("the context has no transaction hash: the EVM block's transaction carries it")]
    MissingTxHash,
    /// The block environment is not this block's: the begin-block hook did not run for this
    /// height (corrupt state). Nothing is charged.
    #[error("the block environment is block {number}'s, not block {height}'s")]
    BlockEnvStale {
        /// The block the environment is for.
        number: u64,
        /// The current rollup height.
        height: u64,
    },
    /// A contract creation needs the transaction's uniqueness data to be a nonce: the new
    /// address is `keccak(rlp(sender, nonce))`, and without consecutive nonces two creations
    /// would collide (D4). Nothing is charged.
    #[error(
        "a contract creation needs a transaction nonce (consecutive nonces make creation addresses unique)"
    )]
    CreateNeedsNonce,
    /// A contract creation must be signed by the sender's own Ethereum key: the context's
    /// credential must be the secp256k1 key whose address is the sender. Several credentials can
    /// act as one `Vm(a)` account (through the accounts module), but the transaction nonce that
    /// makes the new address follows the credential, so two credentials of one account would
    /// each have their own sequence of creation nonces and could collide. Checked right after
    /// [`CreateNeedsNonce`](Self::CreateNeedsNonce), before the gas limit is known: nothing is
    /// charged. A call (`to` set) is not subject to it.
    #[error("a contract creation must be signed by the sender's own Ethereum key")]
    CreateNeedsOwnKey,
    /// The gas price (the native per-dimension price through the ratio) does not fit the EVM's
    /// `u64` gas price. The validation-failure gas is charged.
    #[error("the gas price does not fit an EVM gas price")]
    GasPriceTooHigh,
    /// The transaction's effective gas limit exceeds what is left of the block's EVM gas (the
    /// block's gas limit less what the block's transactions used), as Ethereum refuses a
    /// transaction whose gas limit exceeds the block's remaining gas (M3). It is not capped: a
    /// capped transaction could run out of gas because the block was full. Nothing is charged
    /// (earlier transactions filled the block, not the sender: P7-41), and the transaction is
    /// not in the EVM block; the next block accepts it.
    #[error("the gas limit {gas_limit} exceeds the {remaining} gas left in the block")]
    BlockGasExceeded {
        /// The transaction's effective gas limit.
        gas_limit: u64,
        /// The EVM gas left in the block.
        remaining: u64,
    },
    /// An `Rlp` call's `max_fee_per_gas` is below the EVM base fee at the meter's gas price. The
    /// fee enforcer refuses such a transaction when it reserves (its gas limit costs more than
    /// its `max_fee`), so this is unreachable after a reservation: it is defence in depth for a
    /// call made without one. A validation failure: the validation-failure gas is charged (as a
    /// top-up, like every `Rlp` charge).
    #[error("the max fee per gas {max_fee_per_gas} is below the base fee {base_fee}")]
    MaxFeePerGasBelowBaseFee {
        /// The transaction's `max_fee_per_gas` (its `gas_price` for a legacy or EIP-2930
        /// transaction).
        max_fee_per_gas: Amount,
        /// The EVM base fee per gas at the meter's gas price.
        base_fee: u64,
    },
    /// An `Rlp` call's signed gas limit is above the block's per-transaction cap,
    /// `min(max_tx_gas / ratio, 2^24)`: it is refused, not run with less gas than it signed. The
    /// authenticator already refuses above 2^24, so this is reachable only when governance sets
    /// `max_tx_gas` below `2^24 × ratio` (as low as `MIN_MAX_TX_GAS`, 10,000,000). The check is
    /// here and not in the authenticator because the cap comes from governance-scheduled fee
    /// parameters, which the authenticator does not read. In a fallback environment the cap is
    /// `0`: every `Rlp` call is refused and no EVM gas is added (the sender has still paid the
    /// authentication's gas, and the nonce is used once Phase 8 marks the attempt). A validation
    /// failure: the meter's total is topped up to `max(min(effective, 21,000) × ratio, the gas
    /// already used)`. An `Execute` is clamped to the cap instead.
    #[error("the gas limit {gas_limit} is above the transaction cap {cap}")]
    GasLimitAboveTxCap {
        /// The signed gas limit.
        gas_limit: u64,
        /// The block's per-transaction cap.
        cap: u64,
    },
    /// Under the `Allowlist` creation policy the sender may not create contracts (the transaction,
    /// or a contract it called, creates one). Before execution nothing but the validation-failure
    /// gas is charged; after it, the transaction's gas is charged and nothing is committed.
    #[error("{address} may not create contracts: it is not on the creators list")]
    CreatorNotAllowed {
        /// The sender.
        address: EthereumAddress,
    },
    /// revm refused the transaction (`reason` is revm's message): the balance, the gas limit, the
    /// code size and so on (not the nonce: that check is off, uniqueness did it). The
    /// validation-failure gas is charged. Also a failure revm raised while running (a
    /// precompile provider's `Err`: Selendra's never returns one, and none of revm's precompiles
    /// produces a `Fatal` error), which charges the whole effective gas limit; kept as defence.
    #[error("invalid EVM transaction: {reason}")]
    InvalidTransaction {
        /// revm's description.
        reason: String,
    },
    /// The EVM's result contradicts the state it ran on (a changed account whose balance was
    /// never read): unreachable (the database records every balance it returns), kept so that a
    /// bug is an error and not a panic. Gas is charged, nothing is committed.
    #[error("inconsistent EVM result: {reason}")]
    Inconsistent {
        /// What did not add up.
        reason: String,
    },
    /// An account's balance after the transaction does not fit a `u128` (the bank's amounts):
    /// unreachable (the supply fits a `u128`), kept so that an overflow is an error and not a
    /// panic. Gas is charged, nothing is committed.
    #[error("a balance after the transaction does not fit 128 bits")]
    BalanceTooLarge,
    /// Code the EVM created is not storable (empty, or starting with `0xEF`): unreachable with
    /// the code size limits and EIP-3541, kept so that a violation is an error and not a panic.
    #[error("the EVM created code that cannot be stored")]
    InvalidCode,
    /// The bank refused the transaction's balance changes (`message` is its error). Gas is
    /// charged, nothing is committed.
    #[error("bank: {message}")]
    Bank {
        /// The bank's error.
        message: String,
    },
    /// The gas to charge overflows `u64`: unreachable (the gas cap keeps `gas × ratio` in range),
    /// kept so that an overflow is an error and not a panic.
    #[error("the gas to charge overflows")]
    GasOverflow,
    /// A state access failed (e.g. out of gas). The call is reverted whatever it returns.
    #[error("state access failed: {message}")]
    State {
        /// The access error.
        message: String,
    },
    /// (Last: an untagged variant goes at the end.) The activation height is not far enough
    /// ahead.
    #[error(transparent)]
    #[serde(untagged)]
    Schedule(ScheduleError),
}

impl EvmError {
    pub(crate) fn state(error: impl Display) -> Self {
        Self::State {
            message: error.to_string(),
        }
    }

    /// A governance error met while checking the admin.
    pub(crate) fn from_governance(error: GovernanceError) -> Self {
        match error {
            GovernanceError::NotAdmin { sender } => Self::NotAdmin { sender },
            GovernanceError::State { message } => Self::State { message },
            other => Self::Governance {
                message: other.to_string(),
            },
        }
    }
}

/// `{"error_code": "not_admin", "sender": …}` and so on: the variant's name in `snake_case`,
/// then its fields.
impl ErrorDetail for EvmError {
    fn error_detail(&self) -> Result<ErrorContext, Box<dyn std::error::Error + Send + Sync>> {
        Ok(to_json_object(self)?)
    }
}
