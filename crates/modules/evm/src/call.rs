//! [`CallMessage`]: the module's calls, and what they do.

use borsh::{BorshDeserialize, BorshSerialize};
use selendra_interface::common::{RollupHeight, SafeVec};
use selendra_modules_api::{
    Amount, CallTarget, ChainInfo, ConsensusType, Context, EventEmitter, Spec, TxState,
    required_option,
};
use selendra_primitives::EthereumAddress;
use serde::{Deserialize, Serialize};

use crate::{
    AccessListItem, CallData, CreationPolicy, EVM_MODULE_DISCRIMINANT, Event, Evm, EvmError,
    EvmFork, MAX_ACCESS_LIST_ADDRESSES, MAX_CODE_SIZE_LIMIT, MIN_CODE_SIZE_LIMIT, MIN_FORK_LEAD,
    RlpTransaction, SelendraPrecompile,
};

/// The most addresses one `UpdateCreators` call adds, and the most it removes.
pub const MAX_CREATOR_UPDATES: usize = 32;

/// The module's calls. Tags are explicit (pinned by a known-answer test): `0` `Rlp`, `1`
/// `Execute`, `2` `ScheduleFork`, `3` `CancelFork`, `4` `SetCreationPolicy`, `5`
/// `UpdateCreators`, `6` `SetMaxCodeSize`, `7` `SetCoinbase`, `8` `SetPrecompile`.
///
/// Every call but `Execute` and `Rlp` is the governance admin's only (`ensure_admin`, checked
/// first), and every check comes before the first write.
#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    BorshSerialize,
    BorshDeserialize,
    Serialize,
    Deserialize,
    schemars::JsonSchema,
    ConsensusType,
)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
#[schemars(rename = "EvmCallMessage")]
#[borsh(use_discriminant = true)]
#[repr(u8)]
#[cfg_attr(feature = "borsh-schema", derive(borsh::BorshSchema))]
pub enum CallMessage {
    /// Runs a signed Ethereum transaction (legacy with EIP-155, EIP-2930 or EIP-1559) that the
    /// RLP authenticator (envelope tag `3`) authenticated: the sender is the recovered key's
    /// `0x…` account and the nonce is the transaction's. It runs as an `Execute` of the same
    /// recipient, value, data, gas limit and access list does (the crate documentation), and
    /// is in the EVM block as its signed bytes, with a receipt of its type. Its sender pays: the
    /// gas is a top-up (the transaction pays exactly its EVM gas, its overhead being paid out of
    /// it), and `GASPRICE` is the effective price (the crate documentation, "Fees for Ethereum
    /// transactions").
    ///
    /// **Only the RLP authenticator makes this call** (M7): it has **no wire form to decode**.
    /// Its borsh and JSON decoders always fail, so a native transaction (tag 0 or 1), and an
    /// EIP-712 one later, cannot carry it: its call does not decode
    /// (`FatalError::DeserializationFailed`). The encoding is write-only: borsh is tag `0`
    /// and the signed bytes (a `u32` little-endian length, then the bytes), JSON `{"rlp":
    /// "0x…"}`.
    Rlp(RlpTransaction) = 0,
    /// Runs one EVM transaction as the sender (a `0x…` account, D10): a call to `to`, or a
    /// contract creation if `to` is `None`. Not signed as an Ethereum transaction: the Selendra
    /// transaction that carries it is. The sender's nonce for the EVM is the transaction's
    /// uniqueness nonce (a creation needs one, D4, and must be signed by the sender's own
    /// Ethereum key: [`EvmError::CreateNeedsOwnKey`]). The fees are the transaction's own (the fee
    /// enforcer's, or a sponsorship it names); the call charges its gas, and its overhead (the
    /// pending entries, the event) on top of it.
    ///
    /// An EVM revert or halt is **not** an error: the call returns `Ok` and the event says what
    /// happened. A transaction the EVM refuses (balance, gas limit, code size) is an error; the
    /// nonce is not checked by the EVM (the uniqueness module has checked it). See the crate
    /// documentation for the execution model.
    Execute {
        /// The recipient; `None` creates a contract (`data` is the init code). Required in
        /// JSON (`null` for a creation).
        #[serde(deserialize_with = "required_option")]
        to: Option<EthereumAddress>,
        /// The value sent, in wei (the SEL base unit: 18 decimals, as ether).
        value: Amount,
        /// The call data, or the init code.
        data: CallData,
        /// The EVM gas limit the sender asks for. The transaction runs with the least of this,
        /// the block's gas limit, the per-transaction cap and what the sender's gas budget can
        /// pay for.
        gas_limit: u64,
        /// The EIP-2930 access list: accounts and slots that start warm.
        access_list: SafeVec<AccessListItem, MAX_ACCESS_LIST_ADDRESSES>,
    } = 1,
    /// Schedules `fork` at `activate_at`. The fork must be newer than the fork in effect now, and
    /// the height at least [`MIN_FORK_LEAD`] blocks after the current one. Replaces the pending
    /// fork, if any.
    ScheduleFork {
        /// The fork.
        fork: EvmFork,
        /// The first rollup height at which it is in effect.
        activate_at: RollupHeight,
    } = 2,
    /// Cancels the pending fork. There must be one.
    CancelFork = 3,
    /// Sets who may deploy contracts, from the next block on (the EVM checks it when it runs a
    /// creation). Switching to `Everyone` keeps the creators list (a map of unbounded size
    /// cannot be cleared in O(1)): switching back to `Allowlist` reinstates its entries. The
    /// policy is part of the block environment's snapshot, so a change made in block `h` first
    /// applies in block `h + 1`.
    SetCreationPolicy {
        /// The policy.
        policy: CreationPolicy,
    } = 4,
    /// Adds `add` to the creators list and removes `remove` from it (idempotent: adding a
    /// creator already there, or removing one that is not, changes nothing). No address may be in
    /// both lists. The list applies only under the `Allowlist` policy, and is kept under
    /// `Everyone`. Unlike every other setting, a change applies **immediately**, to the
    /// transactions after it in the same block (a map cannot be snapshotted in O(1)): the one
    /// exception to the next-block rule.
    UpdateCreators {
        /// The addresses to add.
        add: SafeVec<EthereumAddress, MAX_CREATOR_UPDATES>,
        /// The addresses to remove.
        remove: SafeVec<EthereumAddress, MAX_CREATOR_UPDATES>,
    } = 5,
    /// Sets the largest contract code deployed, in bytes, from the next block on. In
    /// [`MIN_CODE_SIZE_LIMIT`]`..=`[`MAX_CODE_SIZE_LIMIT`].
    ///
    /// **Raising the limit above 24,576 makes code loading underpriced until Phase 12 prices
    /// it** (e.g. an EIP-7907-style per-word charge as visible EVM gas): a cold account load
    /// costs 2,600 gas whatever the code size, so reading and analysing code costs more per gas
    /// than on Ethereum (at 131,072 bytes, about 3.4 times Ethereum's worst case).
    SetMaxCodeSize {
        /// The limit.
        bytes: u32,
    } = 6,
    /// Sets the block's beneficiary (`COINBASE`) from the next block on. Value sent to a
    /// beneficiary no one controls is stuck.
    SetCoinbase {
        /// The beneficiary.
        coinbase: EthereumAddress,
    } = 7,
    /// Switches a Selendra precompile on or off, from the next block on (the provider is built
    /// from the block environment's snapshot, so a change made in block `h` first applies in
    /// block `h + 1`). A switched-off precompile is not a precompile: a call to its address
    /// reaches an ordinary, empty account. Setting the value it already has is accepted, and
    /// emits the event. The kill switch of a read-only precompile (S8, M4).
    SetPrecompile {
        /// The precompile.
        precompile: SelendraPrecompile,
        /// Whether it is on.
        enabled: bool,
    } = 8,
}

impl CallMessage {
    /// What a fee sponsorship must list to pay for this call (the transaction's [`CallTarget`]):
    /// - a call to an address, an `Execute` with `to` or an `Rlp` call with a recipient, is
    ///   [`CallTarget::Contract`] of that address;
    /// - everything else (a creation, the administration) is [`CallTarget::Module`] of the EVM's
    ///   discriminant, [`EVM_MODULE_DISCRIMINANT`] (15).
    ///
    /// **`Module(15)` is any EVM work, not a limit.** A sponsorship that lists it pays for
    /// creations and administration calls directly, and, through a creation's init code, which
    /// can `CALL` any contract, for **any** contract's code to run (`Execute { to: None }` named
    /// with that sponsorship). A direct call to a contract needs `Contract(to)`. To limit a
    /// sponsorship to contracts, list only `Contract(..)` targets and never `Module(15)`. A
    /// plain transfer to an externally owned account is `Contract(to)` too: the name is the
    /// variant's, and the address need not hold code. Phase 8's state transition function builds
    /// a call's target with this where the module has it, else with
    /// `Module(module_discriminant)`.
    pub fn call_target(&self) -> CallTarget {
        let to = match self {
            Self::Execute { to, .. } => *to,
            Self::Rlp(tx) => tx.to(),
            _ => None,
        };
        to.map_or(
            CallTarget::Module(EVM_MODULE_DISCRIMINANT),
            CallTarget::Contract,
        )
    }
}

#[cfg(feature = "arbitrary")]
impl<'a> arbitrary::Arbitrary<'a> for CallMessage {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(match u.int_in_range(1..=8)? {
            1 => Self::Execute {
                to: u.arbitrary()?,
                value: u.arbitrary()?,
                data: u.arbitrary()?,
                gas_limit: u.arbitrary()?,
                access_list: u.arbitrary()?,
            },
            2 => Self::ScheduleFork {
                fork: u.arbitrary()?,
                activate_at: RollupHeight::new(u.arbitrary()?),
            },
            3 => Self::CancelFork,
            4 => Self::SetCreationPolicy {
                policy: u.arbitrary()?,
            },
            5 => Self::UpdateCreators {
                add: u.arbitrary()?,
                remove: u.arbitrary()?,
            },
            6 => Self::SetMaxCodeSize {
                bytes: u.arbitrary()?,
            },
            7 => Self::SetCoinbase {
                coinbase: u.arbitrary()?,
            },
            _ => Self::SetPrecompile {
                precompile: u.arbitrary()?,
                enabled: u.arbitrary()?,
            },
        })
    }
}

impl<S: Spec, C: ChainInfo<S>> Evm<S, C> {
    pub(crate) fn schedule_fork(
        &mut self,
        fork: EvmFork,
        activate_at: RollupHeight,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), EvmError> {
        self.ensure_admin(context, state)?;
        let height = state.rollup_height_to_access();
        let mut forks = self.scheduled_forks(state)?;
        let current = *forks.get_at(height);
        if fork <= current {
            return Err(EvmError::ForkNotNewer {
                current,
                requested: fork,
            });
        }
        let replaced = forks
            .schedule(fork, activate_at, height, MIN_FORK_LEAD)
            .map_err(EvmError::Schedule)?;
        self.forks.set(&forks, state).map_err(EvmError::state)?;
        self.emit_event(
            state,
            Event::ForkScheduled {
                fork,
                activate_at,
                replaced,
            },
        )
        .map_err(EvmError::state)
    }

    pub(crate) fn cancel_fork(
        &mut self,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), EvmError> {
        self.ensure_admin(context, state)?;
        let height = state.rollup_height_to_access();
        let mut forks = self.scheduled_forks(state)?;
        let cancelled = forks.cancel(height).ok_or(EvmError::NoPendingFork)?;
        self.forks.set(&forks, state).map_err(EvmError::state)?;
        self.emit_event(
            state,
            Event::ForkCancelled {
                fork: cancelled.value,
                activate_at: cancelled.at,
            },
        )
        .map_err(EvmError::state)
    }

    pub(crate) fn set_creation_policy(
        &mut self,
        policy: CreationPolicy,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), EvmError> {
        self.ensure_admin(context, state)?;
        let mut config = self.read_config(state)?;
        config.creation_policy = policy;
        self.config.set(&config, state).map_err(EvmError::state)?;
        self.emit_event(state, Event::CreationPolicySet { policy })
            .map_err(EvmError::state)
    }

    pub(crate) fn update_creators(
        &mut self,
        add: SafeVec<EthereumAddress, MAX_CREATOR_UPDATES>,
        remove: SafeVec<EthereumAddress, MAX_CREATOR_UPDATES>,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), EvmError> {
        self.ensure_admin(context, state)?;
        // At most 32 × 32 comparisons: no gas beyond the state accesses.
        if let Some(address) = add.iter().find(|address| remove.contains(address)) {
            return Err(EvmError::CreatorInBothLists { address: *address });
        }
        for address in add.iter() {
            self.creators
                .set(address, &(), state)
                .map_err(EvmError::state)?;
        }
        for address in remove.iter() {
            self.creators
                .delete(address, state)
                .map_err(EvmError::state)?;
        }
        self.emit_event(
            state,
            Event::CreatorsUpdated {
                added: add,
                removed: remove,
            },
        )
        .map_err(EvmError::state)
    }

    pub(crate) fn set_max_code_size(
        &mut self,
        bytes: u32,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), EvmError> {
        self.ensure_admin(context, state)?;
        if !(MIN_CODE_SIZE_LIMIT..=MAX_CODE_SIZE_LIMIT).contains(&bytes) {
            return Err(EvmError::MaxCodeSizeOutOfRange {
                bytes,
                min: MIN_CODE_SIZE_LIMIT,
                max: MAX_CODE_SIZE_LIMIT,
            });
        }
        let mut config = self.read_config(state)?;
        config.max_code_size = bytes;
        self.config.set(&config, state).map_err(EvmError::state)?;
        self.emit_event(state, Event::MaxCodeSizeSet { bytes })
            .map_err(EvmError::state)
    }

    pub(crate) fn set_coinbase(
        &mut self,
        coinbase: EthereumAddress,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), EvmError> {
        self.ensure_admin(context, state)?;
        let mut config = self.read_config(state)?;
        config.coinbase = coinbase;
        self.config.set(&config, state).map_err(EvmError::state)?;
        self.emit_event(state, Event::CoinbaseSet { coinbase })
            .map_err(EvmError::state)
    }

    pub(crate) fn set_precompile(
        &mut self,
        precompile: SelendraPrecompile,
        enabled: bool,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), EvmError> {
        self.ensure_admin(context, state)?;
        let mut config = self.read_config(state)?;
        config.precompiles = config.precompiles.with(precompile, enabled);
        self.config.set(&config, state).map_err(EvmError::state)?;
        self.emit_event(
            state,
            Event::PrecompileSet {
                precompile,
                enabled,
            },
        )
        .map_err(EvmError::state)
    }

    fn ensure_admin(
        &self,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), EvmError> {
        self.governance
            .ensure_admin(context.sender(), state)
            .map(|_| ())
            .map_err(EvmError::from_governance)
    }
}
