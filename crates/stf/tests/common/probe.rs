//! The probe module: it records what the hooks get, in order, and lets a test make its begin
//! hook write an oversized value. Its calls record the context, fail, drain the bank's account or
//! burn gas.
//!
//! The record is a thread-local, not state: the finalize hook cannot read the block it is for,
//! and a verifier `TestStorage` holds no accessory state to read. Each test runs on its own
//! thread.

use std::cell::{Cell, RefCell};

use borsh::{BorshDeserialize, BorshSerialize};
use selendra_bank::{Bank, Coins, GAS_TOKEN_ID};
use selendra_interface::da::DaSpec;
use selendra_modules_api::{
    BlockState, ConsensusType, Context, GenesisState, Module, ModuleId, ModuleInfo,
    NotInstantiable, Spec, TxState,
};
use selendra_state::metered::MAX_STATE_VALUE_SIZE;
use selendra_state::{
    AccessoryStateReaderAndWriter, AccessoryStateValue, Prefix, SlotKey, StateValue, Storage,
    VersionReader,
};

/// What genesis writes to `genesis_note`.
pub const GENESIS_NOTE: u8 = 7;

/// A hook the probe saw. `root` is the hook's root, as bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Seen {
    /// The finalize hook.
    Finalize { root: Vec<u8> },
    /// The begin hook. `cached` is whether it found a value in the per-block cache.
    Begin {
        height: u64,
        root: Vec<u8>,
        cached: bool,
    },
    /// The end hook.
    End { height: u64 },
}

thread_local! {
    static SEEN: RefCell<Vec<Seen>> = const { RefCell::new(Vec::new()) };
    static OVERSIZED_WRITE: Cell<bool> = const { Cell::new(false) };
    static CONTEXTS: RefCell<Vec<(u64, u64)>> = const { RefCell::new(Vec::new()) };
    static FORCED_RECORD: Cell<Option<u8>> = const { Cell::new(None) };
}

/// Makes this thread's [`ProbeCall::Record`] a forced registration of `da(sender)` (`None`: an
/// ordinary call), so that one transaction can run on the forced path and in a batch.
pub fn set_forced_record(sender: Option<u8>) {
    FORCED_RECORD.set(sender);
}

/// Takes what this thread's [`ProbeCall::Record`] calls saw: the block time and the priority fee's
/// bips of their context.
pub fn take_contexts() -> Vec<(u64, u64)> {
    CONTEXTS.take()
}

/// The probe's calls. Each first counts itself in `calls`.
#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    BorshSerialize,
    BorshDeserialize,
    serde::Serialize,
    serde::Deserialize,
    schemars::JsonSchema,
    ConsensusType,
)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum ProbeCall {
    /// Records the context.
    Record = 0,
    /// Fails.
    Fail = 1,
    /// Moves all the SEL of the bank's account away, so that the settlement fails.
    Drain = 2,
    /// Charges `gas`.
    Burn {
        /// Per dimension.
        gas: [u64; 2],
    } = 3,
}

/// Takes the record of this thread's hooks.
pub fn take_seen() -> Vec<Seen> {
    SEEN.take()
}

/// Makes this thread's next begin hooks write an oversized value.
pub fn write_oversized_values() {
    OVERSIZED_WRITE.set(true);
}

fn record(seen: Seen) {
    SEEN.with_borrow_mut(|record| record.push(seen));
}

#[derive(Clone, ModuleInfo)]
#[module_info(discriminant = 245, name = "probe")]
pub struct Probe<S: Spec> {
    #[id]
    id: ModuleId,
    /// What the oversized write goes to; it stays empty.
    #[state(item = 0)]
    pub big: StateValue<Vec<u8>>,
    /// The root the last finalize hook got.
    #[state(item = 1)]
    pub finalized: AccessoryStateValue<Vec<u8>>,
    /// Written by genesis.
    #[state(item = 2)]
    pub genesis_note: AccessoryStateValue<u8>,
    /// How many calls committed.
    #[state(item = 3)]
    pub calls: StateValue<u64>,
    #[module]
    pub bank: Bank<S>,
    #[phantom]
    spec: std::marker::PhantomData<S>,
}

impl<S: Spec> Module for Probe<S>
where
    S::Gas: From<[u64; 2]>,
{
    type Config = ();
    type CallMessage = ProbeCall;
    type Event = NotInstantiable;
    type Error = anyhow::Error;

    fn forced_registration_da_address(message: &ProbeCall) -> Option<<S::Da as DaSpec>::Address> {
        let sender = FORCED_RECORD.get()?;
        if *message != ProbeCall::Record {
            return None;
        }
        borsh::from_slice(&[sender; 32]).ok()
    }

    fn genesis(
        &mut self,
        _header: &<S::Da as DaSpec>::BlockHeader,
        _config: &(),
        state: &mut impl GenesisState<S>,
    ) -> anyhow::Result<()> {
        self.genesis_note.set(&GENESIS_NOTE, state)?;
        Ok(())
    }

    fn call(
        &mut self,
        message: ProbeCall,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> anyhow::Result<()> {
        let calls = self.calls.get(state)?.unwrap_or(0);
        self.calls.set(&(calls + 1), state)?;
        match message {
            ProbeCall::Record => CONTEXTS.with_borrow_mut(|contexts| {
                contexts.push((context.block_timestamp(), context.max_priority_fee_bips().0));
            }),
            ProbeCall::Fail => anyhow::bail!("the probe fails"),
            ProbeCall::Drain => {
                let from = self.bank.module_account();
                let amount = self.bank.balance_of(from, &GAS_TOKEN_ID, state)?;
                let to = selendra_bank::TokenHolder::User(context.sender().to_owned());
                let coins = Coins {
                    amount,
                    token_id: GAS_TOKEN_ID,
                };
                self.bank.transfer_from(from, to, coins, state)?;
            }
            ProbeCall::Burn { gas } => state.charge_gas(S::Gas::from(gas))?,
        }
        Ok(())
    }

    fn begin_rollup_block_hook(
        &mut self,
        visible_hash: &<S::Storage as Storage>::Root,
        state: &mut BlockState<'_, S>,
    ) {
        let key = SlotKey::from_parts(&Prefix::new(245, 9), &[0]);
        let cached = state.cache_get::<u64>(&key).is_some();
        state.cache_put(&key, 1u64);
        if OVERSIZED_WRITE.get() {
            let Ok(()) = self.big.set(&vec![0; MAX_STATE_VALUE_SIZE + 1], state);
        }
        record(Seen::Begin {
            height: state.rollup_height_to_access().get(),
            root: visible_hash.as_ref().to_vec(),
            cached,
        });
    }

    fn end_rollup_block_hook(&mut self, state: &mut BlockState<'_, S>) {
        record(Seen::End {
            height: state.rollup_height_to_access().get(),
        });
    }

    fn finalize_hook(
        &mut self,
        root_hash: &<S::Storage as Storage>::Root,
        state: &mut impl AccessoryStateReaderAndWriter,
    ) {
        let root = root_hash.as_ref().to_vec();
        let Ok(()) = self.finalized.set(&root, state);
        record(Seen::Finalize { root });
    }
}
