//! [`ChainInfo`]: what a module reads of the chain and the block being built, from chain-state.

use selendra_state::{Kernel, StateReader};

use crate::{Gas, ModuleInfo, Spec};

/// The chain context a module needs and chain-state provides: the chain ID, the block's base fee
/// per gas and its time. A module that needs it (the EVM) is generic over the implementation and holds it as
/// a `#[module]` dependency, so its genesis runs after the implementation's.
///
/// - **Who implements it.** `selendra_chain_state::ChainStateModule`. The EVM's unit tests use
///   a test module (`selendra_evm::test_utils::TestChainInfo`, discriminant 230), whose calls set
///   any base fee and time.
/// - **The block being built.** The values are those of the block whose hook or transaction is
///   running: the kernel ([`ChainState::begin_rollup_block`](crate::ChainState::begin_rollup_block))
///   sets them before any runtime begin hook.
/// - **The contract.** The reads are made from unmetered block hooks, so each must be O(1) and
///   must not panic (an unavailable value is `None`). The time is a real block time in seconds,
///   not a height. It must be monotone, non-decreasing from block to block (the EVM clamps it to
///   its parent's anyway: Phase 7, D2), and stay within a bounded drift of real time: the EVM
///   never lets `TIMESTAMP` go backwards, so one far-future value pins it until real time
///   catches up. Chain-state bounds it by DA times: a claim is capped at the current DA slot's,
///   and the time is at least the visible slot's.
/// - **Field order.** The runtime derive runs geneses and hooks in the runtime's field order,
///   so the implementer must be listed before its readers. This matters for genesis, and for a
///   test implementer that sets its values in a begin hook (`TestChainInfo`). The layout check enforces it for every
///   reader holding it ([`check_layout`](crate::check_layout): a held module is listed before
///   its holder).
/// - **Kernel state only.** Every read takes a [`Kernel`] reader, so they work from block hooks
///   and from transactions alike.
///
/// The supertraits are what a module generic over the implementation needs: it is a module
/// (`ModuleInfo`, for the `#[module]` field and the dependency list), of the same spec,
/// `Clone` (the holder is) and `Default` (the holder's derived constructor builds it).
pub trait ChainInfo<S: Spec>: ModuleInfo<Spec = S> + Clone + Default {
    /// The chain ID genesis set; `None` if it is unavailable (not set, or the read failed). A
    /// module that holds its own copy checks at genesis that the two are equal.
    fn chain_id<A: StateReader<Kernel>>(&self, state: &mut A) -> Option<u64>;

    /// The base fee per gas of the block being built, per dimension; `None` if it is unavailable
    /// (not set, or the read failed).
    fn base_fee_per_gas<A: StateReader<Kernel>>(
        &self,
        state: &mut A,
    ) -> Option<<S::Gas as Gas>::Price>;

    /// The block's time in seconds since the Unix epoch; `None` if it is unavailable (not set,
    /// or the read failed).
    fn block_timestamp<A: StateReader<Kernel>>(&self, state: &mut A) -> Option<u64>;
}
