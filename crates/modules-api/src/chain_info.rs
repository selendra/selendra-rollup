//! [`ChainInfo`]: what a module reads of the block being built, from chain-state.

use selendra_state::{Kernel, StateReader};

use crate::{Gas, ModuleInfo, Spec};

/// The block context a module needs and chain-state provides: the block's base fee per gas and
/// its time. A module that needs it (the EVM) is generic over the implementation and holds it as
/// a `#[module]` dependency, so its genesis runs after the implementation's.
///
/// - **Who implements it.** Phase 8's chain-state module. Until then a test module does
///   (`selendra_evm::test_utils::TestChainInfo`, discriminant 230). The time must be monotone,
///   non-decreasing from block to block: the EVM clamps it to its parent's anyway (Phase 7,
///   D2), but chain-state owes a real block time in seconds, not only heights.
/// - **The block being built.** The values are those of the block whose hook or transaction is
///   running. The implementer's begin-block hook runs before the reader's (the kernel runs
///   first in Phase 8; in a test runtime, the order of the runtime's fields), so a reader's
///   begin-block hook sees the new block's values.
/// - **The contract.** The reads are made from unmetered block hooks, so each must be O(1) and
///   must not panic (an unavailable value is `None`). The time must stay within a bounded drift
///   of real time: the EVM never lets `TIMESTAMP` go backwards, so one far-future value pins it
///   until real time catches up. Nothing checks the hook order: the runtime derive runs hooks in
///   the runtime's field order, so the implementer must be listed before its readers
///   (Phase 8's `Runtime<S>` lists chain-state before `evm`; `TODO.md` suggests a derive check
///   that a held module's hooks run before its holder's).
/// - **Kernel state only.** Both reads take a [`Kernel`] reader, so they work from block hooks
///   and from transactions alike. If chain-state needs [`User`](selendra_state::User) state,
///   Phase 8 widens the bound.
///
/// The supertraits are what a module generic over the implementation needs: it is a module
/// (`ModuleInfo`, for the `#[module]` field and the dependency list), of the same spec,
/// `Clone` (the holder is) and `Default` (the holder's derived constructor builds it).
pub trait ChainInfo<S: Spec>: ModuleInfo<Spec = S> + Clone + Default {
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
