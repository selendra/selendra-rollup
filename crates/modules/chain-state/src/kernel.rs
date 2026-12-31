//! The kernel's traits. Every method is infallible, never panics, and reads and writes a fixed
//! number of items in a fixed order (the reads are part of the witness).

use selendra_fee_params::{FeeParams, next_base_fee};
use selendra_interface::common::{RollupHeight, SlotNumber, VisibleSlotNumber};
use selendra_interface::da::{BlockHeaderTrait, DaSpec};
use selendra_modules_api::{
    Amount, BlockGasInfo, ChainInfo, ChainState, GAS_DIMENSIONS, Gas, GasArray, Kernel,
    KernelStateAccessor, RollupBlockInfo, Spec,
};
use selendra_state::{BootstrapReader, CheckpointVersions, StateRoot, Storage};

use crate::ChainStateModule;

impl<S: Spec> Kernel<S> for ChainStateModule<S> {
    fn read_versions(&self, reader: &mut BootstrapReader<'_, S::Storage>) -> CheckpointVersions {
        let Ok(true_slot_number) = self.true_slot_number.get(reader);
        let Ok(visible_slot_number) = self.visible_slot_number.get(reader);
        let Ok(rollup_height) = self.rollup_height.get(reader);
        CheckpointVersions {
            true_slot_number: true_slot_number
                .unwrap_or(CheckpointVersions::GENESIS.true_slot_number),
            visible_slot_number: visible_slot_number
                .unwrap_or(CheckpointVersions::GENESIS.visible_slot_number),
            rollup_height: rollup_height.unwrap_or(CheckpointVersions::GENESIS.rollup_height),
        }
    }
}

impl<S: Spec> ChainState for ChainStateModule<S> {
    type Spec = S;

    fn synchronize_chain(
        &mut self,
        header: &<S::Da as DaSpec>::BlockHeader,
        pre_state_root: &<S::Storage as Storage>::Root,
        state: &mut KernelStateAccessor<'_, S>,
    ) {
        let slot = self.true_slot_number(state).saturating_add(1);
        let Ok(()) = self.true_slot_number.set(&slot, state);
        let Ok(()) = self.slot_roots.set(&slot, pre_state_root, state);
        let Ok(()) = self
            .slot_da_times
            .set(&slot, &header.time().unix_secs(), state);
        let Ok(()) = self.slot_hashes.set(&slot, &header.hash(), state);
    }

    fn begin_rollup_block(
        &mut self,
        block: &RollupBlockInfo,
        state: &mut KernelStateAccessor<'_, S>,
    ) -> BlockGasInfo<S::Gas> {
        let height = self.next_height(state);
        let Ok(()) = self.rollup_height.set(&height, state);

        let Ok(visible) = self.visible_slot_number.get(state);
        let visible = visible.unwrap_or(VisibleSlotNumber::GENESIS);
        let true_slot = self.true_slot_number(state);
        let visible = VisibleSlotNumber::new_dangerous(
            visible
                .get()
                .saturating_add(block.visible_slot_number_increase)
                .min(true_slot.get()),
        );
        let Ok(()) = self.visible_slot_number.set(&visible, state);

        let Ok(parent_time) = self.block_time.get(state);
        let Ok(da_time) = self.slot_da_times.get(&true_slot, state);
        let da_time = da_time.unwrap_or(0);
        // The floor: without it, a sequencer claiming 0 would freeze the time.
        let Ok(visible_da_time) = self.slot_da_times.get(&visible.as_true(), state);
        // Not `clamp`: the parent or the floor may be later than the DA time.
        let time = block
            .timestamp
            .unwrap_or(da_time)
            .min(da_time)
            .max(visible_da_time.unwrap_or(0))
            .max(parent_time.unwrap_or(0));
        let Ok(()) = self.block_time.set(&time, state);

        let info = self.next_block_gas(height, state);
        let Ok(()) = self.block_gas.set(&info, state);
        info
    }

    fn end_rollup_block(&mut self, gas_used: &S::Gas, state: &mut KernelStateAccessor<'_, S>) {
        let Ok(info) = self.block_gas.get(state);
        if let Some(mut info) = info {
            info.update_gas_used(*gas_used);
            let Ok(()) = self.block_gas.set(&info, state);
        }
    }

    fn chain_id(&self, state: &mut KernelStateAccessor<'_, S>) -> Option<u64> {
        // The inherent method (it takes precedence over this one).
        ChainStateModule::chain_id(self, state)
    }

    fn block_timestamp(&self, state: &mut KernelStateAccessor<'_, S>) -> Option<u64> {
        ChainInfo::block_timestamp(self, state)
    }

    fn max_forced_tx_gas(&self, state: &mut KernelStateAccessor<'_, S>) -> Option<S::Gas> {
        let Ok(height) = self.rollup_height.get(state);
        let params = self.fee_params.params_at(height?, state).ok()?;
        Some(params.max_forced_tx_gas())
    }

    fn visible_hash(
        &self,
        state: &mut KernelStateAccessor<'_, S>,
    ) -> <S::Storage as Storage>::Root {
        let Ok(visible) = self.visible_slot_number.get(state);
        // Before the first visible slot, the genesis root: the one before slot 1.
        let slot = visible
            .unwrap_or(VisibleSlotNumber::GENESIS)
            .as_true()
            .max(SlotNumber::ONE);
        let Ok(root) = self.slot_roots.get(&slot, state);
        // Neither fallback can happen after the first DA slot.
        root.or_else(|| self.genesis_root(state))
            .unwrap_or_else(|| StateRoot::from_namespace_roots([0; 32], [0; 32]))
    }
}

impl<S: Spec> ChainStateModule<S> {
    /// The base fee the next rollup block will have: exactly what
    /// [`begin_rollup_block`](ChainState::begin_rollup_block) gives it, with the same fallbacks.
    /// For blob selection, which runs before the block begins and after its parent has ended. It
    /// reads a fixed number of items and writes nothing.
    pub fn next_base_fee_per_gas(
        &self,
        state: &mut KernelStateAccessor<'_, S>,
    ) -> <S::Gas as Gas>::Price {
        let height = self.next_height(state);
        *self.next_block_gas(height, state).base_fee_per_gas()
    }

    /// The most the base fee can be `blocks` rollup blocks after the next one begins: from
    /// [`next_base_fee_per_gas`](Self::next_base_fee_per_gas), [`next_base_fee`] applied to a
    /// parent that used its whole gas limit, once per block. Step `j` takes the parameters in
    /// effect at the next block's height plus `j`; a change pending there may still be replaced
    /// by a transaction before it applies, so the step is the greater of the scheduled rule's
    /// and the current one's, per gas dimension. It is what that many full blocks give, at most,
    /// and saturates at `u128::MAX` as they do. For blob selection, which escrows before the
    /// blocks that come first have run.
    pub fn max_base_fee_per_gas_after(
        &self,
        blocks: usize,
        state: &mut KernelStateAccessor<'_, S>,
    ) -> <S::Gas as Gas>::Price {
        let mut fee = self.next_base_fee_per_gas(state);
        let mut height = self.next_height(state);
        let Ok(current) = self.fee_params.params_at(height, state) else {
            return fee;
        };
        // A change scheduled from here on is further ahead than the slot's last block.
        let pending = self.fee_params.pending_params(height, state).ok().flatten();
        let mut parent_limit = current.block_gas_limit();
        for _ in 0..blocks {
            height = height.saturating_add(1);
            let scheduled = match &pending {
                Some(change) if change.at <= height => &change.value,
                _ => &current,
            };
            let full = |limit, params: &FeeParams<S::Gas>| -> [Amount; GAS_DIMENSIONS] {
                let mut parent = BlockGasInfo::new(limit, fee);
                parent.update_gas_used(limit);
                next_base_fee(&parent, params).into()
            };
            let mut raised = full(parent_limit, scheduled);
            let unchanged = full(current.block_gas_limit(), &current);
            for (raised, unchanged) in raised.iter_mut().zip(unchanged) {
                *raised = (*raised).max(unchanged);
            }
            fee = <S::Gas as Gas>::Price::from(raised);
            parent_limit = scheduled.block_gas_limit();
        }
        fee
    }

    /// The height of the next rollup block.
    fn next_height(&self, state: &mut KernelStateAccessor<'_, S>) -> RollupHeight {
        let Ok(height) = self.rollup_height.get(state);
        height.unwrap_or(RollupHeight::GENESIS).saturating_add(1)
    }

    /// The gas info of the block at `height`, from the current one (its parent's).
    ///
    /// The fallbacks cannot happen after a validated genesis; they keep the block going without a
    /// panic:
    /// - no parameters: the parent's limit and base fee; with no parent either, a zero limit and
    ///   price, so no transaction fits;
    /// - no parent and no initial base fee: the parameters' floor.
    fn next_block_gas(
        &self,
        height: RollupHeight,
        state: &mut KernelStateAccessor<'_, S>,
    ) -> BlockGasInfo<S::Gas> {
        let Ok(parent) = self.block_gas.get(state);
        let Ok(params) = self.fee_params.params_at(height, state) else {
            return match parent {
                Some(parent) => BlockGasInfo::new(*parent.gas_limit(), *parent.base_fee_per_gas()),
                None => BlockGasInfo::new(S::Gas::ZEROED, <S::Gas as Gas>::Price::ZEROED),
            };
        };
        let base_fee = match parent {
            Some(parent) => next_base_fee(&parent, &params),
            None => self
                .fee_params
                .initial_base_fee_per_gas(state)
                .unwrap_or_else(|_| params.min_base_fee_per_gas()),
        };
        BlockGasInfo::new(params.block_gas_limit(), base_fee)
    }
}
