//! [`MeteredView`]: read-only information on a metered phase.

use super::costs::StateGasMeter;
use super::tx::TxInner;
use selendra_interface::common::{RollupHeight, VisibleSlotNumber};

use crate::{Storage, VersionReader};

/// Read-only information on a metered phase, from `&self`
/// ([`Metered::metered_view`](super::Metered::metered_view)): the visible slot number and
/// rollup height it executes at, its
/// meter and whether it is poisoned. It reads no state: `VersionReader` and the module-facing
/// gas getters take `&self` (upstream's signatures), so they go through it, while every state
/// access needs `&mut` ([`MeteredRef`](super::MeteredRef)).
///
/// It does not hold the true slot number, which user space must never learn: there is no way
/// to the checkpoint's versions from here (E0599):
///
/// ```compile_fail,E0599
/// use selendra_state::Metered;
///
/// fn true_slot<T: Metered>(state: &T) {
///     let _ = state.metered_view().versions();
/// }
/// ```
///
/// ```
/// use selendra_state::Metered;
///
/// fn visible<T: Metered>(state: &T) {
///     let _ = state.metered_view().visible_slot_number();
///     let _ = state.metered_view().rollup_height();
/// }
/// ```
pub struct MeteredView<'a, M> {
    visible_slot_number: VisibleSlotNumber,
    rollup_height: RollupHeight,
    meter: &'a M,
    poisoned: bool,
}

impl<M: std::fmt::Debug> std::fmt::Debug for MeteredView<'_, M> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MeteredView")
            .field("visible_slot_number", &self.visible_slot_number)
            .field("rollup_height", &self.rollup_height)
            .field("meter", &self.meter)
            .field("poisoned", &self.poisoned)
            .finish()
    }
}

impl<'a, M: StateGasMeter> MeteredView<'a, M> {
    pub(crate) fn new<St: Storage>(tx: &'a TxInner<St, M>) -> Self {
        Self {
            visible_slot_number: tx.scratchpad.current_visible_slot_number(),
            rollup_height: tx.scratchpad.rollup_height_to_access(),
            meter: &tx.meter,
            poisoned: tx.failure.is_some(),
        }
    }

    /// The visible slot number of the checkpoint the phase runs on.
    pub fn visible_slot_number(&self) -> VisibleSlotNumber {
        self.visible_slot_number
    }

    /// The rollup height of the checkpoint the phase runs on.
    pub fn rollup_height(&self) -> RollupHeight {
        self.rollup_height
    }

    /// The phase's meter (read-only).
    pub fn meter(&self) -> &'a M {
        self.meter
    }

    /// Whether an access of the phase failed: the phase will be reverted, and every access
    /// returns `Poisoned`.
    pub fn is_poisoned(&self) -> bool {
        self.poisoned
    }
}
