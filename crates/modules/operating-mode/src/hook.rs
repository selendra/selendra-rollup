//! The begin-block hook: applies a switch that came due.

use selendra_modules_api::{BlockState, Spec};
use selendra_state::VersionReader;

use crate::{OperatingModeModule, SwitchOutcome};

impl<S: Spec> OperatingModeModule<S> {
    /// If a switch is pending and the block's height has reached its activation height: deletes
    /// it, and, if at least one prover is bonded, sets the mode and `last_outcome` to `Applied`,
    /// else `last_outcome` to `Aborted` (the mode stays).
    ///
    /// Unmetered, so O(1): at most three reads and three writes. A block state's reads and
    /// writes cannot fail; a read error that could not happen (or a missing count) counts as
    /// no prover bonded, and a missing pending switch as none. Nothing panics.
    pub(crate) fn apply_due_switch(&mut self, state: &mut BlockState<'_, S>) {
        let height = state.rollup_height_to_access();
        let Ok(Some(pending)) = self.pending.get(state) else {
            return;
        };
        if pending.at > height {
            return;
        }
        let provers = self
            .prover_incentives
            .bonded_prover_count(state)
            .unwrap_or(0);
        let outcome = if provers >= 1 {
            // A block state cannot fail; were it to, the writes below are all there is to do.
            let _ = self.mode.set(&pending.value, state);
            SwitchOutcome::Applied {
                at: height,
                mode: pending.value,
            }
        } else {
            SwitchOutcome::Aborted {
                at: height,
                mode: pending.value,
            }
        };
        let _ = self.pending.delete(state);
        let _ = self.last_outcome.set(&outcome, state);
    }
}
