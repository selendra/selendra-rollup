//! The module's genesis: the mode is always Operator (no configuration).

use selendra_modules_api::{GenesisState, OperatingMode, Spec};

use crate::OperatingModeModule;

impl<S: Spec> OperatingModeModule<S> {
    pub(crate) fn init_module(&mut self, state: &mut impl GenesisState<S>) -> anyhow::Result<()> {
        self.mode.set(&OperatingMode::Operator, state)?;
        Ok(())
    }
}
