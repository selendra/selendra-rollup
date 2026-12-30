//! The EVM without its finalize hook, which reads accessory state a verifier `TestStorage` does
//! not hold: a replay runs natively here, the zk guest never does.

use selendra_chain_state::ChainStateModule;
use selendra_evm::{CallMessage, Event, Evm, EvmError, EvmGenesisConfig};
use selendra_interface::da::DaSpec;
use selendra_modules_api::{
    BlockState, CallTarget, Context, GenesisState, Module, ModuleDescriptor, ModuleId, ModuleInfo,
    Spec, StateItem, TxState,
};
use selendra_state::Storage;

/// The runtime's layout sees the EVM module itself.
#[derive(Clone, Default)]
pub struct TestEvm<S: Spec> {
    pub evm: Inner<S>,
}

type Inner<S> = Evm<S, ChainStateModule<S>>;

impl<S: Spec> ModuleInfo for TestEvm<S> {
    type Spec = S;

    const DISCRIMINANT: u8 = <Inner<S> as ModuleInfo>::DISCRIMINANT;
    const NAME: &'static str = <Inner<S> as ModuleInfo>::NAME;
    const IDENTITY: &'static str = <Inner<S> as ModuleInfo>::IDENTITY;
    const DEPENDENCIES: &'static [ModuleDescriptor] = <Inner<S> as ModuleInfo>::DEPENDENCIES;
    const STATE_LAYOUT: &'static [StateItem] = <Inner<S> as ModuleInfo>::STATE_LAYOUT;

    fn id(&self) -> &ModuleId {
        self.evm.id()
    }
}

impl<S: Spec> Module for TestEvm<S> {
    type Config = EvmGenesisConfig;
    type CallMessage = CallMessage;
    type Event = Event;
    type Error = EvmError;

    fn genesis(
        &mut self,
        header: &<S::Da as DaSpec>::BlockHeader,
        config: &EvmGenesisConfig,
        state: &mut impl GenesisState<S>,
    ) -> anyhow::Result<()> {
        self.evm.genesis(header, config, state)
    }

    fn call(
        &mut self,
        message: CallMessage,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), EvmError> {
        self.evm.call(message, context, state)
    }

    fn call_target(message: &CallMessage) -> CallTarget {
        message.call_target()
    }

    fn begin_rollup_block_hook(
        &mut self,
        visible_hash: &<S::Storage as Storage>::Root,
        state: &mut BlockState<'_, S>,
    ) {
        self.evm.begin_rollup_block_hook(visible_hash, state);
    }

    fn end_rollup_block_hook(&mut self, state: &mut BlockState<'_, S>) {
        self.evm.end_rollup_block_hook(state);
    }
}
