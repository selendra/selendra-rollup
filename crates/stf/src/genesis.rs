//! Genesis: [`GenesisParams`], [`GenesisError`] and the body of `init_chain`.

use selendra_interface::common::deserialize_object_only;
use selendra_interface::da::DaSpec;
use selendra_modules_api::{
    GenesisStateAccessor, Kernel, ModuleError, PhaseOutcome, Runtime, Spec,
};
#[cfg(feature = "native")]
use selendra_state::StateUpdate;
use selendra_state::{StateCheckpoint, Storage};
use serde::{Deserialize, Serialize};

use crate::StfStorage;

/// The parameters of `init_chain`. `C` is the runtime's genesis configuration.
///
/// JSON: an object with exactly these fields (no unknown fields, no array form).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GenesisParams<C> {
    /// The runtime's genesis configuration.
    pub runtime: C,
    /// The DA slot number at which genesis is applied.
    pub genesis_slot_number: u64,
}

/// The fields of [`GenesisParams`], for its strict JSON decoding.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename = "GenesisParams")]
struct GenesisParamsFields<C> {
    runtime: C,
    genesis_slot_number: u64,
}

/// JSON: an object only (the derive also accepts an array of the fields).
impl<'de, C: Deserialize<'de>> Deserialize<'de> for GenesisParams<C> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let GenesisParamsFields::<C> {
            runtime,
            genesis_slot_number,
        } = deserialize_object_only(deserializer)?;
        Ok(Self {
            runtime,
            genesis_slot_number,
        })
    }
}

impl<C> selendra_interface::stf::GenesisParams for GenesisParams<C> {
    fn genesis_slot_number(&self) -> u64 {
        self.genesis_slot_number
    }
}

/// Why `init_chain` failed. Nothing is committed.
#[derive(Debug, thiserror::Error)]
pub enum GenesisError {
    /// The pre-state's versions are not the genesis ones: it has run slots.
    #[error("genesis needs a pre-state at the genesis versions")]
    NotAtGenesis,
    /// A module's genesis failed (the runtime's layout check included).
    #[error("the runtime's genesis failed: {0}")]
    Runtime(ModuleError),
    /// The runtime's genesis returned `Ok`, but a state access failed.
    #[error("genesis reverted: {outcome}")]
    Reverted {
        /// The phase's outcome, as its `Debug` text.
        outcome: String,
    },
}

/// The genesis root and the changes to commit.
type Genesis<S> = (
    <<S as Spec>::Storage as Storage>::Root,
    <<S as Spec>::Storage as Storage>::ChangeSet,
);

/// Runs the runtime's genesis on `genesis_state` and returns the genesis root and changes. No
/// hook runs: the first block's begin hooks see the genesis state, and chain-state records the
/// genesis root in the first slot.
pub(crate) fn init_chain<S, R>(
    header: &<S::Da as DaSpec>::BlockHeader,
    genesis_state: S::Storage,
    params: &GenesisParams<R::Config>,
) -> Result<Genesis<S>, GenesisError>
where
    S: Spec,
    S::Storage: StfStorage,
    R: Runtime<S>,
{
    let mut runtime = R::default();
    let checkpoint = StateCheckpoint::new_with(genesis_state, Default::default(), |reader| {
        runtime.kernel().read_versions(reader)
    });
    let mut state =
        GenesisStateAccessor::<S>::new(checkpoint).map_err(|_| GenesisError::NotAtGenesis)?;
    let result = runtime.genesis(header, &params.runtime, &mut state);
    let finalized = state.finalize(result.clone());
    result.map_err(GenesisError::Runtime)?;
    if finalized.outcome != PhaseOutcome::Committed {
        return Err(GenesisError::Reverted {
            outcome: format!("{:?}", finalized.outcome),
        });
    }

    #[cfg_attr(not(feature = "native"), allow(unused_mut, unused_variables))]
    let (root, mut update, accessory, _witness, storage) = finalized
        .checkpoint
        .materialize_update(S::Storage::PRE_GENESIS_ROOT);
    #[cfg(feature = "native")]
    update.add_accessory_items(accessory.freeze());
    Ok((root, storage.materialize_changes(update)))
}
