//! `BorshSchema` of the runtime's call type (the `borsh-schema` feature, for the schema hash).
//! The derived call is encoded as the module's discriminant and then its message.

use std::collections::BTreeMap;

use borsh::BorshSchema;
use borsh::schema::{
    BorshSchemaContainer, Declaration, Definition, DiscriminantValue, Fields, add_definition,
};
use selendra_accounts::Accounts;
use selendra_bank::Bank;
use selendra_blob_storage::BlobStorage;
use selendra_chain_state::ChainStateModule;
use selendra_fee_params::FeeParamsModule;
use selendra_fee_sponsor::FeeSponsor;
use selendra_fee_tokens::FeeTokens;
use selendra_governance::Governance;
use selendra_interface::da::DaSpec;
use selendra_modules_api::{Gas, Module, ModuleInfo, Spec};
use selendra_operating_mode::OperatingModeModule;
use selendra_operator_incentives::OperatorIncentives;
use selendra_price_oracle::PriceOracle;
use selendra_prover_incentives::ProverIncentives;
use selendra_sequencer_registry::SequencerRegistry;
use selendra_uniqueness::Uniqueness;

use crate::{SelendraEvm, SelendraRuntimeCall};

type Definitions = BTreeMap<Declaration, Definition>;

/// The name `derive(BorshSchema)` gives every module's message enum and, followed by `__` and
/// the variant, its variants' structs: the same in every module.
const MESSAGE: &str = "CallMessage";

/// `declaration`, prefixed with `module` if it is one of a module's message's own.
fn scoped(module: &str, declaration: &str) -> Declaration {
    if declaration.starts_with(MESSAGE) {
        format!("{module}::{declaration}")
    } else {
        declaration.into()
    }
}

/// The variant of module `M`: its discriminant, name and message. Adds the message's
/// definitions, renamed so that two modules' messages do not clash.
fn variant<M>(definitions: &mut Definitions) -> (DiscriminantValue, String, Declaration)
where
    M: Module + ModuleInfo,
    M::CallMessage: BorshSchema,
{
    let name = M::NAME;
    let message = BorshSchemaContainer::for_type::<M::CallMessage>();
    for (declaration, definition) in message.definitions() {
        let mut definition = definition.clone();
        match &mut definition {
            Definition::Primitive(_) => {}
            Definition::Sequence { elements, .. } => *elements = scoped(name, elements),
            Definition::Tuple { elements } => {
                elements.iter_mut().for_each(|e| *e = scoped(name, e));
            }
            Definition::Enum { variants, .. } => {
                variants.iter_mut().for_each(|v| v.2 = scoped(name, &v.2));
            }
            Definition::Struct { fields } => match fields {
                Fields::NamedFields(fields) => {
                    fields.iter_mut().for_each(|f| f.1 = scoped(name, &f.1));
                }
                Fields::UnnamedFields(fields) => {
                    fields.iter_mut().for_each(|f| *f = scoped(name, f));
                }
                Fields::Empty => {}
            },
        }
        add_definition(scoped(name, declaration), definition, definitions);
    }
    (
        DiscriminantValue::from(M::DISCRIMINANT),
        name.into(),
        scoped(name, message.declaration()),
    )
}

impl<S: Spec> BorshSchema for SelendraRuntimeCall<S>
where
    S::Address: BorshSchema,
    S::Gas: BorshSchema,
    <S::Gas as Gas>::Price: BorshSchema,
    <S::Da as DaSpec>::Address: BorshSchema,
    S: BorshSchema,
{
    fn declaration() -> Declaration {
        "RuntimeCall".into()
    }

    fn add_definitions_recursively(definitions: &mut Definitions) {
        let variants = vec![
            variant::<Governance<S>>(definitions),
            variant::<Bank<S>>(definitions),
            variant::<Accounts<S>>(definitions),
            variant::<Uniqueness<S>>(definitions),
            variant::<FeeParamsModule<S>>(definitions),
            variant::<SequencerRegistry<S>>(definitions),
            variant::<ProverIncentives<S>>(definitions),
            variant::<OperatingModeModule<S>>(definitions),
            variant::<OperatorIncentives<S>>(definitions),
            variant::<PriceOracle<S>>(definitions),
            variant::<FeeTokens<S>>(definitions),
            variant::<FeeSponsor<S>>(definitions),
            variant::<ChainStateModule<S>>(definitions),
            variant::<BlobStorage<S>>(definitions),
            variant::<SelendraEvm<S>>(definitions),
        ];
        add_definition(
            Self::declaration(),
            Definition::Enum {
                tag_width: 1,
                variants,
            },
            definitions,
        );
    }
}
