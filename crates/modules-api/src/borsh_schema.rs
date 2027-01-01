//! `BorshSchema` impls of this crate's types whose encoding the derive cannot express, for the
//! runtime's schema hash (the `borsh-schema` feature; only the runtime's tests enable it).
//!
//! Each mirrors the type's borsh encoding field by field; the runtime's tests read real
//! encodings back through the schema.

use std::collections::BTreeMap;

use borsh::BorshSchema;
use borsh::schema::{Declaration, Definition, Fields, add_definition};
use selendra_interface::common::SafeVec;

use crate::transaction::{
    MAX_SIGNERS, PubKeyAndSignature, RuntimeCommitment, Transaction, TransactionCallable,
    TransactionSigningPayload, TransactionSigningPayloadV0, TransactionSigningPayloadV1,
    TxCryptoSpec, UniquenessData, Version0, Version1,
};
use crate::{NotInstantiable, SelendraSpec, Spec, TxDetails};

type Definitions = BTreeMap<Declaration, Definition>;

/// Adds the struct `declaration` with the named `fields` (their definitions are added by the
/// caller).
fn add_struct(
    declaration: Declaration,
    fields: Vec<(&str, Declaration)>,
    definitions: &mut Definitions,
) {
    let fields = fields
        .into_iter()
        .map(|(name, declaration)| (name.into(), declaration))
        .collect();
    add_definition(
        declaration,
        Definition::Struct {
            fields: Fields::NamedFields(fields),
        },
        definitions,
    );
}

/// Adds the enum `declaration` with one variant per `(name, declaration)`, tagged `0, 1, …`.
fn add_enum(
    declaration: Declaration,
    variants: Vec<(&str, Declaration)>,
    definitions: &mut Definitions,
) {
    let variants = (0..)
        .zip(variants)
        .map(|(tag, (name, declaration))| (tag, name.into(), declaration))
        .collect();
    add_definition(
        declaration,
        Definition::Enum {
            tag_width: 1,
            variants,
        },
        definitions,
    );
}

/// Adds the definitions of `T` and returns its declaration.
fn add<T: BorshSchema>(definitions: &mut Definitions) -> Declaration {
    T::add_definitions_recursively(definitions);
    T::declaration()
}

/// No value: an enum without variants.
impl BorshSchema for NotInstantiable {
    fn declaration() -> Declaration {
        "NotInstantiable".into()
    }

    fn add_definitions_recursively(definitions: &mut Definitions) {
        add_enum(Self::declaration(), Vec::new(), definitions);
    }
}

/// The spec is a marker and encodes as nothing; derives of types generic over it ask for this.
impl<Da, I, O, St> BorshSchema for SelendraSpec<Da, I, O, St> {
    fn declaration() -> Declaration {
        "SelendraSpec".into()
    }

    fn add_definitions_recursively(definitions: &mut Definitions) {
        add_definition(
            Self::declaration(),
            Definition::Struct {
                fields: Fields::Empty,
            },
            definitions,
        );
    }
}

impl<R: TransactionCallable, S: Spec, C: TxCryptoSpec> BorshSchema for Version0<R, S, C>
where
    R::Call: BorshSchema,
    S::Gas: BorshSchema,
    S::Address: BorshSchema,
    C::Signature: BorshSchema,
    C::PublicKey: BorshSchema,
{
    fn declaration() -> Declaration {
        format!("Version0<{}>", C::PublicKey::declaration())
    }

    fn add_definitions_recursively(definitions: &mut Definitions) {
        let fields = vec![
            ("signature", add::<C::Signature>(definitions)),
            ("pub_key", add::<C::PublicKey>(definitions)),
            ("runtime_call", add::<R::Call>(definitions)),
            ("uniqueness", add::<UniquenessData>(definitions)),
            ("details", add::<TxDetails<S>>(definitions)),
            ("address_override", add::<Option<S::Address>>(definitions)),
        ];
        add_struct(Self::declaration(), fields, definitions);
    }
}

impl<R: TransactionCallable, S: Spec, C: TxCryptoSpec> BorshSchema for Version1<R, S, C>
where
    R::Call: BorshSchema,
    S::Gas: BorshSchema,
    S::Address: BorshSchema,
    C::Signature: BorshSchema,
    C::PublicKey: BorshSchema,
{
    fn declaration() -> Declaration {
        format!("Version1<{}>", C::PublicKey::declaration())
    }

    fn add_definitions_recursively(definitions: &mut Definitions) {
        let fields = vec![
            (
                "signatures",
                add::<SafeVec<PubKeyAndSignature<C>, MAX_SIGNERS>>(definitions),
            ),
            (
                "unused_pub_keys",
                add::<SafeVec<C::PublicKey, MAX_SIGNERS>>(definitions),
            ),
            ("min_signers", add::<u8>(definitions)),
            ("runtime_call", add::<R::Call>(definitions)),
            ("uniqueness", add::<UniquenessData>(definitions)),
            ("details", add::<TxDetails<S>>(definitions)),
            ("address_override", add::<Option<S::Address>>(definitions)),
        ];
        add_struct(Self::declaration(), fields, definitions);
    }
}

impl<R: TransactionCallable, S: Spec, C: TxCryptoSpec> BorshSchema for Transaction<R, S, C>
where
    R::Call: BorshSchema,
    S::Gas: BorshSchema,
    S::Address: BorshSchema,
    C::Signature: BorshSchema,
    C::PublicKey: BorshSchema,
{
    fn declaration() -> Declaration {
        format!("Transaction<{}>", C::PublicKey::declaration())
    }

    fn add_definitions_recursively(definitions: &mut Definitions) {
        let variants = vec![
            ("V0", add::<Version0<R, S, C>>(definitions)),
            ("V1", add::<Version1<R, S, C>>(definitions)),
        ];
        add_enum(Self::declaration(), variants, definitions);
    }
}

impl<R: TransactionCallable, S: Spec, C: TxCryptoSpec> BorshSchema
    for TransactionSigningPayloadV0<R, S, C>
where
    R::Call: BorshSchema,
    S::Gas: BorshSchema,
    S::Address: BorshSchema,
    C::PublicKey: BorshSchema,
{
    fn declaration() -> Declaration {
        format!("SigningPayloadV0<{}>", C::PublicKey::declaration())
    }

    fn add_definitions_recursively(definitions: &mut Definitions) {
        let fields = vec![
            ("runtime_call", add::<R::Call>(definitions)),
            ("uniqueness", add::<UniquenessData>(definitions)),
            ("details", add::<TxDetails<S>>(definitions)),
            ("signer", add::<C::PublicKey>(definitions)),
            ("address_override", add::<Option<S::Address>>(definitions)),
            ("runtime_commitment", add::<RuntimeCommitment>(definitions)),
        ];
        add_struct(Self::declaration(), fields, definitions);
    }
}

impl<R: TransactionCallable, S: Spec> BorshSchema for TransactionSigningPayloadV1<R, S>
where
    R::Call: BorshSchema,
    S::Gas: BorshSchema,
    S::Address: BorshSchema,
{
    fn declaration() -> Declaration {
        "SigningPayloadV1".into()
    }

    fn add_definitions_recursively(definitions: &mut Definitions) {
        let fields = vec![
            ("runtime_call", add::<R::Call>(definitions)),
            ("uniqueness", add::<UniquenessData>(definitions)),
            ("details", add::<TxDetails<S>>(definitions)),
            ("credential_address", add::<S::Address>(definitions)),
            ("address_override", add::<Option<S::Address>>(definitions)),
            ("runtime_commitment", add::<RuntimeCommitment>(definitions)),
        ];
        add_struct(Self::declaration(), fields, definitions);
    }
}

impl<R: TransactionCallable, S: Spec, C: TxCryptoSpec> BorshSchema
    for TransactionSigningPayload<R, S, C>
where
    R::Call: BorshSchema,
    S::Gas: BorshSchema,
    S::Address: BorshSchema,
    C::PublicKey: BorshSchema,
{
    fn declaration() -> Declaration {
        format!("SigningPayload<{}>", C::PublicKey::declaration())
    }

    fn add_definitions_recursively(definitions: &mut Definitions) {
        let variants = vec![
            (
                "V0",
                add::<TransactionSigningPayloadV0<R, S, C>>(definitions),
            ),
            ("V1", add::<TransactionSigningPayloadV1<R, S>>(definitions)),
        ];
        add_enum(Self::declaration(), variants, definitions);
    }
}
