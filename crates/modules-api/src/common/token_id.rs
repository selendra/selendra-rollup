//! [`TokenId`]: a token's 32-byte identity.

crate::hash32_id! {
    /// A token's identity: 32 bytes, shown as bech32m with the `token_` prefix (`token_1…`).
    ///
    /// The bank module (`selendra-bank`) creates tokens and decides their ids: every id it
    /// creates ends in the token's number of decimals (its last byte), SEL's included, so the
    /// decimals are known from the id without a state read. Defined here because transactions
    /// name the token that pays their fees (Phase 6, `TxDetails`).
    pub struct TokenId, prefix = "token_"
}

/// The borsh encoding is the 32 bytes.
#[cfg(feature = "borsh-schema")]
impl borsh::BorshSchema for TokenId {
    fn declaration() -> borsh::schema::Declaration {
        "TokenId".into()
    }

    fn add_definitions_recursively(
        definitions: &mut std::collections::BTreeMap<
            borsh::schema::Declaration,
            borsh::schema::Definition,
        >,
    ) {
        <[u8; 32]>::add_definitions_recursively(definitions);
        borsh::schema::add_definition(
            Self::declaration(),
            borsh::schema::Definition::Struct {
                fields: borsh::schema::Fields::UnnamedFields(vec![<[u8; 32]>::declaration()]),
            },
            definitions,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The string form: `token_1` and bech32m of the 32 bytes (computed independently with the
    /// BIP-350 reference encoder); another prefix does not parse.
    #[test]
    fn token_id_known_answer() {
        let id = TokenId::new([0; 32]);
        assert_eq!(
            id.to_string(),
            "token_1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqnfxkwm"
        );
        assert_eq!(id.to_string().parse::<TokenId>().unwrap(), id);
        assert_eq!(borsh::to_vec(&id).unwrap(), [0; 32]);
        // A valid module id's string.
        let module = "module_1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqn7stmj";
        assert_eq!(
            module.parse::<crate::ModuleId>().unwrap(),
            crate::ModuleId::new([0; 32])
        );
        assert!(module.parse::<TokenId>().is_err());
    }
}
