//! [`SponsorshipId`]: a fee sponsorship's 32-byte identity.

crate::hash32_id! {
    /// A fee sponsorship's identity: 32 bytes, shown as bech32m with the `sponsor_` prefix
    /// (`sponsor_1…`).
    ///
    /// A transaction names the sponsorship that pays its fees (`TxDetails::fee_sponsorship`).
    /// The sponsorship module (Phase 6, S12) creates sponsorships and decides how their ids are
    /// made. Defined here because transactions sign it.
    pub struct SponsorshipId, prefix = "sponsor_"
}

/// The borsh encoding is the 32 bytes.
#[cfg(feature = "borsh-schema")]
impl borsh::BorshSchema for SponsorshipId {
    fn declaration() -> borsh::schema::Declaration {
        "SponsorshipId".into()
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

    /// The string form: `sponsor_1` and bech32m of the 32 bytes (computed independently with
    /// the BIP-350 reference encoder); another prefix does not parse.
    #[test]
    fn sponsorship_id_known_answer() {
        let id = SponsorshipId::new([0; 32]);
        assert_eq!(
            id.to_string(),
            "sponsor_1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqu9nz4w"
        );
        assert_eq!(id.to_string().parse::<SponsorshipId>().unwrap(), id);
        assert_eq!(borsh::to_vec(&id).unwrap(), [0; 32]);
        let id = SponsorshipId::new([0x22; 32]);
        assert_eq!(
            id.to_string(),
            "sponsor_1yg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3q5yp6xv"
        );
        assert_eq!(id.to_string().parse::<SponsorshipId>().unwrap(), id);
        assert!(
            crate::TokenId::new([0; 32])
                .to_string()
                .parse::<SponsorshipId>()
                .is_err()
        );
    }
}
