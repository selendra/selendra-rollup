//! [`SelendraPrecompile`] and [`PrecompileSet`]: Selendra's own precompiles and which of them
//! are switched on (Phase 7 S8).

use std::fmt;

use borsh::io::{Error, ErrorKind, Read, Result as IoResult, Write};
use borsh::{BorshDeserialize, BorshSerialize};
use schemars::JsonSchema;
use selendra_modules_api::ConsensusType;
use selendra_primitives::EthereumAddress;
use serde::de::{SeqAccess, Visitor};
use serde::ser::SerializeSeq;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// The address of the bank-balance precompile, `0x0000000000000000000000000000000000010000`
/// (M1): just above EIP-1352's range `0x0000`-`0xffff`, which Ethereum's precompiles, present and
/// future, use. Selendra's precompiles live in `0x01_0000`-`0xff_ffff` (the first 17 bytes zero,
/// not the first 18), a range genesis refuses for a predeployed contract.
pub const BANK_BALANCE_PRECOMPILE: EthereumAddress =
    EthereumAddress::new([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0]);

/// The gas the bank-balance precompile charges (M3): EIP-2929's cold `SLOAD`, 2,100. It reads
/// one state entry, never warm; the read itself goes through the uncharged accessor (D1-B), so
/// the EVM gas prices it. A `STATICCALL` to it costs 100 (the warm address) plus this.
///
/// A known gap (P7-59, Phase 12): an enabled precompile's address is warm (EIP-2929), so the
/// first call to it in a transaction loads its account through `EvmDb::basic` (two uncharged
/// reads: the SEL balance and the EVM account record) for the warm price, 100 gas, not 2,600.
/// Bounded: once per address per transaction (revm caches the account), about 20 addresses;
/// Ethereum's precompiles get the same treatment.
///
/// The bank balance read is net of any fee reserved for a fee token other than SEL: the fee
/// enforcer reserves the maximum fee before the run and refunds at settlement (P7-60).
pub const BANK_BALANCE_GAS: u64 = 2_100;

/// The length of the bank-balance precompile's input (M2): the account (20 bytes), then the
/// token ID (32 bytes). No other length is accepted.
pub const BANK_BALANCE_INPUT_BYTES: usize = 52;

/// A precompile Selendra adds to Ethereum's.
///
/// The borsh encoding is the tag, one byte (`0` `BankBalance`; tags are never reused and are all
/// below 32, so each has a bit in a [`PrecompileSet`]); in JSON it is the snake_case name, a
/// string only (serde's derived decoder also takes the map form `{"bank_balance":null}`, which is
/// refused here: one JSON form per value).
#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    BorshSerialize,
    BorshDeserialize,
    Serialize,
    JsonSchema,
    ConsensusType,
)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[borsh(use_discriminant = true)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
#[cfg_attr(feature = "borsh-schema", derive(borsh::BorshSchema))]
pub enum SelendraPrecompile {
    /// The bank balance of an account in a non-SEL token, read only
    /// ([`BANK_BALANCE_PRECOMPILE`]).
    BankBalance = 0,
}

// Every tag is a bit of a `u32` set.
const _: () = {
    let mut index = 0;
    while index < SelendraPrecompile::ALL.len() {
        assert!(SelendraPrecompile::ALL[index].tag() < 32);
        index += 1;
    }
};

impl SelendraPrecompile {
    /// Every precompile, in increasing tag order.
    pub const ALL: [Self; 1] = [Self::BankBalance];

    /// The precompile's address.
    pub const fn address(self) -> EthereumAddress {
        match self {
            Self::BankBalance => BANK_BALANCE_PRECOMPILE,
        }
    }

    /// The precompile's tag: its borsh encoding, and its bit in a [`PrecompileSet`].
    pub const fn tag(self) -> u8 {
        match self {
            Self::BankBalance => 0,
        }
    }

    /// The precompile's bit in a [`PrecompileSet`]. The tag is below 32 (asserted above); the
    /// remainder keeps the shift in range whatever it is.
    const fn bit(self) -> u32 {
        1u32 << (self.tag() % 32)
    }

    /// The precompile with this name (the JSON form).
    fn from_name(name: &str) -> Option<Self> {
        match name {
            "bank_balance" => Some(Self::BankBalance),
            _ => None,
        }
    }
}

/// JSON accepts only the variant name as a string, so each precompile has one JSON encoding
/// (serde's derived decoder also takes the map form); binary formats keep serde's derived
/// encoding (the variant index), which the derived `Serialize` writes. The same approach as
/// [`CreationPolicy`](super::CreationPolicy).
impl<'de> Deserialize<'de> for SelendraPrecompile {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "snake_case")]
        enum Repr {
            BankBalance,
        }

        const VARIANTS: &[&str] = &["bank_balance"];
        if deserializer.is_human_readable() {
            let name = <String as Deserialize>::deserialize(deserializer)?;
            Self::from_name(&name).ok_or_else(|| serde::de::Error::unknown_variant(&name, VARIANTS))
        } else {
            Ok(match Repr::deserialize(deserializer)? {
                Repr::BankBalance => Self::BankBalance,
            })
        }
    }
}

/// Which Selendra precompiles are switched on: a bit set, bit `i` for the [`SelendraPrecompile`]
/// with tag `i`. A new precompile is a new bit, with no change of layout. The default is the
/// empty set.
///
/// borsh: a `u32`, little-endian. **A set bit that names no precompile is a decode error**, so
/// each set has one encoding (today only `0` and `1` decode). JSON: an array of the names, in
/// increasing tag order (`[]`, `["bank_balance"]`); the decoder refuses an unknown name, a
/// duplicate, an element that is not a string and any other order, so each set has one JSON form.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default, ConsensusType)]
pub struct PrecompileSet(u32);

impl PrecompileSet {
    /// The set with no precompile.
    pub const EMPTY: Self = Self(0);

    /// The bits of every known precompile.
    const KNOWN: u32 = {
        let mut bits = 0;
        let mut index = 0;
        while index < SelendraPrecompile::ALL.len() {
            bits |= SelendraPrecompile::ALL[index].bit();
            index += 1;
        }
        bits
    };

    /// Whether `precompile` is in the set.
    pub const fn contains(self, precompile: SelendraPrecompile) -> bool {
        self.0 & precompile.bit() != 0
    }

    /// The set with `precompile` added (`enabled`) or removed (not `enabled`).
    #[must_use]
    pub const fn with(self, precompile: SelendraPrecompile, enabled: bool) -> Self {
        let bit = precompile.bit();
        if enabled {
            Self(self.0 | bit)
        } else {
            Self(self.0 & !bit)
        }
    }

    /// The precompiles in the set, in increasing tag order.
    pub fn iter(self) -> impl Iterator<Item = SelendraPrecompile> {
        SelendraPrecompile::ALL
            .into_iter()
            .filter(move |precompile| self.contains(*precompile))
    }

    /// Whether the set is empty.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

impl FromIterator<SelendraPrecompile> for PrecompileSet {
    fn from_iter<I: IntoIterator<Item = SelendraPrecompile>>(iter: I) -> Self {
        iter.into_iter()
            .fold(Self::EMPTY, |set, precompile| set.with(precompile, true))
    }
}

impl BorshSerialize for PrecompileSet {
    fn serialize<W: Write>(&self, writer: &mut W) -> IoResult<()> {
        BorshSerialize::serialize(&self.0, writer)
    }
}

impl BorshDeserialize for PrecompileSet {
    fn deserialize_reader<R: Read>(reader: &mut R) -> IoResult<Self> {
        let bits = u32::deserialize_reader(reader)?;
        if bits & !Self::KNOWN != 0 {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "a precompile set has a bit that names no precompile",
            ));
        }
        Ok(Self(bits))
    }
}

impl Serialize for PrecompileSet {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(self.iter().count()))?;
        for precompile in self.iter() {
            seq.serialize_element(&precompile)?;
        }
        seq.end()
    }
}

impl<'de> Deserialize<'de> for PrecompileSet {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct SetVisitor;

        impl<'de> Visitor<'de> for SetVisitor {
            type Value = PrecompileSet;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an array of precompile names, each once, in increasing tag order")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut set = PrecompileSet::EMPTY;
                let mut last: Option<u8> = None;
                // Fails at the first element out of order: the array is never collected whole.
                while let Some(precompile) = seq.next_element::<SelendraPrecompile>()? {
                    if last.is_some_and(|last| precompile.tag() <= last) {
                        return Err(serde::de::Error::custom(format!(
                            "precompile {precompile:?} is a duplicate or out of order: list \
                             each precompile once, in increasing tag order"
                        )));
                    }
                    last = Some(precompile.tag());
                    set = set.with(precompile, true);
                }
                Ok(set)
            }
        }

        deserializer.deserialize_seq(SetVisitor)
    }
}

impl JsonSchema for PrecompileSet {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "EvmPrecompileSet".into()
    }

    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "array",
            "description": "The enabled Selendra precompiles, each once, in increasing tag order.",
            "items": generator.subschema_for::<SelendraPrecompile>(),
            "uniqueItems": true,
            "maxItems": SelendraPrecompile::ALL.len(),
        })
    }
}

#[cfg(feature = "arbitrary")]
impl<'a> arbitrary::Arbitrary<'a> for PrecompileSet {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(Self(u.arbitrary::<u32>()? & Self::KNOWN))
    }
}
