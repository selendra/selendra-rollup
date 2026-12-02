//! Who holds tokens: [`TokenHolder`] (a user, a module, or an account a module derived), and
//! the key of a balance ([`BalanceKey`]).

use std::borrow::Cow;
use std::fmt;
use std::str::FromStr;

use borsh::{BorshDeserialize, BorshSerialize};
use selendra_modules_api::{ConsensusType, ModuleId, Spec, TokenId};

selendra_modules_api::hash32_id! {
    /// An account a module derives for itself (an escrow, a pool), shown as `derived_1…`: the
    /// module decides how (a hash of what the account is for), and moves its tokens.
    pub struct DerivedHolder, prefix = "derived_"
}

/// Who holds tokens: a user's address (`sel1…` or `0x…`), a module's id (`module_1…`: the
/// module's own account), or an account a module derived (`derived_1…`).
///
/// borsh: a tag (`0` user, `1` module, `2` derived), then the address or the 32 bytes. JSON and
/// every human-readable format: the string form, which tells the kinds apart by prefix
/// (addresses never start with `module_1` or `derived_1`).
///
/// Owned and `Copy` (upstream borrowed it through `TokenHolderRef` and a `Payable` trait to
/// avoid copies; its parts are at most 33 bytes).
#[derive(Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize, ConsensusType)]
#[cfg_attr(
    feature = "arbitrary",
    derive(arbitrary::Arbitrary),
    arbitrary(bound = "S: Spec")
)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum TokenHolder<S: Spec> {
    /// A user's account.
    User(S::Address) = 0,
    /// A module's own account.
    Module(ModuleId) = 1,
    /// An account a module derived.
    Derived(DerivedHolder) = 2,
}

impl<S: Spec> Clone for TokenHolder<S> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<S: Spec> Copy for TokenHolder<S> {}

impl<S: Spec> From<ModuleId> for TokenHolder<S> {
    fn from(module: ModuleId) -> Self {
        Self::Module(module)
    }
}

impl<S: Spec> From<DerivedHolder> for TokenHolder<S> {
    fn from(derived: DerivedHolder) -> Self {
        Self::Derived(derived)
    }
}

impl<S: Spec> fmt::Display for TokenHolder<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::User(address) => address.fmt(f),
            Self::Module(module) => module.fmt(f),
            Self::Derived(derived) => derived.fmt(f),
        }
    }
}

/// The longest string form of a holder that parses: longer input is rejected before it is
/// parsed (an id is 66 characters, an address less).
const MAX_HOLDER_STR_LEN: usize = 128;

/// A string that is not a token holder's string form.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("not a token holder (an address, `module_1…` or `derived_1…`): {0}")]
pub struct ParseTokenHolderError(String);

impl<S: Spec> FromStr for TokenHolder<S> {
    type Err = ParseTokenHolderError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.len() > MAX_HOLDER_STR_LEN {
            return Err(ParseTokenHolderError(format!(
                "longer than {MAX_HOLDER_STR_LEN} bytes"
            )));
        }
        let module_prefix = format!("{}1", ModuleId::PREFIX);
        let derived_prefix = format!("{}1", DerivedHolder::PREFIX);
        if s.starts_with(&module_prefix) {
            s.parse()
                .map(Self::Module)
                .map_err(|error| ParseTokenHolderError(format!("{error}")))
        } else if s.starts_with(&derived_prefix) {
            s.parse()
                .map(Self::Derived)
                .map_err(|error| ParseTokenHolderError(format!("{error}")))
        } else {
            s.parse()
                .map(Self::User)
                .map_err(|error| ParseTokenHolderError(format!("{error}")))
        }
    }
}

impl<S: Spec> serde::Serialize for TokenHolder<S> {
    fn serialize<Ser: serde::Serializer>(&self, serializer: Ser) -> Result<Ser::Ok, Ser::Error> {
        serializer.collect_str(self)
    }
}

impl<'de, S: Spec> serde::Deserialize<'de> for TokenHolder<S> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = <Cow<'de, str> as serde::Deserialize<'de>>::deserialize(deserializer)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

impl<S: Spec> schemars::JsonSchema for TokenHolder<S> {
    fn schema_name() -> Cow<'static, str> {
        Cow::Borrowed("TokenHolder")
    }

    fn json_schema(_generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "maxLength": MAX_HOLDER_STR_LEN,
            "description": "A token holder: an address (`sel1…` or `0x…`), a module (`module_1…`) or a derived account (`derived_1…`).",
        })
    }
}

/// The key of a balance: the holder, then the token.
#[derive(Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize, ConsensusType)]
#[cfg_attr(
    feature = "arbitrary",
    derive(arbitrary::Arbitrary),
    arbitrary(bound = "S: Spec")
)]
pub struct BalanceKey<S: Spec> {
    /// Who holds the tokens.
    pub holder: TokenHolder<S>,
    /// The token.
    pub token_id: TokenId,
}

impl<S: Spec> Clone for BalanceKey<S> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<S: Spec> Copy for BalanceKey<S> {}

impl<S: Spec> BalanceKey<S> {
    /// The key of `holder`'s balance of `token_id`.
    pub const fn new(holder: TokenHolder<S>, token_id: TokenId) -> Self {
        Self { holder, token_id }
    }
}

/// `{holder}:{token_id}` (upstream's form).
impl<S: Spec> fmt::Display for BalanceKey<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.holder, self.token_id)
    }
}

/// A string that is not a balance key's string form.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("not a balance key (`holder:token_id`): {0}")]
pub struct ParseBalanceKeyError(String);

/// Parses `{holder}:{token_id}`, split at the last `:` (a token id never has one).
impl<S: Spec> FromStr for BalanceKey<S> {
    type Err = ParseBalanceKeyError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (holder, token_id) = s
            .rsplit_once(':')
            .ok_or_else(|| ParseBalanceKeyError("no `:`".to_owned()))?;
        Ok(Self {
            holder: holder
                .parse()
                .map_err(|error| ParseBalanceKeyError(format!("{error}")))?,
            token_id: token_id
                .parse()
                .map_err(|error| ParseBalanceKeyError(format!("{error}")))?,
        })
    }
}
