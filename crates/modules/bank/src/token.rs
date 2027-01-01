//! Tokens: an amount of a token ([`Coins`]), a token's record ([`Token`]), its metadata types,
//! and how token ids are derived ([`token_id`]).

use std::fmt;

use borsh::{BorshDeserialize, BorshSerialize};
use selendra_interface::common::{SafeVec, SizedSafeString};
use selendra_interface::reexports::digest::Digest;
use selendra_modules_api::{
    Amount, ConsensusType, GasMeter, MeteredHasher, Spec, TokenId, TxStateError,
};
use selendra_state::StateHasher;
use serde::{Deserialize, Serialize};

use crate::{MAX_ADMINS, TokenHolder};

/// The longest token name, in bytes.
pub const MAX_TOKEN_NAME_LEN: usize = 64;
/// The longest token symbol, in bytes.
pub const MAX_TOKEN_SYMBOL_LEN: usize = 16;
/// The longest memo of a transfer, in bytes (upstream's).
pub const MAX_MEMO_LEN: usize = 512;

/// A token's name: printable ASCII, at most [`MAX_TOKEN_NAME_LEN`] bytes, never empty.
pub type TokenName = SizedSafeString<MAX_TOKEN_NAME_LEN>;
/// A token's symbol (`SEL`): printable ASCII, at most [`MAX_TOKEN_SYMBOL_LEN`] bytes, never
/// empty. Upstream tokens had no symbol.
pub type TokenSymbol = SizedSafeString<MAX_TOKEN_SYMBOL_LEN>;
/// A transfer's memo: printable ASCII, at most [`MAX_MEMO_LEN`] bytes.
pub type Memo = SizedSafeString<MAX_MEMO_LEN>;

/// An amount of a token.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    BorshSerialize,
    BorshDeserialize,
    Serialize,
    Deserialize,
    schemars::JsonSchema,
    ConsensusType,
)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "borsh-schema", derive(borsh::BorshSchema))]
pub struct Coins {
    /// The amount, in the token's base units.
    pub amount: Amount,
    /// The token.
    pub token_id: TokenId,
}

impl fmt::Display for Coins {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} of {}", self.amount, self.token_id)
    }
}

/// A token's record: its metadata, its supply and who may mint it. The decimals are not stored:
/// they are the token id's last byte ([`token_decimals`]).
///
/// The admins may mint, freeze the token (which empties the list: no more minting) and replace
/// themselves. A token whose list is empty is frozen: its supply can only fall (burns). SEL has no
/// admins: the governance admin mints it.
#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    BorshSerialize,
    BorshDeserialize,
    Serialize,
    Deserialize,
    schemars::JsonSchema,
    ConsensusType,
)]
#[cfg_attr(
    feature = "arbitrary",
    derive(arbitrary::Arbitrary),
    arbitrary(bound = "S: Spec")
)]
#[serde(bound = "", deny_unknown_fields)]
#[schemars(bound = "S: Spec", rename = "Token")]
pub struct Token<S: Spec> {
    pub(crate) name: TokenName,
    pub(crate) symbol: TokenSymbol,
    pub(crate) total_supply: Amount,
    pub(crate) supply_cap: Amount,
    pub(crate) admins: SafeVec<TokenHolder<S>, MAX_ADMINS>,
}

impl<S: Spec> Token<S> {
    /// The token's name.
    pub fn name(&self) -> &TokenName {
        &self.name
    }

    /// The token's symbol.
    pub fn symbol(&self) -> &TokenSymbol {
        &self.symbol
    }

    /// The amount in existence: the sum of every balance of the token.
    pub const fn total_supply(&self) -> Amount {
        self.total_supply
    }

    /// The most that may ever exist (`Amount::MAX` when the token has no cap).
    pub const fn supply_cap(&self) -> Amount {
        self.supply_cap
    }

    /// Who may mint the token, freeze it and replace themselves.
    pub fn admins(&self) -> &[TokenHolder<S>] {
        &self.admins
    }

    /// Whether the token is frozen: no admins, so nobody mints it (SEL excepted: the governance
    /// admin mints it).
    pub fn is_frozen(&self) -> bool {
        self.admins.is_empty()
    }

    pub(crate) fn is_admin(&self, holder: &TokenHolder<S>) -> bool {
        self.admins.iter().any(|admin| admin == holder)
    }
}

/// The number of decimals of the token `token_id`: its id's last byte. Every token the bank
/// creates has such an id (SEL's included), so this needs no state read.
pub const fn token_decimals(token_id: &TokenId) -> u8 {
    token_id.as_bytes()[31]
}

/// The domain tag of [`token_id`].
pub const TOKEN_ID_DOMAIN: &[u8] = b"SELENDRA/token-id/v1";

/// The id of the token `creator` creates with `name`, `symbol` and `decimals`:
/// `SHA-256(TOKEN_ID_DOMAIN ‖ borsh(creator) ‖ borsh(name) ‖ borsh(symbol))` with its last byte
/// replaced by `decimals`. The borsh encodings are tagged and length-prefixed, so different
/// inputs never share a preimage (upstream hashed the creator's raw bytes then the name's, of
/// different lengths by kind of holder).
///
/// The same creator creating the same name, symbol and decimals twice gets the same id: the
/// second creation fails.
pub fn token_id<S: Spec>(
    creator: &TokenHolder<S>,
    name: &TokenName,
    symbol: &TokenSymbol,
    decimals: u8,
) -> TokenId {
    let mut hasher = StateHasher::new();
    hasher.update(preimage(creator, name, symbol));
    with_decimals(hasher.finalize().into(), decimals)
}

/// [`token_id`], charging `meter` for the hash.
pub(crate) fn token_id_metered<S: Spec, M: GasMeter<S>>(
    creator: &TokenHolder<S>,
    name: &TokenName,
    symbol: &TokenSymbol,
    decimals: u8,
    meter: &mut M,
) -> Result<TokenId, TxStateError<S>> {
    let hash = MeteredHasher::digest(&preimage(creator, name, symbol), meter)?;
    Ok(with_decimals(hash, decimals))
}

fn preimage<S: Spec>(creator: &TokenHolder<S>, name: &TokenName, symbol: &TokenSymbol) -> Vec<u8> {
    let mut bytes = TOKEN_ID_DOMAIN.to_vec();
    // Writing into a `Vec` cannot fail, and these types encode infallibly (consensus types).
    let _ = BorshSerialize::serialize(creator, &mut bytes);
    let _ = BorshSerialize::serialize(name, &mut bytes);
    let _ = BorshSerialize::serialize(symbol, &mut bytes);
    bytes
}

fn with_decimals(mut hash: [u8; 32], decimals: u8) -> TokenId {
    hash[31] = decimals;
    TokenId::new(hash)
}
