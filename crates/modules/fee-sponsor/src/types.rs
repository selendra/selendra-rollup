//! The module's types: a sponsorship, its terms, an account's usage and the state keys.

use std::fmt;
use std::str::FromStr;

use borsh::{BorshDeserialize, BorshSerialize};
use selendra_interface::common::RollupHeight;
use selendra_modules_api::{
    Amount, CallTarget, ConsensusType, Gas, PriorityFeeBips, Spec, SponsorshipId, TokenId,
    required_option,
};
use serde::{Deserialize, Deserializer, Serialize};

use crate::FeeSponsorError;

/// The most managers a sponsorship has (the owner is not counted). A placeholder.
pub const MAX_MANAGERS: usize = 8;

/// The most entries (payees, targets) one call adds or removes, and the most targets a
/// sponsorship is created with. A placeholder.
pub const MAX_ENTRIES_PER_CALL: usize = 32;

/// The most a sponsorship's policy may cap the tip at, in basis points of the base fee: 10 000,
/// 100%. Without a cap a payee could turn `max_fee` into a tip for a sequencer it colludes with.
pub const MAX_SPONSORED_TIP_BIPS: u64 = 10_000;

/// Who a sponsorship pays for.
///
/// borsh: one tag byte. JSON: `"all"` or `"listed"`, as a string only (P7-18: serde's derived
/// decoder also takes the map form `{"all":null}`).
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    BorshSerialize,
    BorshDeserialize,
    Serialize,
    schemars::JsonSchema,
    ConsensusType,
)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[serde(rename_all = "snake_case")]
#[borsh(use_discriminant = true)]
#[repr(u8)]
#[cfg_attr(feature = "borsh-schema", derive(borsh::BorshSchema))]
pub enum PayeeRule {
    /// Any account (the budget is then the only real bound: an attacker can use many accounts).
    All = 0,
    /// The accounts listed with `AddPayees`.
    Listed = 1,
}

/// JSON accepts only the variant name as a string, so each rule has one JSON encoding (serde's
/// derived decoder also takes the map form `{"all":null}`); binary formats keep serde's derived
/// encoding (the variant index), which the derived `Serialize` writes. The same approach as
/// `selendra-modules-api`'s `OperatingMode`.
impl<'de> Deserialize<'de> for PayeeRule {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "snake_case")]
        enum Repr {
            All,
            Listed,
        }

        const VARIANTS: &[&str] = &["all", "listed"];
        if deserializer.is_human_readable() {
            let name = <String as Deserialize>::deserialize(deserializer)?;
            match name.as_str() {
                "all" => Ok(Self::All),
                "listed" => Ok(Self::Listed),
                other => Err(serde::de::Error::unknown_variant(other, VARIANTS)),
            }
        } else {
            Ok(match Repr::deserialize(deserializer)? {
                Repr::All => Self::All,
                Repr::Listed => Self::Listed,
            })
        }
    }
}

/// What a single transaction may cost the sponsorship; every check is inclusive (`<=`).
///
/// borsh: `max_fee` (`u128` LE), `max_priority_fee_bips` (`u64` LE), `max_gas_price` and
/// `gas_limit` (an option each: `0`, or `1` then the value).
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
#[serde(bound = "", deny_unknown_fields)]
#[schemars(bound = "S: Spec", rename = "FeeSponsorTxPolicy")]
#[cfg_attr(feature = "borsh-schema", derive(borsh::BorshSchema))]
pub struct TxPolicy<S: Spec> {
    /// The most a transaction's `max_fee` may be, in the sponsorship's token (at least 1).
    pub max_fee: Amount,
    /// The most a transaction's own `max_priority_fee_bips` (its tip) may be; `0` means no tips.
    /// At most [`MAX_SPONSORED_TIP_BIPS`].
    #[schemars(with = "u64")]
    pub max_priority_fee_bips: PriorityFeeBips,
    /// The most the gas price may be, per dimension (`null`: no cap).
    #[serde(deserialize_with = "required_option")]
    #[cfg_attr(
        feature = "borsh-schema",
        borsh(schema(params = "S => <<S as Spec>::Gas as selendra_modules_api::Gas>::Price"))
    )]
    pub max_gas_price: Option<<S::Gas as Gas>::Price>,
    /// The most gas a transaction may declare, per dimension (`null`: no cap). With a limit, a
    /// transaction without a gas limit is refused.
    #[serde(deserialize_with = "required_option")]
    #[cfg_attr(
        feature = "borsh-schema",
        borsh(schema(params = "S => <S as Spec>::Gas"))
    )]
    pub gas_limit: Option<S::Gas>,
}

impl<S: Spec> TxPolicy<S> {
    /// Checks the policy: `max_fee > 0` and the tip cap at most [`MAX_SPONSORED_TIP_BIPS`].
    ///
    /// # Errors
    /// [`FeeSponsorError::ZeroPolicyMaxFee`], [`FeeSponsorError::TipCapTooHigh`].
    pub fn validate(&self) -> Result<(), FeeSponsorError> {
        if self.max_fee == Amount::ZERO {
            return Err(FeeSponsorError::ZeroPolicyMaxFee);
        }
        if self.max_priority_fee_bips.0 > MAX_SPONSORED_TIP_BIPS {
            return Err(FeeSponsorError::TipCapTooHigh {
                max_priority_fee_bips: self.max_priority_fee_bips.0,
            });
        }
        Ok(())
    }
}

/// What one account may use of a sponsorship in a period of heights.
///
/// borsh: `max_txs` (`u32` LE), `max_fee` (`u128` LE), `period_heights` (`u64` LE).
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
pub struct AccountLimits {
    /// The most transactions in a period (at least 1).
    pub max_txs: u32,
    /// The most fees reserved in a period (at least 1); a refund gives back what was not used.
    pub max_fee: Amount,
    /// The length of a period, in rollup heights (at least 1). A period starts at the account's
    /// first use, and a new one when `height >= period_start + period_heights`.
    pub period_heights: u64,
}

impl AccountLimits {
    /// Checks that every part is at least 1.
    ///
    /// # Errors
    /// [`FeeSponsorError::ZeroMaxTxs`], [`FeeSponsorError::ZeroAccountMaxFee`],
    /// [`FeeSponsorError::ZeroPeriod`].
    pub fn validate(&self) -> Result<(), FeeSponsorError> {
        if self.max_txs == 0 {
            return Err(FeeSponsorError::ZeroMaxTxs);
        }
        if self.max_fee == Amount::ZERO {
            return Err(FeeSponsorError::ZeroAccountMaxFee);
        }
        if self.period_heights == 0 {
            return Err(FeeSponsorError::ZeroPeriod);
        }
        Ok(())
    }
}

/// The terms of a sponsorship: who it pays for and how much per transaction, per account, and
/// until when.
///
/// borsh: `payees` (a tag byte), `policy`, `account_limits` and `expires_at` (an option each).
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
#[serde(bound = "", deny_unknown_fields)]
#[schemars(bound = "S: Spec", rename = "FeeSponsorTerms")]
#[cfg_attr(feature = "borsh-schema", derive(borsh::BorshSchema))]
pub struct Terms<S: Spec> {
    /// Who is paid for.
    pub payees: PayeeRule,
    /// What one transaction may cost.
    #[cfg_attr(
        feature = "borsh-schema",
        borsh(schema(
            params = "S => <S as Spec>::Gas, S => <<S as Spec>::Gas as selendra_modules_api::Gas>::Price"
        ))
    )]
    pub policy: TxPolicy<S>,
    /// What one account may use per period (`null`: no limit).
    #[serde(deserialize_with = "required_option")]
    pub account_limits: Option<AccountLimits>,
    /// The first height at which the sponsorship no longer pays (`null`: never): usable while
    /// `height < expires_at`.
    #[serde(deserialize_with = "required_option")]
    pub expires_at: Option<RollupHeight>,
}

impl<S: Spec> Terms<S> {
    /// Checks the parts and that `expires_at` is above `height`, the current height.
    ///
    /// # Errors
    /// The policy's or the limits' error, or [`FeeSponsorError::ExpiryInPast`].
    pub fn validate(&self, height: RollupHeight) -> Result<(), FeeSponsorError> {
        self.policy.validate()?;
        if let Some(limits) = &self.account_limits {
            limits.validate()?;
        }
        if let Some(expires_at) = self.expires_at
            && expires_at <= height
        {
            return Err(FeeSponsorError::ExpiryInPast { expires_at, height });
        }
        Ok(())
    }
}

/// A sponsorship's record.
///
/// borsh: `owner`, `token` (an option), `terms`, `paused`, `closed` (a byte each).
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
#[serde(bound = "", deny_unknown_fields)]
#[schemars(bound = "S: Spec", rename = "FeeSponsorship")]
pub struct Sponsorship<S: Spec> {
    /// The creator: the only one who withdraws, closes and changes the terms and the managers.
    pub owner: S::Address,
    /// The token of the budget: SEL (`None`) or a listed fee token. Fixed at creation; a
    /// transaction's `fee_token` must be the same.
    #[serde(deserialize_with = "required_option")]
    pub token: Option<TokenId>,
    /// The terms.
    pub terms: Terms<S>,
    /// Whether the sponsorship is paused (it pays nothing until resumed).
    pub paused: bool,
    /// Whether the owner closed it (permanent): the record stays, the budget is gone.
    pub closed: bool,
}

/// What an account has used of a sponsorship in its current period.
///
/// borsh: `period_start` (`u64` LE), `txs` (`u32` LE), `fees` (`u128` LE).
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
#[serde(deny_unknown_fields)]
pub struct Usage {
    /// The height at which the period started.
    pub period_start: RollupHeight,
    /// The transactions reserved in the period (a refund does not give one back).
    pub txs: u32,
    /// The fees reserved in the period, net of refunds.
    pub fees: Amount,
}

/// The key of an account's entry in a sponsorship: the sponsorship, then the address (borsh: the
/// 32 bytes, then the address's).
#[derive(Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize, ConsensusType)]
#[cfg_attr(
    feature = "arbitrary",
    derive(arbitrary::Arbitrary),
    arbitrary(bound = "S: Spec")
)]
pub struct SponsorshipAccountKey<S: Spec> {
    /// The sponsorship.
    pub sponsorship: SponsorshipId,
    /// The account.
    pub account: S::Address,
}

impl<S: Spec> Clone for SponsorshipAccountKey<S> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<S: Spec> Copy for SponsorshipAccountKey<S> {}

impl<S: Spec> SponsorshipAccountKey<S> {
    /// The key of `account` in `sponsorship`.
    pub const fn new(sponsorship: SponsorshipId, account: S::Address) -> Self {
        Self {
            sponsorship,
            account,
        }
    }
}

/// `{sponsorship id}/{address}`.
impl<S: Spec> fmt::Display for SponsorshipAccountKey<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.sponsorship, self.account)
    }
}

/// A string that is not a key's string form.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "not a sponsorship key (`id/address`, `id/module:n` or `id/contract:0x…` with 40 hex digits): {0}"
)]
pub struct ParseSponsorshipKeyError(String);

/// Parses `{sponsorship id}/{address}`, split at the last `/` (neither part has one).
impl<S: Spec> FromStr for SponsorshipAccountKey<S> {
    type Err = ParseSponsorshipKeyError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (sponsorship, account) = s
            .rsplit_once('/')
            .ok_or_else(|| ParseSponsorshipKeyError("no `/`".to_owned()))?;
        Ok(Self {
            sponsorship: sponsorship
                .parse()
                .map_err(|error| ParseSponsorshipKeyError(format!("{error}")))?,
            account: account
                .parse()
                .map_err(|error| ParseSponsorshipKeyError(format!("{error}")))?,
        })
    }
}

/// The key of a target's entry in a sponsorship (borsh: the 32 bytes, then the [`CallTarget`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, BorshSerialize, BorshDeserialize, ConsensusType)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct SponsorshipTargetKey {
    /// The sponsorship.
    pub sponsorship: SponsorshipId,
    /// The target.
    pub target: CallTarget,
}

impl SponsorshipTargetKey {
    /// The key of `target` in `sponsorship`.
    pub const fn new(sponsorship: SponsorshipId, target: CallTarget) -> Self {
        Self {
            sponsorship,
            target,
        }
    }
}

/// `{sponsorship id}/module:{n}` or `{sponsorship id}/contract:0x{40 lowercase hex digits}`.
impl fmt::Display for SponsorshipTargetKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.target {
            CallTarget::Module(module) => write!(f, "{}/module:{module}", self.sponsorship),
            CallTarget::Contract(address) => {
                write!(f, "{}/contract:0x", self.sponsorship)?;
                address
                    .as_ref()
                    .iter()
                    .try_for_each(|byte| write!(f, "{byte:02x}"))
            }
        }
    }
}

/// Parses `{sponsorship id}/module:{n}` (`n` a `u8` in decimal) and
/// `{sponsorship id}/contract:0x{40 hex digits}`.
///
/// The address is parsed as an Ethereum address is everywhere else: `0x`, then 40 hex digits, all
/// lowercase (what the writer produces) or all uppercase, or mixed case with a valid EIP-55
/// checksum. A checksum is not required. Anything else is an error.
impl FromStr for SponsorshipTargetKey {
    type Err = ParseSponsorshipKeyError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (sponsorship, target) = s
            .rsplit_once('/')
            .ok_or_else(|| ParseSponsorshipKeyError("no `/`".to_owned()))?;
        let sponsorship = sponsorship
            .parse()
            .map_err(|error| ParseSponsorshipKeyError(format!("{error}")))?;
        let target = if let Some(module) = target.strip_prefix("module:") {
            CallTarget::Module(
                module
                    .parse()
                    .map_err(|error| ParseSponsorshipKeyError(format!("{error}")))?,
            )
        } else if let Some(address) = target.strip_prefix("contract:") {
            CallTarget::Contract(
                address
                    .parse()
                    .map_err(|error| ParseSponsorshipKeyError(format!("{error}")))?,
            )
        } else {
            return Err(ParseSponsorshipKeyError(
                "no `module:` or `contract:`".to_owned(),
            ));
        };
        Ok(Self {
            sponsorship,
            target,
        })
    }
}

/// Random values for the round-trip tests: `RollupHeight` and the spec's gas have no
/// `arbitrary::Arbitrary` of their own.
#[cfg(feature = "arbitrary")]
mod arbitrary_impls {
    use arbitrary::{Arbitrary, Result, Unstructured};
    use selendra_modules_api::GAS_DIMENSIONS;

    use super::*;

    fn height(u: &mut Unstructured<'_>) -> Result<RollupHeight> {
        Ok(RollupHeight::new(u.arbitrary()?))
    }

    impl<'a, S: Spec> Arbitrary<'a> for TxPolicy<S> {
        fn arbitrary(u: &mut Unstructured<'a>) -> Result<Self> {
            Ok(Self {
                max_fee: u.arbitrary()?,
                max_priority_fee_bips: u.arbitrary()?,
                max_gas_price: if u.arbitrary()? {
                    let price: [Amount; GAS_DIMENSIONS] = u.arbitrary()?;
                    Some(price.into())
                } else {
                    None
                },
                gas_limit: if u.arbitrary()? {
                    let gas: [u64; GAS_DIMENSIONS] = u.arbitrary()?;
                    Some(gas.into())
                } else {
                    None
                },
            })
        }
    }

    impl<'a, S: Spec> Arbitrary<'a> for Terms<S> {
        fn arbitrary(u: &mut Unstructured<'a>) -> Result<Self> {
            Ok(Self {
                payees: u.arbitrary()?,
                policy: u.arbitrary()?,
                account_limits: u.arbitrary()?,
                expires_at: if u.arbitrary()? {
                    Some(height(u)?)
                } else {
                    None
                },
            })
        }
    }

    impl<'a, S: Spec> Arbitrary<'a> for Sponsorship<S> {
        fn arbitrary(u: &mut Unstructured<'a>) -> Result<Self> {
            Ok(Self {
                owner: u.arbitrary()?,
                token: u.arbitrary()?,
                terms: u.arbitrary()?,
                paused: u.arbitrary()?,
                closed: u.arbitrary()?,
            })
        }
    }

    impl<'a> Arbitrary<'a> for Usage {
        fn arbitrary(u: &mut Unstructured<'a>) -> Result<Self> {
            Ok(Self {
                period_start: height(u)?,
                txs: u.arbitrary()?,
                fees: u.arbitrary()?,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// P7-18: JSON takes the rule's name as a string only, not serde's map form; every name is
    /// accepted, and a binary format still takes the variant index.
    #[test]
    fn payee_rule_json_refuses_the_map_form() {
        for (name, rule) in [("all", PayeeRule::All), ("listed", PayeeRule::Listed)] {
            assert_eq!(serde_json::to_string(&rule).unwrap(), format!("\"{name}\""));
            assert_eq!(
                serde_json::from_str::<PayeeRule>(&format!("\"{name}\"")).unwrap(),
                rule
            );
            for map in [
                format!("{{\"{name}\":null}}"),
                format!("{{\"{name}\":{{}}}}"),
            ] {
                assert!(serde_json::from_str::<PayeeRule>(&map).is_err(), "{map}");
            }
        }
        for rejected in ["\"All\"", "\"other\"", "0", "null", "[]", "{}"] {
            assert!(serde_json::from_str::<PayeeRule>(rejected).is_err());
        }
        // A binary format (not human readable) takes the variant index, as before.
        assert_eq!(
            postcard::from_bytes::<PayeeRule>(&[0]).unwrap(),
            PayeeRule::All
        );
        assert_eq!(
            postcard::from_bytes::<PayeeRule>(&[1]).unwrap(),
            PayeeRule::Listed
        );
        assert!(postcard::from_bytes::<PayeeRule>(&[2]).is_err());
    }
}
