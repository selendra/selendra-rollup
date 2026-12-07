//! [`UniquenessError`]: why a transaction failed the uniqueness check, or could not be marked.

use std::fmt::Display;

use selendra_modules_api::{ErrorContext, ErrorDetail, to_json_object};
use serde::Serialize;

/// Why a transaction failed the uniqueness check ([`Uniqueness::check_uniqueness`](crate::Uniqueness::check_uniqueness)),
/// or could not be marked as attempted ([`Uniqueness::mark_tx_attempted`](crate::Uniqueness::mark_tx_attempted):
/// it returns the check's error, never a panic).
///
/// Each variant but `State` carries the credential id (its string form) and the numbers the
/// message names. JSON: `{"error_code": "<variant in snake_case>", …fields}`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize)]
#[serde(tag = "error_code", rename_all = "snake_case")]
pub enum UniquenessError {
    /// The nonce is not the credential's next one.
    #[error("bad nonce for credential {credential_id}: expected {expected}, found {found}")]
    BadNonce {
        /// The credential.
        credential_id: String,
        /// The stored nonce: the one the transaction must carry (at least, when warming up).
        expected: u64,
        /// The nonce the transaction carries.
        found: u64,
    },
    /// The credential's nonce is `u64::MAX`: it cannot advance, so it accepts no more `Nonce`
    /// transactions.
    #[error("the nonce of credential {credential_id} is exhausted (u64::MAX)")]
    NonceExhausted {
        /// The credential.
        credential_id: String,
    },
    /// The generation is above the most a transaction may jump.
    #[error(
        "generation {generation} of credential {credential_id} is too far ahead: at most {max}"
    )]
    GenerationTooFarAhead {
        /// The credential.
        credential_id: String,
        /// The generation the transaction carries.
        generation: u64,
        /// The highest generation accepted.
        max: u64,
    },
    /// The generation is older than the ones remembered.
    #[error("generation {generation} of credential {credential_id} is too old: at least {oldest}")]
    GenerationTooOld {
        /// The credential.
        credential_id: String,
        /// The generation the transaction carries.
        generation: u64,
        /// The oldest generation accepted.
        oldest: u64,
    },
    /// The same hash was seen in this generation.
    #[error("duplicate transaction of credential {credential_id} in generation {generation}")]
    DuplicateTransaction {
        /// The credential.
        credential_id: String,
        /// The generation.
        generation: u64,
    },
    /// The credential's remembered hashes are at capacity: use a higher generation.
    #[error(
        "credential {credential_id} remembers too many transactions: use a generation greater \
         than {next_generation} (this one is {generation})"
    )]
    GenerationFull {
        /// The credential.
        credential_id: String,
        /// The generation the transaction carries.
        generation: u64,
        /// The generation after which the oldest remembered hashes are pruned: use a greater one.
        next_generation: u64,
    },
    /// The credential's remembered hashes are at capacity and no higher generation can prune
    /// them (its oldest one plus the remembered span is `u64::MAX` or does not fit a `u64`, so there is
    /// no greater generation to use).
    #[error(
        "credential {credential_id} can no longer accept transactions in generation {generation}: no generation can prune its hashes"
    )]
    GenerationExhausted {
        /// The credential.
        credential_id: String,
        /// The generation the transaction carries.
        generation: u64,
    },
    /// The window nonce is above the most a transaction may jump.
    #[error("window nonce {nonce} of credential {credential_id} is too far ahead: at most {max}")]
    WindowNonceTooFarAhead {
        /// The credential.
        credential_id: String,
        /// The nonce the transaction carries.
        nonce: u64,
        /// The highest nonce accepted.
        max: u64,
    },
    /// The window nonce is below the window.
    #[error("window nonce {nonce} of credential {credential_id} is outdated: at least {start}")]
    WindowNonceOutdated {
        /// The credential.
        credential_id: String,
        /// The nonce the transaction carries.
        nonce: u64,
        /// The first nonce of the window.
        start: u64,
    },
    /// The window nonce was seen.
    #[error("window nonce {nonce} of credential {credential_id} was seen already")]
    WindowNonceDuplicate {
        /// The credential.
        credential_id: String,
        /// The nonce.
        nonce: u64,
    },
    /// The stored window breaks its invariants (a start above what a nonce allows): the state
    /// is corrupt. Our writes never produce one.
    #[error("the window of credential {credential_id} is corrupt")]
    WindowCorrupt {
        /// The credential.
        credential_id: String,
    },
    /// A state access failed (e.g. out of gas). The call is reverted whatever it returns.
    #[error("state access failed: {message}")]
    State {
        /// The access error.
        message: String,
    },
}

impl UniquenessError {
    pub(crate) fn state(error: impl Display) -> Self {
        Self::State {
            message: error.to_string(),
        }
    }
}

/// `{"error_code": "bad_nonce", "credential_id": …, …}` and so on.
impl ErrorDetail for UniquenessError {
    fn error_detail(&self) -> Result<ErrorContext, Box<dyn std::error::Error + Send + Sync>> {
        Ok(to_json_object(self)?)
    }
}
