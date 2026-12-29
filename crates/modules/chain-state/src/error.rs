//! [`ChainStateError`]: why genesis failed.

use selendra_modules_api::{ErrorContext, ErrorDetail, to_json_object};
use serde::Serialize;

/// Why the module's genesis failed (the module has no calls). The fee parameters' errors are
/// `fee_params`' own.
///
/// JSON: `{"error_code": "<variant in snake_case>", …fields}`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize)]
#[serde(tag = "error_code", rename_all = "snake_case")]
pub enum ChainStateError {
    /// Genesis: the chain ID is zero or above [`MAX_CHAIN_ID`](crate::MAX_CHAIN_ID).
    #[error("the chain ID {chain_id} is not in 1..={max}")]
    ChainIdOutOfRange {
        /// The chain ID.
        chain_id: u64,
        /// The largest one accepted.
        max: u64,
    },
}

/// `{"error_code": "chain_id_out_of_range", …}`: the variant's name in `snake_case`, then its
/// fields.
impl ErrorDetail for ChainStateError {
    fn error_detail(&self) -> Result<ErrorContext, Box<dyn std::error::Error + Send + Sync>> {
        Ok(to_json_object(self)?)
    }
}
