//! The plug of the Ethereum authenticator ([`EthereumAuthenticator`]): envelope tag `3`.

use selendra_interface::TxHash;

use crate::Spec;
#[cfg(feature = "native")]
use crate::capabilities::FatalError;
use crate::capabilities::authentication::AuthenticatorState;
use crate::capabilities::{AuthenticationError, AuthenticationOutput};

/// The authenticator of Ethereum transactions (envelope tag `3`), plugged into
/// [`SelendraAuthenticator`](super::SelendraAuthenticator) so that this crate needs no alloy.
///
/// Stage 1 (the envelope's SHA-256, charged) and the envelope itself are done by the dispatcher:
/// the implementation gets the transaction hash and the EIP-2718 bytes. `selendra-evm`'s
/// `RlpAuthenticator` is the implementation (its module documentation lists the stages and
/// what each charges). It must charge every stage before its work, and be the same code in the
/// native and the guest builds.
pub trait EthereumAuthenticator<S: Spec, Call> {
    /// Authenticates the Ethereum transaction `raw_tx` (EIP-2718 bytes) for the chain
    /// `chain_id`. `runtime_version` is the primary runtime version at the accessor's height
    /// (an Ethereum transaction signs none).
    ///
    /// # Errors
    /// A refused charge is [`AuthenticationError::OutOfGas`]; anything else is
    /// [`AuthenticationError::FatalError`] with `tx_hash`.
    fn authenticate_rlp<A: AuthenticatorState<S>>(
        tx_hash: TxHash,
        raw_tx: &[u8],
        chain_id: u64,
        runtime_version: u32,
        state: &mut A,
    ) -> Result<AuthenticationOutput<S, Call>, AuthenticationError>;

    /// The call an Ethereum transaction carries, decoded and checked as
    /// [`authenticate_rlp`](Self::authenticate_rlp) does, uncharged, without recovering the
    /// signer and **without the chain-ID comparison** (`decode_serialized_tx` has no chain ID;
    /// a legacy transaction without EIP-155 is still refused). Node only (RPC and tools).
    ///
    /// # Errors
    /// The transaction does not decode or is refused.
    #[cfg(feature = "native")]
    fn decode_rlp(raw_tx: &[u8]) -> Result<Call, FatalError>;
}

/// No Ethereum authenticator: tag `3` is `FatalError::UnsupportedAuthenticator { tag: 3 }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NoEthereumAuthenticator;

impl<S: Spec, Call> EthereumAuthenticator<S, Call> for NoEthereumAuthenticator {
    fn authenticate_rlp<A: AuthenticatorState<S>>(
        tx_hash: TxHash,
        _raw_tx: &[u8],
        _chain_id: u64,
        _runtime_version: u32,
        _state: &mut A,
    ) -> Result<AuthenticationOutput<S, Call>, AuthenticationError> {
        Err(AuthenticationError::FatalError(
            crate::capabilities::FatalError::UnsupportedAuthenticator { tag: 3 },
            tx_hash,
        ))
    }

    #[cfg(feature = "native")]
    fn decode_rlp(_raw_tx: &[u8]) -> Result<Call, FatalError> {
        Err(FatalError::UnsupportedAuthenticator { tag: 3 })
    }
}
