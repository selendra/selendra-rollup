//! Nonce uniqueness: a credential's transactions carry consecutive nonces.

use selendra_interface::crypto::CredentialId;
use selendra_modules_api::{ExecutionContext, Spec, StateAccessor, StateReader};
use selendra_state::User;

use crate::{Uniqueness, UniquenessError};

impl<S: Spec> Uniqueness<S> {
    /// The stored nonce (zero if the credential has none).
    fn stored_nonce(
        &self,
        credential_id: &CredentialId,
        state: &mut impl StateReader<User>,
    ) -> Result<u64, UniquenessError> {
        Ok(self
            .nonces
            .get(credential_id, state)
            .map_err(UniquenessError::state)?
            .unwrap_or_default())
    }

    pub(crate) fn check_nonce(
        &self,
        credential_id: &CredentialId,
        nonce: u64,
        execution_context: &ExecutionContext,
        state: &mut impl StateReader<User>,
    ) -> Result<(), UniquenessError> {
        let stored = self.stored_nonce(credential_id, state)?;
        // Mark could not advance it.
        if stored == u64::MAX {
            return Err(UniquenessError::NonceExhausted {
                credential_id: credential_id.to_string(),
            });
        }
        let accepted = match execution_context {
            // Warming up the sequencer's cache: transactions run ahead of the stored nonce.
            ExecutionContext::SequencerWarmUp => nonce >= stored,
            ExecutionContext::Sequencer | ExecutionContext::Node => nonce == stored,
        };
        if accepted {
            Ok(())
        } else {
            Err(UniquenessError::BadNonce {
                credential_id: credential_id.to_string(),
                expected: stored,
                found: nonce,
            })
        }
    }

    /// Advances the stored nonce by one, whatever nonce the transaction carried (the check
    /// compared it: it depends on the execution context, which marking does not get).
    pub(crate) fn mark_nonce(
        &mut self,
        credential_id: &CredentialId,
        state: &mut impl StateAccessor,
    ) -> Result<(), UniquenessError> {
        let stored = self.stored_nonce(credential_id, state)?;
        let next = stored
            .checked_add(1)
            .ok_or_else(|| UniquenessError::NonceExhausted {
                credential_id: credential_id.to_string(),
            })?;
        self.nonces
            .set(credential_id, &next, state)
            .map_err(UniquenessError::state)
    }

    /// The nonce the credential's next `Nonce` transaction must carry: the stored nonce, zero
    /// for a new credential (upstream's doc said "+ 1"; its code returned the stored nonce).
    ///
    /// # Errors
    /// The read failed.
    pub fn next_nonce<A: StateReader<User>>(
        &self,
        credential_id: &CredentialId,
        state: &mut A,
    ) -> Result<u64, UniquenessError> {
        self.stored_nonce(credential_id, state)
    }
}

#[cfg(test)]
mod tests {
    use selendra_interface::common::HexHash;
    use selendra_modules_api::test_utils::{TestRunner, TestSpec};
    use selendra_modules_api::transaction::UniquenessData;
    use selendra_modules_api::{DispatchCall, Genesis, Hooks, MessageCodec};

    use super::*;

    #[derive(Clone, Default, DispatchCall, MessageCodec, Genesis, Hooks)]
    struct Rt<S: Spec> {
        uniqueness: Uniqueness<S>,
    }

    /// A credential at `u64::MAX` cannot advance: the check says `NonceExhausted` (upstream's
    /// check passed `u64::MAX`, then marking hit `expect("Maximum nonce value reached")`, a
    /// panic), and marking returns the same error and writes nothing. Without the check's rule
    /// the first assertion fails; without the typed error the second panics.
    #[test]
    fn nonce_exhausted_at_u64_max() {
        let mut runner = TestRunner::<TestSpec, Rt<TestSpec>>::new(
            Rt::default(),
            &RtGenesisConfig { uniqueness: () },
        )
        .unwrap();
        let credential = CredentialId::from_bytes([1; 32]);
        let hash = HexHash::new([0; 32]);
        runner
            .transact(|rt, state| {
                rt.uniqueness
                    .nonces
                    .set(&credential, &u64::MAX, state)
                    .map_err(UniquenessError::state)
            })
            .unwrap();
        let exhausted = UniquenessError::NonceExhausted {
            credential_id: credential.to_string(),
        };
        for context in [
            ExecutionContext::Node,
            ExecutionContext::Sequencer,
            ExecutionContext::SequencerWarmUp,
        ] {
            let result = runner.query(|rt, state| {
                rt.uniqueness.check_uniqueness(
                    &credential,
                    UniquenessData::Nonce(u64::MAX),
                    &hash,
                    &context,
                    state,
                )
            });
            assert_eq!(result, Err(exhausted.clone()));
        }
        let result = runner.transact(|rt, state| {
            rt.uniqueness.mark_tx_attempted(
                &credential,
                UniquenessData::Nonce(u64::MAX),
                &hash,
                state,
            )
        });
        assert_eq!(result, Err(exhausted));
        let stored = runner.query(|rt, state| rt.uniqueness.next_nonce(&credential, state));
        assert_eq!(stored, Ok(u64::MAX));
    }
}
