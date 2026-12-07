//! Generation uniqueness: a credential's transactions carry a generation, and the hashes of
//! recent generations are remembered; a hash seen in its generation is a duplicate.

use std::collections::{BTreeMap, BTreeSet};

use selendra_interface::TxHash;
use selendra_interface::crypto::CredentialId;
use selendra_modules_api::{Spec, StateAccessor, StateReader};
use selendra_state::User;

use crate::{
    MAX_STORED_TX_HASHES_PER_CREDENTIAL, PAST_TRANSACTION_GENERATIONS, Uniqueness, UniquenessError,
};

/// A credential's remembered hashes, by generation.
pub type Buckets = BTreeMap<u64, BTreeSet<TxHash>>;

/// Steps 1 to 5 of the generation check on the credential's `buckets`, which returns the buckets
/// the transaction leaves behind without its own hash: the older ones pruned, if `generation` is
/// above the latest. Check and mark both run it, on the value they read, so a check that passes
/// means mark passes, and mark never writes what the check rejects.
fn admit(
    credential_id: &CredentialId,
    mut buckets: Buckets,
    generation: u64,
    hash: &TxHash,
) -> Result<Buckets, UniquenessError> {
    let past = PAST_TRANSACTION_GENERATIONS;
    let latest = buckets.last_key_value().map(|(latest, _)| *latest);

    // 1. Not too far ahead. A credential with nothing stored accepts any generation (they may
    // be timestamps). The second term of the maximum is the least jump that prunes every
    // bucket, so a credential at capacity can always get out (a doubling alone would not at low
    // generations).
    if let Some(latest) = latest {
        let max = latest
            .saturating_mul(2)
            .max(latest.saturating_add(past).saturating_add(1));
        if generation > max {
            return Err(UniquenessError::GenerationTooFarAhead {
                credential_id: credential_id.to_string(),
                generation,
                max,
            });
        }
    }
    let latest = latest.unwrap_or(generation);

    // 2. Not too old. At `latest` 10 with the last 5 valid, 6 to 10 are: `generation > latest -
    // 5`, written as `latest - (5 - 1) <= generation` so that the saturation at 0 accepts every
    // generation while fewer than 5 are below `latest`.
    let oldest = latest.saturating_sub(past.saturating_sub(1));
    if oldest > generation {
        return Err(UniquenessError::GenerationTooOld {
            credential_id: credential_id.to_string(),
            generation,
            oldest,
        });
    }

    // 3. Not a duplicate in its generation.
    if buckets
        .get(&generation)
        .is_some_and(|bucket| bucket.contains(hash))
    {
        return Err(UniquenessError::DuplicateTransaction {
            credential_id: credential_id.to_string(),
            generation,
        });
    }

    // 4. Above the latest generation, the older buckets are pruned (persisted by mark).
    if generation > latest {
        buckets = buckets.split_off(&generation.saturating_sub(past));
    }

    // 5. Room for the hash. A count that does not fit a `u64` counts as full.
    let stored = buckets.values().fold(0_u64, |count, bucket| {
        count.saturating_add(u64::try_from(bucket.len()).unwrap_or(u64::MAX))
    });
    if stored.saturating_add(1) > MAX_STORED_TX_HASHES_PER_CREDENTIAL {
        // A generation above the earliest kept one plus the span prunes it, and
        // `next_generation` means "use one greater than this". When that sum overflows or is
        // `u64::MAX` itself there is no greater generation: exhausted.
        return match buckets
            .keys()
            .next()
            .and_then(|earliest| earliest.checked_add(past))
            .filter(|next| *next < u64::MAX)
        {
            Some(next_generation) => Err(UniquenessError::GenerationFull {
                credential_id: credential_id.to_string(),
                generation,
                next_generation,
            }),
            None => Err(UniquenessError::GenerationExhausted {
                credential_id: credential_id.to_string(),
                generation,
            }),
        };
    }
    Ok(buckets)
}

impl<S: Spec> Uniqueness<S> {
    fn stored_buckets(
        &self,
        credential_id: &CredentialId,
        state: &mut impl StateReader<User>,
    ) -> Result<Buckets, UniquenessError> {
        Ok(self
            .generations
            .get(credential_id, state)
            .map_err(UniquenessError::state)?
            .unwrap_or_default())
    }

    pub(crate) fn check_generation(
        &self,
        credential_id: &CredentialId,
        generation: u64,
        hash: &TxHash,
        state: &mut impl StateReader<User>,
    ) -> Result<(), UniquenessError> {
        let buckets = self.stored_buckets(credential_id, state)?;
        admit(credential_id, buckets, generation, hash).map(|_| ())
    }

    pub(crate) fn mark_generation(
        &mut self,
        credential_id: &CredentialId,
        generation: u64,
        hash: &TxHash,
        state: &mut impl StateAccessor,
    ) -> Result<(), UniquenessError> {
        let buckets = self.stored_buckets(credential_id, state)?;
        let mut buckets = admit(credential_id, buckets, generation, hash)?;
        buckets.entry(generation).or_default().insert(*hash);
        self.generations
            .set(credential_id, &buckets, state)
            .map_err(UniquenessError::state)
    }

    /// The credential's remembered hashes, by generation (empty for a new credential).
    ///
    /// # Errors
    /// The read failed.
    pub fn generations<A: StateReader<User>>(
        &self,
        credential_id: &CredentialId,
        state: &mut A,
    ) -> Result<Buckets, UniquenessError> {
        self.stored_buckets(credential_id, state)
    }
}
