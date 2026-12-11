//! The id of a sponsorship: a hash of its owner and the owner's own counter.

use borsh::BorshSerialize;
use selendra_interface::reexports::digest::Digest;
use selendra_modules_api::{GasMeter, MeteredHasher, Spec, SponsorshipId, TxStateError};
use selendra_state::StateHasher;

/// The domain tag of [`sponsorship_id`].
pub const SPONSORSHIP_ID_DOMAIN: &[u8] = b"SELENDRA/sponsorship-id/v1";

/// The id of the `index`-th sponsorship `owner` created (the first is `0`):
/// `SHA-256(SPONSORSHIP_ID_DOMAIN ‖ borsh(owner) ‖ index as u64 LE)`. Addresses do not
/// have one fixed width, but the variant tag (the first byte of the borsh form) fixes the
/// address's length, and the index is always the last 8 bytes, so different inputs never share
/// a preimage.
pub fn sponsorship_id<S: Spec>(owner: &S::Address, index: u64) -> SponsorshipId {
    let mut hasher = StateHasher::new();
    hasher.update(preimage::<S>(owner, index));
    SponsorshipId::new(hasher.finalize().into())
}

/// [`sponsorship_id`], charging `meter` for the hash.
pub(crate) fn sponsorship_id_metered<S: Spec, M: GasMeter<S>>(
    owner: &S::Address,
    index: u64,
    meter: &mut M,
) -> Result<SponsorshipId, TxStateError<S>> {
    let hash = MeteredHasher::digest(&preimage::<S>(owner, index), meter)?;
    Ok(SponsorshipId::new(hash))
}

fn preimage<S: Spec>(owner: &S::Address, index: u64) -> Vec<u8> {
    let mut bytes = SPONSORSHIP_ID_DOMAIN.to_vec();
    // Writing into a `Vec` cannot fail, and addresses encode infallibly (consensus types).
    let _ = BorshSerialize::serialize(owner, &mut bytes);
    bytes.extend_from_slice(&index.to_le_bytes());
    bytes
}
