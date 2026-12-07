//! Window uniqueness: a credential's transactions carry nonces that need not be consecutive; a
//! bitmap remembers the last [`PAST_TRANSACTIONS_WINDOW`] nonces below the highest seen.

use borsh::{BorshDeserialize, BorshSerialize};
use selendra_interface::crypto::CredentialId;
use selendra_modules_api::{ConsensusType, Spec, StateAccessor, StateReader};
use selendra_state::User;

use crate::{PAST_TRANSACTIONS_WINDOW, Uniqueness, UniquenessError, WINDOW_BYTES};

/// A window of seen nonces.
///
/// borsh: `start_nonce` (`u64` LE), then `bits` (a `u32` LE length, then the bytes: the same
/// bytes as upstream's `VecDeque<u8>`).
///
/// Invariants, kept by this crate's writes and not enforced on decoding (a read never panics on a
/// value that breaks them: an index out of range is unseen): `start_nonce % 8 == 0`,
/// `bits.len() <= WINDOW_BYTES`, and every set bit is below `start_nonce +
/// PAST_TRANSACTIONS_WINDOW`.
#[derive(Clone, Debug, PartialEq, Eq, Default, BorshSerialize, BorshDeserialize, ConsensusType)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct Window {
    /// The nonce at which the window starts. A multiple of 8, so that the entries of `bits` stay
    /// aligned (moving the window drops whole bytes, not shifts every one).
    pub start_nonce: u64,
    /// Bit `i` of byte `j` is set if the nonce `start_nonce + 8 * j + i` was seen. At most
    /// [`WINDOW_BYTES`] bytes (missing bytes are zeros).
    pub bits: Vec<u8>,
}

impl Window {
    /// Whether the nonce `nonce` counts as seen: set in the bitmap, or below the window (the
    /// check rejects those as outdated first). A nonce too far above the bitmap is unseen.
    pub fn has_seen_nonce(&self, nonce: u64) -> bool {
        let Some(offset) = nonce.checked_sub(self.start_nonce) else {
            return true;
        };
        let (Ok(byte), bit) = (usize::try_from(offset / 8), offset % 8) else {
            return false;
        };
        self.bits
            .get(byte)
            .is_some_and(|bits| bits & (1 << bit) != 0)
    }

    /// The highest nonce seen, if any (the highest set bit). An address past `u64::MAX`, which
    /// only a corrupt value has, saturates.
    pub fn highest_seen_nonce(&self) -> Option<u64> {
        self.bits
            .iter()
            .enumerate()
            .rev()
            .find(|(_, byte)| **byte != 0)
            .map(|(index, byte)| {
                let byte_offset = u64::try_from(index).unwrap_or(u64::MAX).saturating_mul(8);
                let bit = u64::from(7 - byte.leading_zeros());
                self.start_nonce
                    .saturating_add(byte_offset)
                    .saturating_add(bit)
            })
    }

    /// This window with `nonce` marked as seen, moved up if `nonce` is above it (upstream's
    /// `add_nonce`); `None` if the arithmetic does not hold, which only a window that breaks its
    /// invariants or a nonce below `start_nonce` (which the check rejects) causes.
    fn with_nonce(mut self, nonce: u64) -> Option<Self> {
        let old_start = self.start_nonce;
        let window = PAST_TRANSACTIONS_WINDOW;
        let new_start = if nonce >= old_start.saturating_add(window) {
            // Moving: the window ends at `nonce`. `window >= 8` (asserted), so the rounding
            // cannot overflow: `unaligned + 7 <= nonce - 1`.
            let unaligned = nonce.checked_sub(window - 1)?;
            let new_start = unaligned.checked_add(7)? & !7;
            // Drop the bytes that left the window.
            let dropped = new_start.checked_sub(old_start)? / 8;
            let dropped =
                usize::try_from(dropped.min(u64::try_from(self.bits.len()).ok()?)).ok()?;
            self.bits.drain(..dropped);
            new_start
        } else {
            old_start
        };
        // `new_start <= nonce`, and `nonce < new_start + window` (below), so the offset is below
        // `window` and the byte below `WINDOW_BYTES`.
        let offset = nonce.checked_sub(new_start)?;
        if offset >= window {
            return None;
        }
        let byte = usize::try_from(offset / 8).ok()?;
        if self.bits.len() <= byte {
            self.bits.resize(byte.checked_add(1)?, 0);
        }
        *self.bits.get_mut(byte)? |= 1 << (offset % 8);
        self.start_nonce = new_start;
        Some(self)
    }
}

/// The window check: steps 1 to 3.
fn check(credential_id: &CredentialId, window: &Window, nonce: u64) -> Result<(), UniquenessError> {
    // 1. Not too far ahead: at most twice the highest seen, and at least the window's size, so
    // a credential with nothing seen accepts any nonce of its first window (upstream skipped the
    // check then, though its comment meant this: a first nonce near `u64::MAX` spent the window
    // for good, P6-16).
    let max = window
        .highest_seen_nonce()
        .map_or(0, |highest| highest.saturating_mul(2))
        .max(PAST_TRANSACTIONS_WINDOW);
    if nonce > max {
        return Err(UniquenessError::WindowNonceTooFarAhead {
            credential_id: credential_id.to_string(),
            nonce,
            max,
        });
    }
    // 2. Not below the window.
    if nonce < window.start_nonce {
        return Err(UniquenessError::WindowNonceOutdated {
            credential_id: credential_id.to_string(),
            nonce,
            start: window.start_nonce,
        });
    }
    // 3. Not seen.
    if window.has_seen_nonce(nonce) {
        return Err(UniquenessError::WindowNonceDuplicate {
            credential_id: credential_id.to_string(),
            nonce,
        });
    }
    Ok(())
}

impl<S: Spec> Uniqueness<S> {
    fn stored_window(
        &self,
        credential_id: &CredentialId,
        state: &mut impl StateReader<User>,
    ) -> Result<Window, UniquenessError> {
        Ok(self
            .window
            .get(credential_id, state)
            .map_err(UniquenessError::state)?
            .unwrap_or_default())
    }

    pub(crate) fn check_window(
        &self,
        credential_id: &CredentialId,
        nonce: u64,
        state: &mut impl StateReader<User>,
    ) -> Result<(), UniquenessError> {
        let window = self.stored_window(credential_id, state)?;
        check(credential_id, &window, nonce)
    }

    pub(crate) fn mark_window(
        &mut self,
        credential_id: &CredentialId,
        nonce: u64,
        state: &mut impl StateAccessor,
    ) -> Result<(), UniquenessError> {
        let window = self.stored_window(credential_id, state)?;
        check(credential_id, &window, nonce)?;
        let window = window
            .with_nonce(nonce)
            .ok_or_else(|| UniquenessError::WindowCorrupt {
                credential_id: credential_id.to_string(),
            })?;
        self.window
            .set(credential_id, &window, state)
            .map_err(UniquenessError::state)
    }

    /// The credential's window of seen nonces, if it has used `Window` uniqueness.
    ///
    /// # Errors
    /// The read failed.
    pub fn window<A: StateReader<User>>(
        &self,
        credential_id: &CredentialId,
        state: &mut A,
    ) -> Result<Option<Window>, UniquenessError> {
        self.window
            .get(credential_id, state)
            .map_err(UniquenessError::state)
    }
}

const _: () = assert!(WINDOW_BYTES * 8 >= PAST_TRANSACTIONS_WINDOW);

#[cfg(test)]
mod tests {
    use super::*;

    /// A window of `bits` from `start_nonce`.
    fn window(start_nonce: u64, bits: &[u8]) -> Window {
        Window {
            start_nonce,
            bits: bits.to_vec(),
        }
    }

    /// Upstream's `test_get_bit`: bit `i` is byte `i / 8`'s bit `i % 8` (least significant
    /// first); a bit past the bytes is unseen.
    #[test]
    fn get_bit() {
        let w = window(0, &[0b1010_1010, 0b10]);
        for i in 0..=10 {
            assert_eq!(w.has_seen_nonce(i), i % 2 == 1);
        }
        for i in 11..32 {
            assert!(!w.has_seen_nonce(i));
        }
        // The bits count from the start nonce.
        let w = window(16, &[0b1]);
        assert!(w.has_seen_nonce(16) && !w.has_seen_nonce(17));
    }

    /// Upstream's `test_get_and_set` (through `with_nonce`, within one window): every nonce set
    /// is seen, none other is.
    #[test]
    fn get_and_set() {
        let permute = |i: u64| (i * 37 + 3) % 256;
        let mut w = Window::default();
        for i in 0..256 {
            w = w.with_nonce(permute(i)).unwrap();
            for j in 0..256 {
                assert_eq!(w.has_seen_nonce(permute(j)), j <= i);
            }
        }
    }

    /// Upstream's `test_adjust_window`.
    #[test]
    fn adjust_window() {
        let mut w = Window::default();
        assert!(!w.has_seen_nonce(0));

        w = w.with_nonce(0).unwrap();
        assert_eq!(w.start_nonce, 0);
        assert!(w.has_seen_nonce(0));
        assert!(!w.has_seen_nonce(1));

        w = w.with_nonce(PAST_TRANSACTIONS_WINDOW - 1).unwrap();
        assert_eq!(w.start_nonce, 0);
        assert!(w.has_seen_nonce(PAST_TRANSACTIONS_WINDOW - 1));
        assert!(!w.has_seen_nonce(1));
        assert!(w.has_seen_nonce(0));
        assert!(!w.has_seen_nonce(PAST_TRANSACTIONS_WINDOW));

        w = w.with_nonce(PAST_TRANSACTIONS_WINDOW).unwrap();
        assert_eq!(w.start_nonce, 8);
        assert!(w.has_seen_nonce(1)); // Below the window: counts as seen.
        assert!(w.has_seen_nonce(7));
        assert!(!w.has_seen_nonce(8));
        assert!(w.has_seen_nonce(PAST_TRANSACTIONS_WINDOW - 1));
        assert!(w.has_seen_nonce(PAST_TRANSACTIONS_WINDOW));

        w = w.with_nonce(43).unwrap();
        w = w.with_nonce(PAST_TRANSACTIONS_WINDOW + 32).unwrap();
        assert!(w.has_seen_nonce(43));
        assert!(w.has_seen_nonce(PAST_TRANSACTIONS_WINDOW + 32));
        assert!(!w.has_seen_nonce(44));

        w = w.with_nonce(u64::MAX - 1).unwrap();
        assert!(w.has_seen_nonce(u64::MAX - 1));
        assert!(!w.has_seen_nonce(u64::MAX));

        let w = Window::default().with_nonce(u64::MAX).unwrap();
        assert!(w.has_seen_nonce(u64::MAX));
        assert!(!w.has_seen_nonce(u64::MAX - 1));
        assert_eq!(w.start_nonce, u64::MAX - (PAST_TRANSACTIONS_WINDOW - 1));
    }

    /// A window that breaks its invariants (never written by this crate) is read without a
    /// panic: an out-of-range index is unseen, a highest address past `u64::MAX` saturates, and
    /// adding a nonce to it is `None`, not an overflow.
    #[test]
    fn corrupt_windows_do_not_panic() {
        // More bytes than the window has, and an unaligned start.
        let w = window(3, &vec![0xff; 4 * usize::try_from(WINDOW_BYTES).unwrap()]);
        assert!(w.has_seen_nonce(3 + 8 * 4 * WINDOW_BYTES - 1));
        assert!(!w.has_seen_nonce(3 + 8 * 4 * WINDOW_BYTES));
        assert!(!w.has_seen_nonce(u64::MAX));
        assert!(w.has_seen_nonce(0));
        // A bit set past `u64::MAX`.
        let w = window(u64::MAX - 3, &[0, 0, 0b100]);
        assert_eq!(w.highest_seen_nonce(), Some(u64::MAX));
        assert_eq!(w.with_nonce(u64::MAX), None);
        // A nonce below the start, and a start above the nonce's window.
        assert_eq!(window(64, &[]).with_nonce(10), None);
        assert_eq!(Window::default().highest_seen_nonce(), None);
        assert_eq!(window(0, &[0, 0]).highest_seen_nonce(), None);
    }
}
