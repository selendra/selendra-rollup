//! The bytes of blobs one DA slot may select.

use selendra_modules_api::PREFERRED_DATA_FRACTION;

use crate::selection::{MAX_EMERGENCY_REGISTRATION_BLOB_SIZE, UNREGISTERED_BLOBS_PER_SLOT};

/// The most bytes of arriving blobs one DA slot takes (upstream's 48 MiB of arriving blobs): a
/// precaution, far above a DA block. Deferred releases and saved preferred blobs, counted when
/// they arrived, come on top. The preferred sequencer's share of it is
/// [`PREFERRED_DATA_FRACTION`]; the other senders share the rest.
pub(crate) const MAX_ALLOWED_DATA_SIZE_RETURNED_BY_BLOB_STORAGE: u32 = 50_331_648;

/// The non-preferred bytes kept for unregistered senders' blobs: every emergency registration a
/// slot takes, at its largest.
const UNREGISTERED_RESERVE: u32 =
    UNREGISTERED_BLOBS_PER_SLOT.saturating_mul(MAX_EMERGENCY_REGISTRATION_BLOB_SIZE);

/// What is left of a share of the slot's bytes.
pub(crate) struct SizeBudget {
    remaining: u32,
    /// What of `remaining` only unregistered senders' blobs may take.
    reserved: u32,
}

impl SizeBudget {
    /// The non-preferred senders' share of a slot: what the preferred sequencer's share leaves,
    /// 5 033 172 bytes, of which 5 000 are kept for unregistered senders.
    pub(crate) fn new() -> Self {
        Self {
            remaining: MAX_ALLOWED_DATA_SIZE_RETURNED_BY_BLOB_STORAGE
                .saturating_sub(Self::preferred().remaining),
            reserved: UNREGISTERED_RESERVE,
        }
    }

    /// The preferred sequencer's share of a slot: [`PREFERRED_DATA_FRACTION`], 45 298 476
    /// bytes.
    pub(crate) fn preferred() -> Self {
        // The fraction's denominator is nonzero and the fraction at most one.
        let remaining = MAX_ALLOWED_DATA_SIZE_RETURNED_BY_BLOB_STORAGE
            .checked_div(PREFERRED_DATA_FRACTION.denominator())
            .unwrap_or(0)
            .saturating_mul(PREFERRED_DATA_FRACTION.numerator());
        Self {
            remaining,
            reserved: 0,
        }
    }

    /// Whether a blob of `len` bytes of a sender that is `registered`, or not, still fits. It
    /// takes nothing.
    pub(crate) fn fits(&self, len: usize, registered: bool) -> bool {
        let kept = if registered { self.reserved } else { 0 };
        u32::try_from(len).is_ok_and(|len| len <= self.remaining.saturating_sub(kept))
    }

    /// Takes such a blob from the budget if it fits, and says whether it did.
    #[must_use]
    pub(crate) fn take(&mut self, len: usize, registered: bool) -> bool {
        if !self.fits(len, registered) {
            return false;
        }
        // It fits, so it is a `u32` of at most `remaining`.
        let len = u32::try_from(len).unwrap_or(u32::MAX);
        self.remaining = self.remaining.saturating_sub(len);
        if !registered {
            self.reserved = self.reserved.saturating_sub(len);
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What registered senders may take.
    const BUDGET: usize = 5_028_172;

    #[test]
    fn the_non_preferred_share_is_a_tenth() {
        assert_eq!(MAX_ALLOWED_DATA_SIZE_RETURNED_BY_BLOB_STORAGE, 48 << 20);
        assert_eq!(SizeBudget::new().remaining, 5_033_172);
    }

    #[test]
    fn a_blob_of_exactly_what_is_left_fits_and_one_byte_more_does_not() {
        let mut budget = SizeBudget::new();
        assert!(!budget.fits(BUDGET + 1, true));
        assert!(!budget.take(BUDGET + 1, true));
        assert!(budget.fits(BUDGET, true));
        assert!(budget.take(BUDGET, true));
        assert!(budget.fits(0, true));
        assert!(!budget.fits(1, true));
        assert!(!budget.take(1, true));
    }

    #[test]
    fn a_length_above_u32_max_is_refused() {
        #[cfg(target_pointer_width = "64")]
        {
            let len = usize::try_from(u64::from(u32::MAX) + 1).unwrap();
            let mut budget = SizeBudget::new();
            assert!(!budget.fits(len, true));
            assert!(!budget.take(len, true));
            assert_eq!(budget.remaining, 5_033_172);
        }
        assert!(!SizeBudget::new().fits(usize::MAX, false));
    }

    /// Upstream's [3 MB, 20 MB, 1 MB]: a blob that does not fit takes nothing from what follows.
    #[test]
    fn a_refused_blob_leaves_the_budget_to_the_next() {
        let mut budget = SizeBudget::new();
        let taken = [3_000_000, 20_000_000, 1_000_000].map(|len| budget.take(len, true));
        assert_eq!(taken, [true, false, true]);
        assert_eq!(budget.remaining, 1_033_172);
    }

    /// P8-92: registered senders' blobs leave the reserve to unregistered ones.
    #[test]
    fn registered_senders_leave_the_unregistered_reserve() {
        let mut budget = SizeBudget::new();
        assert!(budget.take(BUDGET, true));
        assert!(!budget.take(1, true));
        for _ in 0..5 {
            assert!(budget.take(1_000, false));
        }
        assert!(!budget.take(1, false));
        // What unregistered senders took first is not kept twice.
        let mut budget = SizeBudget::new();
        assert!(budget.take(1_000, false));
        assert!(budget.take(BUDGET, true));
        assert!(!budget.fits(1, true));
    }
}
