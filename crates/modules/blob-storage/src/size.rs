//! The bytes of blobs one DA slot may select.

use selendra_modules_api::PREFERRED_DATA_FRACTION;

/// The most bytes of blobs blob storage returns for one DA slot (upstream's 48 MiB): a
/// precaution, far above a DA block. The preferred sequencer's share of it is
/// [`PREFERRED_DATA_FRACTION`]; the other senders share the rest.
pub(crate) const MAX_ALLOWED_DATA_SIZE_RETURNED_BY_BLOB_STORAGE: u32 = 50_331_648;

/// What is left of the non-preferred senders' bytes in the current slot.
pub(crate) struct SizeBudget {
    remaining: u32,
}

impl SizeBudget {
    /// The non-preferred senders' share of a slot: what the preferred sequencer's share leaves,
    /// 5 033 172 bytes.
    pub(crate) fn new() -> Self {
        Self {
            remaining: MAX_ALLOWED_DATA_SIZE_RETURNED_BY_BLOB_STORAGE
                .saturating_sub(Self::preferred().remaining),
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
        Self { remaining }
    }

    /// Whether a blob of `len` bytes still fits. It takes nothing.
    pub(crate) fn fits(&self, len: usize) -> bool {
        u32::try_from(len).is_ok_and(|len| len <= self.remaining)
    }

    /// Takes a blob of `len` bytes from the budget if it fits, and says whether it did.
    #[must_use]
    pub(crate) fn take(&mut self, len: usize) -> bool {
        let left = u32::try_from(len)
            .ok()
            .and_then(|len| self.remaining.checked_sub(len));
        if let Some(left) = left {
            self.remaining = left;
        }
        left.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BUDGET: usize = 5_033_172;

    #[test]
    fn the_non_preferred_share_is_a_tenth() {
        assert_eq!(MAX_ALLOWED_DATA_SIZE_RETURNED_BY_BLOB_STORAGE, 48 << 20);
        assert_eq!(SizeBudget::new().remaining, 5_033_172);
    }

    #[test]
    fn a_blob_of_exactly_what_is_left_fits_and_one_byte_more_does_not() {
        let mut budget = SizeBudget::new();
        assert!(!budget.fits(BUDGET + 1));
        assert!(!budget.take(BUDGET + 1));
        assert!(budget.fits(BUDGET));
        assert!(budget.take(BUDGET));
        assert!(budget.fits(0));
        assert!(!budget.fits(1));
        assert!(!budget.take(1));
    }

    #[test]
    fn a_length_above_u32_max_is_refused() {
        #[cfg(target_pointer_width = "64")]
        {
            let len = usize::try_from(u64::from(u32::MAX) + 1).unwrap();
            let mut budget = SizeBudget::new();
            assert!(!budget.fits(len));
            assert!(!budget.take(len));
            assert_eq!(budget.remaining, 5_033_172);
        }
        assert!(!SizeBudget::new().fits(usize::MAX));
    }

    /// Upstream's [3 MB, 20 MB, 1 MB]: a blob that does not fit takes nothing from what follows.
    #[test]
    fn a_refused_blob_leaves_the_budget_to_the_next() {
        let mut budget = SizeBudget::new();
        let taken = [3_000_000, 20_000_000, 1_000_000].map(|len| budget.take(len));
        assert_eq!(taken, [true, false, true]);
        assert_eq!(budget.remaining, 1_033_172);
    }
}
