//! The contract between the check and the mark, for all three modes.

mod common;

use common::*;
use proptest::prelude::*;
use selendra_modules_api::ExecutionContext;
use selendra_modules_api::transaction::UniquenessData;

/// One transaction of a random sequence: a mode, a value near what the sequence has done or
/// far from it, a hash among a few (so that duplicates happen), a context.
fn data(kind: u8, value: u64, latest: u64) -> UniquenessData {
    let near = latest.saturating_sub(40).saturating_add(value % 80);
    let value = match kind / 3 % 5 {
        0 => value % 12,
        1 => near,
        2 => latest
            .saturating_mul(2)
            .saturating_add(value % 3)
            .saturating_sub(1),
        3 => latest.saturating_add(5000 + value % 3).saturating_sub(1),
        _ => value,
    };
    match kind % 3 {
        0 => UniquenessData::Nonce(value % 16),
        1 => UniquenessData::Generation(value),
        _ => UniquenessData::Window(value),
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    /// Whenever the check passes, the mark succeeds. For a generation or a window, whenever the
    /// check fails, the mark fails with the same error and writes nothing. (Upstream's mark
    /// `assert!`ed and `expect`ed these; a nonce's mark does not compare the nonce, which
    /// depends on the execution context.)
    #[test]
    fn check_ok_implies_mark_ok(
        ops in proptest::collection::vec((any::<u8>(), any::<u64>(), 0u8..4, any::<bool>()), 1..40)
    ) {
        let mut runner = runner();
        let c = cred(1);
        let mut latest = 0u64;
        for (kind, value, hash_byte, warm_up) in ops {
            let data = data(kind, value, latest);
            let hash = hash(u64::from(hash_byte));
            let context = if warm_up {
                ExecutionContext::SequencerWarmUp
            } else {
                ExecutionContext::Node
            };
            let checked = check_in(&mut runner, &c, data, &hash, context);
            let nonce = next_nonce(&mut runner, &c);
            let generations_before = generations(&mut runner, &c);
            let window_before = window(&mut runner, &c);
            let marked = mark(&mut runner, &c, data, &hash);
            match (&checked, data) {
                (Ok(()), _) => prop_assert_eq!(marked, Ok(()), "{:?}", data),
                (Err(error), UniquenessData::Generation(_) | UniquenessData::Window(_)) => {
                    prop_assert_eq!(marked, Err(error.clone()), "{:?}", data);
                    prop_assert_eq!(generations(&mut runner, &c), generations_before);
                    prop_assert_eq!(window(&mut runner, &c), window_before);
                }
                // A nonce: the mark advances it whatever the nonce was.
                (Err(_), UniquenessData::Nonce(_)) => {
                    prop_assert_eq!(marked, Ok(()));
                    prop_assert_eq!(next_nonce(&mut runner, &c), nonce + 1);
                }
            }
            if let UniquenessData::Generation(g) | UniquenessData::Window(g) = data
                && checked.is_ok()
            {
                latest = latest.max(g);
            }
        }
    }
}
