//! Generation uniqueness through the runner: check, then mark.

mod common;

use common::*;
use selendra_modules_api::transaction::UniquenessData::Generation;
use selendra_uniqueness::{
    MAX_STORED_TX_HASHES_PER_CREDENTIAL, PAST_TRANSACTION_GENERATIONS as P, UniquenessError,
};

const MAX: u64 = MAX_STORED_TX_HASHES_PER_CREDENTIAL;

/// A hash is a duplicate in its generation only: the same hash in another generation, and
/// another hash in the same one, are accepted (upstream's `send_tx_bad_generation_duplicate`).
#[test]
fn duplicate_in_the_same_generation_rejected() {
    let mut runner = runner();
    let c = cred(1);
    submit(&mut runner, &c, Generation(7), &hash(1)).unwrap();
    assert_eq!(
        check(&mut runner, &c, Generation(7), &hash(1)),
        Err(UniquenessError::DuplicateTransaction {
            credential_id: id(&c),
            generation: 7
        })
    );
    // Marking it returns the same error and changes nothing.
    let before = generations(&mut runner, &c);
    assert_eq!(
        mark(&mut runner, &c, Generation(7), &hash(1)),
        Err(UniquenessError::DuplicateTransaction {
            credential_id: id(&c),
            generation: 7
        })
    );
    assert_eq!(generations(&mut runner, &c), before);

    submit(&mut runner, &c, Generation(8), &hash(1)).unwrap();
    submit(&mut runner, &c, Generation(8), &hash(2)).unwrap();
    submit(&mut runner, &c, Generation(7), &hash(2)).unwrap();
    // Another credential's hashes are its own.
    submit(&mut runner, &cred(2), Generation(7), &hash(1)).unwrap();
}

/// At `latest`, generations from `latest - (P - 1)` are accepted and `latest - P` is too old
/// (upstream's `send_tx_bad_generation_too_old`).
#[test]
fn too_old_at_latest_minus_p() {
    let mut runner = runner();
    let c = cred(1);
    let latest = 3 * P;
    submit(&mut runner, &c, Generation(latest), &hash(1)).unwrap();
    assert_eq!(
        check(&mut runner, &c, Generation(latest - P), &hash(2)),
        Err(UniquenessError::GenerationTooOld {
            credential_id: id(&c),
            generation: latest - P,
            oldest: latest - (P - 1)
        })
    );
    assert_eq!(
        mark(&mut runner, &c, Generation(latest - P), &hash(2)),
        Err(UniquenessError::GenerationTooOld {
            credential_id: id(&c),
            generation: latest - P,
            oldest: latest - (P - 1)
        })
    );
    submit(&mut runner, &c, Generation(latest - (P - 1)), &hash(2)).unwrap();
    // An old generation is accepted until a newer one prunes it.
    submit(&mut runner, &c, Generation(latest - 1), &hash(3)).unwrap();
}

/// With fewer than `P` generations below it, the saturating subtraction accepts all of them:
/// at `latest == P - 1` generation 0 is the oldest accepted, at `latest == P` it is too old.
#[test]
fn oldest_generation_saturates_at_zero() {
    let mut runner = runner();
    let c = cred(1);
    submit(&mut runner, &c, Generation(P - 1), &hash(1)).unwrap();
    submit(&mut runner, &c, Generation(0), &hash(2)).unwrap();
    submit(&mut runner, &c, Generation(P), &hash(3)).unwrap();
    assert_eq!(
        check(&mut runner, &c, Generation(0), &hash(4)),
        Err(UniquenessError::GenerationTooOld {
            credential_id: id(&c),
            generation: 0,
            oldest: 1
        })
    );
}

/// A generation above `max(latest * 2, latest + P + 1)` is too far ahead, at the bound it is
/// accepted: at a low latest (the second term) and a high one (the first), then a jump that
/// saturates.
#[test]
fn too_far_ahead_at_the_bound() {
    // (latest, max)
    for (latest, max) in [
        (0, P + 1),
        (1, P + 2),
        (P, 2 * P + 1),
        (10 * P, 20 * P),
        (u64::MAX / 2, u64::MAX - 1),
        (u64::MAX / 2 + 1, u64::MAX),
    ] {
        let mut runner = runner();
        let c = cred(1);
        submit(&mut runner, &c, Generation(latest), &hash(1)).unwrap();
        match max.checked_add(1) {
            Some(too_far) => {
                let error = UniquenessError::GenerationTooFarAhead {
                    credential_id: id(&c),
                    generation: too_far,
                    max,
                };
                assert_eq!(
                    check(&mut runner, &c, Generation(too_far), &hash(2)),
                    Err(error.clone()),
                    "latest {latest}"
                );
                assert_eq!(
                    mark(&mut runner, &c, Generation(too_far), &hash(2)),
                    Err(error)
                );
            }
            // Nothing is above `u64::MAX`.
            None => assert_eq!(max, u64::MAX),
        }
        submit(&mut runner, &c, Generation(max), &hash(2)).unwrap();
    }
}

/// A credential with nothing stored accepts any generation (they may be timestamps), `u64::MAX`
/// included; the credential is then at the top, and when its bucket is full the error is
/// `GenerationExhausted` (no generation prunes it), not the panic upstream had
/// (`expect` on `earliest + P`).
#[test]
fn fresh_credential_accepts_u64_max_then_exhausted() {
    let mut runner = runner();
    let c = cred(1);
    for generation in [0, 1, u64::MAX / 3, u64::MAX] {
        check(&mut runner, &cred(9), Generation(generation), &hash(1)).unwrap();
    }
    for n in 0..MAX {
        submit(&mut runner, &c, Generation(u64::MAX), &hash(n)).unwrap();
    }
    let exhausted = UniquenessError::GenerationExhausted {
        credential_id: id(&c),
        generation: u64::MAX,
    };
    assert_eq!(
        check(&mut runner, &c, Generation(u64::MAX), &hash(MAX)),
        Err(exhausted.clone())
    );
    assert_eq!(
        mark(&mut runner, &c, Generation(u64::MAX), &hash(MAX)),
        Err(exhausted)
    );
    assert_eq!(generations(&mut runner, &c)[&u64::MAX].len() as u64, MAX);
}

/// 1700 hashes are stored in one generation; the 1701st is `GenerationFull`, with the
/// generation to go above (the earliest kept plus P, which itself is not enough: it prunes
/// below `generation - P = 0`, nothing); `latest + P + 1` is accepted and leaves one bucket.
#[test]
fn generation_capacity_1700() {
    let mut runner = runner();
    let c = cred(1);
    for n in 0..MAX {
        submit(&mut runner, &c, Generation(0), &hash(n)).unwrap();
    }
    for (generation, next_generation) in [(0, P), (P, P)] {
        let full = UniquenessError::GenerationFull {
            credential_id: id(&c),
            generation,
            next_generation,
        };
        assert_eq!(
            check(&mut runner, &c, Generation(generation), &hash(MAX)),
            Err(full.clone())
        );
        assert_eq!(
            mark(&mut runner, &c, Generation(generation), &hash(MAX)),
            Err(full)
        );
    }
    assert_eq!(generations(&mut runner, &c)[&0].len() as u64, MAX);
    submit(&mut runner, &c, Generation(P + 1), &hash(MAX)).unwrap();
    let buckets = generations(&mut runner, &c);
    assert_eq!(buckets.keys().copied().collect::<Vec<_>>(), [P + 1]);
    assert_eq!(buckets[&(P + 1)].len(), 1);
}

/// Review finding (generation exhaustion at the top of the range): `next_generation` means "use
/// one greater than this", so when the earliest bucket plus P is `u64::MAX` no generation can
/// prune it and the error is `GenerationExhausted`, not `GenerationFull { u64::MAX }`; one below,
/// `GenerationFull` advises `u64::MAX - 1` and generation `u64::MAX` is accepted and prunes.
#[test]
fn generation_full_at_the_top_of_the_range() {
    // Earliest `u64::MAX - P`: earliest + P is `u64::MAX`.
    let mut first = runner();
    let c = cred(1);
    let earliest = u64::MAX - P;
    for n in 0..MAX {
        submit(&mut first, &c, Generation(earliest), &hash(n)).unwrap();
    }
    let exhausted = UniquenessError::GenerationExhausted {
        credential_id: id(&c),
        generation: earliest,
    };
    assert_eq!(
        check(&mut first, &c, Generation(earliest), &hash(MAX)),
        Err(exhausted.clone())
    );
    assert_eq!(
        mark(&mut first, &c, Generation(earliest), &hash(MAX)),
        Err(exhausted)
    );

    // Earliest `u64::MAX - P - 1`: the advice is `u64::MAX - 1`, and `u64::MAX` works.
    let mut runner = runner();
    let earliest = u64::MAX - P - 1;
    for n in 0..MAX {
        submit(&mut runner, &c, Generation(earliest), &hash(n)).unwrap();
    }
    let full = UniquenessError::GenerationFull {
        credential_id: id(&c),
        generation: earliest,
        next_generation: u64::MAX - 1,
    };
    assert_eq!(
        check(&mut runner, &c, Generation(earliest), &hash(MAX)),
        Err(full.clone())
    );
    assert_eq!(
        mark(&mut runner, &c, Generation(earliest), &hash(MAX)),
        Err(full)
    );
    submit(&mut runner, &c, Generation(u64::MAX), &hash(MAX)).unwrap();
    let buckets = generations(&mut runner, &c);
    assert_eq!(buckets.keys().copied().collect::<Vec<_>>(), [u64::MAX]);
}

/// The capacity counts the buckets that stay: a jump prunes the ones below `generation - P`
/// first, so spread over generations, 1700 hashes make room for a newer generation sooner.
#[test]
fn capacity_counts_only_the_buckets_that_stay() {
    let mut runner = runner();
    let c = cred(1);
    for n in 0..MAX {
        submit(&mut runner, &c, Generation(n % 4), &hash(n)).unwrap();
    }
    let full = UniquenessError::GenerationFull {
        credential_id: id(&c),
        generation: 3,
        next_generation: P,
    };
    assert_eq!(check(&mut runner, &c, Generation(3), &hash(MAX)), Err(full));
    // Latest 3: a transaction at `3 + P` prunes 0, 1 and 2.
    submit(&mut runner, &c, Generation(3 + P), &hash(MAX)).unwrap();
    assert_eq!(
        generations(&mut runner, &c)
            .keys()
            .copied()
            .collect::<Vec<_>>(),
        [3, 3 + P]
    );
}

/// A transaction above the latest generation prunes the buckets below `generation - P`, and
/// only those.
#[test]
fn pruning_keeps_the_last_p_generations() {
    let mut runner = runner();
    let c = cred(1);
    for generation in [0, 10, 20] {
        submit(&mut runner, &c, Generation(generation), &hash(1)).unwrap();
    }
    submit(&mut runner, &c, Generation(P + 15), &hash(1)).unwrap();
    assert_eq!(
        generations(&mut runner, &c)
            .keys()
            .copied()
            .collect::<Vec<_>>(),
        [20, P + 15]
    );
}

/// A transaction at a new latest generation `g` keeps the buckets from `g - P`, one more than
/// the accepted window (`g - (P - 1)` and up), as upstream: that bucket takes no new hash, still
/// counts toward the capacity, and the next newer generation prunes it. `next_generation` is
/// `earliest + P`, meaning "use one greater" (WA finding C1-F4).
#[test]
fn the_bucket_below_the_accepted_window_is_kept_until_the_next_generation() {
    let mut runner = runner();
    let c = cred(1);
    for n in 0..MAX - 1 {
        submit(&mut runner, &c, Generation(0), &hash(n)).unwrap();
    }
    // Generation `P` keeps bucket 0 (`P - P`), though 0 is no longer accepted.
    submit(&mut runner, &c, Generation(P), &hash(MAX)).unwrap();
    assert_eq!(
        generations(&mut runner, &c)
            .keys()
            .copied()
            .collect::<Vec<_>>(),
        [0, P]
    );
    assert_eq!(
        check(&mut runner, &c, Generation(0), &hash(MAX + 1)),
        Err(UniquenessError::GenerationTooOld {
            credential_id: id(&c),
            generation: 0,
            oldest: 1
        })
    );
    // Its hashes count: the credential is full, and `P` is the earliest bucket plus `P`.
    assert_eq!(
        check(&mut runner, &c, Generation(P), &hash(MAX + 1)),
        Err(UniquenessError::GenerationFull {
            credential_id: id(&c),
            generation: P,
            next_generation: P
        })
    );
    // One greater prunes it.
    submit(&mut runner, &c, Generation(P + 1), &hash(MAX + 1)).unwrap();
    assert_eq!(
        generations(&mut runner, &c)
            .keys()
            .copied()
            .collect::<Vec<_>>(),
        [P, P + 1]
    );
}
