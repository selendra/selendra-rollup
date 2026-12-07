//! Window uniqueness through the runner: check, then mark.

mod common;

use std::collections::BTreeSet;

use common::*;
use proptest::prelude::*;
use selendra_interface::common::HexHash;
use selendra_modules_api::transaction::UniquenessData::Window as W;
use selendra_uniqueness::{
    PAST_TRANSACTIONS_WINDOW as WINDOW, UniquenessError, WINDOW_BYTES, Window,
};

fn h() -> HexHash {
    hash(0)
}

fn too_far(c: &selendra_interface::crypto::CredentialId, nonce: u64, max: u64) -> UniquenessError {
    UniquenessError::WindowNonceTooFarAhead {
        credential_id: id(c),
        nonce,
        max,
    }
}

/// On a credential with nothing seen, nonce `W` is accepted and `W + 1` is too far ahead (P6-16:
/// upstream skipped the check for a fresh window, so a first nonce near `u64::MAX` was accepted
/// and spent the credential's window for good: this test fails without the fix, `u64::MAX` and
/// `W + 1` being accepted).
#[test]
fn fresh_window_bound() {
    let mut runner = runner();
    let c = cred(1);
    check(&mut runner, &c, W(0), &h()).unwrap();
    check(&mut runner, &c, W(WINDOW), &h()).unwrap();
    for nonce in [WINDOW + 1, 1 << 40, u64::MAX] {
        assert_eq!(
            check(&mut runner, &c, W(nonce), &h()),
            Err(too_far(&c, nonce, WINDOW))
        );
        assert_eq!(
            mark(&mut runner, &c, W(nonce), &h()),
            Err(too_far(&c, nonce, WINDOW))
        );
    }
    assert_eq!(window(&mut runner, &c), None);
    submit(&mut runner, &c, W(WINDOW), &h()).unwrap();
}

/// A seen nonce's twice-the-highest bound: highest 600 accepts 1200 and rejects 1201.
#[test]
fn too_far_ahead_is_twice_the_highest() {
    let mut runner = runner();
    let c = cred(1);
    submit(&mut runner, &c, W(600), &h()).unwrap();
    submit(&mut runner, &c, W(1200), &h()).unwrap();
    // Highest 1200 now: 2400 is accepted and 2401 is not.
    assert_eq!(
        check(&mut runner, &c, W(2401), &h()),
        Err(too_far(&c, 2401, 2400))
    );
    submit(&mut runner, &c, W(2400), &h()).unwrap();
}

/// Nonces within the window are accepted in any order (upstream's `send_tx_works_window`).
#[test]
fn out_of_order_within_the_window() {
    let mut runner = runner();
    let c = cred(1);
    for nonce in [5, 3, 999, 0, 4, 500, 1] {
        submit(&mut runner, &c, W(nonce), &h()).unwrap();
    }
    let w = window(&mut runner, &c).unwrap();
    assert_eq!(w.start_nonce, 0);
    for nonce in [0, 1, 3, 4, 5, 500, 999] {
        assert!(w.has_seen_nonce(nonce));
    }
    assert!(!w.has_seen_nonce(2));
    assert_eq!(w.highest_seen_nonce(), Some(999));
}

/// A seen nonce is a duplicate (upstream's `send_tx_bad_window_duplicate`), also when marked.
#[test]
fn duplicate_rejected() {
    let mut runner = runner();
    let c = cred(1);
    submit(&mut runner, &c, W(42), &h()).unwrap();
    let error = UniquenessError::WindowNonceDuplicate {
        credential_id: id(&c),
        nonce: 42,
    };
    assert_eq!(check(&mut runner, &c, W(42), &h()), Err(error.clone()));
    let before = window(&mut runner, &c);
    assert_eq!(mark(&mut runner, &c, W(42), &h()), Err(error));
    assert_eq!(window(&mut runner, &c), before);
    // The hash plays no part: another hash does not help.
    assert!(check(&mut runner, &c, W(42), &hash(7)).is_err());
}

/// A nonce below the window is outdated (upstream's `send_tx_bad_window_nonce_too_old`).
#[test]
fn outdated_rejected() {
    let mut runner = runner();
    let c = cred(1);
    submit(&mut runner, &c, W(0), &h()).unwrap();
    submit(&mut runner, &c, W(WINDOW), &h()).unwrap();
    // The window now starts at 8.
    assert_eq!(window(&mut runner, &c).unwrap().start_nonce, 8);
    for nonce in [0, 7] {
        let error = UniquenessError::WindowNonceOutdated {
            credential_id: id(&c),
            nonce,
            start: 8,
        };
        assert_eq!(check(&mut runner, &c, W(nonce), &h()), Err(error.clone()));
        assert_eq!(mark(&mut runner, &c, W(nonce), &h()), Err(error));
    }
    submit(&mut runner, &c, W(8), &h()).unwrap();
}

/// A nonce at or above `start + W` moves the window: the new start is `round_up_8(n - (W - 1))`,
/// the bytes below it are dropped, the bits above stay.
#[test]
fn slide() {
    let mut runner = runner();
    let c = cred(1);
    for nonce in [0, 999, 500] {
        submit(&mut runner, &c, W(nonce), &h()).unwrap();
    }
    // 1500 - 999 = 501, rounded up to 504.
    submit(&mut runner, &c, W(1500), &h()).unwrap();
    let w = window(&mut runner, &c).unwrap();
    assert_eq!(w.start_nonce, 504);
    assert!(w.has_seen_nonce(999) && w.has_seen_nonce(1500));
    assert!(!w.has_seen_nonce(998) && !w.has_seen_nonce(1499));
    // 500 is below the window now: outdated.
    assert!(matches!(
        check(&mut runner, &c, W(503), &h()),
        Err(UniquenessError::WindowNonceOutdated { start: 504, .. })
    ));
    // The 63 bytes (504 / 8) below the new start are gone: bit 999 is at offset 495 (byte 61,
    // bit 7), bit 1500 at offset 996 (byte 124, bit 4), the last of 125 bytes.
    assert_eq!(w.bits.len(), 125);
    assert_eq!(w.bits[61], 1 << 7);
    assert_eq!(w.bits[124], 1 << 4);
    // A slide by less than a byte keeps the alignment: 1507 - 999 = 508, up to 512.
    submit(&mut runner, &c, W(1507), &h()).unwrap();
    assert_eq!(window(&mut runner, &c).unwrap().start_nonce, 512);
}

/// All `W` nonces of the first window, in a shuffled order, are accepted once; each is then a
/// duplicate; nonce `W` slides the window by 8.
#[test]
fn full_window_drain() {
    let mut runner = runner();
    let c = cred(1);
    // 37 is coprime to 1000: a permutation of 0..1000.
    let order: Vec<u64> = (0..WINDOW).map(|i| (i * 37 + 3) % WINDOW).collect();
    assert_eq!(order.iter().collect::<BTreeSet<_>>().len() as u64, WINDOW);
    for nonce in &order {
        submit(&mut runner, &c, W(*nonce), &h()).unwrap();
    }
    let w = window(&mut runner, &c).unwrap();
    assert_eq!(w.start_nonce, 0);
    assert!(w.bits.len() as u64 <= WINDOW_BYTES);
    for nonce in &order {
        assert_eq!(
            check(&mut runner, &c, W(*nonce), &h()),
            Err(UniquenessError::WindowNonceDuplicate {
                credential_id: id(&c),
                nonce: *nonce
            })
        );
    }
    submit(&mut runner, &c, W(WINDOW), &h()).unwrap();
    let w = window(&mut runner, &c).unwrap();
    assert_eq!(w.start_nonce, 8);
    assert!(w.bits.len() as u64 <= WINDOW_BYTES);
    for nonce in 0..8 {
        assert!(matches!(
            check(&mut runner, &c, W(nonce), &h()),
            Err(UniquenessError::WindowNonceOutdated { .. })
        ));
    }
    for nonce in 8..=WINDOW {
        assert!(matches!(
            check(&mut runner, &c, W(nonce), &h()),
            Err(UniquenessError::WindowNonceDuplicate { .. })
        ));
    }
    submit(&mut runner, &c, W(WINDOW + 1), &h()).unwrap();
}

/// Doubling nonces reach `u64::MAX` (each is within twice the highest seen); there a seen nonce
/// is a duplicate, unseen ones of the window are accepted, and nothing panics.
#[test]
fn window_reaches_u64_max() {
    let mut runner = runner();
    let c = cred(1);
    let mut nonce = 1;
    loop {
        submit(&mut runner, &c, W(nonce), &h()).unwrap();
        if nonce == u64::MAX {
            break;
        }
        nonce = nonce.saturating_mul(2);
    }
    let w = window(&mut runner, &c).unwrap();
    let start = u64::MAX - (WINDOW - 1);
    assert_eq!(w.start_nonce, start);
    assert_eq!(w.start_nonce % 8, 0);
    assert!(w.bits.len() as u64 <= WINDOW_BYTES);
    assert_eq!(w.highest_seen_nonce(), Some(u64::MAX));
    assert_eq!(
        check(&mut runner, &c, W(u64::MAX), &h()),
        Err(UniquenessError::WindowNonceDuplicate {
            credential_id: id(&c),
            nonce: u64::MAX
        })
    );
    assert!(matches!(
        check(&mut runner, &c, W(start - 1), &h()),
        Err(UniquenessError::WindowNonceOutdated { .. })
    ));
    for unseen in [start, start + 1, u64::MAX - 500, u64::MAX - 1] {
        submit(&mut runner, &c, W(unseen), &h()).unwrap();
        assert!(check(&mut runner, &c, W(unseen), &h()).is_err());
    }
}

/// What a plain model of the window says: a set of seen nonces, a start that moves up with the
/// highest nonce, and the limit of twice the highest seen (at least `W`).
#[derive(Default)]
struct Model {
    start: u64,
    seen: BTreeSet<u64>,
}

impl Model {
    fn offer(&mut self, nonce: u64) -> Result<(), &'static str> {
        let highest = self.seen.last().copied();
        let max = highest.map_or(0, |h| h.saturating_mul(2)).max(WINDOW);
        if nonce > max {
            return Err("too far ahead");
        }
        if nonce < self.start {
            return Err("outdated");
        }
        if self.seen.contains(&nonce) {
            return Err("duplicate");
        }
        if nonce >= self.start.saturating_add(WINDOW) {
            let unaligned = nonce - (WINDOW - 1);
            self.start = unaligned.div_ceil(8) * 8;
            let start = self.start;
            self.seen.retain(|seen| *seen >= start);
        }
        self.seen.insert(nonce);
        Ok(())
    }
}

/// A nonce chosen near what the sequence has done: small, around the highest, around twice it,
/// anywhere, or an extreme.
fn pick(kind: u8, value: u64, model: &Model) -> u64 {
    let highest = model.seen.last().copied().unwrap_or(0);
    match kind % 5 {
        0 => value % 3 * WINDOW + value % 1100,
        1 => highest.saturating_sub(600).saturating_add(value % 1300),
        2 => highest
            .saturating_mul(2)
            .saturating_add(value % 3)
            .saturating_sub(1),
        3 => value,
        _ => u64::MAX - value % 3,
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    /// The module agrees with the model on every nonce of a sequence: accepts and rejects the
    /// same, and has seen the same nonces (the start included).
    #[test]
    fn window_matches_model(ops in proptest::collection::vec((any::<u8>(), any::<u64>()), 1..60)) {
        let mut runner = runner();
        let c = cred(1);
        let mut model = Model::default();
        for (kind, value) in ops {
            let nonce = pick(kind, value, &model);
            let expected = model.offer(nonce);
            let actual = submit(&mut runner, &c, W(nonce), &h());
            prop_assert_eq!(actual.is_ok(), expected.is_ok(), "nonce {}", nonce);
            if let Err(error) = actual {
                let label = match error {
                    UniquenessError::WindowNonceTooFarAhead { .. } => "too far ahead",
                    UniquenessError::WindowNonceOutdated { .. } => "outdated",
                    UniquenessError::WindowNonceDuplicate { .. } => "duplicate",
                    other => panic!("{other:?}"),
                };
                prop_assert_eq!(Err(label), expected);
            }
            let stored: Window = window(&mut runner, &c).unwrap_or_default();
            prop_assert_eq!(stored.start_nonce, model.start);
            prop_assert!(stored.bits.len() as u64 <= WINDOW_BYTES);
            prop_assert_eq!(stored.highest_seen_nonce(), model.seen.last().copied());
            for seen in &model.seen {
                prop_assert!(stored.has_seen_nonce(*seen));
            }
        }
    }
}
