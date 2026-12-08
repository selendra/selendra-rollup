//! `UpdateRewardAddress` (the holder) and `SetRewardAddress` (the governance admin) through a
//! runtime, and the events.

mod common;

use common::*;
use selendra_operator_incentives::OperatorIncentivesError;

/// Upstream's test: the holder changes the address, then the new holder can, and the old one is
/// rejected with nothing changed.
#[test]
fn reward_address_update_by_owner_only() {
    let mut runner = runner();
    update(&mut runner, R, NEW).expect_committed();
    assert_eq!(reward_address(&mut runner), addr(NEW));

    // The old holder is no longer the reward address.
    let result = update(&mut runner, R, R);
    assert_rejected(
        &result,
        OperatorIncentivesError::NotRewardAddress {
            sender: addr(R).to_string(),
        },
    );
    assert_eq!(rejected(&result)["error_code"], "not_reward_address");
    assert_eq!(reward_address(&mut runner), addr(NEW));

    // A stranger is rejected too.
    let result = update(&mut runner, OTHER, OTHER);
    assert_rejected(
        &result,
        OperatorIncentivesError::NotRewardAddress {
            sender: addr(OTHER).to_string(),
        },
    );
    assert_eq!(reward_address(&mut runner), addr(NEW));

    // The new holder can pass it on, or keep it (the same address is allowed).
    update(&mut runner, NEW, NEW).expect_committed();
    update(&mut runner, NEW, OTHER).expect_committed();
    assert_eq!(reward_address(&mut runner), addr(OTHER));
}

#[test]
#[cfg_attr(not(feature = "native"), allow(unused_variables))]
fn update_emits_the_event() {
    let mut runner = runner();
    let result = update(&mut runner, R, NEW).expect_committed();
    #[cfg(feature = "native")]
    {
        use selendra_operator_incentives::Event;
        assert_eq!(
            result.events_of::<Event<S>>(),
            [&Event::RewardAddressUpdated {
                old: addr(R),
                new: addr(NEW)
            }]
        );
        assert_eq!(result.events.len(), 1);
    }
    // A rejected call emits nothing.
    let rejected = update(&mut runner, R, OTHER);
    assert!(!rejected.is_committed());
    assert!(rejected.events.is_empty());
}

/// The governance admin sets the reward address (S9 review fix 1): it is stored and the event
/// names the admin, the old and the new address.
#[test]
#[cfg_attr(not(feature = "native"), allow(unused_variables))]
fn admin_can_set_the_reward_address() {
    let mut runner = runner();
    let result = set(&mut runner, ADMIN, NEW).expect_committed();
    assert_eq!(reward_address(&mut runner), addr(NEW));
    #[cfg(feature = "native")]
    {
        use selendra_operator_incentives::Event;
        assert_eq!(
            result.events_of::<Event<S>>(),
            [&Event::RewardAddressSetByAdmin {
                admin: addr(ADMIN),
                old: Some(addr(R)),
                new: addr(NEW)
            }]
        );
        assert_eq!(result.events.len(), 1);
    }
}

/// `SetRewardAddress` is the admin's: the reward-address holder, who is not the admin, is
/// rejected with `NotAdmin` and nothing changes (S9 review fix 1).
#[test]
fn set_reward_address_requires_admin() {
    let mut runner = runner();
    let result = set(&mut runner, R, NEW);
    assert_rejected(
        &result,
        OperatorIncentivesError::NotAdmin {
            sender: addr(R).to_string(),
        },
    );
    assert_eq!(rejected(&result)["error_code"], "not_admin");
    assert!(result.events.is_empty());
    assert_eq!(reward_address(&mut runner), addr(R));
}

/// After an override the old holder is not the holder any more, and the new one is (S9 review
/// fix 1).
#[test]
fn the_old_holder_cannot_update_after_an_override() {
    let mut runner = runner();
    set(&mut runner, ADMIN, NEW).expect_committed();
    let result = update(&mut runner, R, OTHER);
    assert_rejected(
        &result,
        OperatorIncentivesError::NotRewardAddress {
            sender: addr(R).to_string(),
        },
    );
    assert_eq!(reward_address(&mut runner), addr(NEW));
    update(&mut runner, NEW, OTHER).expect_committed();
    assert_eq!(reward_address(&mut runner), addr(OTHER));
}
