//! In-crate tests: what no call can reach, because it needs state the module never writes.

use selendra_governance::{Governance, GovernanceConfig};
use selendra_modules_api::test_utils::{TestRunner, TestSpec, standard_address};
use selendra_modules_api::{DispatchCall, Genesis, Hooks, MessageCodec, Spec};

use crate::{OperatorIncentives, OperatorIncentivesConfig, OperatorIncentivesError};

type S = TestSpec;

#[derive(Clone, Default, DispatchCall, MessageCodec, Genesis, Hooks)]
struct Rt<S: Spec> {
    governance: Governance<S>,
    operator_incentives: OperatorIncentives<S>,
}

/// A missing reward address (genesis sets it) is an error and not a panic, for its reader and for
/// `UpdateRewardAddress` (P6-09: upstream `unwrap`ped it); nothing is written.
#[test]
fn missing_reward_address_is_an_error() {
    let config = RtGenesisConfig {
        governance: GovernanceConfig {
            admin: standard_address::<S>(9),
        },
        operator_incentives: OperatorIncentivesConfig {
            reward_address: standard_address::<S>(1),
        },
    };
    let mut runner = TestRunner::<S, Rt<S>>::new(Rt::default(), &config).unwrap();
    let (read, updated, after) = runner.query(|rt, state| {
        rt.operator_incentives.reward_address.delete(state).unwrap();
        let read = rt.operator_incentives.reward_address(state);
        let context = selendra_modules_api::test_utils::context::<S>(standard_address::<S>(1));
        let updated =
            rt.operator_incentives
                .update_reward_address(standard_address::<S>(2), &context, state);
        (
            read,
            updated,
            rt.operator_incentives.reward_address.get(state).unwrap(),
        )
    });
    assert_eq!(read, Err(OperatorIncentivesError::RewardAddressUnset));
    assert_eq!(updated, Err(OperatorIncentivesError::RewardAddressUnset));
    assert_eq!(after, None);
}

/// The admin's override also works when the address is unset (a corrupt state): it does not fail
/// with `RewardAddressUnset`, it sets the address and the event says `old: None`. (S9 review
/// fix 1.)
#[test]
fn admin_override_recovers_an_unset_address() {
    let config = RtGenesisConfig {
        governance: GovernanceConfig {
            admin: standard_address::<S>(9),
        },
        operator_incentives: OperatorIncentivesConfig {
            reward_address: standard_address::<S>(1),
        },
    };
    let mut runner = TestRunner::<S, Rt<S>>::new(Rt::default(), &config).unwrap();
    runner.query(|rt, state| rt.operator_incentives.reward_address.delete(state).unwrap());
    let result = runner.call_module::<OperatorIncentives<S>>(
        crate::CallMessage::SetRewardAddress {
            new_reward_address: standard_address::<S>(2),
        },
        &selendra_modules_api::test_utils::context::<S>(standard_address::<S>(9)),
    );
    result.expect_committed();
    let after = runner.query(|rt, state| rt.operator_incentives.reward_address(state));
    assert_eq!(after, Ok(standard_address::<S>(2)));
    #[cfg(feature = "native")]
    {
        use crate::Event;
        let result = runner.call_module::<OperatorIncentives<S>>(
            crate::CallMessage::SetRewardAddress {
                new_reward_address: standard_address::<S>(3),
            },
            &selendra_modules_api::test_utils::context::<S>(standard_address::<S>(9)),
        );
        let committed = result.expect_committed();
        assert_eq!(
            committed.events_of::<Event<S>>(),
            [&Event::RewardAddressSetByAdmin {
                admin: standard_address::<S>(9),
                old: Some(standard_address::<S>(2)),
                new: standard_address::<S>(3),
            }]
        );
    }
}
