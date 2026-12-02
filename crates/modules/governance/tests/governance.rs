//! The governance module through a runtime: its identity, encodings, genesis, the two-step
//! admin handover and the admin check.

#[cfg(feature = "native")]
use selendra_governance::Event;
use selendra_governance::{CallMessage, Governance, GovernanceConfig, GovernanceError};
use selendra_modules_api::test_utils::{
    CallResult, MockKernel, TestRunner, TestSpec, TestStorage, assert_call_tags,
    assert_module_layout, context, evm_address, standard_address,
};
use selendra_modules_api::{DispatchCall, Genesis, Hooks, MessageCodec, Spec, StateItem};
use selendra_state::ArrayWitness;
use selendra_state::metered::{PhaseOutcome, RevertReason};

type S = TestSpec;
type Address = <S as Spec>::Address;

#[derive(Clone, Default, DispatchCall, MessageCodec, Genesis, Hooks)]
pub struct Rt<S: Spec> {
    pub governance: Governance<S>,
}

type Runner = TestRunner<S, Rt<S>>;

fn runner(admin: Address) -> Runner {
    TestRunner::new(
        Rt::default(),
        &RtGenesisConfig {
            governance: GovernanceConfig { admin },
        },
    )
    .unwrap()
}

fn call(runner: &mut Runner, sender: Address, message: CallMessage<S>) -> CallResult<S> {
    runner.call_module::<Governance<S>>(message, &context(sender))
}

/// The module error that reverted `result`, as its error detail's `error_code`.
fn error_code(result: &CallResult<S>) -> String {
    let PhaseOutcome::Reverted(RevertReason::Module(error)) = &result.outcome else {
        panic!("not reverted by the module: {:?}", result.outcome)
    };
    error.error_detail().unwrap()["error_code"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn admin(runner: &mut Runner) -> Address {
    runner
        .query(|rt, state| rt.governance.admin(state))
        .unwrap()
}

fn pending(runner: &mut Runner) -> Option<Address> {
    runner
        .query(|rt, state| rt.governance.pending_admin(state))
        .unwrap()
}

fn propose(new_admin: Address) -> CallMessage<S> {
    CallMessage::ProposeAdmin { new_admin }
}

const A: u8 = 1;
const B: u8 = 2;
const C: u8 = 3;

fn addr(byte: u8) -> Address {
    standard_address::<S>(byte)
}

// -------------------------------------------------------------------------------------------
// Identity and encodings

/// Discriminant 1 and name `governance` (`docs/serialization.md`, "Module discriminants"), the
/// state items, no held modules.
#[test]
fn module_layout_known_answer() {
    assert_module_layout::<Governance<S>>(
        1,
        "governance",
        &[
            StateItem::new(0, "admin"),
            StateItem::new(1, "pending_admin"),
        ],
        &[],
    );
}

#[test]
fn call_tags_known_answer() {
    assert_call_tags(&[
        (0, propose(addr(B))),
        (1, CallMessage::<S>::AcceptAdmin),
        (2, CallMessage::<S>::CancelAdminProposal),
    ]);
    assert_eq!(borsh::to_vec(&CallMessage::<S>::AcceptAdmin).unwrap(), [1]);
}

/// JSON: externally tagged in `snake_case`, the address in its string form; unknown fields
/// are rejected.
#[test]
fn call_json_known_answer() {
    let message = propose(addr(B));
    let json = serde_json::to_string(&message).unwrap();
    assert_eq!(
        json,
        format!(r#"{{"propose_admin":{{"new_admin":"{}"}}}}"#, addr(B))
    );
    assert_eq!(
        serde_json::from_str::<CallMessage<S>>(&json).unwrap(),
        message
    );
    assert_eq!(
        serde_json::to_string(&CallMessage::<S>::AcceptAdmin).unwrap(),
        r#""accept_admin""#
    );
    assert!(
        serde_json::from_str::<CallMessage<S>>(&format!(
            r#"{{"propose_admin":{{"new_admin":"{}","x":1}}}}"#,
            addr(B)
        ))
        .is_err()
    );
}

/// The genesis configuration is strict JSON: the admin, nothing else.
#[test]
fn genesis_config_json() {
    let json = format!(r#"{{"admin":"{}"}}"#, addr(A));
    let config: GovernanceConfig<S> = serde_json::from_str(&json).unwrap();
    assert_eq!(config.admin, addr(A));
    assert!(
        serde_json::from_str::<GovernanceConfig<S>>(&format!(r#"{{"admin":"{}","x":1}}"#, addr(A)))
            .is_err()
    );
    assert!(serde_json::from_str::<GovernanceConfig<S>>("{}").is_err());
}

#[cfg(feature = "arbitrary")]
selendra_modules_api::consensus_roundtrip_tests! {
    call_message_round_trips: CallMessage<S>,
    event_round_trips: selendra_governance::Event<S>,
    scheduled_round_trips: selendra_governance::Scheduled<u64>,
    scheduled_address_round_trips: selendra_governance::Scheduled<Address>,
}

// -------------------------------------------------------------------------------------------
// Genesis and the admin check

/// Genesis sets the admin; nobody is proposed.
#[test]
fn genesis_sets_the_admin() {
    let mut runner = runner(addr(A));
    assert_eq!(admin(&mut runner), addr(A));
    assert_eq!(pending(&mut runner), None);
}

/// `ensure_admin` accepts the admin (returning it) and nobody else, whatever the address kind:
/// an EVM (`0x…`) admin, as for a MetaMask key, works the same.
#[test]
fn ensure_admin_accepts_only_the_admin() {
    for admin in [addr(A), evm_address::<S>(A)] {
        let mut runner = runner(admin);
        assert_eq!(
            runner.query(|rt, state| rt.governance.ensure_admin(&admin, state)),
            Ok(admin)
        );
        for other in [addr(B), evm_address::<S>(B)] {
            assert_eq!(
                runner.query(|rt, state| rt.governance.ensure_admin(&other, state)),
                Err(GovernanceError::NotAdmin {
                    sender: other.to_string()
                })
            );
        }
    }
}

/// Without genesis there is no admin: a corrupt state, reported as an error (no panic).
#[test]
fn missing_admin_is_an_error() {
    let mut checkpoint = MockKernel::checkpoint(TestStorage::default(), ArrayWitness::default());
    let governance = Governance::<S>::default();
    assert_eq!(
        governance.admin(&mut checkpoint),
        Err(GovernanceError::MissingAdmin)
    );
    assert_eq!(
        governance.ensure_admin(&addr(A), &mut checkpoint),
        Err(GovernanceError::MissingAdmin)
    );
}

// -------------------------------------------------------------------------------------------
// The handover

/// The admin proposes, the proposed admin accepts: it is the admin, and the old admin is not.
#[test]
fn two_step_handover() {
    let mut runner = runner(addr(A));
    let proposed = call(&mut runner, addr(A), propose(addr(B))).expect_committed();
    assert_eq!(pending(&mut runner), Some(addr(B)));
    assert_eq!(admin(&mut runner), addr(A));

    let accepted = call(&mut runner, addr(B), CallMessage::AcceptAdmin).expect_committed();
    assert_eq!(admin(&mut runner), addr(B));
    assert_eq!(pending(&mut runner), None);

    // The old admin can no longer govern; the new one can.
    assert_eq!(
        error_code(&call(&mut runner, addr(A), propose(addr(C)))),
        "not_admin"
    );
    call(&mut runner, addr(B), propose(addr(C))).expect_committed();

    #[cfg(feature = "native")]
    {
        assert_eq!(
            proposed.events_of::<Event<S>>(),
            [&Event::AdminProposed {
                admin: addr(A),
                proposed: addr(B)
            }]
        );
        assert_eq!(
            accepted.events_of::<Event<S>>(),
            [&Event::AdminChanged {
                previous: addr(A),
                admin: addr(B)
            }]
        );
        assert_eq!(proposed.events[0].key(), "governance/AdminProposed");
    }
    #[cfg(not(feature = "native"))]
    let _ = (proposed, accepted);
}

/// Only the admin proposes; nobody but the proposed admin accepts (not the admin either); the
/// admin cannot propose itself. Each rejected call changes nothing.
#[test]
fn only_the_right_senders() {
    let mut runner = runner(addr(A));
    let root = runner.root();
    let rejected = call(&mut runner, addr(B), propose(addr(B)));
    assert_eq!(error_code(&rejected), "not_admin");
    assert!(rejected.events.is_empty());
    assert_eq!(
        error_code(&call(&mut runner, addr(A), propose(addr(A)))),
        "already_admin"
    );
    assert_eq!(pending(&mut runner), None);

    call(&mut runner, addr(A), propose(addr(B))).expect_committed();
    for sender in [addr(C), addr(A)] {
        assert_eq!(
            error_code(&call(&mut runner, sender, CallMessage::AcceptAdmin)),
            "not_proposed_admin"
        );
    }
    assert_eq!(admin(&mut runner), addr(A));
    assert_eq!(pending(&mut runner), Some(addr(B)));
    // Nothing was materialized in between: the block's root is unchanged.
    assert_eq!(runner.root(), root);
}

/// A new proposal replaces the earlier one: the first proposed admin can no longer accept.
#[test]
fn a_new_proposal_replaces_the_old() {
    let mut runner = runner(addr(A));
    call(&mut runner, addr(A), propose(addr(B))).expect_committed();
    call(&mut runner, addr(A), propose(addr(C))).expect_committed();
    assert_eq!(pending(&mut runner), Some(addr(C)));
    assert_eq!(
        error_code(&call(&mut runner, addr(B), CallMessage::AcceptAdmin)),
        "not_proposed_admin"
    );
    call(&mut runner, addr(C), CallMessage::AcceptAdmin).expect_committed();
    assert_eq!(admin(&mut runner), addr(C));
}

/// The admin cancels the proposal (nobody else can); then there is nothing to accept.
#[test]
fn cancel_the_proposal() {
    let mut runner = runner(addr(A));
    assert_eq!(
        error_code(&call(
            &mut runner,
            addr(A),
            CallMessage::CancelAdminProposal
        )),
        "no_proposal"
    );
    assert_eq!(
        error_code(&call(&mut runner, addr(B), CallMessage::AcceptAdmin)),
        "no_proposal"
    );

    call(&mut runner, addr(A), propose(addr(B))).expect_committed();
    assert_eq!(
        error_code(&call(
            &mut runner,
            addr(B),
            CallMessage::CancelAdminProposal
        )),
        "not_admin"
    );
    let cancelled = call(&mut runner, addr(A), CallMessage::CancelAdminProposal).expect_committed();
    assert_eq!(pending(&mut runner), None);
    assert_eq!(
        error_code(&call(&mut runner, addr(B), CallMessage::AcceptAdmin)),
        "no_proposal"
    );
    assert_eq!(admin(&mut runner), addr(A));
    #[cfg(feature = "native")]
    assert_eq!(
        cancelled.events_of::<Event<S>>(),
        [&Event::AdminProposalCancelled { proposed: addr(B) }]
    );
    #[cfg(not(feature = "native"))]
    let _ = cancelled;
}

/// The handover survives blocks: a proposal made in one block is accepted in a later one.
#[test]
fn handover_across_blocks() {
    let mut runner = runner(addr(A));
    call(&mut runner, addr(A), propose(addr(B))).expect_committed();
    runner.advance_blocks(3);
    assert_eq!(pending(&mut runner), Some(addr(B)));
    call(&mut runner, addr(B), CallMessage::AcceptAdmin).expect_committed();
    runner.next_block();
    assert_eq!(admin(&mut runner), addr(B));
}
