//! The module's identity and layout, the call tags, and the encodings (known answers computed
//! independently).

mod common;

use common::*;
use selendra_bank::TokenHolder;
use selendra_interface::common::SlotNumber;
use selendra_interface::reexports::digest::Digest;
use selendra_modules_api::StateItem;
use selendra_modules_api::test_utils::{
    assert_call_tags, assert_consensus_roundtrip, assert_module_layout,
};
use selendra_prover_incentives::{
    CallMessage, Event, ProverIncentives, ProverIncentivesError, REWARD_POOL, REWARD_POOL_DOMAIN,
};
use selendra_state::StateHasher;

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

/// Discriminant 8, name `prover_incentives`, seven state items (4 to 7 are reserved for
/// upstream's), holding the bank (2).
#[test]
fn module_layout_known_answer() {
    assert_module_layout::<ProverIncentives<S>>(
        8,
        "prover_incentives",
        &[
            StateItem::new(0, "bonded_provers"),
            StateItem::new(1, "minimum_bond"),
            StateItem::new(2, "last_claimed_reward"),
            StateItem::new(3, "proving_penalty"),
            StateItem::new(8, "bonded_prover_count"),
            StateItem::new(9, "reward_pool_income"),
            StateItem::new(10, "income_through"),
        ],
        &[(2, "bank")],
    );
}

/// Upstream's order; 3 is no call: the decoder rejects it.
#[test]
fn call_encodings_known_answer() {
    assert_call_tags(&[
        (
            0,
            CallMessage::Register {
                amount: amount(1000),
            },
        ),
        (1, CallMessage::Deposit { amount: amount(1) }),
        (2, CallMessage::Exit),
    ]);
    assert_eq!(
        borsh::to_vec(&CallMessage::Register {
            amount: amount(1000)
        })
        .unwrap(),
        hex("00e8030000000000000000000000000000")
    );
    assert_eq!(
        borsh::to_vec(&CallMessage::Deposit {
            amount: amount(u128::MAX)
        })
        .unwrap(),
        hex("01ffffffffffffffffffffffffffffffff")
    );
    assert_eq!(borsh::to_vec(&CallMessage::Exit).unwrap(), [2]);
    assert!(borsh::from_slice::<CallMessage>(&[3]).is_err());
    assert_eq!(
        serde_json::to_value(CallMessage::Register {
            amount: amount(1000)
        })
        .unwrap(),
        serde_json::json!({"register": {"amount": "1000"}})
    );
    assert_eq!(
        serde_json::to_value(CallMessage::Exit).unwrap(),
        serde_json::json!("exit")
    );
    assert!(
        serde_json::from_value::<CallMessage>(
            serde_json::json!({"deposit": {"amount": "1", "x": 1}})
        )
        .is_err()
    );
}

/// The events' bytes (tag, the address, then the amount) and JSON.
#[test]
fn event_encodings_known_answer() {
    let prover = [vec![0u8], vec![0xaa; 28]].concat();
    for (tag, event, value) in [
        (
            0u8,
            Event::<S>::Registered {
                prover: addr(0xaa),
                amount: amount(1000),
            },
            1000u128,
        ),
        (
            1,
            Event::<S>::Deposited {
                prover: addr(0xaa),
                deposit: amount(9),
            },
            9,
        ),
        (
            2,
            Event::<S>::Exited {
                prover: addr(0xaa),
                amount_withdrawn: amount(7),
            },
            7,
        ),
    ] {
        let mut expected = vec![tag];
        expected.extend(&prover);
        expected.extend(value.to_le_bytes());
        assert_eq!(borsh::to_vec(&event).unwrap(), expected);
        assert_consensus_roundtrip(&event);
    }
    // S11b's events, appended: tags 3 to 5.
    for (tag, event) in [
        (
            3u8,
            Event::<S>::ProverSlashed {
                prover: addr(0xaa),
                amount: amount(7),
            },
        ),
        (
            4,
            Event::<S>::ProverPenalized {
                prover: addr(0xaa),
                amount: amount(7),
            },
        ),
    ] {
        let mut expected = vec![tag];
        expected.extend(&prover);
        expected.extend(7u128.to_le_bytes());
        assert_eq!(borsh::to_vec(&event).unwrap(), expected);
        assert_consensus_roundtrip(&event);
    }
    let rewarded = Event::<S>::ProverRewarded {
        prover: addr(0xaa),
        amount: amount(7),
        start: SlotNumber::new(2),
        r#final: SlotNumber::new(3),
    };
    let mut expected = vec![5];
    expected.extend(&prover);
    expected.extend(7u128.to_le_bytes());
    expected.extend(2u64.to_le_bytes());
    expected.extend(3u64.to_le_bytes());
    assert_eq!(borsh::to_vec(&rewarded).unwrap(), expected);
    assert_consensus_roundtrip(&rewarded);
    assert_eq!(
        serde_json::to_value(&rewarded).unwrap(),
        serde_json::json!({"prover_rewarded": {
            "prover": addr(0xaa).to_string(), "amount": "7", "start": 2, "final": 3
        }})
    );
    assert_eq!(
        serde_json::to_value(Event::<S>::Exited {
            prover: addr(0xaa),
            amount_withdrawn: amount(7)
        })
        .unwrap(),
        serde_json::json!({"exited": {"prover": addr(0xaa).to_string(), "amount_withdrawn": "7"}})
    );
}

/// The error JSON: `error_code` in snake case, then the fields; a bank error nests its own.
#[test]
fn error_details() {
    let detail = |error: &ProverIncentivesError| {
        use selendra_modules_api::ErrorDetail;
        serde_json::Value::Object(error.error_detail().unwrap())
    };
    for (error, code) in [
        (
            ProverIncentivesError::ProverCountOverflow,
            "prover_count_overflow",
        ),
        (
            ProverIncentivesError::ProverCountUnderflow,
            "prover_count_underflow",
        ),
        (
            ProverIncentivesError::ProverCountUnset,
            "prover_count_unset",
        ),
        (
            ProverIncentivesError::MinimumBondUnset,
            "minimum_bond_unset",
        ),
        (ProverIncentivesError::MinimumBondZero, "minimum_bond_zero"),
    ] {
        assert_eq!(detail(&error), serde_json::json!({"error_code": code}));
    }
    for (error, code) in [
        (
            ProverIncentivesError::AlreadyRegistered {
                prover: "p".to_owned(),
            },
            "already_registered",
        ),
        (
            ProverIncentivesError::NotRegistered {
                prover: "p".to_owned(),
            },
            "not_registered",
        ),
        (
            ProverIncentivesError::DuplicateProver {
                prover: "p".to_owned(),
            },
            "duplicate_prover",
        ),
    ] {
        assert_eq!(
            detail(&error),
            serde_json::json!({"error_code": code, "prover": "p"})
        );
    }
    assert_eq!(
        detail(&ProverIncentivesError::BondTooSmall {
            amount: amount(1),
            minimum_bond: amount(2)
        }),
        serde_json::json!({"error_code": "bond_too_small", "amount": "1", "minimum_bond": "2"})
    );
    assert_eq!(
        detail(&ProverIncentivesError::BondOverflow {
            prover: "p".to_owned(),
            bond: amount(3),
            amount: amount(4)
        }),
        serde_json::json!({"error_code": "bond_overflow", "prover": "p", "bond": "3", "amount": "4"})
    );
    assert_eq!(
        detail(&insufficient(user(U), 1, 2))["error"]["error_code"],
        "insufficient_balance"
    );
    assert_eq!(
        detail(&ProverIncentivesError::State {
            message: "m".to_owned()
        }),
        serde_json::json!({"error_code": "state", "message": "m"})
    );
}

#[cfg(feature = "arbitrary")]
selendra_modules_api::consensus_roundtrip_tests! {
    call_message_round_trips: CallMessage,
    event_round_trips: Event<S>,
}

/// Wrap-up B R1: `REWARD_POOL` is `SHA-256("SELENDRA/prover-reward-pool/v1")` and its string,
/// computed independently (Python's `hashlib` and the BIP-350 reference bech32m encoder), and
/// it is not the bonds' account.
#[test]
fn reward_pool_known_answer() {
    let hashed: [u8; 32] = StateHasher::digest(REWARD_POOL_DOMAIN).into();
    assert_eq!(REWARD_POOL_DOMAIN, b"SELENDRA/prover-reward-pool/v1");
    assert_eq!(REWARD_POOL.as_bytes(), &hashed);
    assert_eq!(
        hex("00b1575ad003f96c52f5f74a91b32130e274bf15cda22522049a7576e9ebaec2"),
        hashed
    );
    assert_eq!(
        REWARD_POOL.to_string(),
        "derived_1qzc4wkksq0ukc5h47a9frvepxr38f0c4ek3z2gsynf6hd60t4mpq2lvp08"
    );
    let module = ProverIncentives::<S>::default();
    assert_eq!(module.reward_pool(), TokenHolder::Derived(REWARD_POOL));
    assert_ne!(module.reward_pool(), module.account());
}
