//! The module's identity and layout, the call tags, and the encodings (known answers computed
//! independently with Python's `int.to_bytes`).

mod common;

use common::*;
use selendra_modules_api::StateItem;
use selendra_modules_api::test_utils::{
    assert_call_tags, assert_consensus_roundtrip, assert_module_layout,
};
#[cfg(feature = "arbitrary")]
use selendra_sequencer_registry::SequencerRegistryConfig;
use selendra_sequencer_registry::{
    AddToStakeError, BalanceState, CallMessage, Event, KnownSequencer, NotAllowed,
    SequencerRegistry, SequencerRegistryError,
};

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

/// Discriminant 6, name `sequencer_registry`, ten state items (upstream's four, then `owed_burn`, `slashed` and the burn queue's four), holding
/// the bank (2).
#[test]
fn module_layout_known_answer() {
    assert_module_layout::<SequencerRegistry<S>>(
        6,
        "sequencer_registry",
        &[
            StateItem::new(0, "known_sequencers"),
            StateItem::new(1, "preferred_sequencer"),
            StateItem::new(2, "minimum_bond"),
            StateItem::new(3, "escrow"),
            StateItem::new(4, "owed_burn"),
            StateItem::new(5, "slashed"),
            StateItem::new(6, "burn_queue"),
            StateItem::new(7, "burn_queue_head"),
            StateItem::new(8, "burn_queue_tail"),
            StateItem::new(9, "queued_burn"),
        ],
        &[(2, "bank")],
    );
}

fn register_message() -> CallMessage<S> {
    CallMessage::Register {
        da_address: da(0x11),
        amount: amount(1000),
    }
}

/// Upstream's order; 4 is no call: the decoder rejects it.
#[test]
fn call_tags_known_answer() {
    assert_call_tags(&[
        (0, register_message()),
        (
            1,
            CallMessage::<S>::Deposit {
                da_address: da(0x11),
                amount: amount(1),
            },
        ),
        (
            2,
            CallMessage::<S>::InitiateWithdrawal {
                da_address: da(0x22),
            },
        ),
        (
            3,
            CallMessage::<S>::Withdraw {
                da_address: da(0x22),
            },
        ),
    ]);
    let mut bytes = vec![4];
    bytes.extend([0x22; 32]);
    assert!(borsh::from_slice::<CallMessage<S>>(&bytes).is_err());
}

/// A call's bytes (tag, the 32-byte DA address, the amount as a `u128`) and its JSON.
#[test]
fn call_encodings_known_answer() {
    assert_eq!(
        borsh::to_vec(&register_message()).unwrap(),
        hex(
            "001111111111111111111111111111111111111111111111111111111111111111e8030000000000000000000000000000"
        )
    );
    assert_eq!(
        borsh::to_vec(&CallMessage::<S>::Deposit {
            da_address: da(0x11),
            amount: amount(u128::MAX),
        })
        .unwrap(),
        hex(
            "011111111111111111111111111111111111111111111111111111111111111111ffffffffffffffffffffffffffffffff"
        )
    );
    assert_eq!(
        borsh::to_vec(&CallMessage::<S>::InitiateWithdrawal {
            da_address: da(0x22)
        })
        .unwrap(),
        hex("022222222222222222222222222222222222222222222222222222222222222222")
    );
    assert_eq!(
        borsh::to_vec(&CallMessage::<S>::Withdraw {
            da_address: da(0x22)
        })
        .unwrap(),
        hex("032222222222222222222222222222222222222222222222222222222222222222")
    );
    let da_text = format!("0x{}", "11".repeat(32));
    assert_eq!(
        serde_json::to_value(register_message()).unwrap(),
        serde_json::json!({"register": {"da_address": da_text, "amount": "1000"}})
    );
    assert_eq!(
        serde_json::from_value::<CallMessage<S>>(
            serde_json::json!({"withdraw": {"da_address": format!("0x{}", "22".repeat(32))}})
        )
        .unwrap(),
        CallMessage::Withdraw {
            da_address: da(0x22)
        }
    );
    // Unknown fields are rejected.
    assert!(
        serde_json::from_value::<CallMessage<S>>(
            serde_json::json!({"withdraw": {"da_address": format!("0x{}", "22".repeat(32)), "x": 1}})
        )
        .is_err()
    );
}

/// The stored value: the rollup address (a `Standard` address is tag 0 and 28 bytes), the stake
/// (`u128`), then the state with its tag (`0` active, `1` pending, then `ready_at` as a `u64`).
#[test]
fn known_sequencer_encoding_known_answer() {
    let active = KnownSequencer::<S> {
        address: addr(0xaa),
        balance: amount(1000),
        balance_state: BalanceState::Active,
    };
    assert_eq!(
        borsh::to_vec(&active).unwrap(),
        hex(
            "00aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaae803000000000000000000000000000000"
        )
    );
    let pending = KnownSequencer::<S> {
        balance_state: BalanceState::PendingWithdrawal {
            ready_at: selendra_interface::common::VisibleSlotNumber::new_dangerous(300),
        },
        ..active.clone()
    };
    assert_eq!(
        borsh::to_vec(&pending).unwrap(),
        hex(
            "00aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaae8030000000000000000000000000000012c01000000000000"
        )
    );
    assert_eq!(
        borsh::from_slice::<KnownSequencer<S>>(&borsh::to_vec(&pending).unwrap()).unwrap(),
        pending
    );
    // A tag that is no state is rejected.
    let mut bad = borsh::to_vec(&active).unwrap();
    *bad.last_mut().unwrap() = 2;
    assert!(borsh::from_slice::<KnownSequencer<S>>(&bad).is_err());
    assert_consensus_roundtrip(&active);
    assert_consensus_roundtrip(&pending);

    assert_eq!(
        serde_json::to_value(&active).unwrap(),
        serde_json::json!({"address": addr(0xaa).to_string(), "balance": "1000", "balance_state": "active"})
    );
    assert_eq!(
        serde_json::to_value(&pending).unwrap()["balance_state"],
        serde_json::json!({"pending_withdrawal": {"ready_at": 300}})
    );
}

/// The events' bytes (tag, the rollup address, then the amount) and JSON.
#[test]
fn event_encodings_known_answer() {
    let sequencer = [vec![0u8], vec![0xaa; 28]].concat();
    let mut expected = vec![0];
    expected.extend(&sequencer);
    expected.extend(1000u128.to_le_bytes());
    let registered = Event::<S>::Registered {
        sequencer: addr(0xaa),
        amount: amount(1000),
    };
    assert_eq!(borsh::to_vec(&registered).unwrap(), expected);
    assert_eq!(
        serde_json::to_value(&registered).unwrap(),
        serde_json::json!({"registered": {"sequencer": addr(0xaa).to_string(), "amount": "1000"}})
    );

    let mut expected = vec![1];
    expected.extend(&sequencer);
    assert_eq!(
        borsh::to_vec(&Event::<S>::InitiatedWithdrawal {
            sequencer: addr(0xaa)
        })
        .unwrap(),
        expected
    );
    let mut expected = vec![2];
    expected.extend(&sequencer);
    expected.extend(7u128.to_le_bytes());
    let withdrew = Event::<S>::Withdrew {
        sequencer: addr(0xaa),
        amount_withdrawn: amount(7),
    };
    assert_eq!(borsh::to_vec(&withdrew).unwrap(), expected);
    let mut expected = vec![3];
    expected.extend(&sequencer);
    expected.extend(9u128.to_le_bytes());
    let deposited = Event::<S>::Deposited {
        sequencer: addr(0xaa),
        amount: amount(9),
    };
    assert_eq!(borsh::to_vec(&deposited).unwrap(), expected);
    for event in [registered, withdrew, deposited] {
        assert_consensus_roundtrip(&event);
    }
}

/// The error JSON: `error_code` in snake case, then the fields; a bank error nests its own.
#[test]
fn error_details() {
    use selendra_modules_api::ErrorDetail;
    let detail = |error: &dyn ErrorDetail| serde_json::Value::Object(error.error_detail().unwrap());
    assert_eq!(
        detail(&SequencerRegistryError::DaAddressNotSender {
            da_address: "a".to_owned(),
            blob_sender: "b".to_owned()
        }),
        serde_json::json!({"error_code": "da_address_not_sender", "da_address": "a", "blob_sender": "b"})
    );
    assert_eq!(
        detail(&SequencerRegistryError::WithdrawalNotReady { ready_at: 9 }),
        serde_json::json!({"error_code": "withdrawal_not_ready", "ready_at": 9})
    );
    assert_eq!(
        detail(&SequencerRegistryError::BondTooSmall {
            amount: amount(1),
            minimum_bond: amount(2)
        }),
        serde_json::json!({"error_code": "bond_too_small", "amount": "1", "minimum_bond": "2"})
    );
    assert_eq!(
        detail(&insufficient(user(U), 1, 2))["error"]["error_code"],
        "insufficient_balance"
    );
    assert_eq!(
        detail(&SequencerRegistryError::Slashed {
            da_address: "a".to_owned()
        }),
        serde_json::json!({"error_code": "slashed", "da_address": "a"})
    );
    for (error, code) in [
        (
            SequencerRegistryError::MinimumBondUnset,
            "minimum_bond_unset",
        ),
        (SequencerRegistryError::MinimumBondZero, "minimum_bond_zero"),
        (SequencerRegistryError::SlotOverflow, "slot_overflow"),
        (
            SequencerRegistryError::RegistryAccountAsHolder,
            "registry_account_as_holder",
        ),
    ] {
        assert_eq!(detail(&error), serde_json::json!({"error_code": code}));
    }
    assert_eq!(
        detail(&AddToStakeError::RegistryAccountAsPayer),
        serde_json::json!({"error_code": "registry_account_as_payer"})
    );
    assert_eq!(
        detail(&AddToStakeError::OwedBurnOverflow {
            owed: amount(5),
            amount: amount(6)
        }),
        serde_json::json!({"error_code": "owed_burn_overflow", "owed": "5", "amount": "6"})
    );
    assert_eq!(
        detail(&AddToStakeError::SequencerNotRegistered {
            da_address: "a".to_owned()
        }),
        serde_json::json!({"error_code": "sequencer_not_registered", "da_address": "a"})
    );
    assert_eq!(
        detail(&NotAllowed::NotActive),
        serde_json::json!({"error_code": "not_active"})
    );
}

#[cfg(feature = "arbitrary")]
selendra_modules_api::consensus_roundtrip_tests! {
    call_message_round_trips: CallMessage<S>,
    event_round_trips: Event<S>,
    known_sequencer_round_trips: KnownSequencer<S>,
    balance_state_round_trips: BalanceState,
    config_round_trips: SequencerRegistryConfig<S>,
}
