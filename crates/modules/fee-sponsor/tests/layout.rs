//! The module's identity and layout, the call tags, the encodings (known answers), the id's
//! known answer, the keys' string forms and the errors' JSON.

mod common;

use common::*;
use selendra_fee_sponsor::{
    AccountLimits, CallMessage, Event, FeeSponsor, FeeSponsorError, MAX_ENTRIES_PER_CALL,
    MAX_MANAGERS, MAX_SPONSORED_TIP_BIPS, PayeeRule, SPONSORSHIP_ID_DOMAIN, Sponsorship,
    SponsorshipAccountKey, SponsorshipTargetKey, Terms, TxPolicy, Usage, sponsorship_id,
};
use selendra_modules_api::test_utils::{
    assert_call_tags, assert_consensus_roundtrip, assert_module_layout,
};
use selendra_modules_api::{CallTarget, ErrorDetail, PriorityFeeBips, SponsorshipId, StateItem};
use selendra_primitives::EthereumAddress;

/// Discriminant 12, name `fee_sponsor`, seven state items, holding the bank (2) and fee tokens
/// (11).
#[test]
fn module_layout_known_answer() {
    assert_module_layout::<FeeSponsor<S>>(
        12,
        "fee_sponsor",
        &[
            StateItem::new(0, "sponsorships"),
            StateItem::new(1, "budgets"),
            StateItem::new(2, "managers"),
            StateItem::new(3, "payees"),
            StateItem::new(4, "targets"),
            StateItem::new(5, "usage"),
            StateItem::new(6, "next_index"),
        ],
        &[(2, "bank"), (11, "fee_tokens")],
    );
}

#[test]
fn bounds_are_the_documented_placeholders() {
    assert_eq!(MAX_MANAGERS, 8);
    assert_eq!(MAX_ENTRIES_PER_CALL, 32);
    assert_eq!(MAX_SPONSORED_TIP_BIPS, 10_000);
    assert_eq!(SPONSORSHIP_ID_DOMAIN, b"SELENDRA/sponsorship-id/v1");
}

/// 0 `CreateSponsorship` … 11 `Close`; 12 is no call.
#[test]
fn call_tags_known_answer() {
    let id = id_of(O, 0);
    assert_call_tags(&[
        (0, create_message(None, terms(PayeeRule::All), 5)),
        (
            1,
            CallMessage::AddPayees {
                sponsorship_id: id,
                payees: safe(&[addr(P)]),
            },
        ),
        (
            2,
            CallMessage::RemovePayees {
                sponsorship_id: id,
                payees: safe(&[addr(P)]),
            },
        ),
        (
            3,
            CallMessage::AddTargets {
                sponsorship_id: id,
                targets: safe(&[TARGET]),
            },
        ),
        (
            4,
            CallMessage::RemoveTargets {
                sponsorship_id: id,
                targets: safe(&[TARGET]),
            },
        ),
        (
            5,
            CallMessage::UpdateTerms {
                sponsorship_id: id,
                terms: terms(PayeeRule::Listed),
            },
        ),
        (
            6,
            CallMessage::SetManagers {
                sponsorship_id: id,
                managers: safe(&[addr(M)]),
            },
        ),
        (
            7,
            CallMessage::Deposit {
                sponsorship_id: id,
                amount: amount(1),
            },
        ),
        (
            8,
            CallMessage::Withdraw {
                sponsorship_id: id,
                amount: amount(1),
            },
        ),
        (9, CallMessage::Pause { sponsorship_id: id }),
        (10, CallMessage::Resume { sponsorship_id: id }),
        (11, CallMessage::Close { sponsorship_id: id }),
    ]);
    assert!(borsh::from_slice::<CallMessage<S>>(&[12; 40]).is_err());
    // Tag, id, amount (u128 LE).
    let mut deposit = vec![7];
    deposit.extend(id.as_bytes());
    deposit.extend(300u128.to_le_bytes());
    assert_eq!(
        borsh::to_vec(&CallMessage::<S>::Deposit {
            sponsorship_id: id,
            amount: amount(300)
        })
        .unwrap(),
        deposit
    );
}

fn policy() -> TxPolicy<S> {
    TxPolicy {
        max_fee: amount(100),
        max_priority_fee_bips: PriorityFeeBips(250),
        max_gas_price: Some(gas_price(3)),
        gas_limit: Some(gas(7)),
    }
}

/// The stored values: byte layouts, and the JSON forms (an option may be `null`, not missing).
#[test]
fn stored_and_json_encodings_known_answer() {
    // max_fee u128, tip u64, two options.
    let mut bytes = Vec::new();
    bytes.extend(100u128.to_le_bytes());
    bytes.extend(250u64.to_le_bytes());
    bytes.push(1);
    bytes.extend(3u128.to_le_bytes());
    bytes.extend(3u128.to_le_bytes());
    bytes.push(1);
    bytes.extend(7u64.to_le_bytes());
    bytes.extend(7u64.to_le_bytes());
    assert_eq!(borsh::to_vec(&policy()).unwrap(), bytes);
    assert_consensus_roundtrip(&policy());

    let limits = AccountLimits {
        max_txs: 2,
        max_fee: amount(50),
        period_heights: 9,
    };
    let mut bytes = 2u32.to_le_bytes().to_vec();
    bytes.extend(50u128.to_le_bytes());
    bytes.extend(9u64.to_le_bytes());
    assert_eq!(borsh::to_vec(&limits).unwrap(), bytes);

    let usage = Usage {
        period_start: at(4),
        txs: 2,
        fees: amount(60),
    };
    let mut bytes = 4u64.to_le_bytes().to_vec();
    bytes.extend(2u32.to_le_bytes());
    bytes.extend(60u128.to_le_bytes());
    assert_eq!(borsh::to_vec(&usage).unwrap(), bytes);

    let listed = Terms {
        payees: PayeeRule::Listed,
        policy: policy(),
        account_limits: Some(limits),
        expires_at: Some(at(77)),
    };
    let encoded = borsh::to_vec(&listed).unwrap();
    assert_eq!(encoded[0], 1);
    assert_eq!(
        &encoded[1..1 + 16 + 8 + 1 + 32 + 1 + 16],
        &borsh::to_vec(&policy()).unwrap()[..]
    );
    assert_eq!(
        encoded.len(),
        1 + borsh::to_vec(&policy()).unwrap().len() + 1 + 28 + 1 + 8
    );
    assert_eq!(&encoded[encoded.len() - 8..], &77u64.to_le_bytes());

    let sponsorship = Sponsorship::<S> {
        owner: addr(O),
        token: Some(tok(1)),
        terms: listed,
        paused: true,
        closed: false,
    };
    let encoded = borsh::to_vec(&sponsorship).unwrap();
    assert_eq!(&encoded[..29], &borsh::to_vec(&addr(O)).unwrap()[..]);
    assert_eq!(encoded[29], 1);
    assert_eq!(&encoded[30..62], tok(1).as_bytes());
    assert_eq!(&encoded[encoded.len() - 2..], &[1, 0]);
    assert_consensus_roundtrip(&sponsorship);

    // JSON: the tip cap is a number, the options may be null but not missing.
    let json = serde_json::json!({
        "payees": "all",
        "policy": {"max_fee": "100", "max_priority_fee_bips": 0, "max_gas_price": null, "gas_limit": null},
        "account_limits": null,
        "expires_at": null,
    });
    assert_eq!(
        serde_json::from_value::<Terms<S>>(json.clone()).unwrap(),
        terms(PayeeRule::All)
    );
    assert_eq!(serde_json::to_value(terms(PayeeRule::All)).unwrap(), json);
    for field in ["account_limits", "expires_at"] {
        let mut missing = json.clone();
        missing.as_object_mut().unwrap().remove(field);
        assert!(
            serde_json::from_value::<Terms<S>>(missing).is_err(),
            "{field}"
        );
    }
    for field in ["max_gas_price", "gas_limit"] {
        let mut missing = json.clone();
        missing["policy"].as_object_mut().unwrap().remove(field);
        assert!(
            serde_json::from_value::<Terms<S>>(missing).is_err(),
            "{field}"
        );
    }
    let mut unknown = json.clone();
    unknown["x"] = 1.into();
    assert!(serde_json::from_value::<Terms<S>>(unknown).is_err());
    let mut bad = json;
    bad["payees"] = "some".into();
    assert!(serde_json::from_value::<Terms<S>>(bad).is_err());

    let message = CallMessage::<S>::Pause {
        sponsorship_id: id_of(O, 0),
    };
    assert_eq!(
        serde_json::to_value(&message).unwrap(),
        serde_json::json!({"pause": {"sponsorship_id": id_of(O, 0).to_string()}})
    );
    assert!(
        serde_json::from_value::<CallMessage<S>>(serde_json::json!({
            "create_sponsorship": {
                "terms": serde_json::to_value(terms(PayeeRule::All)).unwrap(),
                "targets": [], "managers": [], "deposit": "1"
            }
        }))
        .is_err(),
        "token may be null, not missing"
    );
}

/// `SHA-256("SELENDRA/sponsorship-id/v1" ‖ borsh(owner) ‖ index u64 LE)`, computed independently
/// with Python's `hashlib` (the owner's address is a tag byte `0` and 28 bytes).
#[test]
fn sponsorship_id_known_answer() {
    let known = |hex: &str| -> SponsorshipId {
        let bytes: Vec<u8> = (0..32)
            .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
            .collect();
        SponsorshipId::new(bytes.try_into().unwrap())
    };
    assert_eq!(
        sponsorship_id::<S>(&addr(2), 0),
        known("701dad0f68ec8cdd98a23e75b738fca1adc4cf2ee583d9e9aa18fec898405e42")
    );
    assert_eq!(
        sponsorship_id::<S>(&addr(2), 1),
        known("9395a952dab5cd434e7036109cba2c98373ded82ce715d1e01cb7ad0b24e0ef0")
    );
    assert_eq!(
        sponsorship_id::<S>(&addr(7), 5),
        known("bdeb340e86d8f671c4ff6977b024d955c15c6a3659650cec43ef118a6b5b54da")
    );
}

/// The keys' string forms, which parse back.
#[test]
fn key_string_forms() {
    let id = id_of(O, 0);
    let account = SponsorshipAccountKey::<S>::new(id, addr(P));
    assert_eq!(account.to_string(), format!("{id}/{}", addr(P)));
    assert_eq!(
        account
            .to_string()
            .parse::<SponsorshipAccountKey<S>>()
            .unwrap(),
        account
    );
    let target = SponsorshipTargetKey::new(id, CallTarget::Module(5));
    assert_eq!(target.to_string(), format!("{id}/module:5"));
    assert_eq!(
        target.to_string().parse::<SponsorshipTargetKey>().unwrap(),
        target
    );
    for bad in [
        "",
        "x",
        &format!("{id}"),
        &format!("{id}/module:256"),
        &format!("{id}/5"),
    ] {
        assert!(bad.parse::<SponsorshipTargetKey>().is_err(), "{bad}");
    }
    // A contract target: `{id}/contract:0x` and the 40 lowercase hex digits.
    let contract =
        SponsorshipTargetKey::new(id, CallTarget::Contract(EthereumAddress::new([0xab; 20])));
    let lower = "0xabababababababababababababababababababab";
    assert_eq!(contract.to_string(), format!("{id}/contract:{lower}"));
    // Accepted: the written form, all uppercase, a valid EIP-55 checksum.
    for accepted in [
        lower,
        "0xABABABABABABABABABABABABABABABABABABABAB",
        "0xABaBaBaBABabABabAbAbABAbABabababaBaBABaB",
    ] {
        assert_eq!(
            format!("{id}/contract:{accepted}")
                .parse::<SponsorshipTargetKey>()
                .unwrap(),
            contract,
            "{accepted}"
        );
    }
    // Refused: no `0x`, short, long, non-hex, a wrong checksum, empty, a module's number, no kind.
    for bad in [
        "abababababababababababababababababababab",
        "0xababababababababababababababababababab",
        "0xabababababababababababababababababababab00",
        "0xzzabababababababababababababababababababab",
        "0xabaBaBaBABabABabAbAbABAbABabababaBaBABaB",
        "",
        "0x",
        "6",
    ] {
        assert!(
            format!("{id}/contract:{bad}")
                .parse::<SponsorshipTargetKey>()
                .is_err(),
            "{bad}"
        );
    }
    assert!(
        format!("{id}/0xabababababababababababababababababababab")
            .parse::<SponsorshipTargetKey>()
            .is_err()
    );
    assert!(
        format!("{id}/contract")
            .parse::<SponsorshipTargetKey>()
            .is_err()
    );
    assert!(
        format!("{id}/nope")
            .parse::<SponsorshipAccountKey<S>>()
            .is_err()
    );
    assert!("nope/x".parse::<SponsorshipAccountKey<S>>().is_err());
    // borsh: the 32 bytes, then the address / the target.
    let mut bytes = id.as_bytes().to_vec();
    bytes.extend([0, 5]);
    assert_eq!(borsh::to_vec(&target).unwrap(), bytes);
    let mut bytes = id.as_bytes().to_vec();
    bytes.push(1);
    bytes.extend([0xab; 20]);
    assert_eq!(borsh::to_vec(&contract).unwrap(), bytes);
    assert_consensus_roundtrip(&contract);
    assert_consensus_roundtrip(&account);
    assert_consensus_roundtrip(&target);
}

#[test]
fn event_encodings_roundtrip() {
    let id = id_of(O, 0);
    let created = Event::<S>::SponsorshipCreated {
        sponsorship_id: id,
        owner: addr(O),
        token: None,
        terms: terms(PayeeRule::All),
        targets: safe(&[TARGET]),
        managers: safe(&[addr(M)]),
        budget: amount(5),
    };
    let encoded = borsh::to_vec(&created).unwrap();
    assert_eq!(encoded[0], 0);
    assert_consensus_roundtrip(&created);
    for (tag, event) in [
        (9, Event::<S>::Paused { sponsorship_id: id }),
        (10, Event::<S>::Resumed { sponsorship_id: id }),
    ] {
        assert_eq!(borsh::to_vec(&event).unwrap()[0], tag);
        assert_consensus_roundtrip(&event);
    }
    let closed = Event::<S>::SponsorshipClosed {
        sponsorship_id: id,
        refunded: amount(3),
    };
    assert_eq!(borsh::to_vec(&closed).unwrap()[0], 11);
}

/// The error JSON: `error_code` in snake case, then the fields.
#[test]
fn error_details() {
    let detail = |error: &FeeSponsorError| serde_json::Value::Object(error.error_detail().unwrap());
    let id = id_of(O, 0);
    assert_eq!(
        detail(&FeeSponsorError::SelIsImplicit),
        serde_json::json!({"error_code": "sel_is_implicit"})
    );
    assert_eq!(
        detail(&FeeSponsorError::UnknownSponsorship { sponsorship_id: id }),
        serde_json::json!({"error_code": "unknown_sponsorship", "sponsorship_id": id.to_string()})
    );
    assert_eq!(
        detail(&FeeSponsorError::BudgetExhausted {
            budget: amount(4),
            max_fee: amount(5)
        }),
        serde_json::json!({"error_code": "budget_exhausted", "budget": "4", "max_fee": "5"})
    );
    assert_eq!(
        detail(&FeeSponsorError::TokenMismatch {
            expected: None,
            actual: Some(tok(1))
        }),
        serde_json::json!({
            "error_code": "token_mismatch", "expected": null, "actual": tok(1).to_string()
        })
    );
    assert_eq!(
        detail(&FeeSponsorError::Expired {
            sponsorship_id: id,
            expires_at: at(9),
            height: at(10)
        }),
        serde_json::json!({
            "error_code": "expired", "sponsorship_id": id.to_string(), "expires_at": 9, "height": 10
        })
    );
}

#[cfg(feature = "arbitrary")]
selendra_modules_api::consensus_roundtrip_tests! {
    call_message_round_trips: CallMessage<S>,
    event_round_trips: Event<S>,
    payee_rule_round_trips: PayeeRule,
    tx_policy_round_trips: TxPolicy<S>,
    account_limits_round_trips: AccountLimits,
    terms_round_trips: Terms<S>,
    sponsorship_round_trips: Sponsorship<S>,
    usage_round_trips: Usage,
    account_key_round_trips: SponsorshipAccountKey<S>,
    target_key_round_trips: SponsorshipTargetKey,
}
