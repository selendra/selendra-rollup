//! `SetFeeParams` through a runtime: the schedule, the admin check, replacing a pending change,
//! the validation at decode, the events.

mod common;

use common::*;
use selendra_fee_params::{
    CallMessage, FeeParamsError, InvalidFeeParams, MAX_MIN_BASE_FEE_PER_GAS, MIN_ACTIVATION_LEAD,
    MIN_MAX_FORCED_TX_GAS, MIN_MAX_TX_GAS,
};
use selendra_governance::{Activation, ScheduleError};
use selendra_interface::common::RollupHeight;
use selendra_modules_api::{Amount, MAX_ROLLUP_BLOCKS_PER_SLOT, Percent};
use selendra_state::metered::{PhaseOutcome, RevertReason};

fn at(height: u64) -> RollupHeight {
    RollupHeight::new(height)
}

/// The earliest activation of a change scheduled at genesis's height, 1.
const EARLIEST: u64 = 1 + MIN_ACTIVATION_LEAD;

/// Before `activate_at` the old parameters are in effect, from it on the new ones, read through
/// `params_at` at any height (nothing ran at the activation block: reading is enough), and the
/// change is pending until then.
#[test]
fn params_apply_at_activation_height() {
    let mut runner = runner();
    assert_eq!(runner.height(), at(1));
    call(&mut runner, A, set(other_params(), EARLIEST)).expect_committed();

    for height in [0, 1, EARLIEST - 1] {
        assert_eq!(params_at(&mut runner, height), devnet_params(), "{height}");
    }
    for height in [EARLIEST, EARLIEST + 1, 1_000] {
        assert_eq!(params_at(&mut runner, height), other_params(), "{height}");
    }
    let pending = Some(Activation {
        at: at(EARLIEST),
        value: other_params(),
    });
    assert_eq!(pending_at(&mut runner, 1), pending);
    assert_eq!(pending_at(&mut runner, EARLIEST - 1), pending);
    assert_eq!(pending_at(&mut runner, EARLIEST), None);

    // The blocks go by, nothing writes: the same answers.
    runner.advance_blocks(MIN_ACTIVATION_LEAD);
    assert_eq!(runner.height(), at(EARLIEST));
    assert_eq!(params_at(&mut runner, EARLIEST - 1), devnet_params());
    assert_eq!(params_at(&mut runner, EARLIEST), other_params());
    assert_eq!(pending_at(&mut runner, EARLIEST), None);
}

/// The initial base fee is kept as genesis wrote it; a call does not touch it.
#[test]
fn initial_base_fee_is_unchanged_by_calls() {
    let mut runner = runner();
    call(&mut runner, A, set(other_params(), EARLIEST)).expect_committed();
    assert_eq!(
        runner
            .query(|rt, state| rt.fee_params.initial_base_fee_per_gas(state))
            .unwrap(),
        price(1_000_000_000)
    );
}

/// The activation height must be ahead of the current block (`MIN_ACTIVATION_LEAD`,
/// P8-91): anything nearer is `too_early`; that far is allowed. A rejected
/// call changes nothing.
#[test]
fn activation_must_be_ahead() {
    assert_eq!(MIN_ACTIVATION_LEAD, MAX_ROLLUP_BLOCKS_PER_SLOT + 1);
    let mut runner = runner();
    runner.advance_blocks(3);
    assert_eq!(runner.height(), at(4));
    let earliest = 4 + MIN_ACTIVATION_LEAD;
    for height in [earliest - 1, 5, 4, 3, 0] {
        let result = call(&mut runner, A, set(other_params(), height));
        assert_rejected(
            &result,
            FeeParamsError::Schedule(ScheduleError::TooEarly {
                at: height,
                earliest,
            }),
        );
        assert_eq!(
            rejected(&result),
            serde_json::json!({"error_code": "too_early", "at": height, "earliest": earliest})
                .as_object()
                .unwrap()
                .clone()
        );
        assert_eq!(pending_at(&mut runner, 4), None, "nothing written");
        assert_eq!(params_at(&mut runner, earliest - 1), devnet_params());
    }
    call(&mut runner, A, set(other_params(), earliest)).expect_committed();
    assert_eq!(params_at(&mut runner, earliest - 1), devnet_params());
    assert_eq!(params_at(&mut runner, earliest), other_params());
}

/// Only the governance admin schedules: another sender is `not_admin`, and nothing is written.
#[test]
fn non_admin_rejected() {
    let mut runner = runner();
    let result = call(&mut runner, B, set(other_params(), EARLIEST));
    assert_rejected(
        &result,
        FeeParamsError::NotAdmin {
            sender: addr(B).to_string(),
        },
    );
    assert_eq!(rejected(&result)["error_code"], "not_admin");
    assert_eq!(pending_at(&mut runner, 1), None);
    assert_eq!(params_at(&mut runner, 100), devnet_params());
}

/// A call that runs out of gas is reverted and writes nothing.
#[test]
fn out_of_gas_writes_nothing() {
    let mut runner = runner();
    runner.set_gas(gas(1), price(1));
    let result = call(&mut runner, A, set(other_params(), EARLIEST));
    assert!(matches!(
        result.outcome,
        PhaseOutcome::Reverted(RevertReason::Poisoned(_))
    ));
    runner.set_gas(gas(1_000_000_000), price(1));
    assert_eq!(pending_at(&mut runner, 1), None);
}

/// A new call replaces the change pending: the pending one never applies, and the event names
/// the height it replaced. A change already in effect is not pending, so it is not replaced.
#[test]
#[cfg_attr(not(feature = "native"), allow(unused_variables))]
fn a_new_call_replaces_the_pending_one() {
    let mut runner = runner();
    let (ten, twenty, thirty) = (EARLIEST + 10, EARLIEST + 20, EARLIEST + 30);
    let first = call(&mut runner, A, set(other_params(), ten)).expect_committed();
    // Valid parameters that differ from both: the devnet's with another burn share.
    let again = devnet_params();
    let again = selendra_fee_params::FeeParams::new(
        again.block_gas_limit(),
        again.max_tx_gas(),
        again.max_forced_tx_gas(),
        again.min_base_fee_per_gas(),
        again.base_fee_max_change_denominator(),
        again.elasticity_multiplier(),
        burn(99),
    )
    .unwrap();
    let second = call(&mut runner, A, set(again.clone(), twenty)).expect_committed();

    assert_eq!(params_at(&mut runner, ten), devnet_params());
    assert_eq!(params_at(&mut runner, twenty - 1), devnet_params());
    assert_eq!(params_at(&mut runner, twenty), again);
    assert_eq!(
        pending_at(&mut runner, 1),
        Some(Activation {
            at: at(twenty),
            value: again.clone()
        })
    );

    // Block 3's call replaces a change that is still pending (the one for height `twenty`).
    runner.advance_blocks(2);
    let third = call(&mut runner, A, set(other_params(), thirty)).expect_committed();
    assert_eq!(
        params_at(&mut runner, thirty - 1),
        devnet_params(),
        "the change at 20 was replaced"
    );
    assert_eq!(params_at(&mut runner, thirty), other_params());
    assert_eq!(
        pending_at(&mut runner, 3),
        Some(Activation {
            at: at(thirty),
            value: other_params()
        })
    );

    #[cfg(feature = "native")]
    {
        use selendra_fee_params::Event;
        assert_eq!(
            first.events_of::<Event<S>>(),
            [&Event::FeeParamsScheduled {
                params: other_params(),
                activate_at: at(ten),
                replaced: None
            }]
        );
        assert_eq!(first.events.len(), 1);
        assert_eq!(
            second.events_of::<Event<S>>(),
            [&Event::FeeParamsScheduled {
                params: again.clone(),
                activate_at: at(twenty),
                replaced: Some(at(ten))
            }]
        );
        assert_eq!(
            third.events_of::<Event<S>>(),
            [&Event::FeeParamsScheduled {
                params: other_params(),
                activate_at: at(thirty),
                replaced: Some(at(twenty))
            }]
        );
    }
}

/// A change in effect already (activated, though nothing wrote it) is not pending: the next call
/// reports `replaced: None`, and the activated value stays in effect until the new activation.
#[test]
#[cfg_attr(not(feature = "native"), allow(unused_variables))]
fn an_activated_change_is_not_replaced() {
    let mut runner = runner();
    call(&mut runner, A, set(other_params(), EARLIEST)).expect_committed();
    runner.advance_blocks(MIN_ACTIVATION_LEAD);
    assert_eq!(runner.height(), at(EARLIEST));
    let later = 2 * EARLIEST;
    let result = call(&mut runner, A, set(devnet_params(), later)).expect_committed();
    assert_eq!(params_at(&mut runner, later - 1), other_params());
    assert_eq!(params_at(&mut runner, later), devnet_params());
    // The activated value is current now: a read is for the current height or a later one.
    #[cfg(feature = "native")]
    {
        use selendra_fee_params::Event;
        assert_eq!(
            result.events_of::<Event<S>>(),
            [&Event::FeeParamsScheduled {
                params: devnet_params(),
                activate_at: at(later),
                replaced: None
            }]
        );
    }
}

// -------------------------------------------------------------------------------------------
// Validation: every way of building parameters follows the rules.

/// The encoding of fee parameters written by hand (independent of the type): three limits,
/// the floor, `D`, `E`, the burn share.
fn raw_bytes(
    limit: [u64; 2],
    max_tx: [u64; 2],
    forced: [u64; 2],
    floor: [u128; 2],
    d: u8,
    e: u8,
    burn: u8,
) -> Vec<u8> {
    let mut bytes = Vec::new();
    for value in limit.into_iter().chain(max_tx).chain(forced) {
        bytes.extend(value.to_le_bytes());
    }
    for value in floor {
        bytes.extend(value.to_le_bytes());
    }
    bytes.extend([d, e, burn]);
    bytes
}

/// The same as JSON (the shape `docs/serialization.md` gives).
fn raw_json(
    limit: [u64; 2],
    max_tx: [u64; 2],
    forced: [u64; 2],
    floor: [u128; 2],
    d: u8,
    e: u8,
    burn: u8,
) -> String {
    format!(
        r#"{{"block_gas_limit":{limit:?},"max_tx_gas":{max_tx:?},"max_forced_tx_gas":{forced:?},"min_base_fee_per_gas":["{}","{}"],"base_fee_max_change_denominator":{d},"elasticity_multiplier":{e},"percent_base_fee_to_burn":{burn}}}"#,
        floor[0], floor[1]
    )
}

#[derive(Clone, Copy)]
struct Raw {
    limit: [u64; 2],
    max_tx: [u64; 2],
    forced: [u64; 2],
    floor: [u128; 2],
    d: u8,
    e: u8,
    burn: u8,
}

const GOOD: Raw = Raw {
    limit: [100_000_000_000, 200_000_000_000],
    max_tx: [1_000_000_000, 2_000_000_000],
    forced: [500_000, 100_000],
    floor: [100_000_000, 7],
    d: 48,
    e: 2,
    burn: 10,
};

impl Raw {
    fn bytes(self) -> Vec<u8> {
        raw_bytes(
            self.limit,
            self.max_tx,
            self.forced,
            self.floor,
            self.d,
            self.e,
            self.burn,
        )
    }

    fn json(self) -> String {
        raw_json(
            self.limit,
            self.max_tx,
            self.forced,
            self.floor,
            self.d,
            self.e,
            self.burn,
        )
    }

    fn build(self) -> Result<Params, InvalidFeeParams> {
        Params::new(
            selendra_modules_api::GasUnit::from(self.limit),
            selendra_modules_api::GasUnit::from(self.max_tx),
            selendra_modules_api::GasUnit::from(self.forced),
            selendra_modules_api::GasPrice::from(self.floor.map(selendra_modules_api::Amount::new)),
            self.d,
            self.e,
            Percent::new(self.burn).unwrap(),
        )
    }
}

/// The valid baseline decodes (so each rejection below is the rule's, not the baseline's).
#[test]
fn the_baseline_is_valid() {
    let params = GOOD.build().unwrap();
    assert_eq!(borsh::from_slice::<Params>(&GOOD.bytes()).unwrap(), params);
    assert_eq!(
        serde_json::from_str::<Params>(&GOOD.json()).unwrap(),
        params
    );
    assert_eq!(borsh::to_vec(&params).unwrap(), GOOD.bytes());
}

/// Each rule on its own: `new` reports it (naming the dimension), and borsh and JSON decoding
/// reject it (the same message, borsh as `InvalidData`). Rule 7 (S8: the forced path is how a new
/// sequencer registers) is rejected below its minimum, accepted at it. Rule 6's cap (security review: an
/// unbounded floor could price every transaction out) is accepted and cap + 1 rejected, per
/// dimension.
#[test]
fn each_invalid_rule_is_rejected_by_new_borsh_and_json() {
    let min = MIN_MAX_TX_GAS;
    let forced_min = MIN_MAX_FORCED_TX_GAS;
    let cap = MAX_MIN_BASE_FEE_PER_GAS;
    let cases: Vec<(&str, Raw, InvalidFeeParams)> = vec![
        (
            "rule 1: D is 0",
            Raw { d: 0, ..GOOD },
            InvalidFeeParams::ZeroDenominator,
        ),
        (
            "rule 2: E is 0",
            Raw { e: 0, ..GOOD },
            InvalidFeeParams::ZeroElasticity,
        ),
        (
            "rule 3: the limit is below E (dimension 0)",
            Raw {
                limit: [1, GOOD.limit[1]],
                e: 2,
                ..GOOD
            },
            InvalidFeeParams::BlockGasLimitBelowElasticity {
                dimension: 0,
                block_gas_limit: 1,
                elasticity_multiplier: 2,
            },
        ),
        (
            "rule 3: the limit is below E (dimension 1)",
            Raw {
                limit: [GOOD.limit[0], 254],
                e: 255,
                ..GOOD
            },
            InvalidFeeParams::BlockGasLimitBelowElasticity {
                dimension: 1,
                block_gas_limit: 254,
                elasticity_multiplier: 255,
            },
        ),
        (
            "rule 4: max_tx is above the limit (dimension 1)",
            Raw {
                max_tx: [GOOD.max_tx[0], GOOD.limit[1] + 1],
                ..GOOD
            },
            InvalidFeeParams::MaxTxGasAboveBlockLimit {
                dimension: 1,
                max_tx_gas: GOOD.limit[1] + 1,
                block_gas_limit: GOOD.limit[1],
            },
        ),
        (
            "rule 4: max_forced_tx is above max_tx (dimension 0)",
            Raw {
                forced: [GOOD.max_tx[0] + 1, GOOD.forced[1]],
                ..GOOD
            },
            InvalidFeeParams::MaxForcedTxGasAboveMaxTxGas {
                dimension: 0,
                max_forced_tx_gas: GOOD.max_tx[0] + 1,
                max_tx_gas: GOOD.max_tx[0],
            },
        ),
        (
            "rule 5: max_tx is below the minimum (dimension 0)",
            Raw {
                max_tx: [min[0] - 1, GOOD.max_tx[1]],
                forced: [0, GOOD.forced[1]],
                ..GOOD
            },
            InvalidFeeParams::MaxTxGasBelowMinimum {
                dimension: 0,
                max_tx_gas: min[0] - 1,
                minimum: min[0],
            },
        ),
        (
            "rule 5: max_tx is zero (dimension 1)",
            Raw {
                max_tx: [GOOD.max_tx[0], 0],
                forced: [GOOD.forced[0], 0],
                ..GOOD
            },
            InvalidFeeParams::MaxTxGasBelowMinimum {
                dimension: 1,
                max_tx_gas: 0,
                minimum: min[1],
            },
        ),
        (
            "rule 7: max_forced_tx is below the minimum (dimension 0)",
            Raw {
                forced: [forced_min[0] - 1, GOOD.forced[1]],
                ..GOOD
            },
            InvalidFeeParams::MaxForcedTxGasBelowMinimum {
                dimension: 0,
                max_forced_tx_gas: forced_min[0] - 1,
                minimum: forced_min[0],
            },
        ),
        (
            "rule 7: max_forced_tx is zero (dimension 1)",
            Raw {
                forced: [GOOD.forced[0], 0],
                ..GOOD
            },
            InvalidFeeParams::MaxForcedTxGasBelowMinimum {
                dimension: 1,
                max_forced_tx_gas: 0,
                minimum: forced_min[1],
            },
        ),
        (
            "rule 6: the floor is 0 (dimension 1)",
            Raw {
                floor: [GOOD.floor[0], 0],
                ..GOOD
            },
            InvalidFeeParams::ZeroMinBaseFee { dimension: 1 },
        ),
        (
            "rule 6: the floor is above the cap (dimension 0)",
            Raw {
                floor: [cap[0].0 + 1, GOOD.floor[1]],
                ..GOOD
            },
            InvalidFeeParams::MinBaseFeeAboveMaximum {
                dimension: 0,
                min_base_fee_per_gas: Amount::new(cap[0].0 + 1),
                maximum: cap[0],
            },
        ),
        (
            "rule 6: the floor is above the cap (dimension 1)",
            Raw {
                floor: [GOOD.floor[0], cap[1].0 + 1],
                ..GOOD
            },
            InvalidFeeParams::MinBaseFeeAboveMaximum {
                dimension: 1,
                min_base_fee_per_gas: Amount::new(cap[1].0 + 1),
                maximum: cap[1],
            },
        ),
        (
            "rule 6: the floor is u128::MAX (dimension 1)",
            Raw {
                floor: [GOOD.floor[0], u128::MAX],
                ..GOOD
            },
            InvalidFeeParams::MinBaseFeeAboveMaximum {
                dimension: 1,
                min_base_fee_per_gas: Amount::new(u128::MAX),
                maximum: cap[1],
            },
        ),
    ];
    for (name, raw, expected) in cases {
        assert_eq!(raw.build(), Err(expected), "{name}: new");
        let error = borsh::from_slice::<Params>(&raw.bytes()).unwrap_err();
        assert_eq!(
            error.kind(),
            borsh::io::ErrorKind::InvalidData,
            "{name}: borsh"
        );
        assert_eq!(
            error.to_string(),
            expected.to_string(),
            "{name}: borsh message"
        );
        let error = serde_json::from_str::<Params>(&raw.json()).unwrap_err();
        assert!(
            error.to_string().contains(&expected.to_string()),
            "{name}: json: {error}"
        );
    }
    // The boundaries are valid: a limit equal to E, max_tx equal to the limit and the minimum,
    // forced equal to max_tx, a floor of 1.
    let edge = Raw {
        limit: [min[0], min[1]],
        max_tx: min,
        forced: min,
        floor: [1, 1],
        d: 1,
        e: 255,
        burn: 100,
    };
    let params = edge.build().unwrap();
    assert_eq!(borsh::from_slice::<Params>(&edge.bytes()).unwrap(), params);
    assert_eq!(
        serde_json::from_str::<Params>(&edge.json()).unwrap(),
        params
    );
    // Rule 7's floor itself is valid, in each dimension.
    let at_forced_floor = Raw {
        forced: forced_min,
        ..GOOD
    };
    let params = at_forced_floor.build().unwrap();
    assert_eq!(
        borsh::from_slice::<Params>(&at_forced_floor.bytes()).unwrap(),
        params
    );
    assert_eq!(
        serde_json::from_str::<Params>(&at_forced_floor.json()).unwrap(),
        params
    );
    // The cap itself is valid, in each dimension (the cap + 1 cases above are rejected).
    for floor in [[cap[0].0, 1], [1, cap[1].0], [cap[0].0, cap[1].0]] {
        let at_cap = Raw { floor, ..GOOD };
        let params = at_cap.build().unwrap();
        assert_eq!(
            borsh::from_slice::<Params>(&at_cap.bytes()).unwrap(),
            params
        );
        assert_eq!(
            serde_json::from_str::<Params>(&at_cap.json()).unwrap(),
            params
        );
    }
    // A burn share above 100 is not a `Percent`: rejected at decode (it cannot reach `new`).
    let bad_burn = Raw { burn: 101, ..GOOD };
    assert!(borsh::from_slice::<Params>(&bad_burn.bytes()).is_err());
    assert!(serde_json::from_str::<Params>(&bad_burn.json()).is_err());
}

/// A call or a genesis config carrying invalid parameters does not decode: the module never
/// sees it (borsh and JSON), and a valid one does.
#[test]
fn invalid_params_never_reach_a_call() {
    let tag_and_height = |bytes: Vec<u8>| {
        let mut call = vec![0];
        call.extend(bytes);
        call.extend(5u64.to_le_bytes());
        call
    };
    let good = tag_and_height(GOOD.bytes());
    assert_eq!(
        borsh::from_slice::<CallMessage<S>>(&good).unwrap(),
        set(GOOD.build().unwrap(), 5)
    );
    assert!(
        borsh::from_slice::<CallMessage<S>>(&tag_and_height(Raw { d: 0, ..GOOD }.bytes())).is_err()
    );
    assert!(
        borsh::from_slice::<CallMessage<S>>(&tag_and_height(
            Raw {
                floor: [0, 1],
                ..GOOD
            }
            .bytes()
        ))
        .is_err()
    );
    let json = |raw: Raw| {
        format!(
            r#"{{"set_fee_params":{{"params":{},"activate_at":5}}}}"#,
            raw.json()
        )
    };
    assert_eq!(
        serde_json::from_str::<CallMessage<S>>(&json(GOOD)).unwrap(),
        set(GOOD.build().unwrap(), 5)
    );
    assert!(serde_json::from_str::<CallMessage<S>>(&json(Raw { e: 0, ..GOOD })).is_err());
}
