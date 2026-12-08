//! The module's genesis: the mode is Operator, nothing is pending, no switch has happened.

mod common;

use common::*;
use selendra_modules_api::OperatingMode;

#[test]
fn genesis_writes_operator() {
    let mut runner = runner();
    assert_eq!(mode(&mut runner), OperatingMode::Operator);
    assert_eq!(pending(&mut runner), None);
    assert_eq!(outcome(&mut runner), None);
}

/// The mode does not depend on the provers: with none, it is Operator as well.
#[test]
fn genesis_without_provers_is_operator() {
    let mut runner = selendra_modules_api::test_utils::TestRunner::<S, Rt<S>>::new(
        Rt::default(),
        &config_with(vec![]),
    )
    .unwrap();
    assert_eq!(mode(&mut runner), OperatingMode::Operator);
}
