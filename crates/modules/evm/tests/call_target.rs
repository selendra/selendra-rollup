//! `CallMessage::call_target` (Phase 7 S6): what a fee sponsorship must list to pay for an EVM
//! call. A call to an address is `Contract(to)` (an `Execute` with a recipient, an `Rlp` call with
//! one); creations and the administration are `Module(15)`, the EVM's discriminant.

mod common;
#[path = "common/eth.rs"]
mod eth;

use common::{EvmModule, eth, execute_message};
use eth::{Auth, CHAIN_ID, Kind, P, TestCall, build, secret, state_with};
use selendra_evm::{
    CallMessage, CreationPolicy, EVM_MODULE_DISCRIMINANT, EvmFork, SelendraPrecompile,
};
use selendra_interface::common::{RollupHeight, SafeVec};
use selendra_modules_api::capabilities::TransactionAuthenticator;
use selendra_modules_api::{CallTarget, DispatchCall, EncodeCall, ModuleInfo};
use selendra_primitives::EthereumAddress;

const EVM: CallTarget = CallTarget::Module(15);

fn rlp_call(p: &P) -> CallMessage {
    let raw = build(p, CHAIN_ID, secret(1)).raw;
    let mut state = state_with([u64::MAX; 2]);
    let output = Auth::authenticate(&eth::baked(&raw), CHAIN_ID, &mut state).unwrap();
    let TestCall::Evm(call) = output.call else {
        panic!("not an EVM call");
    };
    call
}

/// The constant is the module's discriminant (the attribute needs a literal).
#[test]
fn the_discriminant_is_the_modules() {
    assert_eq!(EVM_MODULE_DISCRIMINANT, 15);
    assert_eq!(
        <EvmModule as ModuleInfo>::DISCRIMINANT,
        EVM_MODULE_DISCRIMINANT
    );
}

#[test]
fn an_execute_with_a_recipient_is_a_contract_target() {
    let to = eth(0x77);
    assert_eq!(
        execute_message(Some(to), 0, vec![1, 2, 3], 50_000).call_target(),
        CallTarget::Contract(to)
    );
    // A value transfer to an address that holds no code is a `Contract` target too.
    assert_eq!(
        execute_message(Some(eth(0x01)), 5, vec![], 21_000).call_target(),
        CallTarget::Contract(eth(0x01))
    );
    // The recipient alone decides: not the data, the value or the gas limit.
    assert_eq!(
        execute_message(Some(EthereumAddress::new([0; 20])), 1, vec![0; 100], 1).call_target(),
        CallTarget::Contract(EthereumAddress::new([0; 20]))
    );
}

#[test]
fn a_creation_is_the_evm_module_target() {
    assert_eq!(
        execute_message(None, 0, vec![0x60, 0x00], 100_000).call_target(),
        EVM
    );
}

#[test]
fn the_administration_is_the_evm_module_target() {
    for call in [
        CallMessage::ScheduleFork {
            fork: EvmFork::Osaka,
            activate_at: RollupHeight::new(9_999),
        },
        CallMessage::CancelFork,
        CallMessage::SetCreationPolicy {
            policy: CreationPolicy::Allowlist,
        },
        CallMessage::UpdateCreators {
            add: SafeVec::default(),
            remove: SafeVec::default(),
        },
        CallMessage::SetMaxCodeSize { bytes: 30_000 },
        CallMessage::SetCoinbase { coinbase: eth(1) },
        CallMessage::SetPrecompile {
            precompile: SelendraPrecompile::BankBalance,
            enabled: true,
        },
    ] {
        assert_eq!(call.call_target(), EVM, "{call:?}");
    }
}

#[test]
fn an_rlp_call_follows_its_recipient() {
    for kind in [Kind::Legacy, Kind::Eip2930, Kind::Eip1559] {
        let call = rlp_call(&P {
            to: Some([0x42; 20]),
            ..P::new(kind)
        });
        assert_eq!(
            call.call_target(),
            CallTarget::Contract(eth(0x42)),
            "{kind:?}"
        );
        let creation = rlp_call(&P {
            to: None,
            gas_limit: 100_000,
            data: vec![0x60, 0x00],
            ..P::new(kind)
        });
        assert_eq!(creation.call_target(), EVM, "{kind:?}");
    }
}

/// The runtime's dispatch asks the EVM's `Module::call_target`, which is the message's.
#[test]
fn the_runtimes_target_is_the_messages() {
    let to = eth(0x77);
    for message in [
        execute_message(Some(to), 0, Vec::new(), 50_000),
        execute_message(None, 0, vec![0x60, 0x00], 100_000),
    ] {
        let call = <common::Rt<common::S> as EncodeCall<EvmModule>>::to_decodable(message.clone());
        assert_eq!(
            <common::Rt<common::S> as DispatchCall>::call_target(&call),
            message.call_target()
        );
    }
}
