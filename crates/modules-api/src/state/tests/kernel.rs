//! The kernel's accessor and [`VersionedStateValue`].

use selendra_state::metered::MAX_STATE_VALUE_SIZE;
use selendra_state::{
    AccessoryStateValue, Kernel, KernelStateMap, Namespace, SlotKey, SlotValue, StateWriter,
    UnmeteredTarget,
};

use super::*;
use crate::{
    KernelStateAccessor, ModuleId, ModuleInfo, PrivilegedKernelAccessor, Spec, VersionedStateValue,
};

const PREFIX: Prefix = Prefix::new(200, 0);

fn versioned() -> VersionedStateValue<u64> {
    VersionedStateValue::with_codec(PREFIX, BorshCodec)
}

fn at(true_slot: u64, visible: u64) -> CheckpointVersions {
    CheckpointVersions {
        true_slot_number: SlotNumber::new(true_slot),
        ..versions(visible, 2)
    }
}

/// A checkpoint at true slot `true_slot` and visible slot `visible`.
fn checkpoint(storage: TestStorage, true_slot: u64, visible: u64) -> SpecCheckpoint<S> {
    let mut checkpoint = MockKernel::checkpoint(storage, ArrayWitness::default());
    MockKernel::advance(&mut checkpoint, at(true_slot, visible));
    checkpoint
}

fn get_at(state: &mut (impl VersionReader + StateReader<Kernel>), slot: u64) -> Option<u64> {
    versioned()
        .get(&SlotNumber::new(slot), state)
        .unwrap_or_else(|_| panic!("the read failed"))
}

#[test]
fn kernel_accessor_has_the_true_slot() {
    let mut checkpoint = checkpoint(storage(), 5, 3);
    let kernel = KernelStateAccessor::<S>::new(&mut checkpoint);
    assert_eq!(
        kernel.max_allowed_slot_number_to_access(),
        SlotNumber::new(5)
    );
    assert_eq!(kernel.true_slot_number(), SlotNumber::new(5));
    assert_eq!(
        kernel.current_visible_slot_number(),
        VisibleSlotNumber::new_dangerous(3)
    );
    assert_eq!(kernel.rollup_height_to_access(), RollupHeight::new(2));
    assert!(format!("{kernel:?}").contains("true_slot_number"));
    assert!(!format!("{:?}", BlockState::<S>::new(&mut checkpoint)).contains("true_slot"));

    let mut kernel = KernelStateAccessor::<S>::new(&mut checkpoint);
    MockKernel::write_versions(&mut kernel, at(6, 4));
    assert_eq!(kernel.true_slot_number(), SlotNumber::new(5));
    kernel.refresh_versions(MockKernel::read_versions);
    assert_eq!(kernel.true_slot_number(), SlotNumber::new(6));
    assert_eq!(
        kernel.max_allowed_slot_number_to_access(),
        SlotNumber::new(6)
    );
    assert_eq!(checkpoint.versions(), at(6, 4));
}

#[test]
fn kernel_accessor_writes_land_in_the_checkpoint() {
    let mut checkpoint = checkpoint(storage(), 5, 3);
    let accessory = || AccessoryStateValue::<u64>::with_codec(Prefix::new(9, 0), BorshCodec);
    let mut kernel = KernelStateAccessor::<S>::new(&mut checkpoint);
    let Ok(user) = map().get(&1, &mut kernel);
    assert_eq!(user, Some(10));
    let Ok(()) = kernel_map().set(&1, &101, &mut kernel);
    let Ok(()) = accessory().set(&7, &mut kernel);

    let Ok(value) = kernel_map().get(&1, &mut checkpoint);
    assert_eq!(value, Some(101));
    let (_, delta, _) = checkpoint.freeze();
    assert_eq!(delta.freeze().len(), 1);
}

#[test]
fn kernel_accessor_refuses_an_oversized_write() {
    let mut checkpoint = checkpoint(storage(), 5, 3);
    let key = kernel_map().slot_key(&1);
    let mut kernel = KernelStateAccessor::<S>::new(&mut checkpoint);
    let over = SlotValue::from(vec![0; MAX_STATE_VALUE_SIZE + 1]);
    let Ok(()) = StateWriter::<Kernel>::set(&mut kernel, &key, over);
    let Ok(value) = kernel_map().get(&1, &mut kernel);
    assert_eq!(value, Some(100));
    let refused = checkpoint.refused_writes().expect("a refused write");
    assert_eq!(
        refused.first().target,
        UnmeteredTarget::State(Namespace::Kernel)
    );
    assert_eq!(refused.first().key, key);
}

/// The kernel writes at the true slot and reads up to it; user space reads up to the visible
/// slot.
#[test]
fn versioned_value_is_gated_by_the_slot() {
    let mut checkpoint = checkpoint(TestStorage::default(), 3, 3);
    let mut kernel = KernelStateAccessor::<S>::new(&mut checkpoint);
    let Ok(()) = versioned().set_true_current(&30, &mut kernel);
    MockKernel::advance(&mut checkpoint, at(5, 3));
    let mut kernel = KernelStateAccessor::<S>::new(&mut checkpoint);
    let Ok(()) = versioned().set_true_current(&50, &mut kernel);

    let Ok(value) = versioned().get_true_current(&mut kernel);
    assert_eq!(value, Some(50));
    assert_eq!(get_at(&mut kernel, 5), Some(50));
    let Ok(value) = versioned().get_current(&mut kernel);
    assert_eq!(value, Some(30));

    let mut block = BlockState::<S>::new(&mut checkpoint);
    assert_eq!(get_at(&mut block, 5), None);
    let Ok(value) = versioned().get_current(&mut block);
    assert_eq!(value, Some(30));

    let mut ws = WorkingSet::<S>::new(TxScratchpad::new(checkpoint), meter(1_000_000));
    assert_eq!(get_at(&mut ws, 5), None);
    assert_eq!(versioned().get_current(&mut ws), Ok(Some(30)));

    let mut checkpoint = ws.finalize(Ok::<(), ()>(())).scratchpad.commit();
    MockKernel::advance(&mut checkpoint, at(5, 5));
    assert_eq!(
        get_at(&mut BlockState::<S>::new(&mut checkpoint), 5),
        Some(50)
    );
    let mut ws = WorkingSet::<S>::new(TxScratchpad::new(checkpoint), meter(1_000_000));
    assert_eq!(versioned().get_current(&mut ws), Ok(Some(50)));
}

/// Above the largest accessible slot nothing is read: no first read, no witness hint, no gas.
#[test]
fn versioned_value_above_the_maximum_makes_no_access() {
    let storage = TestStorage::default().commit_with(|state| {
        MockKernel::write_versions(state, at(5, 3));
        let mut map = KernelStateMap::<SlotNumber, u64>::with_codec(PREFIX, BorshCodec);
        let Ok(()) = map.set(&SlotNumber::new(5), &50, state);
    });
    let accesses = |read: bool| {
        let mut checkpoint = MockKernel::checkpoint(storage.clone(), ArrayWitness::default());
        if read {
            let first_reads = checkpoint.first_reads();
            assert_eq!(get_at(&mut BlockState::<S>::new(&mut checkpoint), 5), None);
            assert_eq!(
                get_at(&mut KernelStateAccessor::<S>::new(&mut checkpoint), 6),
                None
            );
            assert_eq!(checkpoint.first_reads(), first_reads);
        }
        let mut ws = WorkingSet::<S>::new(TxScratchpad::new(checkpoint), meter(1_000_000));
        if read {
            assert_eq!(gas_of(&mut ws, |s| get_at(s, 5)), (0, None));
        }
        let (accesses, _, witness) = ws.finalize(Ok::<(), ()>(())).scratchpad.commit().freeze();
        (accesses, witness.len())
    };
    assert_eq!(accesses(true), accesses(false));
}

/// At genesis the true slot is the genesis one.
#[test]
fn versioned_value_at_genesis() {
    let mut genesis = GenesisStateAccessor::<S>::new(MockKernel::checkpoint(
        TestStorage::default(),
        ArrayWitness::default(),
    ))
    .expect("at genesis");
    assert_eq!(genesis.true_slot_number(), SlotNumber::GENESIS);
    versioned().set_true_current(&7, &mut genesis).unwrap();
    let mut checkpoint = genesis.finalize(Ok::<(), ()>(())).checkpoint;
    let map = KernelStateMap::<SlotNumber, u64>::with_codec(PREFIX, BorshCodec);
    let Ok(value) = map.get(&SlotNumber::GENESIS, &mut checkpoint);
    assert_eq!(value, Some(7));
}

/// The stored key is `prefix ‖ borsh(u64)`.
#[test]
fn versioned_value_key_layout() {
    let mut checkpoint = checkpoint(TestStorage::default(), 0x0102, 3);
    let mut kernel = KernelStateAccessor::<S>::new(&mut checkpoint);
    let Ok(()) = versioned().set_true_current(&1, &mut kernel);
    let (accesses, _, _) = checkpoint.freeze();
    let expected = SlotKey::try_from(vec![200, 0, 2, 1, 0, 0, 0, 0, 0, 0]).expect("a key");
    assert!(
        accesses
            .kernel
            .ordered_writes
            .iter()
            .any(|(key, _)| *key == expected)
    );
}

#[derive(ModuleInfo)]
#[module_info(discriminant = 200, name = "versioned_example")]
struct Example<S: Spec> {
    #[id]
    _id: ModuleId,
    #[state(item = 3)]
    value: VersionedStateValue<u64>,
    #[phantom]
    _spec: core::marker::PhantomData<S>,
}

#[test]
fn versioned_value_is_a_module_state_field() {
    let module = Example::<S>::default();
    assert_eq!(module.value.prefix(), &Prefix::new(200, 3));
}
