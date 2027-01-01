//! The Kernel-access review (`docs/kernel-access.md`) pinned: the runtime's modules that keep
//! Kernel state are exactly the reviewed ones. A module that gains Kernel state fails this test
//! until the review is updated.

use std::path::Path;

use selendra_modules_api::DispatchCall;
use selendra_modules_api::test_utils::TestSpec;
use selendra_runtime::SelendraRuntime;

const REVIEWED: [&str; 4] = [
    "fee_params",
    "sequencer_registry",
    "chain_state",
    "blob_storage",
];

/// Whether a source line declares a field of a Kernel container (not a `use`, a doc comment or
/// an accessor's bound).
fn declares_kernel_state(line: &str) -> bool {
    let line = line.trim();
    !line.starts_with("//")
        && !line.starts_with("use ")
        && [
            "KernelStateValue<",
            "KernelStateMap<",
            "KernelStateVec<",
            "VersionedStateValue<",
        ]
        .iter()
        .any(|container| {
            line.split_once(container)
                .is_some_and(|(before, _)| before.contains(": "))
        })
}

fn has_kernel_state(directory: &Path) -> bool {
    std::fs::read_dir(directory).unwrap().any(|entry| {
        let path = entry.unwrap().path();
        if path.is_dir() {
            return has_kernel_state(&path);
        }
        // The test modules are never in a node or guest build.
        path.file_name()
            .is_some_and(|name| name != "test_utils.rs" && name != "tests.rs")
            && std::fs::read_to_string(&path)
                .unwrap()
                .lines()
                .any(declares_kernel_state)
    })
}

#[test]
fn the_modules_with_kernel_state_are_the_reviewed_ones() {
    let modules = Path::new(env!("CARGO_MANIFEST_DIR")).join("../modules");
    let found: Vec<&str> = <SelendraRuntime<TestSpec> as DispatchCall>::MODULES
        .iter()
        .map(|module| module.key().name)
        .filter(|name| has_kernel_state(&modules.join(name.replace('_', "-")).join("src")))
        .collect();
    assert_eq!(found, REVIEWED);
}
