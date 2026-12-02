//! The order a runtime runs its modules' genesis in: every module after the modules it depends
//! on ([`sort_values_by_modules_dependencies`]).

use std::collections::BTreeMap;
use std::fmt;

use crate::{ErrorContext, ErrorDetail, ModuleId, ModuleInfo, StateItem, err_detail};

/// A module named by its discriminant and its name ([`ModuleInfo::DISCRIMINANT`],
/// [`ModuleInfo::NAME`]). Shown as `` `name` (discriminant) ``.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ModuleKey {
    /// The module's discriminant.
    pub discriminant: u8,
    /// The module's name.
    pub name: &'static str,
}

impl fmt::Display for ModuleKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "`{}` ({})", self.name, self.discriminant)
    }
}

/// A module as a value: [`ModuleInfo`]'s constants (discriminant, name, identity, state layout,
/// the descriptors of the modules it holds) and its Rust type's name. For code that handles
/// modules of different types together: the runtime's layout check
/// ([`check_layout`](crate::check_layout), [`validate_layout`](crate::validate_layout)) and the
/// dependency sort.
///
/// Descriptors are recursive: a module's [`dependencies`](Self::dependencies) are the full
/// descriptors of the modules it holds, so the layout check can compare a held module with the
/// runtime's module of the same discriminant and name deeply, not by the pair alone. A module
/// type cannot hold itself, and descriptors that depend on each other in a cycle fail to compile
/// (a cycle in constant evaluation, E0391).
///
/// Two descriptors are equal when their keys, identities, state layouts, dependencies (deeply)
/// and type names are. ([`ModuleInfo`] has associated constants, so it cannot be a trait object;
/// upstream sorted `&dyn ModuleInfo`s.)
#[derive(Clone, Copy)]
pub struct ModuleDescriptor {
    key: ModuleKey,
    identity: &'static str,
    state_layout: &'static [StateItem],
    dependencies: &'static [ModuleDescriptor],
    /// `core::any::type_name` of the module type (not a `const fn`, so a pointer: the layout
    /// check compares type names at run time only).
    type_name: fn() -> &'static str,
}

impl ModuleDescriptor {
    /// The descriptor of `M`.
    pub const fn of<M: ModuleInfo>() -> Self {
        Self {
            key: ModuleKey {
                discriminant: M::DISCRIMINANT,
                name: M::NAME,
            },
            identity: M::IDENTITY,
            state_layout: M::STATE_LAYOUT,
            dependencies: M::DEPENDENCIES,
            type_name: core::any::type_name::<M>,
        }
    }

    /// A descriptor built by hand (documentation, tests): the module `(discriminant, name)`,
    /// holding the modules `dependencies`, with an empty identity, no state items and an empty
    /// type name. [`with_identity`](Self::with_identity) and
    /// [`with_state_layout`](Self::with_state_layout) set the others. A runtime's descriptors
    /// come from [`of`](Self::of).
    pub const fn new(
        discriminant: u8,
        name: &'static str,
        dependencies: &'static [ModuleDescriptor],
    ) -> Self {
        Self {
            key: ModuleKey { discriminant, name },
            identity: "",
            state_layout: &[],
            dependencies,
            type_name: no_type_name,
        }
    }

    /// This descriptor with the identity `identity`.
    #[must_use]
    pub const fn with_identity(self, identity: &'static str) -> Self {
        Self { identity, ..self }
    }

    /// This descriptor with the state items `state_layout`.
    #[must_use]
    pub const fn with_state_layout(self, state_layout: &'static [StateItem]) -> Self {
        Self {
            state_layout,
            ..self
        }
    }

    /// This descriptor with the type name `type_name()` (tests of the run-time check).
    #[cfg(test)]
    #[must_use]
    pub(crate) const fn with_type_name(self, type_name: fn() -> &'static str) -> Self {
        Self { type_name, ..self }
    }

    /// The module's discriminant and name.
    pub const fn key(&self) -> ModuleKey {
        self.key
    }

    /// The module's identity ([`ModuleInfo::IDENTITY`]).
    pub const fn identity(&self) -> &'static str {
        self.identity
    }

    /// The module's state items ([`ModuleInfo::STATE_LAYOUT`]).
    pub const fn state_layout(&self) -> &'static [StateItem] {
        self.state_layout
    }

    /// The descriptors of the modules it holds ([`ModuleInfo::DEPENDENCIES`]).
    pub const fn dependencies(&self) -> &'static [ModuleDescriptor] {
        self.dependencies
    }

    /// The name of the module's Rust type (`core::any::type_name`, generic arguments included;
    /// empty for a descriptor built by [`new`](Self::new)). Only for comparing within one build:
    /// it is not a stable identifier.
    pub fn type_name(&self) -> &'static str {
        (self.type_name)()
    }

    /// The module's id ([`ModuleId::from_name`] of its name).
    pub fn id(&self) -> ModuleId {
        ModuleId::from_name(self.key.name)
    }
}

/// The type name of a descriptor built by hand.
fn no_type_name() -> &'static str {
    ""
}

impl PartialEq for ModuleDescriptor {
    fn eq(&self, other: &Self) -> bool {
        self.key == other.key
            && self.identity == other.identity
            && self.state_layout == other.state_layout
            && self.dependencies == other.dependencies
            && self.type_name() == other.type_name()
    }
}

impl Eq for ModuleDescriptor {}

impl fmt::Debug for ModuleDescriptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ModuleDescriptor")
            .field("key", &self.key)
            .field("identity", &self.identity)
            .field("state_layout", &self.state_layout)
            .field("dependencies", &self.dependencies)
            .field("type_name", &self.type_name())
            .finish()
    }
}

/// Why modules cannot be sorted by their dependencies.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DependencyError {
    /// Two modules have the same discriminant (or a module is listed twice).
    #[error("modules {first} and {second} have the same discriminant")]
    DuplicateDiscriminant {
        /// The module listed first.
        first: ModuleKey,
        /// The module listed later.
        second: ModuleKey,
    },
    /// Two modules have the same name.
    #[error("modules {first} and {second} have the same name")]
    DuplicateName {
        /// The module listed first.
        first: ModuleKey,
        /// The module listed later.
        second: ModuleKey,
    },
    /// A module depends on a module that is not among them: no module has that discriminant,
    /// or the one that does has another name.
    #[error("module {module} depends on {dependency}, which is not one of the modules")]
    MissingDependency {
        /// The dependent module.
        module: ModuleKey,
        /// The dependency.
        dependency: ModuleKey,
    },
    /// Modules depend on each other in a cycle: each depends on the next, the last on the
    /// first.
    #[error("cyclic dependency of length {}: {}", .cycle.len(), CyclePath(.cycle))]
    Cycle {
        /// The modules of the cycle.
        cycle: Vec<ModuleKey>,
    },
}

/// `{"error_code": "invalid_module_dependencies", "message": …}`, so the runtime's genesis can
/// return it as a [`ModuleError`](crate::ModuleError).
impl ErrorDetail for DependencyError {
    fn error_detail(&self) -> Result<ErrorContext, Box<dyn std::error::Error + Send + Sync>> {
        Ok(err_detail!({
            "error_code": "invalid_module_dependencies",
            "message": self.to_string(),
        })?)
    }
}

/// Shows a cycle as `` `a` (1) -> `b` (2) -> `a` (1) ``.
struct CyclePath<'a>(&'a [ModuleKey]);

impl fmt::Display for CyclePath<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for module in self.0 {
            write!(f, "{module} -> ")?;
        }
        match self.0.first() {
            Some(first) => write!(f, "{first}"),
            None => Ok(()),
        }
    }
}

/// Orders the values of `modules` (one per module) so that each module's value comes after the
/// values of the modules it depends on; otherwise in the given order (a depth-first walk of the
/// modules in that order, each module's dependencies in the order it lists them). The runtime's
/// genesis runs the modules in this order.
///
/// Dependencies are matched by discriminant and name only: the runtime's layout check
/// ([`validate_layout`](crate::validate_layout), which genesis runs first) compares the rest.
/// So a cycle reaches this function only from descriptors that disagree with each other (a
/// descriptor's dependency differs from the module listed with that key), which the layout
/// check rejects; it is still detected here.
///
/// Deterministic: it uses no hash collections (upstream's used `HashMap`/`HashSet`), and the
/// order depends only on the input.
///
/// # Errors
/// - two modules have the same discriminant or the same name (checked first: upstream
///   checked duplicates only after sorting, and its map kept only one of them);
/// - a dependency `(discriminant, name)` is not exactly one of the modules;
/// - a cycle.
pub fn sort_values_by_modules_dependencies<V>(
    modules: Vec<(ModuleDescriptor, V)>,
) -> Result<Vec<V>, DependencyError> {
    let (descriptors, values): (Vec<ModuleDescriptor>, Vec<V>) = modules.into_iter().unzip();

    let mut by_discriminant: BTreeMap<u8, usize> = BTreeMap::new();
    let mut by_name: BTreeMap<&str, usize> = BTreeMap::new();
    for (index, descriptor) in descriptors.iter().enumerate() {
        let key = descriptor.key;
        if let Some(&first) = by_discriminant.get(&key.discriminant) {
            return Err(DependencyError::DuplicateDiscriminant {
                first: descriptors[first].key,
                second: key,
            });
        }
        if let Some(&first) = by_name.get(key.name) {
            return Err(DependencyError::DuplicateName {
                first: descriptors[first].key,
                second: key,
            });
        }
        by_discriminant.insert(key.discriminant, index);
        by_name.insert(key.name, index);
    }

    let mut walk = Walk {
        descriptors: &descriptors,
        by_discriminant: &by_discriminant,
        visited: vec![false; descriptors.len()],
        path: Vec::new(),
        sorted: Vec::with_capacity(descriptors.len()),
    };
    for index in 0..descriptors.len() {
        walk.visit(index)?;
    }

    // Every module is visited once, so `sorted` holds each index exactly once.
    let sorted = walk.sorted;
    debug_assert_eq!(sorted.len(), values.len());
    let mut values: Vec<Option<V>> = values.into_iter().map(Some).collect();
    Ok(sorted
        .into_iter()
        .filter_map(|index| values.get_mut(index).and_then(Option::take))
        .collect())
}

/// The depth-first walk of [`sort_values_by_modules_dependencies`].
struct Walk<'a> {
    descriptors: &'a [ModuleDescriptor],
    by_discriminant: &'a BTreeMap<u8, usize>,
    /// Modules whose walk has started (finished, or on `path`).
    visited: Vec<bool>,
    /// The modules being walked, each a dependency of the one before.
    path: Vec<usize>,
    /// The modules walked, each after its dependencies.
    sorted: Vec<usize>,
}

impl Walk<'_> {
    /// Walks `index`'s dependencies, then adds it. The recursion is at most as deep as the
    /// number of modules (at most 256: their discriminants are distinct).
    fn visit(&mut self, index: usize) -> Result<(), DependencyError> {
        if let Some(position) = self.path.iter().position(|&i| i == index) {
            let cycle = self.path[position..]
                .iter()
                .map(|&i| self.descriptors[i].key)
                .collect();
            return Err(DependencyError::Cycle { cycle });
        }
        if self.visited[index] {
            return Ok(());
        }
        self.visited[index] = true;
        self.path.push(index);
        let descriptor = self.descriptors[index];
        for held in descriptor.dependencies {
            let key = held.key;
            let dependency = self
                .by_discriminant
                .get(&key.discriminant)
                .copied()
                .filter(|&i| self.descriptors[i].key.name == key.name)
                .ok_or(DependencyError::MissingDependency {
                    module: descriptor.key,
                    dependency: key,
                })?;
            self.visit(dependency)?;
        }
        self.path.pop();
        self.sorted.push(index);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    /// The module `(discriminant, name)` depending on the modules `dependencies`, each a stub
    /// descriptor with that key and no dependencies. Matched by key, as the sort does; stubs also
    /// make cycles expressible (descriptors of real modules cannot form one: they would not
    /// compile).
    fn module(
        discriminant: u8,
        name: &'static str,
        dependencies: &[(u8, &'static str)],
    ) -> ModuleDescriptor {
        let stubs: Vec<ModuleDescriptor> = dependencies
            .iter()
            .map(|&(discriminant, name)| ModuleDescriptor::new(discriminant, name, &[]))
            .collect();
        ModuleDescriptor::new(discriminant, name, stubs.leak())
    }

    const A: (u8, &str) = (1, "a");
    const B: (u8, &str) = (2, "b");
    const D: (u8, &str) = (4, "d");
    const E: (u8, &str) = (5, "e");

    fn key((discriminant, name): (u8, &'static str)) -> ModuleKey {
        ModuleKey { discriminant, name }
    }

    // Upstream's dependency sort tests (`test_sorting_modules*`), on descriptors.

    #[test]
    fn sorting_modules() {
        let a = module(1, "a", &[]);
        let b = module(2, "b", &[A]);
        let c = module(3, "c", &[A, B]);
        let sorted = sort_values_by_modules_dependencies(vec![(b, 2), (c, 3), (a, 1)]).unwrap();
        assert_eq!(sorted, [1, 2, 3]);
    }

    #[test]
    fn sorting_modules_missing_module() {
        let b = module(2, "b", &[A]);
        let c = module(3, "c", &[A, B]);
        let error = sort_values_by_modules_dependencies(vec![(b, 2), (c, 3)]).unwrap_err();
        assert_eq!(
            error,
            DependencyError::MissingDependency {
                module: key(B),
                dependency: key(A),
            }
        );
        assert_eq!(
            error.to_string(),
            "module `b` (2) depends on `a` (1), which is not one of the modules"
        );
    }

    #[test]
    fn sorting_modules_cycle() {
        let a = module(1, "a", &[]);
        let b = module(2, "b", &[A]);
        let d = module(4, "d", &[E]);
        let e = module(5, "e", &[A, D]);
        let error =
            sort_values_by_modules_dependencies(vec![(b, 2), (d, 3), (a, 1), (e, 4)]).unwrap_err();
        assert_eq!(
            error,
            DependencyError::Cycle {
                cycle: vec![key(D), key(E)],
            }
        );
        assert_eq!(
            error.to_string(),
            "cyclic dependency of length 2: `d` (4) -> `e` (5) -> `d` (4)"
        );
    }

    #[test]
    fn sorting_modules_duplicate() {
        let a = module(1, "a", &[]);
        let b = module(2, "b", &[A]);
        let a2 = module(1, "a", &[]);
        let error = sort_values_by_modules_dependencies(vec![(b, 3), (a, 1), (a2, 2)]).unwrap_err();
        assert_eq!(
            error,
            DependencyError::DuplicateDiscriminant {
                first: key(A),
                second: key(A),
            }
        );
        assert_eq!(
            error.to_string(),
            "modules `a` (1) and `a` (1) have the same discriminant"
        );
    }

    // New.

    /// Names and discriminants are unique separately; a dependency must match both.
    #[test]
    fn duplicate_name_and_mismatched_dependency() {
        let error = sort_values_by_modules_dependencies(vec![
            (module(1, "a", &[]), ()),
            (module(2, "a", &[]), ()),
        ])
        .unwrap_err();
        assert_eq!(
            error,
            DependencyError::DuplicateName {
                first: key(A),
                second: key((2, "a")),
            }
        );
        assert_eq!(
            error.to_string(),
            "modules `a` (1) and `a` (2) have the same name"
        );

        // `b` depends on discriminant 1 under another name: it would alias `a`'s prefixes.
        let error = sort_values_by_modules_dependencies(vec![
            (module(1, "a", &[]), ()),
            (module(2, "b", &[(1, "other")]), ()),
        ])
        .unwrap_err();
        assert_eq!(
            error,
            DependencyError::MissingDependency {
                module: key(B),
                dependency: key((1, "other")),
            }
        );
        // And on name `a` under another discriminant.
        let error = sort_values_by_modules_dependencies(vec![
            (module(1, "a", &[]), ()),
            (module(2, "b", &[(3, "a")]), ()),
        ])
        .unwrap_err();
        assert!(matches!(error, DependencyError::MissingDependency { .. }));
    }

    /// A module depending on itself is a cycle of length 1; independent modules keep their
    /// order; no modules sort to nothing.
    #[test]
    fn self_dependency_order_and_empty() {
        let error =
            sort_values_by_modules_dependencies(vec![(module(1, "a", &[A]), ())]).unwrap_err();
        assert_eq!(
            error,
            DependencyError::Cycle {
                cycle: vec![key(A)],
            }
        );
        assert_eq!(
            error.to_string(),
            "cyclic dependency of length 1: `a` (1) -> `a` (1)"
        );

        let independent = (1..=5).map(|d| (module(d, NAMES[usize::from(d)], &[]), d));
        assert_eq!(
            sort_values_by_modules_dependencies(independent.rev().collect()).unwrap(),
            [5, 4, 3, 2, 1]
        );
        assert!(
            sort_values_by_modules_dependencies(Vec::<(ModuleDescriptor, ())>::new())
                .unwrap()
                .is_empty()
        );
    }

    /// Distinct names for generated modules: module `d` is `NAMES[d]`.
    const NAMES: [&str; 9] = ["m0", "m1", "m2", "m3", "m4", "m5", "m6", "m7", "m8"];

    /// Every dependency set of 8 modules where module `d` depends only on modules below it
    /// (one bit per possible dependency), in a shuffled order.
    fn acyclic() -> impl Strategy<Value = Vec<ModuleDescriptor>> {
        (
            proptest::collection::vec(any::<u8>(), 8),
            Just((1..=8).collect::<Vec<u8>>()).prop_shuffle(),
        )
            .prop_map(|(bits, order)| {
                order
                    .into_iter()
                    .map(|d| {
                        let dependencies: Vec<(u8, &'static str)> = (1..d)
                            .filter(|&below| bits[usize::from(d - 1)] & (1 << (below - 1)) != 0)
                            .map(|below| (below, NAMES[usize::from(below)]))
                            .collect();
                        module(d, NAMES[usize::from(d)], &dependencies)
                    })
                    .collect()
            })
    }

    proptest! {
        /// Acyclic dependencies always sort; every value comes out once, after its
        /// dependencies' values.
        #[test]
        fn sorted_values_respect_dependencies(modules in acyclic()) {
            let input: Vec<_> = modules.iter().map(|m| (*m, m.key().discriminant)).collect();
            let sorted = sort_values_by_modules_dependencies(input).unwrap();
            let mut seen = sorted.clone();
            seen.sort_unstable();
            prop_assert_eq!(seen, (1..=8).collect::<Vec<u8>>());
            for module in &modules {
                let position = |d: u8| sorted.iter().position(|&v| v == d).unwrap();
                for dependency in module.dependencies() {
                    prop_assert!(
                        position(dependency.key().discriminant)
                            < position(module.key().discriminant)
                    );
                }
            }
        }
    }

    #[test]
    fn dependency_error_detail() {
        let error = DependencyError::Cycle {
            cycle: vec![key(A)],
        };
        let detail = crate::ModuleError::from(error.clone())
            .error_detail()
            .unwrap();
        assert_eq!(detail["error_code"], "invalid_module_dependencies");
        assert_eq!(detail["message"], error.to_string());
    }

    #[test]
    fn descriptor_of_module_info() {
        assert_eq!(module(1, "bank", &[]).id(), ModuleId::from_name("bank"));
        assert_eq!(
            module(7, "x", &[A]).dependencies(),
            &[ModuleDescriptor::new(1, "a", &[])]
        );
        assert_eq!(module(7, "x", &[]).key(), key((7, "x")));
    }

    /// A hand-built descriptor has an empty identity, no state items and an empty type name;
    /// equality covers every part, dependencies deeply.
    #[test]
    fn descriptor_parts_and_equality() {
        const ITEMS: &[StateItem] = &[StateItem::new(0, "total")];
        let bank = ModuleDescriptor::new(1, "bank", &[]);
        assert_eq!(bank.identity(), "");
        assert_eq!(bank.state_layout(), &[]);
        assert_eq!(bank.type_name(), "");

        let with = bank.with_identity("bank@1::Bank").with_state_layout(ITEMS);
        assert_eq!(with.identity(), "bank@1::Bank");
        assert_eq!(with.state_layout(), ITEMS);
        assert_eq!(with.key(), bank.key());
        assert_ne!(with, bank);
        assert_ne!(bank.with_identity("other"), bank);
        assert_ne!(bank.with_state_layout(ITEMS), bank);
        assert_ne!(bank.with_type_name(|| "Bank<u32>"), bank);
        assert_eq!(bank.with_type_name(|| "Bank<u32>").type_name(), "Bank<u32>");

        // A difference two levels down.
        const GHOST: ModuleDescriptor = ModuleDescriptor::new(77, "ghost", &[]);
        const FAKE_BANK: ModuleDescriptor = ModuleDescriptor::new(1, "bank", &[GHOST]);
        const BANK: ModuleDescriptor = ModuleDescriptor::new(1, "bank", &[]);
        assert_ne!(
            ModuleDescriptor::new(2, "accounts", &[FAKE_BANK]),
            ModuleDescriptor::new(2, "accounts", &[BANK])
        );
        assert_eq!(
            ModuleDescriptor::new(2, "accounts", &[BANK]),
            ModuleDescriptor::new(2, "accounts", &[BANK])
        );
        assert!(format!("{BANK:?}").contains("type_name: \"\""));
    }
}
