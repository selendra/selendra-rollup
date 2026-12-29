//! A runtime's layout: the rules between its modules ([`check_layout`]), checked at compile
//! time wherever the runtime is used, by its genesis, and by the node at startup
//! ([`DispatchCall`](crate::DispatchCall)'s layout check).

use std::fmt;

use crate::{
    ErrorContext, ErrorDetail, MAX_MODULE_NAME_LEN, ModuleDescriptor, ModuleKey, err_detail,
};

/// Why a runtime's modules break the layout rules (the first broken rule, in the order of the
/// modules).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayoutError {
    /// A module has the reserved discriminant `0`.
    ReservedDiscriminant {
        /// The module.
        module: ModuleKey,
    },
    /// Two modules have the same discriminant.
    DuplicateDiscriminant {
        /// The module listed first.
        first: ModuleKey,
        /// The module listed later.
        second: ModuleKey,
    },
    /// Two modules have the same name.
    DuplicateName {
        /// The module listed first.
        first: ModuleKey,
        /// The module listed later.
        second: ModuleKey,
    },
    /// A module depends on a module that has neither the discriminant nor the name of any
    /// module of the runtime.
    DependencyNotInRuntime {
        /// The dependent module.
        module: ModuleKey,
        /// The dependency.
        dependency: ModuleKey,
    },
    /// A module depends on a module whose discriminant or name is that of a module of the
    /// runtime, but not both.
    DependencyMismatch {
        /// The dependent module.
        module: ModuleKey,
        /// The dependency.
        dependency: ModuleKey,
        /// The runtime's module with the dependency's discriminant (or, if none, its name).
        runtime_module: ModuleKey,
    },
    /// A module holds a module with the discriminant and name of a module of the runtime, but
    /// not that module: another identity, state layout or dependencies ([`check_layout`]), or
    /// another type ([`validate_layout`]: e.g. other generic arguments).
    DependencyTypeMismatch {
        /// The dependent module.
        module: ModuleKey,
        /// The dependency (also the runtime module's key).
        dependency: ModuleKey,
    },
    /// A module is listed before a module it depends on, so its hooks would run first (hooks
    /// run in field order).
    DependencyAfterHolder {
        /// The dependent module.
        module: ModuleKey,
        /// The dependency, listed after it.
        dependency: ModuleKey,
    },
}

/// Checks the layout rules on a runtime's `modules`. A `const fn`: the runtime derives evaluate
/// it at compile time ([`DispatchCall`](crate::DispatchCall)'s layout check), genesis and the
/// node at run time.
///
/// Modules are numbered once ([`ModuleInfo::DISCRIMINANT`](crate::ModuleInfo::DISCRIMINANT):
/// the first byte of their state prefixes, the tag of their calls and events) and named once
/// ([`ModuleInfo::NAME`](crate::ModuleInfo::NAME)). Within a runtime:
/// - no module has the reserved discriminant `0`;
/// - no two modules have the same discriminant, nor the same name (they would write under the
///   same prefixes, or a call would decode for the first of them only);
/// - each module's dependencies ([`ModuleInfo::DEPENDENCIES`](crate::ModuleInfo::DEPENDENCIES):
///   the descriptors of the modules it holds and calls) are modules of the runtime: the
///   runtime's module with that discriminant has that name, and the held module is that module,
///   deeply (the same [identity](crate::ModuleInfo::IDENTITY), state layout and dependencies).
///   A held module is built with its own discriminant, so it writes under the prefixes of the
///   runtime module with that discriminant: one with a discriminant that no module of the
///   runtime has, or that another module has, would write under prefixes nothing else checks;
///   one of another module type with the runtime module's discriminant and name (two
///   semver-incompatible versions of one module crate, or a copy) would write under that
///   module's prefixes with its own item layout, and hold modules nothing else checks.
/// - each module's dependencies are listed before it: hooks run in the order of the modules, so
///   a held module's hooks run before its holder's (a module reading another's block values in
///   its begin hook sees those of the new block).
///
/// When a held module is the runtime's module, its own dependencies are checked as that
/// module's, so by induction the whole closure is. A constant function cannot read type names:
/// the same generic module with other type arguments (`Bank<S, A>` held, `Bank<S, B>` in the
/// runtime) has one identity, and passes here unless its layout or dependencies differ.
/// [`validate_layout`], which genesis and the node run, also compares the types.
///
/// Upstream checked only that the runtime's direct modules had distinct discriminants, at
/// genesis (never again after an upgrade), and not the modules they hold (P5-25).
///
/// ```
/// use selendra_modules_api::{LayoutError, ModuleDescriptor, ModuleKey, check_layout};
///
/// const BANK: ModuleDescriptor = ModuleDescriptor::new(1, "bank", &[]);
/// const ACCOUNTS: ModuleDescriptor = ModuleDescriptor::new(2, "accounts", &[BANK]);
/// assert_eq!(check_layout(&[BANK, ACCOUNTS]), Ok(()));
/// assert_eq!(
///     check_layout(&[ACCOUNTS, BANK]),
///     Err(LayoutError::DependencyAfterHolder {
///         module: ModuleKey { discriminant: 2, name: "accounts" },
///         dependency: ModuleKey { discriminant: 1, name: "bank" },
///     })
/// );
///
/// // Evaluated at compile time:
/// const _: () = assert!(check_layout(&[BANK, ACCOUNTS]).is_ok());
///
/// let other_bank = ModuleDescriptor::new(1, "other_bank", &[]);
/// assert_eq!(
///     check_layout(&[BANK, other_bank]),
///     Err(LayoutError::DuplicateDiscriminant {
///         first: ModuleKey { discriminant: 1, name: "bank" },
///         second: ModuleKey { discriminant: 1, name: "other_bank" },
///     })
/// );
///
/// // A held module with the bank's discriminant and name, but another module.
/// const FAKE_BANK: ModuleDescriptor = BANK.with_identity("copy@0.1.0::copy::Bank");
/// let holder = ModuleDescriptor::new(2, "accounts", &[FAKE_BANK]);
/// assert_eq!(
///     check_layout(&[BANK, holder]),
///     Err(LayoutError::DependencyTypeMismatch {
///         module: ModuleKey { discriminant: 2, name: "accounts" },
///         dependency: ModuleKey { discriminant: 1, name: "bank" },
///     })
/// );
/// ```
///
/// # Errors
/// The first rule broken, in the order of `modules`: for each module, its discriminant (`0`),
/// then whether an earlier module has its discriminant, then its name; then each module's
/// dependencies, in order. The order of the modules is checked last, once every dependency
/// passed the other rules: the first module, in order, listed before one of its dependencies.
pub const fn check_layout(modules: &[ModuleDescriptor]) -> Result<(), LayoutError> {
    let mut i = 0;
    while i < modules.len() {
        let module = modules[i].key();
        if module.discriminant == 0 {
            return Err(LayoutError::ReservedDiscriminant { module });
        }
        let mut j = 0;
        while j < i {
            let first = modules[j].key();
            if first.discriminant == module.discriminant {
                return Err(LayoutError::DuplicateDiscriminant {
                    first,
                    second: module,
                });
            }
            if str_eq(first.name, module.name) {
                return Err(LayoutError::DuplicateName {
                    first,
                    second: module,
                });
            }
            j += 1;
        }
        i += 1;
    }

    let mut i = 0;
    while i < modules.len() {
        let module = modules[i].key();
        let dependencies = modules[i].dependencies();
        let mut d = 0;
        while d < dependencies.len() {
            let held = &dependencies[d];
            let dependency = held.key();
            // The runtime's module with that discriminant, or else with that name.
            let mut by_discriminant = None;
            let mut by_name = None;
            let mut j = 0;
            while j < modules.len() {
                let candidate = modules[j].key();
                if candidate.discriminant == dependency.discriminant {
                    by_discriminant = Some(j);
                }
                if str_eq(candidate.name, dependency.name) {
                    by_name = Some(j);
                }
                j += 1;
            }
            let runtime_module = match (by_discriminant, by_name) {
                (Some(found), _) | (None, Some(found)) => &modules[found],
                (None, None) => {
                    return Err(LayoutError::DependencyNotInRuntime { module, dependency });
                }
            };
            let runtime_key = runtime_module.key();
            if runtime_key.discriminant != dependency.discriminant
                || !str_eq(runtime_key.name, dependency.name)
            {
                return Err(LayoutError::DependencyMismatch {
                    module,
                    dependency,
                    runtime_module: runtime_key,
                });
            }
            if !same_module(held, runtime_module) {
                return Err(LayoutError::DependencyTypeMismatch { module, dependency });
            }
            d += 1;
        }
        i += 1;
    }

    // Every dependency is a module of the runtime (above): it must not be listed at or after its
    // holder.
    let mut i = 0;
    while i < modules.len() {
        let module = modules[i].key();
        let dependencies = modules[i].dependencies();
        let mut d = 0;
        while d < dependencies.len() {
            let dependency = dependencies[d].key();
            let mut j = i;
            while j < modules.len() {
                if modules[j].key().discriminant == dependency.discriminant {
                    return Err(LayoutError::DependencyAfterHolder { module, dependency });
                }
                j += 1;
            }
            d += 1;
        }
        i += 1;
    }
    Ok(())
}

/// [`check_layout`], then the types: each held module's Rust type (`core::any::type_name`, generic
/// arguments included) is the type of the runtime's module with its discriminant and name. Not a
/// `const fn` (type names are not available to constant evaluation), so it runs at run time:
/// [`DispatchCall::validate_layout`](crate::DispatchCall::validate_layout), which genesis calls
/// and the node calls at startup.
///
/// One level is enough: a held module of the runtime module's type has that module's
/// dependencies, which are checked as the runtime module's.
///
/// # Errors
/// The first error of [`check_layout`]; else the first held module, in the order of `modules`
/// and their dependencies, whose type is not the runtime module's
/// ([`LayoutError::DependencyTypeMismatch`]).
pub fn validate_layout(modules: &[ModuleDescriptor]) -> Result<(), LayoutError> {
    check_layout(modules)?;
    for runtime_module in modules {
        for held in runtime_module.dependencies() {
            let dependency = held.key();
            // `check_layout` found the runtime module with this key.
            let same_type = modules
                .iter()
                .find(|candidate| candidate.key() == dependency)
                .is_some_and(|candidate| candidate.type_name() == held.type_name());
            if !same_type {
                return Err(LayoutError::DependencyTypeMismatch {
                    module: runtime_module.key(),
                    dependency,
                });
            }
        }
    }
    Ok(())
}

/// Whether `a` and `b` describe the same module, in a `const fn`: the same key, identity, state
/// layout and dependencies (deeply). Type names are compared at run time only
/// ([`validate_layout`]).
const fn same_module(a: &ModuleDescriptor, b: &ModuleDescriptor) -> bool {
    let (key_a, key_b) = (a.key(), b.key());
    if key_a.discriminant != key_b.discriminant
        || !str_eq(key_a.name, key_b.name)
        || !str_eq(a.identity(), b.identity())
    {
        return false;
    }
    let (items_a, items_b) = (a.state_layout(), b.state_layout());
    if items_a.len() != items_b.len() {
        return false;
    }
    let mut i = 0;
    while i < items_a.len() {
        if items_a[i].item() != items_b[i].item() || !str_eq(items_a[i].name(), items_b[i].name()) {
            return false;
        }
        i += 1;
    }
    let (held_a, held_b) = (a.dependencies(), b.dependencies());
    if held_a.len() != held_b.len() {
        return false;
    }
    let mut i = 0;
    while i < held_a.len() {
        if !same_module(&held_a[i], &held_b[i]) {
            return false;
        }
        i += 1;
    }
    true
}

/// [`check_layout`], panicking with the error's message: the runtime derives' compile-time
/// check (a panic in const evaluation is a compile error, E0080, with this message), through
/// [`DispatchCall`](crate::DispatchCall)'s hidden `__CHECK_LAYOUT`.
pub(crate) const fn assert_layout(modules: &[ModuleDescriptor]) {
    if let Err(error) = check_layout(modules) {
        let mut message = Message::new();
        message.push("invalid runtime layout: ");
        error.write(&mut message);
        panic!("{}", message.as_str());
    }
}

impl LayoutError {
    /// Writes the error's message (also its `Display`), in a `const fn`, so the compile-time
    /// check reports the same text.
    const fn write(&self, message: &mut Message) {
        match *self {
            Self::ReservedDiscriminant { module } => {
                message.push("module ");
                message.key(module);
                message.push(" has the discriminant 0, which is reserved");
            }
            Self::DuplicateDiscriminant { first, second } => {
                message.push("modules ");
                message.key(first);
                message.push(" and ");
                message.key(second);
                message.push(" have the same discriminant");
            }
            Self::DuplicateName { first, second } => {
                message.push("modules ");
                message.key(first);
                message.push(" and ");
                message.key(second);
                message.push(" have the same name");
            }
            Self::DependencyNotInRuntime { module, dependency } => {
                message.push("module ");
                message.key(module);
                message.push(" depends on ");
                message.key(dependency);
                message.push(", which is not a module of the runtime");
            }
            Self::DependencyMismatch {
                module,
                dependency,
                runtime_module,
            } => {
                message.push("module ");
                message.key(module);
                message.push(" depends on ");
                message.key(dependency);
                message.push(", but the runtime's module is ");
                message.key(runtime_module);
            }
            Self::DependencyTypeMismatch { module, dependency } => {
                message.push("module ");
                message.key(module);
                message.push(" depends on ");
                message.key(dependency);
                message.push(TYPE_MISMATCH);
            }
            Self::DependencyAfterHolder { module, dependency } => {
                message.push("module ");
                message.key(module);
                message.push(" depends on ");
                message.key(dependency);
                message.push(", listed after it: list the held module first, its hooks run first");
            }
        }
    }
}

/// The end of [`LayoutError::DependencyTypeMismatch`]'s message.
const TYPE_MISMATCH: &str =
    ", which is not the runtime's module of that name: another type, state layout or dependencies";

impl fmt::Display for LayoutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut message = Message::new();
        self.write(&mut message);
        f.write_str(message.as_str())
    }
}

impl std::error::Error for LayoutError {}

/// `{"error_code": "invalid_runtime_layout", "message": …}`, so genesis can return it as a
/// [`ModuleError`](crate::ModuleError).
impl ErrorDetail for LayoutError {
    fn error_detail(&self) -> Result<ErrorContext, Box<dyn std::error::Error + Send + Sync>> {
        Ok(err_detail!({
            "error_code": "invalid_runtime_layout",
            "message": self.to_string(),
        })?)
    }
}

/// Whether two strings are equal, in a `const fn`.
const fn str_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// A message built in a `const fn`: at most [`Message::CAPACITY`] bytes, every piece that does
/// not fit whole replaced by `…` (so the text is always valid UTF-8). A module name longer than
/// [`MAX_MODULE_NAME_LEN`] (only a hand-written descriptor has one) is written as `…`, so the
/// longest message always fits whole and nothing is appended after a cut.
struct Message {
    bytes: [u8; Message::CAPACITY],
    len: usize,
}

// The longest message fits whole.
const _: () = assert!(Message::LONGEST <= Message::CAPACITY);

impl Message {
    /// Room for the longest message ([`Message::LONGEST`]), with some to spare.
    const CAPACITY: usize = 320;
    /// A key at its longest: a name of [`MAX_MODULE_NAME_LEN`] bytes, a three-digit
    /// discriminant.
    const LONGEST_KEY: usize =
        "`".len() + MAX_MODULE_NAME_LEN + "` (".len() + "255".len() + ")".len();
    /// `DependencyMismatch` at its longest: three keys.
    const LONGEST_MISMATCH: usize = "invalid runtime layout: ".len()
        + "module ".len()
        + " depends on ".len()
        + ", but the runtime's module is ".len()
        + 3 * Self::LONGEST_KEY;
    /// `DependencyTypeMismatch` at its longest: two keys and the most fixed text.
    const LONGEST_TYPE_MISMATCH: usize = "invalid runtime layout: ".len()
        + "module ".len()
        + " depends on ".len()
        + TYPE_MISMATCH.len()
        + 2 * Self::LONGEST_KEY;
    /// The longest message: the compile-time check's prefix, then the longer of the two
    /// dependency errors (the other errors have less text and fewer keys).
    const LONGEST: usize = if Self::LONGEST_MISMATCH > Self::LONGEST_TYPE_MISMATCH {
        Self::LONGEST_MISMATCH
    } else {
        Self::LONGEST_TYPE_MISMATCH
    };
    const ELLIPSIS: &'static str = "…";

    const fn new() -> Self {
        Self {
            bytes: [0; Self::CAPACITY],
            len: 0,
        }
    }

    /// Appends `piece`, or `…` if it does not fit (and nothing if that does not fit either).
    const fn push(&mut self, piece: &str) {
        let piece = if piece.len() + Self::ELLIPSIS.len() <= Self::CAPACITY - self.len {
            piece
        } else {
            Self::ELLIPSIS
        };
        let piece = piece.as_bytes();
        if piece.len() > Self::CAPACITY - self.len {
            return;
        }
        let mut i = 0;
        while i < piece.len() {
            self.bytes[self.len + i] = piece[i];
            i += 1;
        }
        self.len += piece.len();
    }

    /// Appends `` `name` (discriminant) ``; a name longer than [`MAX_MODULE_NAME_LEN`] is `…`.
    const fn key(&mut self, key: ModuleKey) {
        self.push("`");
        self.push(if key.name.len() <= MAX_MODULE_NAME_LEN {
            key.name
        } else {
            Self::ELLIPSIS
        });
        self.push("` (");
        let mut digits = [0u8; 3];
        let mut n = key.discriminant;
        let mut count = 0;
        loop {
            digits[2 - count] = b'0' + n % 10;
            count += 1;
            n /= 10;
            if n == 0 {
                break;
            }
        }
        let (_, digits) = digits.split_at(3 - count);
        match core::str::from_utf8(digits) {
            Ok(digits) => self.push(digits),
            Err(_) => self.push("?"),
        }
        self.push(")");
    }

    const fn as_str(&self) -> &str {
        let (text, _) = self.bytes.split_at(self.len);
        match core::str::from_utf8(text) {
            Ok(text) => text,
            // Unreachable: only whole `&str`s are appended.
            Err(_) => "invalid runtime layout",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::StateItem;

    const fn module(
        discriminant: u8,
        name: &'static str,
        dependencies: &'static [ModuleDescriptor],
    ) -> ModuleDescriptor {
        ModuleDescriptor::new(discriminant, name, dependencies)
    }

    const fn key(discriminant: u8, name: &'static str) -> ModuleKey {
        ModuleKey { discriminant, name }
    }

    const BANK: ModuleDescriptor = module(1, "bank", &[]);
    const ACCOUNTS: ModuleDescriptor = module(2, "accounts", &[BANK]);
    /// Depends on a module that depends on another: the closure, by induction.
    const PAYMASTER: ModuleDescriptor = module(255, "paymaster", &[ACCOUNTS, BANK]);

    /// Valid layouts pass, also evaluated at compile time (like the runtime derives' check):
    /// every dependency before its holder, discriminants up to 255, no modules at all.
    #[test]
    fn layout_validator_accepts_valid_layouts() {
        const VALID: [&[ModuleDescriptor]; 6] = [
            &[],
            &[BANK],
            &[BANK, ACCOUNTS],
            &[BANK, ACCOUNTS, PAYMASTER],
            // Names of one length that differ in the last byte, or the first.
            &[BANK, module(2, "banj", &[])],
            &[BANK, module(2, "tank", &[BANK])],
        ];
        const _: () = {
            let mut i = 0;
            while i < VALID.len() {
                assert_layout(VALID[i]);
                i += 1;
            }
        };
        for modules in VALID {
            assert_eq!(check_layout(modules), Ok(()), "{modules:?}");
            assert_eq!(validate_layout(modules), Ok(()), "{modules:?}");
            assert_layout(modules);
        }
    }

    /// Hooks run in the order of the modules, so a dependency is listed before its holder; the
    /// other dependency rules are reported first.
    #[test]
    fn layout_validator_rejects_a_holder_before_its_dependency() {
        let after =
            |module, dependency| Err(LayoutError::DependencyAfterHolder { module, dependency });
        assert_eq!(check_layout(&[BANK, ACCOUNTS]), Ok(()));
        assert_eq!(
            check_layout(&[ACCOUNTS, BANK]),
            after(key(2, "accounts"), key(1, "bank"))
        );
        assert_eq!(
            validate_layout(&[ACCOUNTS, BANK]),
            check_layout(&[ACCOUNTS, BANK])
        );
        // The first holder in order, and its first dependency listed after it.
        assert_eq!(
            check_layout(&[PAYMASTER, ACCOUNTS, BANK]),
            after(key(255, "paymaster"), key(2, "accounts"))
        );
        assert_eq!(
            check_layout(&[BANK, PAYMASTER, ACCOUNTS]),
            after(key(255, "paymaster"), key(2, "accounts"))
        );
        // A missing dependency is reported before the order, even of an earlier module.
        const VAULT: ModuleDescriptor = module(3, "vault", &[]);
        const OF_VAULT: ModuleDescriptor = module(4, "of_vault", &[VAULT]);
        assert_eq!(
            check_layout(&[ACCOUNTS, BANK, OF_VAULT]),
            Err(LayoutError::DependencyNotInRuntime {
                module: key(4, "of_vault"),
                dependency: key(3, "vault"),
            })
        );
        assert_eq!(
            check_layout(&[ACCOUNTS, BANK]).unwrap_err().to_string(),
            "module `accounts` (2) depends on `bank` (1), listed after it: list the held module \
             first, its hooks run first"
        );
    }

    // Regressions of upstream's runtime layout bugs

    /// P5-25 (regression, the reserved discriminant): a module with discriminant 0 (possible
    /// with a hand-written `ModuleInfo`; the module derive rejects it) is rejected, wherever it
    /// is listed. Upstream never reserved 0.
    #[test]
    fn layout_validator_rejects_discriminant_zero() {
        let zero = module(0, "zero", &[]);
        for modules in [&[zero][..], &[BANK, zero], &[zero, BANK]] {
            assert_eq!(
                check_layout(modules),
                Err(LayoutError::ReservedDiscriminant {
                    module: key(0, "zero")
                })
            );
        }
        assert_eq!(
            LayoutError::ReservedDiscriminant {
                module: key(0, "zero")
            }
            .to_string(),
            "module `zero` (0) has the discriminant 0, which is reserved"
        );
    }

    /// P5-25 (regression, duplicates): two modules with the same discriminant, or the same name,
    /// are rejected (upstream checked discriminants at genesis only, and names never).
    #[test]
    fn layout_validator_rejects_duplicates() {
        let other_bank = module(1, "other_bank", &[]);
        assert_eq!(
            check_layout(&[BANK, ACCOUNTS, other_bank]),
            Err(LayoutError::DuplicateDiscriminant {
                first: key(1, "bank"),
                second: key(1, "other_bank"),
            })
        );
        let bank_again = module(3, "bank", &[]);
        assert_eq!(
            check_layout(&[BANK, bank_again]),
            Err(LayoutError::DuplicateName {
                first: key(1, "bank"),
                second: key(3, "bank"),
            })
        );
        // The same module twice: its discriminant first.
        assert_eq!(
            check_layout(&[BANK, BANK]),
            Err(LayoutError::DuplicateDiscriminant {
                first: key(1, "bank"),
                second: key(1, "bank"),
            })
        );
        assert_eq!(
            check_layout(&[BANK, other_bank]).unwrap_err().to_string(),
            "modules `bank` (1) and `other_bank` (1) have the same discriminant"
        );
        assert_eq!(
            check_layout(&[BANK, bank_again]).unwrap_err().to_string(),
            "modules `bank` (1) and `bank` (3) have the same name"
        );
    }

    /// P5-25 (regression, nested modules): a dependency must be a module of the runtime with
    /// exactly its discriminant and name. Upstream checked only the runtime's own fields, so a
    /// module held by another, with a discriminant no runtime module has (or another module's),
    /// wrote under prefixes nothing checked.
    #[test]
    fn layout_validator_rejects_dependencies_outside_the_runtime() {
        // Not in the runtime at all (also through a dependency's dependency).
        assert_eq!(
            check_layout(&[ACCOUNTS]),
            Err(LayoutError::DependencyNotInRuntime {
                module: key(2, "accounts"),
                dependency: key(1, "bank"),
            })
        );
        assert_eq!(
            check_layout(&[PAYMASTER, ACCOUNTS]),
            Err(LayoutError::DependencyNotInRuntime {
                module: key(255, "paymaster"),
                dependency: key(1, "bank"),
            })
        );
        assert_eq!(
            check_layout(&[ACCOUNTS]).unwrap_err().to_string(),
            "module `accounts` (2) depends on `bank` (1), which is not a module of the runtime"
        );
    }

    /// P5-25 (regression, mismatched dependencies): a dependency whose discriminant is a runtime
    /// module's but whose name is not (it would alias that module's prefixes), or whose name is
    /// but whose discriminant is not (it would write under another prefix), is rejected.
    #[test]
    fn layout_validator_rejects_mismatched_dependencies() {
        const ALIASING: ModuleDescriptor = module(2, "accounts", &[module(1, "vault", &[])]);
        assert_eq!(
            check_layout(&[BANK, ALIASING]),
            Err(LayoutError::DependencyMismatch {
                module: key(2, "accounts"),
                dependency: key(1, "vault"),
                runtime_module: key(1, "bank"),
            })
        );
        const RENUMBERED: ModuleDescriptor = module(2, "accounts", &[module(9, "bank", &[])]);
        assert_eq!(
            check_layout(&[BANK, RENUMBERED]),
            Err(LayoutError::DependencyMismatch {
                module: key(2, "accounts"),
                dependency: key(9, "bank"),
                runtime_module: key(1, "bank"),
            })
        );
        // Names of one length, differing in the last byte only.
        const LAST_BYTE: ModuleDescriptor = module(2, "accounts", &[module(1, "banj", &[])]);
        assert_eq!(
            check_layout(&[BANK, LAST_BYTE]),
            Err(LayoutError::DependencyMismatch {
                module: key(2, "accounts"),
                dependency: key(1, "banj"),
                runtime_module: key(1, "bank"),
            })
        );
        // The discriminant's module is reported when both match different modules.
        const CROSSED: ModuleDescriptor = module(3, "crossed", &[module(1, "accounts", &[])]);
        assert_eq!(
            check_layout(&[BANK, ACCOUNTS, CROSSED]),
            Err(LayoutError::DependencyMismatch {
                module: key(3, "crossed"),
                dependency: key(1, "accounts"),
                runtime_module: key(1, "bank"),
            })
        );
        assert_eq!(
            check_layout(&[BANK, ALIASING]).unwrap_err().to_string(),
            "module `accounts` (2) depends on `vault` (1), but the runtime's module is `bank` (1)"
        );
    }

    /// P5-25 residual (regression): a held module with a runtime module's discriminant and name
    /// must be that module. Before, only the pairs were compared, so a module of another type (a
    /// copy, another version of the crate) wrote under the runtime module's prefixes with its own
    /// item layout, and the modules it held were never checked.
    #[test]
    fn layout_validator_rejects_held_modules_of_another_type() {
        const ITEMS: &[StateItem] = &[StateItem::new(0, "balances")];
        const REAL_BANK: ModuleDescriptor = BANK
            .with_identity("selendra-bank@0.1.0::selendra_bank::Bank")
            .with_state_layout(ITEMS);

        // Another identity, the same layout.
        const COPY: ModuleDescriptor = REAL_BANK.with_identity("copy@0.1.0::copy::Bank");
        // The same identity, another layout (another version that renumbered an item).
        const RENUMBERED: ModuleDescriptor =
            REAL_BANK.with_state_layout(&[StateItem::new(1, "balances")]);
        // Holding a module the runtime does not have, which nothing else would check.
        const GHOST: ModuleDescriptor = module(77, "ghost", &[]);
        const FAKE_BANK: ModuleDescriptor = module(1, "bank", &[GHOST])
            .with_identity("selendra-bank@0.1.0::selendra_bank::Bank")
            .with_state_layout(ITEMS);
        const FAKES: [ModuleDescriptor; 3] = [COPY, RENUMBERED, FAKE_BANK];
        const HOLDERS: [ModuleDescriptor; 3] = [
            module(2, "accounts", &[FAKES[0]]),
            module(2, "accounts", &[FAKES[1]]),
            module(2, "accounts", &[FAKES[2]]),
        ];
        for holder in HOLDERS {
            assert_eq!(
                check_layout(&[REAL_BANK, holder]),
                Err(LayoutError::DependencyTypeMismatch {
                    module: key(2, "accounts"),
                    dependency: key(1, "bank"),
                }),
                "{holder:?}"
            );
            assert_eq!(
                validate_layout(&[REAL_BANK, holder]),
                check_layout(&[REAL_BANK, holder])
            );
        }

        // Deeply: `paymaster` holds an `accounts` holding the fake bank, while the runtime's
        // `accounts` holds the real one.
        const REAL_ACCOUNTS: ModuleDescriptor = module(2, "accounts", &[REAL_BANK]);
        const PAYMASTER_OF_FAKE: ModuleDescriptor = module(255, "paymaster", &[HOLDERS[2]]);
        assert_eq!(
            check_layout(&[REAL_BANK, REAL_ACCOUNTS, PAYMASTER_OF_FAKE]),
            Err(LayoutError::DependencyTypeMismatch {
                module: key(255, "paymaster"),
                dependency: key(2, "accounts"),
            })
        );
        // The real modules pass.
        const PAYMASTER: ModuleDescriptor = module(255, "paymaster", &[REAL_ACCOUNTS, REAL_BANK]);
        assert_eq!(check_layout(&[REAL_BANK, REAL_ACCOUNTS, PAYMASTER]), Ok(()));
        assert_eq!(
            check_layout(&[REAL_BANK, HOLDERS[2]])
                .unwrap_err()
                .to_string(),
            "module `accounts` (2) depends on `bank` (1), which is not the runtime's module of \
             that name: another type, state layout or dependencies"
        );
    }

    fn bank_u32() -> &'static str {
        "selendra_bank::Bank<u32>"
    }

    fn bank_u64() -> &'static str {
        "selendra_bank::Bank<u64>"
    }

    /// P5-25 residual (regression, run time): the same generic module with other type
    /// arguments has one identity, layout and dependencies, so the compile-time check passes;
    /// `validate_layout` compares the type names.
    #[test]
    fn validate_layout_compares_held_types() {
        const BANK_U32: ModuleDescriptor = BANK.with_type_name(bank_u32);
        const BANK_U64: ModuleDescriptor = BANK.with_type_name(bank_u64);
        const HOLDS_U64: ModuleDescriptor = module(2, "accounts", &[BANK_U64]);
        const HOLDS_U32: ModuleDescriptor = module(2, "accounts", &[BANK_U32]);

        assert_eq!(check_layout(&[BANK_U32, HOLDS_U64]), Ok(()));
        assert_eq!(
            validate_layout(&[BANK_U32, HOLDS_U64]),
            Err(LayoutError::DependencyTypeMismatch {
                module: key(2, "accounts"),
                dependency: key(1, "bank"),
            })
        );
        assert_eq!(validate_layout(&[BANK_U32, HOLDS_U32]), Ok(()));
        // The compile-time rules come first.
        assert_eq!(
            validate_layout(&[BANK_U32, BANK_U32]),
            Err(LayoutError::DuplicateDiscriminant {
                first: key(1, "bank"),
                second: key(1, "bank"),
            })
        );
    }

    /// The compile-time check panics with the same message (prefixed), for every rule.
    #[test]
    fn assert_layout_panics_with_the_message() {
        const VAULT: ModuleDescriptor = module(1, "vault", &[]);
        const ACCOUNTS_OF_VAULT: ModuleDescriptor = module(2, "accounts", &[VAULT]);
        const COPY: ModuleDescriptor = BANK.with_identity("copy");
        const ACCOUNTS_OF_COPY: ModuleDescriptor = module(2, "accounts", &[COPY]);
        let cases: [&[ModuleDescriptor]; 7] = [
            &[module(0, "zero", &[])],
            &[BANK, module(1, "other_bank", &[])],
            &[BANK, module(3, "bank", &[])],
            &[ACCOUNTS],
            &[BANK, ACCOUNTS_OF_VAULT],
            &[BANK, ACCOUNTS_OF_COPY],
            &[ACCOUNTS, BANK],
        ];
        for modules in cases {
            let expected = format!(
                "invalid runtime layout: {}",
                check_layout(modules).unwrap_err()
            );
            let panic = std::panic::catch_unwind(|| assert_layout(modules)).unwrap_err();
            assert_eq!(panic.downcast_ref::<String>(), Some(&expected));
        }
    }

    /// A name longer than any module name is written as `…`, so the longest message (after the
    /// compile-time check's prefix) fits whole. Before, a name that fitted could fill the
    /// buffer, and the pieces after a later `…` were still appended (`…)`).
    #[test]
    fn layout_error_messages_fit_whole() {
        let long: &'static str = "n".repeat(300).leak();
        let error = LayoutError::DependencyMismatch {
            module: key(1, long),
            dependency: key(2, long),
            runtime_module: key(3, long),
        };
        assert_eq!(
            error.to_string(),
            "module `…` (1) depends on `…` (2), but the runtime's module is `…` (3)"
        );

        let name: &'static str = "m".repeat(MAX_MODULE_NAME_LEN).leak();
        let prefixed = |error: LayoutError| {
            let mut message = Message::new();
            message.push("invalid runtime layout: ");
            error.write(&mut message);
            message.as_str().to_owned()
        };
        let mismatch = prefixed(LayoutError::DependencyMismatch {
            module: key(255, name),
            dependency: key(254, name),
            runtime_module: key(253, name),
        });
        assert_eq!(
            mismatch,
            format!(
                "invalid runtime layout: module `{name}` (255) depends on `{name}` (254), but \
                 the runtime's module is `{name}` (253)"
            )
        );
        assert_eq!(mismatch.len(), Message::LONGEST_MISMATCH);

        let type_mismatch = prefixed(LayoutError::DependencyTypeMismatch {
            module: key(255, name),
            dependency: key(254, name),
        });
        assert_eq!(
            type_mismatch,
            format!(
                "invalid runtime layout: module `{name}` (255) depends on `{name}` (254){TYPE_MISMATCH}"
            )
        );
        assert_eq!(type_mismatch.len(), Message::LONGEST_TYPE_MISMATCH);
        assert_eq!(
            Message::LONGEST,
            Message::LONGEST_MISMATCH.max(Message::LONGEST_TYPE_MISMATCH)
        );
    }

    /// Discriminants print in decimal; a name too long for the message is replaced by `…`.
    #[test]
    fn layout_error_messages() {
        for (discriminant, text) in [(1, "1"), (9, "9"), (10, "10"), (99, "99"), (100, "100")] {
            assert_eq!(
                LayoutError::DuplicateDiscriminant {
                    first: key(discriminant, "a"),
                    second: key(255, "b"),
                }
                .to_string(),
                format!("modules `a` ({text}) and `b` (255) have the same discriminant")
            );
        }
        let long: &'static str = "n".repeat(400).leak();
        assert_eq!(
            LayoutError::ReservedDiscriminant {
                module: key(0, long)
            }
            .to_string(),
            "module `…` (0) has the discriminant 0, which is reserved"
        );
        // Non-ASCII names are kept whole.
        assert_eq!(
            LayoutError::DuplicateName {
                first: key(1, "é"),
                second: key(2, "é"),
            }
            .to_string(),
            "modules `é` (1) and `é` (2) have the same name"
        );
        let detail = LayoutError::ReservedDiscriminant {
            module: key(0, "zero"),
        }
        .error_detail()
        .unwrap();
        assert_eq!(detail["error_code"], "invalid_runtime_layout");
        assert_eq!(
            detail["message"],
            "module `zero` (0) has the discriminant 0, which is reserved"
        );
    }
}
