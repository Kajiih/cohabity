//! Architectural component catalog and compile-time topological DAG assertions.
//!
//! Defines [`ArchitectureComponent`] and compile-time assertions verifying that every
//! declared component and submodule dependency appears before its dependent.
//! `tests/architecture_conformance.rs` validates root declarations, top-level module parity,
//! the narrowed `pub` surface of `src/lib.rs`, and the `crates/cohabity-py` boundary, while
//! `omnicoach code` checks actual source imports and external crate ownership against this catalog.

architecture_component!(Architecture);

macro_rules! define_submodules {
    ($(
        $sub:ident => [ $( $sub_dep:ident ),* $(,)? ] $( (modules: { $($nested:tt)* }) )?
    ),* $(,)?) => {
        const _: () = {
            struct _SubmoduleOrder {
                $( $sub: usize, )*
            }
            let mut _index = 0usize;
            let _order = _SubmoduleOrder {
                $(
                    $sub: {
                        let current = _index;
                        _index += 1;
                        current
                    },
                )*
            };
            let _ = ( $( _order.$sub, )* );
            $(
                $(
                    assert!(
                        _order.$sub_dep < _order.$sub,
                        concat!(
                            "submodule `",
                            stringify!($sub),
                            "` cannot depend on sibling `",
                            stringify!($sub_dep),
                            "`: dependencies must be declared before their dependents in `modules: {{ ... }}` to guarantee acyclicity",
                        ),
                    );
                )*
                define_submodules!($( $($nested)* )?);
            )*
        };
    };
}

/// Defines `pub enum ArchitectureComponent` and compile-time `const` assertions requiring every
/// component and submodule dependency to be declared before its dependent.
macro_rules! define_architecture {
    ($(
        $(#[$meta:meta])*
        $node:ident => [ $( $dep:ident ),* $(,)? ]
            $( (owns_external: [ $( $ext:literal ),* $(,)? ]) )?
            $( (modules: { $($mods:tt)* }) )?
    ),* $(,)?) => {
        /// Architectural components representing bounded functional units across `cohabity`.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum ArchitectureComponent {
            $(
                $(#[$meta])*
                $node,
            )*
        }

        impl ArchitectureComponent {
            const ALL: &'static [Self] = &[
                $( Self::$node, )*
            ];

            /// Returns every declared [`ArchitectureComponent`] in topological order.
            #[must_use]
            pub const fn all() -> &'static [Self] {
                Self::ALL
            }

            /// Returns the exact `PascalCase` identifier declared for this component.
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self {
                    $( Self::$node => stringify!($node), )*
                }
            }
        }

        const _: () = {
            $(
                let _ = ( $( $( $ext, )* )? );
                $(
                    assert!(
                        (ArchitectureComponent::$dep as usize) < (ArchitectureComponent::$node as usize),
                        concat!(
                            "ArchitectureComponent::",
                            stringify!($node),
                            " cannot depend on ArchitectureComponent::",
                            stringify!($dep),
                            ": dependencies must be declared before their dependents in define_architecture! to guarantee acyclicity",
                        ),
                    );
                )*
                define_submodules!($( $($mods)* )?);
            )*
        };
    };
}

define_architecture! {
    /// Architectural component catalog and compile-time DAG assertions (`architecture`).
    Architecture => [],
    /// Pure serialization-free domain values, pointers, paths, manifests, and diagnostics (`domain`).
    Domain => [] (owns_external: ["thiserror"]) (modules: {
        value      => [],
        pointer    => [],
        path       => [],
        cancel     => [],
        diagnostic => [path, cancel],
        manifest   => [value, pointer, path],
    }),
    /// Pure host-location precedence for home, manifest, and `<stateDir>` (`locate`).
    Locate => [Domain],
    /// Compiled bidirectional `OwnershipOptic` trie for projection and grafting (`optic`).
    Optic => [Domain] (modules: {
        alias   => [],
        trie    => [alias],
        project => [alias, trie],
        graft   => [alias, trie],
    }),
    /// Pure 2-way structural Myers diffing (`Patch`, `PatchOp`, `diff_patch`, `arrays_index_aligned`) (`diff`).
    Diff => [Domain] (owns_external: ["similar"]),
    /// Format syntax adapters and schema validators isolated from domain logic (`codec`).
    Codec => [Domain] (owns_external: ["jsonc_parser", "serde", "serde_json", "serde_saphyr", "thiserror", "toml", "toml_datetime", "toml_parser"]) (modules: {
        seed     => [],
        json     => [seed],
        jsonc    => [json],
        toml     => [],
        yaml     => [seed],
        manifest => [json],
        baseline => [seed, json, toml],
    }),
    /// Pure static analysis shared by offline validation, host discovery, and runtime preflight (`analysis`).
    Analysis => [Domain, Locate, Optic, Codec] (modules: {
        slots      => [],
        desired    => [],
        manifest   => [slots],
        discovery  => [manifest],
        scope      => [manifest],
        validation => [desired, manifest],
    }),
    /// Capability-split POSIX descriptor store (`ReadOnlyStore` and `LockedTxnStore`) (`store`).
    Store => [Domain] (owns_external: ["rustix", "sha2", "thiserror"]) (modules: {
        txn         => [],
        io          => [txn],
        confinement => [txn, io],
        staging     => [txn, io, confinement],
        baselines   => [txn, io, confinement, staging],
    }),
    /// Pure semantic 3-way reconciliation planner (`plan`).
    Plan => [Domain, Optic, Diff, Analysis] (modules: {
        reconcile => [],
        model     => [reconcile],
        active    => [model, reconcile],
        orphan    => [model, reconcile],
    }),
    /// Imperative shell bridging POSIX storage, format codecs, and planning (`engine`).
    Engine => [Domain, Locate, Codec, Analysis, Plan, Store],
    /// Plain-text, structured JSON, and EPIPE-safe stream reporting (`report`).
    Report => [Domain, Locate, Diff, Analysis, Plan] (owns_external: ["serde", "serde_json"]) (modules: {
        io    => [],
        plain => [],
        json  => [],
    }),
    /// Command-line interface parsing, next-step argv rendering, and EPIPE-safe dispatch (`cli`).
    Cli => [Domain, Locate, Engine, Report] (owns_external: ["clap", "shlex"]) (modules: {
        args        => [],
        prescan     => [args],
        remediation => [args],
    }),
    /// Thin binary executable entrypoint (`src/bin/cohabity.rs`).
    Bin => [Cli] (owns_external: ["signal_hook"]),
}
