//! Pure static analysis shared by offline validation, host discovery, and runtime preflight.
//!
//! Each cross-entry rule lives here exactly once: manifest well-formedness and collisions
//! ([`analyze_manifest`]), desired-document validity ([`analyze_desired`]), host discovery
//! classification ([`Discovery`]), slot collisions for targets and backups
//! ([`runtime_collisions`]), selection scope ([`resolve_scope`]), and the offline validation pass
//! that combines them ([`validate`]).

omnicoach_arch::architecture_component!(Analysis);

mod desired;
mod discovery;
mod manifest;
mod scope;
mod slots;
mod validation;

pub use self::desired::analyze_desired;
pub use self::discovery::{
    Discovery, DiscoveryOutcome, HostState, ManifestDefect, ManifestSummary, ProbedStateDir,
    StateDirHealth, discovery_state_dir,
};
pub use self::manifest::{Manifest, analyze_manifest};
pub use self::scope::{BaselineIndex, Policy, ResolvedScope, resolve_scope};
pub use self::slots::{RuntimeTarget, lexical_state_dir_collisions, runtime_collisions};
pub use self::validation::{Validation, validate};
