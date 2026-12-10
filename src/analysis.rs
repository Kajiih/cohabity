//! Pure static analysis shared by manifest validation and runtime preflight.
//!
//! Each cross-entry rule lives here exactly once: manifest well-formedness and collisions
//! ([`analyze_manifest`]), desired-document validity ([`analyze_desired`]), slot collisions for
//! targets and backups ([`runtime_collisions`]), and selection scope ([`resolve_scope`]).

architecture_component!(Analysis);

mod desired;
mod manifest;
mod scope;
mod slots;

pub use self::desired::analyze_desired;
pub use self::manifest::{Manifest, analyze_manifest};
pub use self::scope::{BaselineIndex, Policy, ResolvedScope, resolve_scope};
pub use self::slots::{RuntimeTarget, lexical_state_dir_collisions, runtime_collisions};
