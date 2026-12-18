//! Pure, serialization-free domain values, pointers, paths, manifests, and diagnostics.

architecture_component!(Domain);

use thiserror::Error;

mod cancel;
mod diagnostic;
mod manifest;
mod path;
mod pointer;
mod value;

/// Validation error returned when parsing domain paths, keys, modes, pointers, or domains.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{0}")]
pub struct ValidationError(String);

impl ValidationError {
    pub(super) fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

#[cfg(test)]
pub use self::cancel::CancelAfterPolls;
pub use self::cancel::{Cancel, Interrupted, NeverCancel};
pub use self::diagnostic::{Diagnostic, DiagnosticCode, DiagnosticSubject};
pub use self::manifest::{BaselineRecord, ManifestFile, ManifestSettings, RemediationArgv};
pub use self::path::{
    AbsDir, BackupSuffix, ConfigFormat, DesiredSourcePath, DevIno, FileMode, GroupName,
    NonEmptySelectors, ObservedMode, PathMatchMode, PhysicalTargetKey, RelPath,
    ResolvedTargetLocation, RetireSymlinkPrefix, Scope, StateDirSpec, StateKey, TargetSelector,
};
pub use self::pointer::{
    AliasMode, AmbiguousAlias, GuardedPath, PointerBuilder, RuntimePath, RuntimeSegment, SetPath,
    TargetDomain, format_pointer_label, protojson_camel_to_snake, protojson_canonical_key,
};
pub use self::value::{FiniteF64, IntRepr, IntVal, Temporal, TemporalKind, Val};
