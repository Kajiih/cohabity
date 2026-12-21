//! Pure, serialization-free domain values, pointers, paths, manifests, and diagnostics.

omnicoach_arch::architecture_component!(Domain);

use thiserror::Error;

mod cancel;
mod diagnostic;
mod manifest;
mod path;
mod pointer;
mod value;

/// Maximum bytes read from any single configuration, manifest, or baseline file, and maximum
/// encoded baseline size (`16 MiB`; does not cap target file writes).
pub const MAX_FILE_BYTES: usize = 16 * 1024 * 1024;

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
pub use self::manifest::{
    BaselineRecord, DriftIgnore, DriftIgnoreKind, ManifestFile, ManifestSettings, RemediationArgv,
};
pub use self::path::{
    AbsDir, BackupSuffix, ConfigFormat, DesiredSourcePath, DevIno, FileMode, GroupName,
    NonEmptySelectors, ObservedMode, PathMatchMode, PhysicalTargetKey, RelPath,
    ResolvedTargetLocation, RetireSymlinkPrefix, Scope, StateDirSpec, StateKey, TargetSelector,
};
pub use self::pointer::{
    AliasMode, AmbiguousAlias, GuardedPath, PointerBuilder, RuntimePath, RuntimeSegment, SetPath,
    TargetDomain, canonicalize_raw_rfc6901_pointer, cmp_rfc6901_pointers, decode_rfc6901_segments,
    format_pointer_label, parse_rfc6901_array_index, protojson_camel_to_snake,
    protojson_canonical_key, rfc6901_pointers_overlap, sorted_pointers_overlap,
    validate_rfc6901_pointer,
};
pub use self::value::{FiniteF64, IntRepr, IntVal, Temporal, TemporalKind, Val};
