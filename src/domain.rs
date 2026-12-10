//! Pure, serialization-free domain values, pointers, paths, manifests, and transaction types.

architecture_component!(Domain);

use thiserror::Error;

mod cancel;
mod manifest;
mod path;
mod pointer;
mod txn;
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
pub use self::manifest::{BaselineRecord, Manifest, ManifestFile};
pub use self::path::{
    AbsDir, BackupSuffix, ConfigFormat, DesiredSourcePath, DevIno, FileMode, ObservedMode,
    PhysicalTargetKey, RelPath, ResolvedTargetLocation, RetireSymlinkPrefix, StateDirPath,
    StateKey, normalize_lexical_absolute, normalize_lexical_relative_dir,
    normalize_target_selector,
};
pub use self::pointer::{
    AliasMode, AmbiguousAlias, GuardedPath, PointerBuilder, RuntimePath, RuntimeSegment,
    TargetDomain, protojson_camel_to_snake, protojson_canonical_key,
};
pub use self::txn::{
    BackupWrite, BaselineMutation, BaselineWrite, CommitBatch, ExitCode, FileToken,
    InspectedTarget, OrphanLiveTarget, TargetOp,
};
pub use self::value::{FiniteF64, IntRepr, IntVal, Temporal, TemporalKind, Val};
