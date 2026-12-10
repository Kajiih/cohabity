//! Pure, serialization-free domain values, pointers, paths, manifests, and transaction types.

architecture_component!(Domain);

use std::fmt;

mod manifest;
mod path;
mod pointer;
mod txn;
mod value;

/// Validation error returned when parsing domain paths, keys, modes, pointers, or domains.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationError(String);

impl ValidationError {
    pub(super) fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl fmt::Display for ValidationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for ValidationError {}

pub use self::manifest::{BaselineRecord, Manifest, ManifestFile};
pub use self::path::{
    BackupSuffix, ConfigFormat, DesiredSourcePath, FileMode, RelPath, RetireSymlinkPrefix,
    StateDirPath, StateKey, normalize_lexical_absolute, normalize_lexical_relative_dir,
    normalize_target_selector,
};
pub use self::pointer::{
    AliasMode, AmbiguousAlias, GuardedPath, PointerBuilder, RuntimePath, RuntimeSegment,
    TargetDomain, protojson_camel_to_snake, protojson_canonical_key,
};
pub use self::txn::{
    BackupWrite, BaselineWrite, CommitBatch, ExitCode, FileToken, InspectedTarget,
    OrphanLiveTarget, PhysicalTargetKey, ResolvedTargetLocation, TargetOp, TargetToken,
};
pub use self::value::{FiniteF64, IntRepr, IntVal, Temporal, TemporalKind, Val};
