//! Pure, serialization-free domain values, pointers, paths, manifests, and transaction types.

architecture_component!(Domain);

mod manifest;
mod path;
mod pointer;
mod txn;
mod value;

pub use self::manifest::{BaselineRecord, Manifest, ManifestFile};
pub use self::path::{
    BackupSuffix, ConfigFormat, DesiredSourcePath, FileMode, RelPath, RetireSymlinkPrefix,
    StateDirPath, StateKey, normalize_lexical_absolute, normalize_lexical_relative_dir,
    normalize_target_selector,
};
pub use self::pointer::{
    AliasMode, AmbiguousAlias, GuardedPath, PointerBuilder, RuntimePath, RuntimeSegment,
    TargetDomain, protojson_camel_to_snake,
};
pub use self::txn::{
    BackupWrite, BaselineWrite, CommitBatch, ExitCode, FileToken, InspectedTarget,
    OrphanLiveTarget, PhysicalTargetKey, ResolvedTargetLocation, TargetOp, TargetToken,
};
pub use self::value::{FiniteF64, IntRepr, IntVal, Temporal, TemporalKind, Val};
