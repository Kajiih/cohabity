//! Manifest definitions and persisted baseline record domain structures.

use super::ValidationError;
use super::path::{
    BackupSuffix, ConfigFormat, DesiredSourcePath, FileMode, GroupName, RelPath,
    RetireSymlinkPrefix, StateDirSpec, StateKey,
};
use super::pointer::{AliasMode, TargetDomain, validate_rfc6901_pointer};
use super::value::Val;

/// Default argv prefix emitted in copy-pasteable drift remediation hints.
const DEFAULT_REMEDIATION_ARGV: [&str; 2] = ["cohabity", "reset"];

/// Non-empty argv prefix of non-empty, NUL-free arguments used in remediation hints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemediationArgv(Vec<String>);

impl RemediationArgv {
    /// Validates a non-empty argv of non-empty arguments without NUL bytes.
    pub fn parse(argv: Vec<String>) -> Result<Self, ValidationError> {
        if argv.is_empty() || argv.iter().any(|arg| arg.is_empty() || arg.contains('\0')) {
            return Err(ValidationError::new(
                "`remediationCommand` must be a non-empty array of non-empty strings without NUL bytes",
            ));
        }
        Ok(Self(argv))
    }

    /// Returns the argv prefix.
    #[must_use]
    pub fn as_slice(&self) -> &[String] {
        &self.0
    }
}

impl Default for RemediationArgv {
    fn default() -> Self {
        Self(
            DEFAULT_REMEDIATION_ARGV
                .into_iter()
                .map(str::to_owned)
                .collect(),
        )
    }
}

/// Manifest-wide settings outside `files[]`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ManifestSettings {
    /// Optional `stateDir` override.
    pub state_dir: Option<StateDirSpec>,
    /// Filename suffix for forced drift backups.
    pub backup_suffix: BackupSuffix,
    /// Symlink prefixes eligible for atomic retirement.
    pub retire_symlink_prefixes: Vec<RetireSymlinkPrefix>,
    /// Argv prefix shown in remediation hints.
    pub remediation_command: RemediationArgv,
}

/// Validated single target entry inside a manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestFile {
    /// Relative POSIX path beneath the home directory.
    pub rel_path: RelPath,
    /// Unique baseline key.
    pub state_key: StateKey,
    /// Optional disjoint group identifier for scoped queries and reconciliation.
    pub group: Option<GroupName>,
    /// Target document format.
    pub format: ConfigFormat,
    /// Desired POSIX permission bits.
    pub mode: FileMode,
    /// Whether absent live targets should be created during reconciliation.
    pub create_if_missing: bool,
    /// Ownership domain governing projection, grafting, and aliasing.
    pub domain: TargetDomain,
    /// External desired configuration file path.
    pub desired_source_path: DesiredSourcePath,
}

/// Pinned divergence tolerated by one host-local [`DriftIgnore`] entry.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum DriftIgnoreKind {
    /// Extra non-null scalar present on disk at a `setPaths` pointer and absent from `Desired`.
    SetAdd(Val),
    /// Desired non-null scalar absent from disk at a `setPaths` pointer.
    SetRemove(Val),
    /// Exact `(desired, live)` mismatch at a strict guarded pointer (`None` = absent, distinct
    /// from `Some(Val::Null)`).
    Value {
        /// Desired projected value when the ignore was recorded.
        desired: Option<Val>,
        /// Live projected value when the ignore was recorded.
        live: Option<Val>,
    },
}

/// Validated value- or element-pinned host-local drift waiver stored inside a [`BaselineRecord`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DriftIgnore {
    pointer: String,
    kind: DriftIgnoreKind,
}

impl DriftIgnore {
    /// Constructs a validated drift ignore, requiring a valid RFC 6901 pointer, non-null scalars
    /// for set entries, and `desired != live` for value entries.
    pub fn new(pointer: String, kind: DriftIgnoreKind) -> Result<Self, ValidationError> {
        validate_rfc6901_pointer(&pointer)?;
        match &kind {
            DriftIgnoreKind::SetAdd(value) | DriftIgnoreKind::SetRemove(value) => {
                if !value.is_set_scalar() {
                    return Err(ValidationError::new(
                        "set drift ignore value must be a non-null scalar",
                    ));
                }
            }
            DriftIgnoreKind::Value { desired, live } => {
                if desired == live {
                    return Err(ValidationError::new(
                        "value drift ignore requires distinct `desired` and `live` sides",
                    ));
                }
            }
        }
        Ok(Self { pointer, kind })
    }

    /// Returns the canonical RFC 6901 pointer addressed by this ignore.
    #[must_use]
    pub fn pointer(&self) -> &str {
        &self.pointer
    }

    /// Returns the pinned divergence kind.
    #[must_use]
    pub const fn kind(&self) -> &DriftIgnoreKind {
        &self.kind
    }
}

/// Persisted private 3-way reconciliation baseline record (`Base`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaselineRecord {
    /// Relative target path owned when this baseline was recorded.
    pub rel_path: RelPath,
    /// State key under which this record is stored.
    pub state_key: StateKey,
    /// Optional group persisted from the owning manifest entry so retired orphans remain selectable.
    pub group: Option<GroupName>,
    /// Format recorded for this target.
    pub format: ConfigFormat,
    /// Ownership domain active when `base_projection` was computed.
    pub domain: TargetDomain,
    /// Canonical projected declarative state (`Project(D, G, R)`).
    pub base_projection: Val,
    /// Host-local value- or element-pinned drift ignores (sticky until resolved or cleared).
    pub ignores: Vec<DriftIgnore>,
}

impl BaselineRecord {
    /// Returns `true` when this baseline was recorded under the same `format` and `alias_mode`.
    #[must_use]
    pub fn matches_codec(&self, format: ConfigFormat, alias_mode: AliasMode) -> bool {
        self.format == format && self.domain.alias_mode() == alias_mode
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remediation_argv_rejects_empty_argv_empty_arguments_and_nul_bytes() {
        let results = [
            Vec::new(),
            vec!["cohabity".to_owned(), String::new()],
            vec!["cohabity\0reset".to_owned()],
        ]
        .map(|argv| RemediationArgv::parse(argv).is_err());
        assert_eq!(results, [true; 3]);
    }

    #[test]
    fn drift_ignore_rejects_bad_pointer_non_scalar_set_value_and_equal_value_sides() {
        assert!(
            DriftIgnore::new(
                "relative".to_owned(),
                DriftIgnoreKind::SetAdd(Val::Bool(true))
            )
            .is_err()
        );
        assert!(DriftIgnore::new("/allow".to_owned(), DriftIgnoreKind::SetAdd(Val::Null)).is_err());
        assert!(
            DriftIgnore::new(
                "/theme".to_owned(),
                DriftIgnoreKind::Value {
                    desired: Some(Val::String("dark".to_owned())),
                    live: Some(Val::String("dark".to_owned())),
                },
            )
            .is_err()
        );
        assert!(
            DriftIgnore::new(
                "/theme".to_owned(),
                DriftIgnoreKind::Value {
                    desired: None,
                    live: Some(Val::Null),
                },
            )
            .is_ok()
        );
    }
}
