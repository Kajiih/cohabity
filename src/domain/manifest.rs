//! Validated manifest definitions and persisted baseline record domain structures.

use std::collections::BTreeSet;

use super::path::{
    BackupSuffix, ConfigFormat, DesiredSourcePath, DomainPathError, FileMode, RelPath,
    RetireSymlinkPrefix, StateDirPath, StateKey,
};
use super::pointer::TargetDomain;
use super::value::Val;

/// Validated `manifest.json` (`version = 1`) domain specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    state_dir: Option<StateDirPath>,
    backup_suffix: BackupSuffix,
    retire_symlink_prefixes: Vec<RetireSymlinkPrefix>,
    remediation_command: String,
    files: Vec<ManifestFile>,
}

impl Manifest {
    /// Constructs a validated manifest rejecting empty/NUL remediation commands and
    /// duplicate `rel_path` or case-insensitive `state_key` collisions.
    pub fn new(
        state_dir: Option<StateDirPath>,
        backup_suffix: BackupSuffix,
        retire_symlink_prefixes: Vec<RetireSymlinkPrefix>,
        remediation_command: String,
        files: Vec<ManifestFile>,
    ) -> Result<Self, DomainPathError> {
        if remediation_command.is_empty() || remediation_command.contains('\0') {
            return Err(DomainPathError::Validation(
                "manifest `remediationCommand` must be non-empty without NUL bytes".to_owned(),
            ));
        }
        let mut seen_rel_paths = BTreeSet::new();
        let mut seen_state_keys = BTreeSet::new();
        for file in &files {
            if !seen_rel_paths.insert(file.rel_path.clone()) {
                return Err(DomainPathError::Validation(format!(
                    "duplicate manifest relPath `{}`",
                    file.rel_path.as_str()
                )));
            }
            if !seen_state_keys.insert(file.state_key.lowercase_key()) {
                return Err(DomainPathError::Validation(format!(
                    "duplicate or case-colliding manifest stateKey `{}`",
                    file.state_key.as_str()
                )));
            }
        }
        Ok(Self {
            state_dir,
            backup_suffix,
            retire_symlink_prefixes,
            remediation_command,
            files,
        })
    }

    /// Optional manifest-level state directory override.
    #[must_use]
    pub const fn state_dir(&self) -> Option<&StateDirPath> {
        self.state_dir.as_ref()
    }

    /// Validated filename suffix for `reset` backups.
    #[must_use]
    pub const fn backup_suffix(&self) -> &BackupSuffix {
        &self.backup_suffix
    }

    /// Symlink prefixes eligible for atomic retirement.
    #[must_use]
    pub fn retire_symlink_prefixes(&self) -> &[RetireSymlinkPrefix] {
        &self.retire_symlink_prefixes
    }

    /// Human-readable command prefix shown in drift remediation footers.
    #[must_use]
    pub fn remediation_command(&self) -> &str {
        &self.remediation_command
    }

    /// Guarded managed files with unique `rel_path` and case-insensitive unique `state_key`.
    #[must_use]
    pub fn files(&self) -> &[ManifestFile] {
        &self.files
    }
}

/// Validated single target entry inside [`Manifest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestFile {
    /// Relative POSIX path beneath `--home`.
    pub rel_path: RelPath,
    /// Unique baseline key.
    pub state_key: StateKey,
    /// Target document format.
    pub format: ConfigFormat,
    /// Desired POSIX permission bits.
    pub mode: FileMode,
    /// Whether absent live targets should be created during `apply`/`reset`.
    pub create_if_missing: bool,
    /// Ownership domain governing projection, grafting, and aliasing.
    pub domain: TargetDomain,
    /// External desired configuration file path.
    pub desired_source_path: DesiredSourcePath,
}

/// Persisted private 3-way reconciliation baseline record (`Base`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaselineRecord {
    /// Relative target path owned when this baseline was recorded.
    pub rel_path: RelPath,
    /// State key under which this record is stored.
    pub state_key: StateKey,
    /// Format recorded for this target.
    pub format: ConfigFormat,
    /// Ownership domain active when `base_projection` was computed.
    pub domain: TargetDomain,
    /// Canonical projected declarative state (`Project(D, G, R)`).
    pub base_projection: Val,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::pointer::{AliasMode, GuardedPath};

    fn sample_file(rel: &str, key: &str) -> ManifestFile {
        ManifestFile {
            rel_path: RelPath::parse(rel).unwrap(),
            state_key: StateKey::parse(key).unwrap(),
            format: ConfigFormat::Json,
            mode: FileMode::from_octal_str("0600").unwrap(),
            create_if_missing: true,
            domain: TargetDomain::new(
                vec![GuardedPath::parse("").unwrap()],
                vec![],
                AliasMode::None,
            )
            .unwrap(),
            desired_source_path: DesiredSourcePath::parse("/desired.json").unwrap(),
        }
    }

    #[test]
    fn manifest_rejects_duplicate_rel_path() {
        let duplicate = Manifest::new(
            None,
            BackupSuffix::default(),
            vec![],
            "cohabity reset".to_owned(),
            vec![sample_file("a.json", "k1"), sample_file("a.json", "k2")],
        );
        assert!(duplicate.is_err());
    }

    #[test]
    fn manifest_rejects_case_colliding_state_keys() {
        let apfs_collision = Manifest::new(
            None,
            BackupSuffix::default(),
            vec![],
            "cohabity reset".to_owned(),
            vec![
                sample_file("a.json", "Settings"),
                sample_file("b.json", "settings"),
            ],
        );
        assert!(apfs_collision.is_err());
    }

    #[test]
    fn manifest_rejects_empty_or_nul_remediation_command() {
        assert!(
            Manifest::new(
                None,
                BackupSuffix::default(),
                vec![],
                String::new(),
                Vec::new(),
            )
            .is_err()
        );
        assert!(
            Manifest::new(
                None,
                BackupSuffix::default(),
                vec![],
                "cohabity\0reset".to_owned(),
                Vec::new(),
            )
            .is_err()
        );
    }
}
