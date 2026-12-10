//! Strictly `O(1)` host discovery classification (`cohabity info`), making invalid
//! `(manifest, state_dir)` combinations unrepresentable.

use std::path::PathBuf;

use crate::domain::{AbsDir, Diagnostic, GroupName, StateDirSpec};
use crate::locate::{EnvSnapshot, HostContext, Resolved, resolve_default_state_dir};

use super::manifest::{Manifest, unique_groups};

/// Why an existing manifest path cannot be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManifestDefect {
    /// The path is a dangling symbolic link.
    BrokenSymlink,
    /// The path is a directory, FIFO, socket, or other non-regular file.
    NotRegularFile,
    /// The file could not be read (permissions, size cap, invalid UTF-8).
    Unreadable,
    /// The file is readable but fails JSON, schema, or collision analysis.
    Invalid,
}

impl ManifestDefect {
    /// Returns the canonical lowercase wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BrokenSymlink => "broken_symlink",
            Self::NotRegularFile => "not_regular_file",
            Self::Unreadable => "unreadable",
            Self::Invalid => "invalid",
        }
    }
}

/// Facts `info` reports about a valid manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestSummary {
    /// Number of managed targets.
    pub target_count: usize,
    /// Sorted unique groups.
    pub groups: Vec<GroupName>,
    /// Manifest `stateDir` setting, if any.
    pub state_dir: Option<StateDirSpec>,
}

impl ManifestSummary {
    /// Builds a discovery summary directly from a validated [`Manifest`].
    #[must_use]
    pub fn from_manifest(manifest: &Manifest) -> Self {
        Self {
            target_count: manifest.files().len(),
            groups: unique_groups(manifest.files()),
            state_dir: manifest.state_dir().cloned(),
        }
    }
}

/// Health of an existing or prospective `<stateDir>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StateDirHealth {
    /// A confined directory exists.
    Present,
    /// Nothing exists yet; mutating runs create it.
    Missing,
    /// The path violates symlink, directory-type, or confinement invariants.
    Unsafe(Diagnostic),
}

impl StateDirHealth {
    /// Returns the canonical lowercase wire string.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Present => "present",
            Self::Missing => "missing",
            Self::Unsafe(_) => "unsafe",
        }
    }
}

/// Resolved and probed `<stateDir>` location paired with its health classification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbedStateDir {
    /// Resolved location.
    pub location: Resolved<AbsDir>,
    /// Probe result.
    pub health: StateDirHealth,
}

/// Discovery outcome making `(Valid | Missing, unknown state_dir)` unrepresentable by construction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiscoveryOutcome {
    /// Valid manifest paired with its resolved and probed `<stateDir>`.
    Valid {
        /// Summary of the validated manifest.
        summary: ManifestSummary,
        /// Resolved and probed `<stateDir>`.
        state_dir: ProbedStateDir,
    },
    /// No manifest file exists at the resolved manifest path.
    Missing {
        /// Resolved and probed `<stateDir>`.
        state_dir: ProbedStateDir,
    },
    /// Manifest exists but is broken, non-regular, unreadable, or invalid.
    DefectiveManifest {
        /// Coarse defect category.
        defect: ManifestDefect,
        /// Exact diagnostics produced by storage probing or manifest static analysis.
        diagnostics: Vec<Diagnostic>,
        /// Present only when `--state-dir` was explicitly provided on the CLI.
        state_dir: Option<ProbedStateDir>,
    },
}

/// Coarse host readiness reported by `info`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostState {
    /// Valid manifest and safe (present or missing) `<stateDir>`.
    Configured,
    /// Neither manifest nor `<stateDir>` exists yet.
    Uninitialized,
    /// No manifest, but a safe `<stateDir>` exists.
    OrphanedState,
    /// A manifest exists but cannot be used.
    InvalidManifest,
    /// `<stateDir>` is unsafe.
    InvalidStateDir,
}

impl HostState {
    /// Returns the canonical lowercase wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Configured => "configured",
            Self::Uninitialized => "uninitialized",
            Self::OrphanedState => "orphaned_state",
            Self::InvalidManifest => "invalid_manifest",
            Self::InvalidStateDir => "invalid_state_dir",
        }
    }
}

/// Resolved host locations and discovery outcome reported by `info`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Discovery {
    /// Resolved home directory.
    pub home: Resolved<AbsDir>,
    /// Resolved manifest path.
    pub manifest: Resolved<PathBuf>,
    /// Classified manifest and `<stateDir>` discovery outcome.
    pub outcome: DiscoveryOutcome,
}

impl Discovery {
    /// Classifies host readiness; manifest defects take precedence over `<stateDir>` problems.
    #[must_use]
    pub const fn host_state(&self) -> HostState {
        match &self.outcome {
            DiscoveryOutcome::DefectiveManifest { .. } => HostState::InvalidManifest,
            DiscoveryOutcome::Valid { state_dir, .. } => match state_dir.health {
                StateDirHealth::Unsafe(_) => HostState::InvalidStateDir,
                StateDirHealth::Present | StateDirHealth::Missing => HostState::Configured,
            },
            DiscoveryOutcome::Missing { state_dir } => match state_dir.health {
                StateDirHealth::Unsafe(_) => HostState::InvalidStateDir,
                StateDirHealth::Present => HostState::OrphanedState,
                StateDirHealth::Missing => HostState::Uninitialized,
            },
        }
    }

    /// Returns the probed `<stateDir>` when known (`None` only for defective manifests without CLI override).
    #[must_use]
    pub const fn state_dir(&self) -> Option<&ProbedStateDir> {
        match &self.outcome {
            DiscoveryOutcome::Valid { state_dir, .. } | DiscoveryOutcome::Missing { state_dir } => {
                Some(state_dir)
            }
            DiscoveryOutcome::DefectiveManifest { state_dir, .. } => state_dir.as_ref(),
        }
    }

    /// Projects the resolved host paths into a [`HostContext`].
    #[must_use]
    pub fn host_context(&self) -> HostContext {
        HostContext {
            home: Some(self.home.clone()),
            manifest: Some(self.manifest.clone()),
            state_dir: self.state_dir().map(|probed| probed.location.clone()),
        }
    }

    /// Borrows every structured diagnostic captured while probing the manifest and `<stateDir>`.
    #[must_use]
    pub fn diagnostics(&self) -> Vec<&Diagnostic> {
        let mut collected = Vec::new();
        if let DiscoveryOutcome::DefectiveManifest { diagnostics, .. } = &self.outcome {
            collected.extend(diagnostics.iter());
        }
        if let Some(ProbedStateDir {
            health: StateDirHealth::Unsafe(diagnostic),
            ..
        }) = self.state_dir()
        {
            collected.push(diagnostic);
        }
        collected
    }
}

/// Resolves the `<stateDir>` to probe for a valid or missing manifest.
#[must_use]
pub fn discovery_state_dir(
    explicit: Option<Resolved<AbsDir>>,
    manifest_state_dir: Option<&StateDirSpec>,
    home: &Resolved<AbsDir>,
    env: &EnvSnapshot,
) -> Resolved<AbsDir> {
    explicit.unwrap_or_else(|| resolve_default_state_dir(manifest_state_dir, home, env))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::domain::{DiagnosticCode, DiagnosticSubject};
    use crate::locate::{PathSource, resolve_explicit_state_dir, resolve_home, resolve_manifest};

    const AMBIENT_HOME: &str = "/tmp/ambient-home";

    fn ambient_env() -> EnvSnapshot {
        EnvSnapshot::from_vars(
            Some(AMBIENT_HOME.into()),
            None,
            Some("/tmp/ambient-home/.config".into()),
            Some("/tmp/ambient-home/.local/state".into()),
        )
    }

    #[test]
    fn discovery_state_dir_prefers_cli_flag_over_manifest_and_xdg_defaults() {
        let env = ambient_env();
        let home = resolve_home(None, &env).unwrap();
        let manifest_spec = StateDirSpec::parse(Path::new(".custom-state")).unwrap();
        let explicit = resolve_explicit_state_dir(Path::new("/var/state"), &home).unwrap();

        assert_eq!(
            discovery_state_dir(Some(explicit), Some(&manifest_spec), &home, &env).source,
            PathSource::CliFlag
        );
        assert_eq!(
            discovery_state_dir(None, Some(&manifest_spec), &home, &env).source,
            PathSource::Manifest
        );
        assert_eq!(
            discovery_state_dir(None, None, &home, &env).source,
            PathSource::XdgDefault
        );
    }

    #[test]
    fn defective_manifest_takes_precedence_over_unsafe_state_dir_while_keeping_both_diagnostics() {
        let env = ambient_env();
        let home = resolve_home(None, &env).unwrap();
        let manifest = resolve_manifest(None, &home, &env).unwrap();
        let explicit = resolve_explicit_state_dir(Path::new("/var/state"), &home).unwrap();
        let manifest_diagnostic = Diagnostic::new(
            DiagnosticCode::ManifestSchema,
            DiagnosticSubject::Manifest,
            "bad manifest",
        );
        let state_diagnostic = Diagnostic::new(
            DiagnosticCode::Io,
            DiagnosticSubject::StateDir,
            "symlinked state dir",
        );
        let discovery = Discovery {
            home,
            manifest,
            outcome: DiscoveryOutcome::DefectiveManifest {
                defect: ManifestDefect::Invalid,
                diagnostics: vec![manifest_diagnostic.clone()],
                state_dir: Some(ProbedStateDir {
                    location: explicit,
                    health: StateDirHealth::Unsafe(state_diagnostic.clone()),
                }),
            },
        };

        assert_eq!(discovery.host_state(), HostState::InvalidManifest);
        assert_eq!(
            discovery.diagnostics(),
            vec![&manifest_diagnostic, &state_diagnostic]
        );
    }
}
