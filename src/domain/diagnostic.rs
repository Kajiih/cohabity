//! Closed diagnostic vocabulary shared by static analysis, runtime preflight, and fatal failures.

use std::fmt;

use super::cancel::Interrupted;
use super::path::{RelPath, StateKey, TargetSelector};

/// Closed set of machine-readable diagnostic codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DiagnosticCode {
    /// Command-line usage error (unknown flag, missing scope, malformed value).
    Usage,
    /// Home directory or manifest location could not be resolved.
    Location,
    /// Manifest file could not be read.
    ManifestIo,
    /// Manifest JSON syntax or schema error.
    ManifestSchema,
    /// Two manifest targets, their backups, or `<stateDir>` overlap lexically.
    ManifestCollision,
    /// Desired source file could not be read.
    DesiredIo,
    /// Desired source document failed format parsing or canonical encoding.
    DesiredSyntax,
    /// Desired source document violates Invariant `I2` or protojson alias rules.
    DesiredI2,
    /// Persisted baseline record is unreadable, corrupt, or collides with another baseline.
    Baseline,
    /// Target selector matches no manifest entry or retired baseline.
    SelectorUnmatched,
    /// Target selector matches only entries ineligible for the requested policy.
    SelectorIneligible,
    /// Scoped run would overwrite an unselected baseline `stateKey`.
    ScopeCollision,
    /// Managed targets or backups collide on disk after resolving symlinks.
    TargetCollision,
    /// Filesystem, confinement, permission, or resource-limit failure.
    Io,
    /// Target changed concurrently between inspection and commit (retryable).
    Conflict,
    /// Execution was cancelled by a host signal.
    Interrupted,
}

impl DiagnosticCode {
    /// Returns the canonical lowercase wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Usage => "usage",
            Self::Location => "location",
            Self::ManifestIo => "manifest_io",
            Self::ManifestSchema => "manifest_schema",
            Self::ManifestCollision => "manifest_collision",
            Self::DesiredIo => "desired_io",
            Self::DesiredSyntax => "desired_syntax",
            Self::DesiredI2 => "desired_i2",
            Self::Baseline => "baseline",
            Self::SelectorUnmatched => "selector_unmatched",
            Self::SelectorIneligible => "selector_ineligible",
            Self::ScopeCollision => "scope_collision",
            Self::TargetCollision => "target_collision",
            Self::Io => "io",
            Self::Conflict => "conflict",
            Self::Interrupted => "interrupted",
        }
    }
}

/// Entity a [`Diagnostic`] is about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiagnosticSubject {
    /// The command-line invocation as a whole.
    Invocation,
    /// The resolved home directory.
    Home,
    /// The manifest document as a whole.
    Manifest,
    /// One `manifest.files[index]` entry, with its identity when it parsed.
    ManifestEntry {
        /// Zero-based index into `manifest.files`.
        index: usize,
        /// Entry `relPath` when it parsed.
        path: Option<RelPath>,
        /// Entry `stateKey` when it parsed.
        key: Option<StateKey>,
    },
    /// The resolved `<stateDir>`.
    StateDir,
    /// One managed or retired target beneath the home directory.
    Target {
        /// Target path relative to the home directory.
        path: RelPath,
    },
    /// One persisted baseline record.
    Baseline {
        /// Baseline state key.
        key: StateKey,
    },
    /// One command-line target selector.
    Selector(TargetSelector),
}

impl DiagnosticSubject {
    /// Builds a [`Self::ManifestEntry`] subject for `manifest.files[index]`.
    #[must_use]
    pub const fn manifest_entry(
        index: usize,
        path: Option<RelPath>,
        key: Option<StateKey>,
    ) -> Self {
        Self::ManifestEntry { index, path, key }
    }
}

/// One finding with a closed code, the entity it concerns, an optional pointer, and a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    /// Machine-readable category.
    pub code: DiagnosticCode,
    /// Entity the finding concerns.
    pub subject: DiagnosticSubject,
    /// RFC 6901 pointer into the subject document (manifest field or desired key), when known.
    pub pointer: Option<String>,
    /// Human-readable explanation.
    pub message: String,
}

impl Diagnostic {
    /// Builds a diagnostic without a pointer.
    #[must_use]
    pub fn new(
        code: DiagnosticCode,
        subject: DiagnosticSubject,
        message: impl Into<String>,
    ) -> Self {
        Self {
            code,
            subject,
            pointer: None,
            message: message.into(),
        }
    }

    /// Builds a cancellation diagnostic backed by [`Interrupted`]'s canonical message.
    #[must_use]
    pub fn interrupted(subject: DiagnosticSubject) -> Self {
        Self::new(
            DiagnosticCode::Interrupted,
            subject,
            Interrupted.to_string(),
        )
    }

    /// Attaches an RFC 6901 pointer.
    #[must_use]
    pub fn at(mut self, pointer: impl Into<String>) -> Self {
        self.pointer = Some(pointer.into());
        self
    }

    /// Attaches an optional RFC 6901 pointer when present.
    #[must_use]
    pub fn with_pointer(mut self, pointer: Option<String>) -> Self {
        self.pointer = pointer;
        self
    }
}

impl fmt::Display for Diagnostic {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}
