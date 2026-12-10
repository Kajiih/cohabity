//! Typed POSIX storage, CAS commit, and lock-acquisition errors.

use thiserror::Error;

use crate::domain::Interrupted;

/// Non-CAS storage, confinement, permission, or resource-limit failure.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{0}")]
pub struct IoFault(String);

impl IoFault {
    pub(super) fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

/// Failure during CAS target preflight, staging, or commit.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TargetCommitFault {
    /// Storage, confinement, permission, or resource-limit failure.
    #[error(transparent)]
    Io(#[from] IoFault),
    /// Target changed concurrently between inspection and commit (retryable).
    #[error("{0}")]
    Conflict(String),
}

impl TargetCommitFault {
    pub(super) fn io(message: impl Into<String>) -> Self {
        Self::Io(IoFault::new(message))
    }

    pub(super) fn conflict(message: impl Into<String>) -> Self {
        Self::Conflict(message.into())
    }
}

/// Failure of a cancellable lock-acquisition step.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TxnError {
    /// Storage, confinement, or permission failure.
    #[error(transparent)]
    Fault(#[from] IoFault),
    /// Host signal cancelled the wait.
    #[error(transparent)]
    Interrupted(#[from] Interrupted),
}

/// Outcome of an atomic commit failure across pre-commit cancellation, target staging/commit,
/// and baseline persistence.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CommitFailure {
    /// Host signal cancelled before Phase B published any disk mutation.
    #[error(transparent)]
    InterruptedBeforeCommit(#[from] Interrupted),
    /// Phase-A preflight or staging failed before any target changed.
    #[error(transparent)]
    Staging(TargetCommitFault),
    /// Phase-B target commit failed.
    #[error(transparent)]
    Target(TargetCommitFault),
    /// Baseline persistence failed after target commits completed.
    #[error(transparent)]
    Baselines(#[from] IoFault),
}
