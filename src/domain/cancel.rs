//! Cooperative cancellation contract polled at long-running operation boundaries.

use thiserror::Error;

/// Marker error returned when a host signal cancelled execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("interrupted by signal")]
pub struct Interrupted;

/// Host-provided cancellation source (for example a `SIGINT` flag or Python signal check).
pub trait Cancel {
    /// Returns `true` once the host requested cancellation.
    fn is_cancelled(&self) -> bool;

    /// Fails with [`Interrupted`] once the host requested cancellation.
    fn checkpoint(&self) -> Result<(), Interrupted> {
        if self.is_cancelled() {
            Err(Interrupted)
        } else {
            Ok(())
        }
    }
}

/// Cancellation source that never fires.
#[derive(Debug, Clone, Copy, Default)]
pub struct NeverCancel;

impl Cancel for NeverCancel {
    fn is_cancelled(&self) -> bool {
        false
    }
}

/// Test cancellation source that fires once it has been polled `limit` times.
#[cfg(test)]
pub struct CancelAfterPolls {
    polls: std::sync::atomic::AtomicUsize,
    limit: usize,
}

#[cfg(test)]
impl CancelAfterPolls {
    /// Builds a source firing on poll number `limit + 1`.
    pub const fn new(limit: usize) -> Self {
        Self {
            polls: std::sync::atomic::AtomicUsize::new(0),
            limit,
        }
    }

    /// Returns how many times the source was polled.
    pub fn polls(&self) -> usize {
        self.polls.load(std::sync::atomic::Ordering::Relaxed)
    }
}

#[cfg(test)]
impl Cancel for CancelAfterPolls {
    fn is_cancelled(&self) -> bool {
        self.polls
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            >= self.limit
    }
}
