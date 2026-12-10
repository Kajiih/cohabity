//! Capability-split POSIX storage (`ReadOnlyStore` vs. `LockedTxnStore`) with `*at` confinement.

architecture_component!(Store);

mod baselines;
mod confinement;
mod io;
mod staging;
mod txn;

pub use self::baselines::{LockedTxnStore, ReadOnlyStore};
pub use self::confinement::{ConfinedHome, StateDirLocation};
pub use self::io::read_external_text;
pub use self::txn::{
    BackupWrite, BaselineMutation, BaselineProgress, BaselineWrite, CommitBatch, CommitFailure,
    FileToken, InspectedTarget, IoFault, OrphanLiveTarget, RemovalOutcome, RemoveFailurePoint,
    TargetCommitFault, TargetFailureStage, TargetOp, TxnError, UpsertFailurePoint,
};
