//! Capability-split POSIX storage (`ReadOnlyStore` vs. `LockedTxnStore`) with `*at` confinement.

architecture_component!(Store);

mod baselines;
mod confinement;
mod io;
mod staging;

pub use self::baselines::{LockedTxnStore, ReadOnlyStore};
pub use self::confinement::{
    ConfinedHome, StateDirLocation, classify_state_dir, inspect_orphan_target_in_home,
    inspect_target_in_home, verify_home_dir,
};
pub use self::io::{StoreError, read_external_text};
