//! Compiled bidirectional ownership optic enforcing `I2` validation and `I3` projection/grafting.

architecture_component!(Optic);

mod graft;
mod project;
mod trie;

pub use self::trie::OwnershipOptic;

use crate::domain::Val;

impl OwnershipOptic {
    /// Projects `tree` onto owned `guardedPaths` while stripping `runtimePaths` holes and unguarded siblings.
    #[must_use]
    pub fn get(&self, tree: &Val) -> Val {
        project::project_node(self.root_node(), tree).unwrap_or(Val::Null)
    }

    /// Grafts `desired` into optional `live`, preserving unguarded siblings and `runtimePaths` hole entries.
    #[must_use]
    pub fn put(&self, desired: &Val, live: Option<&Val>) -> Val {
        graft::graft_node(self.root_node(), desired, live)
    }
}
