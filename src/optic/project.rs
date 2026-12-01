//! Single-pass zero-leakage projection extracting guarded state without `runtimePaths` holes.

use std::collections::BTreeMap;

use crate::domain::Val;

use super::trie::OpticNode;

pub(super) fn project_node(node: &OpticNode, tree: &Val) -> Option<Val> {
    match node {
        OpticNode::GuardedOpaque => Some(tree.clone()),
        OpticNode::RuntimeHole => None,
        OpticNode::Record {
            guarded_default,
            children,
        } => project_record(*guarded_default, children, tree),
    }
}

fn project_record(
    guarded_default: bool,
    children: &BTreeMap<String, OpticNode>,
    tree: &Val,
) -> Option<Val> {
    let Val::Map(source) = tree else {
        return None;
    };

    let mut projected = BTreeMap::new();
    for (key, value) in source {
        if let Some(child_node) = children.get(key) {
            if let Some(child_projected) = project_node(child_node, value) {
                projected.insert(key.clone(), child_projected);
            }
        } else if guarded_default {
            projected.insert(key.clone(), value.clone());
        }
    }

    Some(Val::Map(projected))
}
