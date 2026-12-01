//! Single-pass grafting replacing guarded subtrees while preserving unguarded siblings and holes.

use std::collections::BTreeMap;

use crate::domain::Val;

use super::trie::OpticNode;

pub(super) fn graft_node(node: &OpticNode, desired: &Val, live: Option<&Val>) -> Val {
    match node {
        OpticNode::GuardedOpaque => desired.clone(),
        OpticNode::RuntimeHole => live.cloned().unwrap_or_else(|| desired.clone()),
        OpticNode::Record {
            guarded_default,
            children,
        } => graft_record(*guarded_default, children, desired, live),
    }
}

fn graft_record(
    guarded_default: bool,
    children: &BTreeMap<String, OpticNode>,
    desired: &Val,
    live: Option<&Val>,
) -> Val {
    let Val::Map(desired_entries) = desired else {
        return desired.clone();
    };
    let live_entries = live.and_then(|value| match value {
        Val::Map(entries) => Some(entries),
        _ => None,
    });

    let mut result = BTreeMap::new();

    if !guarded_default && let Some(existing_live) = live_entries {
        for (key, live_value) in existing_live {
            if !children.contains_key(key) {
                result.insert(key.clone(), live_value.clone());
            }
        }
    }

    for (key, desired_value) in desired_entries {
        match children.get(key) {
            Some(OpticNode::RuntimeHole) => {
                if let Some(existing_live) = live_entries.and_then(|entries| entries.get(key)) {
                    result.insert(key.clone(), existing_live.clone());
                }
            }
            Some(child_node) => {
                let child_live = live_entries.and_then(|entries| entries.get(key));
                result.insert(
                    key.clone(),
                    graft_node(child_node, desired_value, child_live),
                );
            }
            None => {
                if guarded_default {
                    result.insert(key.clone(), desired_value.clone());
                }
            }
        }
    }

    if let Some(existing_live) = live_entries {
        for (key, child_node) in children {
            if matches!(child_node, OpticNode::RuntimeHole)
                && !result.contains_key(key)
                && let Some(live_hole_value) = existing_live.get(key)
            {
                result.insert(key.clone(), live_hole_value.clone());
            }
        }
    }

    Val::Map(result)
}
