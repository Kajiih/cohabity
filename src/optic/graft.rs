//! Optic grafting preserving unguarded siblings and `runtimePaths` holes (`I3`).

use std::collections::BTreeMap;

use crate::domain::{AliasMode, AmbiguousAlias, PointerBuilder, Val, protojson_canonical_key};

use super::alias::{
    EntryMatch, ambiguous_at, check_map_collisions, check_subtree_collisions, lookup_entry,
};
use super::trie::{GuardedChild, GuardedOptic, OpticNode};

/// Grafts validated `desired` onto `live`, halting on any guarded/hole protojson alias collision.
pub(super) fn graft_tree(
    node: &OpticNode,
    desired: &Val,
    live: &Val,
    mode: AliasMode,
) -> Result<Val, AmbiguousAlias> {
    if mode == AliasMode::Protojson {
        validate_live_node(node, live, &PointerBuilder::root())?;
    }
    Ok(graft_node(node, desired, LivePresence::Present(live), mode))
}

/// Grafts validated `desired` during `reset`, dropping only colliding live branches while preserving siblings.
pub(super) fn graft_tree_for_reset(
    node: &OpticNode,
    desired: &Val,
    live: &Val,
    mode: AliasMode,
) -> Val {
    graft_node(node, desired, LivePresence::Present(live), mode)
}

#[derive(Clone, Copy)]
enum LivePresence<'live> {
    Absent,
    Present(&'live Val),
    ConflictDropped,
}

fn validate_live_node(
    node: &OpticNode,
    live: &Val,
    pointer: &PointerBuilder,
) -> Result<(), AmbiguousAlias> {
    match node {
        OpticNode::Guarded(guarded) => validate_live_guarded(guarded, live, pointer),
        OpticNode::Routing(children) => {
            let Val::Map(entries) = live else {
                return Ok(());
            };
            for (storage_key, child) in children {
                match lookup_entry(AliasMode::Protojson, entries, storage_key) {
                    EntryMatch::Absent => {}
                    EntryMatch::Unique(value) => {
                        validate_live_node(child, value, &pointer.child(storage_key))?;
                    }
                    EntryMatch::Ambiguous {
                        canonical, alias, ..
                    } => {
                        return Err(AmbiguousAlias {
                            pointer: pointer.as_str().to_owned(),
                            canonical: canonical.to_owned(),
                            alias: alias.to_owned(),
                        });
                    }
                }
            }
            Ok(())
        }
    }
}

fn validate_live_guarded(
    guarded: &GuardedOptic,
    live: &Val,
    pointer: &PointerBuilder,
) -> Result<(), AmbiguousAlias> {
    match guarded {
        GuardedOptic::Opaque => check_subtree_collisions(live, pointer),
        GuardedOptic::Array(element) => {
            let Val::Array(items) = live else {
                return check_subtree_collisions(live, pointer);
            };
            for (index, item) in items.iter().enumerate() {
                validate_live_guarded(element, item, &pointer.child_index(index))?;
            }
            Ok(())
        }
        GuardedOptic::Map(children) => {
            let Val::Map(entries) = live else {
                return check_subtree_collisions(live, pointer);
            };
            check_map_collisions(entries).map_err(|collision| ambiguous_at(pointer, collision))?;
            for (live_key, live_value) in entries {
                let canonical = protojson_canonical_key(live_key);
                let child_pointer = pointer.child(canonical.as_ref());
                match children.get(canonical.as_ref()) {
                    Some(GuardedChild::RuntimeHole) => {}
                    Some(GuardedChild::Subtree(subtree)) => {
                        validate_live_guarded(subtree, live_value, &child_pointer)?;
                    }
                    None => check_subtree_collisions(live_value, &child_pointer)?,
                }
            }
            Ok(())
        }
    }
}

fn graft_node(node: &OpticNode, desired: &Val, live: LivePresence<'_>, mode: AliasMode) -> Val {
    match node {
        OpticNode::Guarded(guarded) => graft_guarded(guarded, desired, live, mode),
        OpticNode::Routing(children) => graft_routing(children, desired, live, mode),
    }
}

fn graft_routing(
    children: &BTreeMap<String, OpticNode>,
    desired: &Val,
    live: LivePresence<'_>,
    mode: AliasMode,
) -> Val {
    let Val::Map(desired_entries) = desired else {
        return desired.clone();
    };
    let live_record = to_live_record(live);
    let mut result = BTreeMap::new();

    if let LiveRecord::Map(existing_live) = live_record {
        for (key, live_value) in existing_live {
            if !children.contains_key(mode.storage_key(key).as_ref()) {
                result.insert(key.clone(), live_value.clone());
            }
        }
    }

    for (raw_key, desired_value) in desired_entries {
        let storage_key = mode.storage_key(raw_key);
        let Some(child_node) = children.get(storage_key.as_ref()) else {
            continue;
        };
        let child_live = child_live_presence(live_record, mode, storage_key.as_ref());
        let output_key = storage_key.into_owned();
        let grafted_child = graft_node(child_node, desired_value, child_live, mode);
        result.insert(output_key, grafted_child);
    }

    Val::Map(result)
}

fn graft_guarded(
    guarded: &GuardedOptic,
    desired: &Val,
    live: LivePresence<'_>,
    mode: AliasMode,
) -> Val {
    match guarded {
        GuardedOptic::Opaque => desired.clone(),
        GuardedOptic::Array(element) => graft_array(element, desired, live, mode),
        GuardedOptic::Map(children) => graft_guarded_map(children, desired, live, mode),
    }
}

fn graft_array(
    element: &GuardedOptic,
    desired: &Val,
    live: LivePresence<'_>,
    mode: AliasMode,
) -> Val {
    let Val::Array(desired_items) = desired else {
        return desired.clone();
    };
    let live_items = match live {
        LivePresence::Present(Val::Array(items)) => Some(items),
        LivePresence::Present(_) | LivePresence::Absent | LivePresence::ConflictDropped => None,
    };
    let mut grafted = Vec::with_capacity(desired_items.len());
    for (index, desired_item) in desired_items.iter().enumerate() {
        let live_item = match (live, live_items) {
            (LivePresence::ConflictDropped, _) => LivePresence::ConflictDropped,
            (_, Some(items)) => items
                .get(index)
                .map_or(LivePresence::Absent, LivePresence::Present),
            (_, None) => LivePresence::Absent,
        };
        grafted.push(graft_guarded(element, desired_item, live_item, mode));
    }
    Val::Array(grafted)
}

fn graft_guarded_map(
    children: &BTreeMap<String, GuardedChild>,
    desired: &Val,
    live: LivePresence<'_>,
    mode: AliasMode,
) -> Val {
    let Val::Map(desired_entries) = desired else {
        return desired.clone();
    };
    let live_record = to_live_record(live);
    let mut result = BTreeMap::new();

    for (raw_key, desired_value) in desired_entries {
        let storage_key = mode.storage_key(raw_key);
        let Some(child) = children.get(storage_key.as_ref()) else {
            result.insert(raw_key.clone(), desired_value.clone());
            continue;
        };
        let GuardedChild::Subtree(subtree) = child else {
            continue;
        };
        let child_live = child_live_presence(live_record, mode, storage_key.as_ref());
        let output_key = storage_key.into_owned();
        let grafted_child = graft_guarded(subtree, desired_value, child_live, mode);
        result.insert(output_key, grafted_child);
    }

    graft_runtime_holes(children, desired_entries, live_record, mode, &mut result);
    Val::Map(result)
}

#[derive(Clone, Copy)]
enum LiveRecord<'live> {
    Missing { allow_seed: bool },
    Map(&'live BTreeMap<String, Val>),
}

const fn to_live_record(live: LivePresence<'_>) -> LiveRecord<'_> {
    match live {
        LivePresence::Present(Val::Map(entries)) => LiveRecord::Map(entries),
        LivePresence::Present(_) | LivePresence::Absent => LiveRecord::Missing { allow_seed: true },
        LivePresence::ConflictDropped => LiveRecord::Missing { allow_seed: false },
    }
}

fn child_live_presence<'live>(
    live_record: LiveRecord<'live>,
    mode: AliasMode,
    storage_key: &str,
) -> LivePresence<'live> {
    match live_record {
        LiveRecord::Missing { allow_seed: false } => LivePresence::ConflictDropped,
        LiveRecord::Missing { allow_seed: true } => LivePresence::Absent,
        LiveRecord::Map(existing) => match lookup_entry(mode, existing, storage_key) {
            EntryMatch::Absent => LivePresence::Absent,
            EntryMatch::Unique(value) => LivePresence::Present(value),
            EntryMatch::Ambiguous { .. } => LivePresence::ConflictDropped,
        },
    }
}

fn graft_runtime_holes(
    children: &BTreeMap<String, GuardedChild>,
    desired_entries: &BTreeMap<String, Val>,
    live_record: LiveRecord<'_>,
    mode: AliasMode,
    result: &mut BTreeMap<String, Val>,
) {
    for (storage_key, child) in children {
        if !matches!(child, GuardedChild::RuntimeHole) {
            continue;
        }
        match live_record {
            LiveRecord::Map(existing_live) => {
                if let EntryMatch::Unique(live_hole) =
                    lookup_entry(mode, existing_live, storage_key)
                {
                    result.insert(storage_key.clone(), live_hole.clone());
                }
            }
            LiveRecord::Missing { allow_seed: true } => {
                if let EntryMatch::Unique(desired_seed) =
                    lookup_entry(mode, desired_entries, storage_key)
                {
                    result.insert(storage_key.clone(), desired_seed.clone());
                }
            }
            LiveRecord::Missing { allow_seed: false } => {}
        }
    }
}
