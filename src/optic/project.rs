//! Single-pass zero-leakage projection extracting guarded state with canonical protojson keys.

use std::collections::BTreeMap;

use crate::domain::{AliasMode, AmbiguousAlias, PointerBuilder, Val, protojson_canonical_key};

use super::alias::{EntryMatch, ambiguous_at, check_map_collisions, lookup_entry};
use super::trie::{GuardedChild, GuardedOptic, OpticNode};

/// Projects `tree` onto owned `guardedPaths` while stripping `runtimePaths` holes and siblings.
///
/// Under [`AliasMode::Protojson`], every projected mapping key is canonicalized intrinsically
/// via [`protojson_canonical_key`] so projections depend strictly on `tree` and the domain.
pub(super) fn project_tree(
    node: &OpticNode,
    tree: &Val,
    mode: AliasMode,
) -> Result<Option<Val>, AmbiguousAlias> {
    project_node(node, tree, mode, &PointerBuilder::root())
}

fn project_node(
    node: &OpticNode,
    tree: &Val,
    mode: AliasMode,
    pointer: &PointerBuilder,
) -> Result<Option<Val>, AmbiguousAlias> {
    match node {
        OpticNode::Guarded(guarded) => project_guarded(guarded, tree, mode, pointer).map(Some),
        OpticNode::Routing(children) => project_routing(children, tree, mode, pointer),
    }
}

fn project_routing(
    children: &BTreeMap<String, OpticNode>,
    tree: &Val,
    mode: AliasMode,
    pointer: &PointerBuilder,
) -> Result<Option<Val>, AmbiguousAlias> {
    let Val::Map(source) = tree else {
        return Ok(None);
    };
    let mut projected = BTreeMap::new();
    for (storage_key, child_node) in children {
        let value = match lookup_entry(mode, source, storage_key) {
            EntryMatch::Absent => continue,
            EntryMatch::Unique(value) => value,
            EntryMatch::Ambiguous {
                canonical, alias, ..
            } => {
                return Err(AmbiguousAlias {
                    pointer: pointer.as_str().to_owned(),
                    canonical: canonical.to_owned(),
                    alias: alias.to_owned(),
                });
            }
        };
        let child_pointer = pointer.child(storage_key);
        if let Some(child_projected) = project_node(child_node, value, mode, &child_pointer)? {
            projected.insert(storage_key.clone(), child_projected);
        }
    }
    Ok(Some(Val::Map(projected)))
}

fn project_guarded(
    guarded: &GuardedOptic,
    tree: &Val,
    mode: AliasMode,
    pointer: &PointerBuilder,
) -> Result<Val, AmbiguousAlias> {
    match guarded {
        GuardedOptic::Opaque => project_opaque(tree, mode, pointer),
        GuardedOptic::Array(element) => project_array(element, tree, mode, pointer),
        GuardedOptic::Map(children) => project_guarded_map(children, tree, mode, pointer),
    }
}

fn project_array(
    element: &GuardedOptic,
    tree: &Val,
    mode: AliasMode,
    pointer: &PointerBuilder,
) -> Result<Val, AmbiguousAlias> {
    let Val::Array(items) = tree else {
        return project_opaque(tree, mode, pointer);
    };
    let mut projected = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        let element_pointer = pointer.child_index(index);
        projected.push(project_guarded(element, item, mode, &element_pointer)?);
    }
    Ok(Val::Array(projected))
}

fn project_guarded_map(
    children: &BTreeMap<String, GuardedChild>,
    tree: &Val,
    mode: AliasMode,
    pointer: &PointerBuilder,
) -> Result<Val, AmbiguousAlias> {
    let Val::Map(source) = tree else {
        return project_opaque(tree, mode, pointer);
    };
    if mode == AliasMode::Protojson {
        check_map_collisions(source).map_err(|collision| ambiguous_at(pointer, collision))?;
    }
    let mut projected = BTreeMap::new();
    for (raw_key, value) in source {
        let storage_key = mode.storage_key(raw_key);
        let child_pointer = pointer.child(storage_key.as_ref());
        let child_projected = match children.get(storage_key.as_ref()) {
            Some(GuardedChild::RuntimeHole) => continue,
            Some(GuardedChild::Subtree(subtree)) => {
                project_guarded(subtree, value, mode, &child_pointer)?
            }
            None => project_opaque(value, mode, &child_pointer)?,
        };
        projected.insert(storage_key.into_owned(), child_projected);
    }
    Ok(Val::Map(projected))
}

fn project_opaque(
    tree: &Val,
    mode: AliasMode,
    pointer: &PointerBuilder,
) -> Result<Val, AmbiguousAlias> {
    if mode != AliasMode::Protojson {
        return Ok(tree.clone());
    }
    match tree {
        Val::Map(entries) => {
            check_map_collisions(entries).map_err(|collision| ambiguous_at(pointer, collision))?;
            let mut projected = BTreeMap::new();
            for (raw_key, value) in entries {
                let canonical = protojson_canonical_key(raw_key);
                let child_pointer = pointer.child(canonical.as_ref());
                let child_projected = project_opaque(value, AliasMode::Protojson, &child_pointer)?;
                projected.insert(canonical.into_owned(), child_projected);
            }
            Ok(Val::Map(projected))
        }
        Val::Array(items) => {
            let mut projected = Vec::with_capacity(items.len());
            for (index, item) in items.iter().enumerate() {
                let item_pointer = pointer.child_index(index);
                projected.push(project_opaque(item, AliasMode::Protojson, &item_pointer)?);
            }
            Ok(Val::Array(projected))
        }
        _ => Ok(tree.clone()),
    }
}
