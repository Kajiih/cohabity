//! Single-pass zero-leakage projection extracting guarded state with optional protojson aliasing.

use std::collections::BTreeMap;

use crate::domain::{AliasMode, AmbiguousAlias, PointerBuilder, Val};

use super::alias::{
    AliasCollision, build_alias_map, check_map_collisions, collect_array_element_references,
    collect_child_references,
};
use super::trie::OpticNode;

/// Projects `tree` onto owned `guardedPaths` while stripping `runtimePaths` holes and siblings.
pub(super) fn project_tree(
    node: &OpticNode,
    tree: &Val,
    references: &[&Val],
    mode: AliasMode,
) -> Result<Option<Val>, AmbiguousAlias> {
    project_node(node, tree, references, mode, &PointerBuilder::root())
}

fn project_node(
    node: &OpticNode,
    tree: &Val,
    references: &[&Val],
    mode: AliasMode,
    pointer: &PointerBuilder,
) -> Result<Option<Val>, AmbiguousAlias> {
    match node {
        OpticNode::RuntimeHole => Ok(None),
        OpticNode::GuardedOpaque => project_guarded_opaque(tree, references, mode, pointer),
        OpticNode::ArrayTemplate(element) => {
            project_array_template(element, tree, references, mode, pointer)
        }
        OpticNode::Record {
            guarded_default,
            children,
        } => project_record(*guarded_default, children, tree, references, mode, pointer),
    }
}

fn project_array_template(
    element: &OpticNode,
    tree: &Val,
    references: &[&Val],
    mode: AliasMode,
    pointer: &PointerBuilder,
) -> Result<Option<Val>, AmbiguousAlias> {
    let Val::Array(items) = tree else {
        return project_guarded_opaque(tree, references, mode, pointer);
    };
    let mut projected = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        let elem_refs = collect_array_element_references(index, references);
        let elem_pointer = pointer.child(&index.to_string());
        let projected_elem =
            project_node(element, item, &elem_refs, mode, &elem_pointer)?.unwrap_or(Val::Null);
        projected.push(projected_elem);
    }
    Ok(Some(Val::Array(projected)))
}

fn project_record(
    guarded_default: bool,
    children: &BTreeMap<String, OpticNode>,
    tree: &Val,
    references: &[&Val],
    mode: AliasMode,
    pointer: &PointerBuilder,
) -> Result<Option<Val>, AmbiguousAlias> {
    let Val::Map(source) = tree else {
        if !guarded_default {
            return Ok(None);
        }
        return project_guarded_opaque(tree, references, mode, pointer);
    };

    if guarded_default && mode == AliasMode::Protojson {
        return project_guarded_record_protojson(children, source, references, mode, pointer)
            .map(Some);
    }

    let mut projected = BTreeMap::new();
    for (key, value) in source {
        if let Some(child_node) = children.get(key) {
            let child_refs = collect_child_references(key, references);
            let child_pointer = pointer.child(key);
            if let Some(child_projected) =
                project_node(child_node, value, &child_refs, mode, &child_pointer)?
            {
                projected.insert(key.clone(), child_projected);
            }
        } else if guarded_default {
            projected.insert(key.clone(), value.clone());
        }
    }

    Ok(Some(Val::Map(projected)))
}

fn project_guarded_record_protojson(
    children: &BTreeMap<String, OpticNode>,
    source: &BTreeMap<String, Val>,
    references: &[&Val],
    mode: AliasMode,
    pointer: &PointerBuilder,
) -> Result<Val, AmbiguousAlias> {
    let known = collect_known_canonicals(references, children.keys().map(String::as_str));
    let aliases = build_alias_map(known);
    check_map_collisions(source).map_err(|collision| collision_error(pointer, collision))?;

    let mut projected = BTreeMap::new();
    for (raw_key, value) in source {
        let effective_key = aliases
            .get(raw_key)
            .map_or(raw_key.as_str(), String::as_str);
        let child_refs = collect_child_references(effective_key, references);
        let child_pointer = pointer.child(effective_key);
        if let Some(child_node) = children.get(effective_key) {
            if let Some(child_projected) =
                project_node(child_node, value, &child_refs, mode, &child_pointer)?
            {
                projected.insert(effective_key.to_owned(), child_projected);
            }
        } else {
            let child_projected = project_opaque_protojson(value, &child_refs, &child_pointer)?;
            projected.insert(effective_key.to_owned(), child_projected);
        }
    }
    Ok(Val::Map(projected))
}

fn project_guarded_opaque(
    tree: &Val,
    references: &[&Val],
    mode: AliasMode,
    pointer: &PointerBuilder,
) -> Result<Option<Val>, AmbiguousAlias> {
    if mode == AliasMode::Protojson {
        project_opaque_protojson(tree, references, pointer).map(Some)
    } else {
        Ok(Some(tree.clone()))
    }
}

fn project_opaque_protojson(
    value: &Val,
    references: &[&Val],
    pointer: &PointerBuilder,
) -> Result<Val, AmbiguousAlias> {
    match value {
        Val::Map(entries) => {
            let known = collect_known_canonicals(references, std::iter::empty());
            let aliases = build_alias_map(known);
            check_map_collisions(entries)
                .map_err(|collision| collision_error(pointer, collision))?;

            let mut normalized = BTreeMap::new();
            for (raw_key, child_val) in entries {
                let effective_key = aliases
                    .get(raw_key)
                    .map_or(raw_key.as_str(), String::as_str);
                let child_refs = collect_child_references(effective_key, references);
                let child_pointer = pointer.child(effective_key);
                let projected_child =
                    project_opaque_protojson(child_val, &child_refs, &child_pointer)?;
                normalized.insert(effective_key.to_owned(), projected_child);
            }
            Ok(Val::Map(normalized))
        }
        Val::Array(items) => {
            let mut normalized = Vec::with_capacity(items.len());
            for (index, item) in items.iter().enumerate() {
                let elem_refs = collect_array_element_references(index, references);
                let elem_pointer = pointer.child(&index.to_string());
                normalized.push(project_opaque_protojson(item, &elem_refs, &elem_pointer)?);
            }
            Ok(Val::Array(normalized))
        }
        _ => Ok(value.clone()),
    }
}

fn collect_known_canonicals<'a>(
    references: &[&'a Val],
    extra: impl Iterator<Item = &'a str>,
) -> Vec<&'a str> {
    let mut keys: Vec<&'a str> = Vec::new();
    for reference in references {
        if let Val::Map(ref_entries) = reference {
            keys.extend(ref_entries.keys().map(String::as_str));
        }
    }
    keys.extend(extra);
    keys
}

fn collision_error(pointer: &PointerBuilder, collision: AliasCollision) -> AmbiguousAlias {
    AmbiguousAlias {
        pointer: pointer.clone().into_string(),
        canonical: collision.canonical,
        alias: collision.alias,
    }
}
