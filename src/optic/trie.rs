//! Two-level `OpticNode` / `GuardedOptic` trie construction, `I2` validation, and domain subsumption.

use std::collections::BTreeMap;

use crate::domain::{
    AliasMode, AmbiguousAlias, PointerBuilder, RuntimeSegment, TargetDomain, Val,
    protojson_canonical_key,
};

use super::alias::{EntryMatch, collect_map_collisions, collect_subtree_collisions, lookup_entry};

const EXPECTED_MAPPING: &str = "a mapping";
const EXPECTED_ARRAY: &str = "an array";

/// One Invariant `I2` (or desired protojson alias) violation found in a desired document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I2Violation {
    /// RFC 6901 pointer to the offending location in the desired document.
    pub pointer: String,
    /// Human-readable explanation.
    pub message: String,
}

impl From<AmbiguousAlias> for I2Violation {
    fn from(conflict: AmbiguousAlias) -> Self {
        let message = format!(
            "ambiguous protojson alias: both `{}` and `{}` present",
            conflict.canonical, conflict.alias
        );
        Self {
            pointer: conflict.pointer,
            message,
        }
    }
}

/// Compiled bidirectional ownership optic built from a validated [`TargetDomain`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnershipOptic {
    pub(super) root: OpticNode,
    pub(super) alias_mode: AliasMode,
}

/// Top-level routing trie separating unowned routing ancestors from guarded ownership subtrees.
///
/// Runtime holes and wildcard array templates cannot exist in [`Self::Routing`], enforcing
/// Invariant `I1` (holes strictly nested beneath a guarded path) by construction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum OpticNode {
    /// Unowned mapping routing down to guarded subtrees.
    Routing(BTreeMap<String, Self>),
    /// Guarded ownership boundary (root `""` or a `guardedPaths` target).
    Guarded(GuardedOptic),
}

/// Compiled ownership shape inside a guarded subtree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum GuardedOptic {
    /// Entirely guarded leaf subtree with no runtime holes beneath it.
    Opaque,
    /// Guarded mapping with explicit runtime holes or deeper subtrees containing holes.
    Map(BTreeMap<String, GuardedChild>),
    /// Guarded array applying a uniform element optic across every item via `*`.
    Array(Box<Self>),
}

/// Explicit child override inside a [`GuardedOptic::Map`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum GuardedChild {
    /// Stripped runtime hole excluded from projections and preserved from live parents.
    RuntimeHole,
    /// Guarded subtree containing deeper runtime holes.
    Subtree(GuardedOptic),
}

pub(super) fn compile_domain(domain: &TargetDomain) -> OwnershipOptic {
    let alias_mode = domain.alias_mode();
    let mut root = OpticNode::Routing(BTreeMap::new());

    for guarded in domain.guarded_paths() {
        insert_guarded_path(&mut root, guarded.segments(), alias_mode);
    }
    for runtime in domain.runtime_paths() {
        insert_runtime_path(&mut root, runtime.segments(), alias_mode);
    }

    OwnershipOptic { root, alias_mode }
}

pub(super) fn collect_desired_errors(
    root: &OpticNode,
    desired: &Val,
    alias_mode: AliasMode,
) -> Vec<I2Violation> {
    let mut errors = Vec::new();
    let root_pointer = PointerBuilder::root();
    match root {
        OpticNode::Guarded(GuardedOptic::Opaque) => {
            if !matches!(desired, Val::Map(_) | Val::Array(_)) {
                errors.push(I2Violation {
                    pointer: String::new(),
                    message: "desired root document for the `\"\"` guardedPath must be a mapping or array"
                        .to_owned(),
                });
            } else if alias_mode == AliasMode::Protojson {
                push_subtree_alias_errors(desired, &root_pointer, &mut errors);
            }
        }
        OpticNode::Guarded(guarded) => {
            collect_guarded_errors(guarded, desired, alias_mode, &root_pointer, &mut errors);
        }
        OpticNode::Routing(children) => {
            collect_routing_errors(children, desired, alias_mode, &root_pointer, &mut errors);
        }
    }
    errors
}

pub(super) fn subsumes(broad: &OwnershipOptic, narrow: &OwnershipOptic) -> bool {
    broad.alias_mode == narrow.alias_mode && node_subsumes(&broad.root, &narrow.root)
}

fn insert_guarded_path(root: &mut OpticNode, segments: &[String], alias_mode: AliasMode) {
    if segments.is_empty() {
        *root = OpticNode::Guarded(GuardedOptic::Opaque);
        return;
    }

    let mut current = root;
    for (index, segment) in segments.iter().enumerate() {
        let is_last = index + 1 == segments.len();
        let OpticNode::Routing(children) = current else {
            return;
        };
        let storage_key = alias_mode.storage_key(segment).into_owned();
        if is_last {
            children.insert(storage_key, OpticNode::Guarded(GuardedOptic::Opaque));
            return;
        }
        current = children
            .entry(storage_key)
            .or_insert_with(|| OpticNode::Routing(BTreeMap::new()));
    }
}

fn insert_runtime_path(node: &mut OpticNode, segments: &[RuntimeSegment], alias_mode: AliasMode) {
    match node {
        OpticNode::Guarded(guarded) => insert_runtime_in_guarded(guarded, segments, alias_mode),
        OpticNode::Routing(children) => {
            let Some((RuntimeSegment::Key(key), tail)) = segments.split_first() else {
                return;
            };
            let storage_key = alias_mode.storage_key(key);
            if let Some(child) = children.get_mut(storage_key.as_ref()) {
                insert_runtime_path(child, tail, alias_mode);
            }
        }
    }
}

fn insert_runtime_in_guarded(
    guarded: &mut GuardedOptic,
    segments: &[RuntimeSegment],
    alias_mode: AliasMode,
) {
    let Some((head, tail)) = segments.split_first() else {
        return;
    };
    match head {
        RuntimeSegment::Wildcard => {
            if tail.is_empty() {
                return;
            }
            if matches!(guarded, GuardedOptic::Opaque) {
                *guarded = GuardedOptic::Array(Box::new(GuardedOptic::Opaque));
            }
            if let GuardedOptic::Array(element) = guarded {
                insert_runtime_in_guarded(element, tail, alias_mode);
            }
        }
        RuntimeSegment::Key(key) => {
            if matches!(guarded, GuardedOptic::Opaque) {
                *guarded = GuardedOptic::Map(BTreeMap::new());
            }
            if let GuardedOptic::Map(children) = guarded {
                let storage_key = alias_mode.storage_key(key).into_owned();
                if tail.is_empty() {
                    children.insert(storage_key, GuardedChild::RuntimeHole);
                    return;
                }
                let entry = children
                    .entry(storage_key)
                    .or_insert(GuardedChild::Subtree(GuardedOptic::Opaque));
                if let GuardedChild::Subtree(child) = entry {
                    insert_runtime_in_guarded(child, tail, alias_mode);
                }
            }
        }
    }
}

fn collect_routing_errors(
    children: &BTreeMap<String, OpticNode>,
    desired: &Val,
    alias_mode: AliasMode,
    pointer: &PointerBuilder,
    errors: &mut Vec<I2Violation>,
) {
    let Val::Map(entries) = desired else {
        errors.push(expected_container_error(EXPECTED_MAPPING, pointer));
        return;
    };
    for (storage_key, child) in children {
        let child_value = match lookup_entry(alias_mode, entries, storage_key) {
            EntryMatch::Absent => {
                errors.push(missing_desired_path_error(&pointer.child(storage_key)));
                continue;
            }
            EntryMatch::Unique(value) => value,
            EntryMatch::Ambiguous {
                canonical,
                alias,
                value,
            } => {
                errors.push(alias_violation(pointer, canonical, alias));
                value
            }
        };
        let child_pointer = pointer.child(storage_key);
        match child {
            OpticNode::Routing(grand_children) => {
                collect_routing_errors(
                    grand_children,
                    child_value,
                    alias_mode,
                    &child_pointer,
                    errors,
                );
            }
            OpticNode::Guarded(guarded) => {
                collect_guarded_errors(guarded, child_value, alias_mode, &child_pointer, errors);
            }
        }
    }
}

fn collect_guarded_errors(
    guarded: &GuardedOptic,
    desired: &Val,
    alias_mode: AliasMode,
    pointer: &PointerBuilder,
    errors: &mut Vec<I2Violation>,
) {
    match guarded {
        GuardedOptic::Opaque => {
            if alias_mode == AliasMode::Protojson {
                push_subtree_alias_errors(desired, pointer, errors);
            }
        }
        GuardedOptic::Array(element) => {
            let Val::Array(items) = desired else {
                errors.push(expected_container_error(EXPECTED_ARRAY, pointer));
                if alias_mode == AliasMode::Protojson {
                    push_subtree_alias_errors(desired, pointer, errors);
                }
                return;
            };
            for (index, item) in items.iter().enumerate() {
                let item_pointer = pointer.child_index(index);
                collect_guarded_errors(element, item, alias_mode, &item_pointer, errors);
            }
        }
        GuardedOptic::Map(children) => {
            let Val::Map(entries) = desired else {
                errors.push(expected_container_error(EXPECTED_MAPPING, pointer));
                if alias_mode == AliasMode::Protojson {
                    push_subtree_alias_errors(desired, pointer, errors);
                }
                return;
            };
            collect_guarded_map_errors(children, entries, alias_mode, pointer, errors);
        }
    }
}

fn collect_guarded_map_errors(
    children: &BTreeMap<String, GuardedChild>,
    entries: &BTreeMap<String, Val>,
    alias_mode: AliasMode,
    pointer: &PointerBuilder,
    errors: &mut Vec<I2Violation>,
) {
    if alias_mode == AliasMode::Protojson {
        for collision in collect_map_collisions(entries) {
            errors.push(alias_violation(
                pointer,
                &collision.canonical,
                &collision.alias,
            ));
        }
    }

    for (storage_key, child) in children {
        let GuardedChild::Subtree(subtree) = child else {
            continue;
        };
        let child_value = match lookup_entry(alias_mode, entries, storage_key) {
            EntryMatch::Absent => {
                errors.push(missing_desired_path_error(&pointer.child(storage_key)));
                continue;
            }
            EntryMatch::Unique(value) | EntryMatch::Ambiguous { value, .. } => value,
        };
        let child_pointer = pointer.child(storage_key);
        collect_guarded_errors(subtree, child_value, alias_mode, &child_pointer, errors);
    }

    if alias_mode == AliasMode::Protojson {
        for (raw_key, value) in entries {
            let canonical = protojson_canonical_key(raw_key);
            if !children.contains_key(canonical.as_ref()) {
                push_subtree_alias_errors(value, &pointer.child(canonical.as_ref()), errors);
            }
        }
    }
}

fn push_subtree_alias_errors(tree: &Val, pointer: &PointerBuilder, errors: &mut Vec<I2Violation>) {
    let mut collisions = Vec::new();
    collect_subtree_collisions(tree, pointer, &mut collisions);
    errors.extend(collisions.into_iter().map(I2Violation::from));
}

fn alias_violation(pointer: &PointerBuilder, canonical: &str, alias: &str) -> I2Violation {
    AmbiguousAlias {
        pointer: pointer.as_str().to_owned(),
        canonical: canonical.to_owned(),
        alias: alias.to_owned(),
    }
    .into()
}

fn missing_desired_path_error(pointer: &PointerBuilder) -> I2Violation {
    I2Violation {
        pointer: pointer.as_str().to_owned(),
        message: "required ownership container or guardedPath is missing in the desired document"
            .to_owned(),
    }
}

fn expected_container_error(article_and_kind: &str, pointer: &PointerBuilder) -> I2Violation {
    I2Violation {
        pointer: pointer.as_str().to_owned(),
        message: format!("expected {article_and_kind} container"),
    }
}

fn node_subsumes(broad: &OpticNode, narrow: &OpticNode) -> bool {
    match (broad, narrow) {
        (OpticNode::Guarded(broad_guarded), OpticNode::Guarded(narrow_guarded)) => {
            guarded_subsumes(broad_guarded, narrow_guarded)
        }
        (OpticNode::Guarded(broad_guarded), OpticNode::Routing(narrow_children)) => {
            guarded_subsumes_routing(broad_guarded, narrow_children)
        }
        (OpticNode::Routing(_), OpticNode::Guarded(_)) => false,
        (OpticNode::Routing(broad_children), OpticNode::Routing(narrow_children)) => {
            narrow_children.iter().all(|(key, narrow_child)| {
                broad_children
                    .get(key)
                    .is_some_and(|broad_child| node_subsumes(broad_child, narrow_child))
            })
        }
    }
}

fn guarded_subsumes_routing(
    broad: &GuardedOptic,
    narrow_children: &BTreeMap<String, OpticNode>,
) -> bool {
    match broad {
        GuardedOptic::Opaque => true,
        GuardedOptic::Array(_) => false,
        GuardedOptic::Map(broad_children) => {
            narrow_children
                .iter()
                .all(|(key, narrow_child)| match broad_children.get(key) {
                    None => true,
                    Some(GuardedChild::RuntimeHole) => false,
                    Some(GuardedChild::Subtree(broad_subtree)) => match narrow_child {
                        OpticNode::Guarded(narrow_guarded) => {
                            guarded_subsumes(broad_subtree, narrow_guarded)
                        }
                        OpticNode::Routing(grand_children) => {
                            guarded_subsumes_routing(broad_subtree, grand_children)
                        }
                    },
                })
        }
    }
}

fn guarded_subsumes(broad: &GuardedOptic, narrow: &GuardedOptic) -> bool {
    match (broad, narrow) {
        (GuardedOptic::Opaque, _) => true,
        (GuardedOptic::Array(broad_elem), GuardedOptic::Array(narrow_elem)) => {
            guarded_subsumes(broad_elem, narrow_elem)
        }
        (GuardedOptic::Array(_), _) | (_, GuardedOptic::Array(_)) => false,
        (GuardedOptic::Map(broad_children), GuardedOptic::Opaque) => {
            broad_children.values().all(child_subsumes_opaque)
        }
        (GuardedOptic::Map(broad_children), GuardedOptic::Map(narrow_children)) => {
            let narrow_covered =
                narrow_children
                    .iter()
                    .all(|(key, narrow_child)| match narrow_child {
                        GuardedChild::RuntimeHole => true,
                        GuardedChild::Subtree(narrow_sub) => match broad_children.get(key) {
                            None => true,
                            Some(GuardedChild::RuntimeHole) => false,
                            Some(GuardedChild::Subtree(broad_sub)) => {
                                guarded_subsumes(broad_sub, narrow_sub)
                            }
                        },
                    });
            let broad_unmentioned_opaque = broad_children
                .iter()
                .filter(|(key, _)| !narrow_children.contains_key(*key))
                .all(|(_, broad_child)| child_subsumes_opaque(broad_child));
            narrow_covered && broad_unmentioned_opaque
        }
    }
}

fn child_subsumes_opaque(child: &GuardedChild) -> bool {
    match child {
        GuardedChild::RuntimeHole => false,
        GuardedChild::Subtree(subtree) => guarded_subsumes(subtree, &GuardedOptic::Opaque),
    }
}
