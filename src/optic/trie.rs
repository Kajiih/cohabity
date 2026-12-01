//! Compiled `OpticNode` trie construction, `I2` validation, and domain subsumption checking.

use std::collections::BTreeMap;

use thiserror::Error;

use crate::domain::{AliasMode, PointerBuilder, RuntimeSegment, TargetDomain, Val};

/// Errors produced during desired container validation (`I2`) and desired alias validation.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum OpticError {
    /// Declarative desired configuration violates `I2` container or key requirements.
    #[error("{0}")]
    InvalidDesired(String),
}

/// Compiled bidirectional ownership optic built from a validated [`TargetDomain`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnershipOptic {
    pub(super) root: OpticNode,
    pub(super) alias_mode: AliasMode,
}

/// Internal ownership trie node encapsulated strictly inside `src/optic/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum OpticNode {
    /// Leaf guarded subtree owned opaquely as a whole (scalars, arrays, or maps without deeper holes).
    GuardedOpaque,
    /// Stripped runtime hole excluded from projections and preserved from `Live` parents.
    RuntimeHole,
    /// Mapping node coordinating guarded defaults and literal child keys.
    Record {
        guarded_default: bool,
        children: BTreeMap<String, Self>,
    },
    /// Array node applying a uniform element optic across every positional item via `*`.
    ArrayTemplate(Box<Self>),
}

pub(super) fn compile_domain(domain: &TargetDomain) -> OwnershipOptic {
    let mut root = OpticNode::Record {
        guarded_default: false,
        children: BTreeMap::new(),
    };

    for guarded in domain.guarded_paths() {
        insert_guarded_path(&mut root, guarded.segments());
    }
    for runtime in domain.runtime_paths() {
        insert_runtime_path(&mut root, runtime.segments());
    }

    OwnershipOptic {
        root,
        alias_mode: domain.alias_mode(),
    }
}

pub(super) fn validate_desired(root: &OpticNode, desired: &Val) -> Result<(), OpticError> {
    match root {
        OpticNode::GuardedOpaque => {
            if matches!(desired, Val::Map(_) | Val::Array(_)) {
                Ok(())
            } else {
                Err(OpticError::InvalidDesired(
                    "desired root document for `\"\"` guardedPath must be a mapping or array"
                        .to_owned(),
                ))
            }
        }
        OpticNode::Record { .. } | OpticNode::ArrayTemplate(_) => {
            validate_desired_node(root, desired, &PointerBuilder::root())
        }
        OpticNode::RuntimeHole => Err(OpticError::InvalidDesired(
            "root cannot be a runtimeHole".to_owned(),
        )),
    }
}

pub(super) fn subsumes(broad: &OwnershipOptic, narrow: &OwnershipOptic) -> bool {
    broad.alias_mode == narrow.alias_mode && node_subsumes(&broad.root, &narrow.root)
}

fn insert_guarded_path(root: &mut OpticNode, segments: &[String]) {
    if segments.is_empty() {
        *root = OpticNode::GuardedOpaque;
        return;
    }

    let mut current = root;
    for (index, segment) in segments.iter().enumerate() {
        let is_last = index + 1 == segments.len();
        let OpticNode::Record { children, .. } = current else {
            return;
        };
        if is_last {
            children.insert(segment.clone(), OpticNode::GuardedOpaque);
            return;
        }
        current = children
            .entry(segment.clone())
            .or_insert_with(|| OpticNode::Record {
                guarded_default: false,
                children: BTreeMap::new(),
            });
    }
}

fn insert_runtime_path(root: &mut OpticNode, segments: &[RuntimeSegment]) {
    if segments.is_empty() {
        return;
    }
    insert_runtime_segments(root, segments);
}

fn insert_runtime_segments(node: &mut OpticNode, segments: &[RuntimeSegment]) {
    if matches!(node, OpticNode::RuntimeHole) {
        return;
    }
    let Some((head, tail)) = segments.split_first() else {
        return;
    };

    match head {
        RuntimeSegment::Wildcard => {
            if tail.is_empty() {
                return;
            }
            if matches!(node, OpticNode::GuardedOpaque) {
                *node = OpticNode::ArrayTemplate(Box::new(OpticNode::GuardedOpaque));
            }
            if let OpticNode::ArrayTemplate(element) = node {
                insert_runtime_segments(element, tail);
            }
        }
        RuntimeSegment::Key(key) => {
            if matches!(node, OpticNode::GuardedOpaque) {
                *node = OpticNode::Record {
                    guarded_default: true,
                    children: BTreeMap::new(),
                };
            }
            if let OpticNode::Record { children, .. } = node {
                if tail.is_empty() {
                    children.insert(key.clone(), OpticNode::RuntimeHole);
                    return;
                }
                let child = children
                    .entry(key.clone())
                    .or_insert(OpticNode::GuardedOpaque);
                insert_runtime_segments(child, tail);
            }
        }
    }
}

fn validate_desired_node(
    optic: &OpticNode,
    desired: &Val,
    pointer: &PointerBuilder,
) -> Result<(), OpticError> {
    match optic {
        OpticNode::GuardedOpaque | OpticNode::RuntimeHole => Ok(()),
        OpticNode::ArrayTemplate(element) => {
            let Val::Array(items) = desired else {
                return Err(expected_container_error("array", pointer));
            };
            for (index, item) in items.iter().enumerate() {
                let item_pointer = pointer.child(&index.to_string());
                validate_desired_node(element, item, &item_pointer)?;
            }
            Ok(())
        }
        OpticNode::Record { children, .. } => {
            let Val::Map(entries) = desired else {
                return Err(expected_container_error("mapping", pointer));
            };
            validate_desired_map(entries, children, pointer)
        }
    }
}

fn validate_desired_map(
    entries: &BTreeMap<String, Val>,
    children: &BTreeMap<String, OpticNode>,
    pointer: &PointerBuilder,
) -> Result<(), OpticError> {
    for (child_key, child_optic) in children {
        let child_pointer = pointer.child(child_key);
        match child_optic {
            OpticNode::RuntimeHole => {}
            OpticNode::GuardedOpaque => {
                if !entries.contains_key(child_key) {
                    return Err(missing_desired_path_error(&child_pointer));
                }
            }
            OpticNode::Record { .. } | OpticNode::ArrayTemplate(_) => {
                let Some(child_val) = entries.get(child_key) else {
                    return Err(missing_desired_path_error(&child_pointer));
                };
                validate_desired_node(child_optic, child_val, &child_pointer)?;
            }
        }
    }
    Ok(())
}

fn missing_desired_path_error(pointer: &PointerBuilder) -> OpticError {
    let encoded = pointer.clone().into_string();
    OpticError::InvalidDesired(format!(
        "required ownership container or guardedPath `{encoded}` is missing in desired document"
    ))
}

fn expected_container_error(kind: &str, pointer: &PointerBuilder) -> OpticError {
    let encoded = pointer.clone().into_string();
    let display = if encoded.is_empty() {
        "<root>"
    } else {
        encoded.as_str()
    };
    OpticError::InvalidDesired(format!("expected {kind} container at `{display}`"))
}

fn node_subsumes(broad: &OpticNode, narrow: &OpticNode) -> bool {
    match (broad, narrow) {
        (_, OpticNode::RuntimeHole) | (OpticNode::GuardedOpaque, _) => true,
        (OpticNode::ArrayTemplate(broad_elem), OpticNode::ArrayTemplate(narrow_elem)) => {
            node_subsumes(broad_elem, narrow_elem)
        }
        (OpticNode::RuntimeHole | OpticNode::ArrayTemplate(_), _)
        | (_, OpticNode::ArrayTemplate(_)) => false,
        (
            OpticNode::Record {
                guarded_default,
                children,
            },
            OpticNode::GuardedOpaque,
        ) => {
            *guarded_default
                && children
                    .values()
                    .all(|child| node_subsumes(child, &OpticNode::GuardedOpaque))
        }
        (
            OpticNode::Record {
                guarded_default: broad_default,
                children: broad_children,
            },
            OpticNode::Record {
                guarded_default: narrow_default,
                children: narrow_children,
            },
        ) => record_subsumes(
            *broad_default,
            broad_children,
            *narrow_default,
            narrow_children,
        ),
    }
}

fn record_subsumes(
    broad_default: bool,
    broad_children: &BTreeMap<String, OpticNode>,
    narrow_default: bool,
    narrow_children: &BTreeMap<String, OpticNode>,
) -> bool {
    let broad_fallback = effective_fallback(broad_default);
    let narrow_fallback = effective_fallback(narrow_default);

    for (key, narrow_child) in narrow_children {
        let broad_effective = broad_children.get(key).unwrap_or(broad_fallback);
        if !node_subsumes(broad_effective, narrow_child) {
            return false;
        }
    }

    if !node_subsumes(broad_fallback, narrow_fallback) {
        return false;
    }

    for (key, broad_child) in broad_children {
        if !narrow_children.contains_key(key) && !node_subsumes(broad_child, narrow_fallback) {
            return false;
        }
    }

    true
}

const fn effective_fallback(guarded_default: bool) -> &'static OpticNode {
    if guarded_default {
        &OpticNode::GuardedOpaque
    } else {
        &OpticNode::RuntimeHole
    }
}
