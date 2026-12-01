//! Compiled `OpticNode` trie construction and `I2` desired-tree container validation.

use std::collections::BTreeMap;

use thiserror::Error;

use crate::domain::{AliasMode, TargetDomain, Val};

/// Compiled bidirectional ownership optic built from a validated [`TargetDomain`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnershipOptic {
    root: OpticNode,
}

impl OwnershipOptic {
    /// Compiles a validated `(guardedPaths, runtimePaths, aliasMode)` domain into an internal trie.
    #[must_use]
    pub fn from_domain(domain: &TargetDomain) -> Self {
        compile_domain(domain)
    }

    /// Validates **Invariant I2** against a parsed `Desired` tree.
    pub fn validate_desired(&self, desired: &Val) -> Result<(), String> {
        validate_desired_root(&self.root, desired).map_err(|error| error.to_string())
    }

    #[must_use]
    pub(super) const fn root_node(&self) -> &OpticNode {
        &self.root
    }
}

/// Internal ownership trie node encapsulated strictly inside `src/optic/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum OpticNode {
    /// Leaf guarded subtree owned opaquely as a whole (scalars, arrays, or maps without deeper holes).
    GuardedOpaque,
    /// Stripped runtime hole excluded from projections and preserved from `Live` parents.
    RuntimeHole,
    /// Mapping node coordinating guarded defaults, nested guarded subtrees, and runtime holes.
    Record {
        guarded_default: bool,
        children: BTreeMap<String, Self>,
    },
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
enum OpticError {
    /// Declarative desired configuration violates `I2` container invariants.
    #[error("{0}")]
    InvalidDesired(String),
}

fn compile_domain(domain: &TargetDomain) -> OwnershipOptic {
    let _ = domain.alias_mode();
    let AliasMode::None = domain.alias_mode();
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

    OwnershipOptic { root }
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

fn insert_runtime_path(root: &mut OpticNode, segments: &[String]) {
    let Some((leaf_segment, parent_segments)) = segments.split_last() else {
        return;
    };

    let mut current = root;
    for segment in parent_segments {
        let Some(next) = step_runtime_parent(current, segment) else {
            return;
        };
        current = next;
    }

    match current {
        OpticNode::GuardedOpaque => {
            let mut children = BTreeMap::new();
            children.insert(leaf_segment.clone(), OpticNode::RuntimeHole);
            *current = OpticNode::Record {
                guarded_default: true,
                children,
            };
        }
        OpticNode::Record { children, .. } => {
            children.insert(leaf_segment.clone(), OpticNode::RuntimeHole);
        }
        OpticNode::RuntimeHole => {}
    }
}

fn step_runtime_parent<'node>(
    node: &'node mut OpticNode,
    segment: &str,
) -> Option<&'node mut OpticNode> {
    match node {
        OpticNode::GuardedOpaque => {
            let mut children = BTreeMap::new();
            children.insert(segment.to_owned(), OpticNode::GuardedOpaque);
            *node = OpticNode::Record {
                guarded_default: true,
                children,
            };
            let OpticNode::Record { children, .. } = node else {
                return None;
            };
            children.get_mut(segment)
        }
        OpticNode::Record {
            guarded_default,
            children,
        } => {
            let default_state = *guarded_default;
            Some(
                children
                    .entry(segment.to_owned())
                    .or_insert_with(|| OpticNode::Record {
                        guarded_default: default_state,
                        children: BTreeMap::new(),
                    }),
            )
        }
        OpticNode::RuntimeHole => None,
    }
}

fn validate_desired_root(root: &OpticNode, desired: &Val) -> Result<(), OpticError> {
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
        OpticNode::Record { .. } => validate_desired_node(root, desired, ""),
        OpticNode::RuntimeHole => Err(OpticError::InvalidDesired(
            "root cannot be a runtimeHole".to_owned(),
        )),
    }
}

fn validate_desired_node(
    optic: &OpticNode,
    desired: &Val,
    pointer: &str,
) -> Result<(), OpticError> {
    match optic {
        OpticNode::GuardedOpaque | OpticNode::RuntimeHole => Ok(()),
        OpticNode::Record { children, .. } => {
            let Val::Map(entries) = desired else {
                let display_pointer = if pointer.is_empty() {
                    "<root>"
                } else {
                    pointer
                };
                return Err(OpticError::InvalidDesired(format!(
                    "expected mapping container at `{display_pointer}`"
                )));
            };
            for (key, child_optic) in children {
                let child_pointer = format!("{pointer}/{key}");
                match child_optic {
                    OpticNode::RuntimeHole => {}
                    OpticNode::GuardedOpaque => {
                        if !entries.contains_key(key) {
                            return Err(OpticError::InvalidDesired(format!(
                                "guardedPath `{child_pointer}` is missing in desired document"
                            )));
                        }
                    }
                    OpticNode::Record {
                        guarded_default, ..
                    } => {
                        if let Some(child_val) = entries.get(key) {
                            validate_desired_node(child_optic, child_val, &child_pointer)?;
                        } else if !*guarded_default {
                            return Err(OpticError::InvalidDesired(format!(
                                "guardedPath `{child_pointer}` is missing in desired document"
                            )));
                        }
                    }
                }
            }
            Ok(())
        }
    }
}
