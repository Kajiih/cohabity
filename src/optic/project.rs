//! Single-pass zero-leakage projection and per-pointer baseline coverage projection.

use std::collections::{BTreeMap, BTreeSet};

use crate::domain::{AliasMode, AmbiguousAlias, PointerBuilder, Val, protojson_canonical_key};

use super::alias::{EntryMatch, ambiguous_at, check_map_collisions, lookup_entry};
use super::trie::{GuardedChild, GuardedOptic, OpticNode, OwnershipOptic, guarded_subsumes};

/// Structural projection error on a live or baseline document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProjectError {
    /// Both canonical `camelCase` and `snake_case` alias keys exist in the same guarded or
    /// routing mapping.
    AmbiguousAlias(AmbiguousAlias),
    /// An unowned routing ancestor held a non-mapping value on disk (payload withheld for
    /// zero-leakage).
    NonMappingAncestor {
        /// Canonical RFC 6901 pointer to the non-mapping ancestor (`""` for document root).
        pointer: String,
    },
}

impl From<AmbiguousAlias> for ProjectError {
    fn from(conflict: AmbiguousAlias) -> Self {
        Self::AmbiguousAlias(conflict)
    }
}

/// Baseline knowledge projected onto a target [`OwnershipOptic`]'s ownership shape.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BaseCoverage {
    /// No prior baseline coverage at this guarded boundary.
    Uncovered,
    /// Fully covered by prior baseline (`None` = absent in `Base`; `Some(v)` = value `v`).
    Covered(Option<Val>),
    /// Partially covered mapping with explicit per-key overrides.
    PartialMap {
        /// `true` when this map itself was guarded and present in `Base` (`GuardedOptic::Map`
        /// with removed `runtimePaths` holes): unmentioned keys default to `Covered(None)` and
        /// deleting the whole map on disk is drift.
        ///
        /// `false` for routing nodes and `Routing -> Guarded` container widening: unmentioned
        /// keys default to `Uncovered`, and an absent map on disk recurses children as absent.
        guarded_present: bool,
        /// Per-key coverage overrides.
        entries: BTreeMap<String, Self>,
    },
}

/// Projects `tree` onto owned `guardedPaths` while stripping `runtimePaths` holes and siblings.
///
/// Under [`AliasMode::Protojson`], every projected mapping key is canonicalized intrinsically
/// via [`protojson_canonical_key`] so projections depend strictly on `tree` and the domain.
/// Non-mapping unowned routing ancestors fail closed with [`ProjectError::NonMappingAncestor`]
/// without leaking the unowned payload.
pub(super) fn project_tree(
    node: &OpticNode,
    tree: &Val,
    mode: AliasMode,
) -> Result<Val, ProjectError> {
    project_node(node, tree, mode, &PointerBuilder::root())
}

/// Builds an empty baseline coverage tree matching `node`'s routing structure (`D_old = ∅`).
pub(super) fn uncovered_base(node: &OpticNode) -> BaseCoverage {
    match node {
        OpticNode::Guarded(_) => BaseCoverage::Uncovered,
        OpticNode::Routing(children) => BaseCoverage::PartialMap {
            guarded_present: false,
            entries: children
                .iter()
                .map(|(key, child)| (key.clone(), uncovered_base(child)))
                .collect(),
        },
    }
}

/// Projects `base_val` (recorded under `base_optic`) onto `target`'s ownership shape.
///
/// Pre-sanitizes `base_val` through `base_optic` once so `protojson` keys are canonicalized,
/// `D_old` holes and unguarded siblings are stripped, and corrupted baselines degrade safely
/// to [`uncovered_base`].
pub(super) fn project_base(
    target: &OwnershipOptic,
    base_optic: &OwnershipOptic,
    base_val: &Val,
) -> BaseCoverage {
    if target.alias_mode != base_optic.alias_mode {
        return uncovered_base(&target.root);
    }
    let Ok(clean_base) = project_tree(&base_optic.root, base_val, base_optic.alias_mode) else {
        return uncovered_base(&target.root);
    };
    project_base_node(&base_optic.root, &target.root, Some(&clean_base))
}

fn project_node(
    node: &OpticNode,
    tree: &Val,
    mode: AliasMode,
    pointer: &PointerBuilder,
) -> Result<Val, ProjectError> {
    match node {
        OpticNode::Guarded(guarded) => {
            project_guarded(guarded, tree, mode, pointer).map_err(ProjectError::from)
        }
        OpticNode::Routing(children) => project_routing(children, tree, mode, pointer),
    }
}

fn project_routing(
    children: &BTreeMap<String, OpticNode>,
    tree: &Val,
    mode: AliasMode,
    pointer: &PointerBuilder,
) -> Result<Val, ProjectError> {
    let Val::Map(source) = tree else {
        return Err(ProjectError::NonMappingAncestor {
            pointer: pointer.as_str().to_owned(),
        });
    };
    let mut projected = BTreeMap::new();
    for (storage_key, child_node) in children {
        let value = match lookup_entry(mode, source, storage_key) {
            EntryMatch::Absent => continue,
            EntryMatch::Unique(value) => value,
            EntryMatch::Ambiguous {
                canonical, alias, ..
            } => {
                return Err(ProjectError::AmbiguousAlias(AmbiguousAlias {
                    pointer: pointer.as_str().to_owned(),
                    canonical: canonical.to_owned(),
                    alias: alias.to_owned(),
                }));
            }
        };
        let child_pointer = pointer.child(storage_key);
        let child_projected = project_node(child_node, value, mode, &child_pointer)?;
        projected.insert(storage_key.clone(), child_projected);
    }
    Ok(Val::Map(projected))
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

fn project_base_node(
    base_node: &OpticNode,
    target_node: &OpticNode,
    clean_base: Option<&Val>,
) -> BaseCoverage {
    match (base_node, target_node) {
        (OpticNode::Guarded(base_guarded), OpticNode::Guarded(target_guarded)) => {
            project_base_guarded(base_guarded, target_guarded, clean_base)
        }
        (OpticNode::Routing(_), OpticNode::Guarded(target_guarded)) => {
            project_base_to_guarded(base_node, target_guarded, clean_base)
        }
        (OpticNode::Guarded(base_guarded), OpticNode::Routing(target_children)) => {
            project_base_guarded_to_routing(base_guarded, target_children, clean_base)
        }
        (OpticNode::Routing(base_children), OpticNode::Routing(target_children)) => {
            project_base_routing_to_routing(base_children, target_children, clean_base)
        }
    }
}

fn project_base_routing_to_routing(
    base_children: &BTreeMap<String, OpticNode>,
    target_children: &BTreeMap<String, OpticNode>,
    clean_base: Option<&Val>,
) -> BaseCoverage {
    let source_fields = match clean_base {
        None => Some(None),
        Some(Val::Map(fields)) => Some(Some(fields)),
        Some(_) => None,
    };
    let entries = target_children
        .iter()
        .map(|(key, target_child)| {
            let cov = match (source_fields, base_children.get(key)) {
                (Some(fields), Some(base_child)) => project_base_node(
                    base_child,
                    target_child,
                    fields.and_then(|map| map.get(key)),
                ),
                _ => uncovered_base(target_child),
            };
            (key.clone(), cov)
        })
        .collect();
    BaseCoverage::PartialMap {
        guarded_present: false,
        entries,
    }
}

fn project_base_guarded_to_routing(
    base: &GuardedOptic,
    target_children: &BTreeMap<String, OpticNode>,
    clean_base: Option<&Val>,
) -> BaseCoverage {
    let source_fields = match clean_base {
        None => Some(None),
        Some(Val::Map(fields)) => Some(Some(fields)),
        Some(_) => None,
    };
    let entries = target_children
        .iter()
        .map(|(key, target_child)| {
            let cov = match (base, source_fields) {
                (GuardedOptic::Array(_), _) | (_, None) => uncovered_base(target_child),
                (GuardedOptic::Opaque, Some(fields)) => project_base_node(
                    &OpticNode::Guarded(GuardedOptic::Opaque),
                    target_child,
                    fields.and_then(|map| map.get(key)),
                ),
                (GuardedOptic::Map(base_children), Some(fields)) => {
                    let child_val = fields.and_then(|map| map.get(key));
                    match base_children.get(key) {
                        Some(GuardedChild::RuntimeHole) => uncovered_base(target_child),
                        Some(GuardedChild::Subtree(base_sub)) => match target_child {
                            OpticNode::Guarded(target_guarded) => {
                                project_base_guarded(base_sub, target_guarded, child_val)
                            }
                            OpticNode::Routing(grand_children) => {
                                project_base_guarded_to_routing(base_sub, grand_children, child_val)
                            }
                        },
                        None => project_base_node(
                            &OpticNode::Guarded(GuardedOptic::Opaque),
                            target_child,
                            child_val,
                        ),
                    }
                }
            };
            (key.clone(), cov)
        })
        .collect();
    BaseCoverage::PartialMap {
        guarded_present: false,
        entries,
    }
}

fn project_base_to_guarded(
    base_node: &OpticNode,
    target: &GuardedOptic,
    clean_base: Option<&Val>,
) -> BaseCoverage {
    match base_node {
        OpticNode::Guarded(base_guarded) => project_base_guarded(base_guarded, target, clean_base),
        OpticNode::Routing(base_children) => {
            if matches!(target, GuardedOptic::Array(_)) {
                return BaseCoverage::Uncovered;
            }
            let Some(Val::Map(source)) = clean_base else {
                return BaseCoverage::Uncovered;
            };
            let mut entries = BTreeMap::new();
            for (key, base_child) in base_children {
                let Some(target_child) = target_guarded_child(target, key) else {
                    continue;
                };
                let cov = project_base_to_guarded(base_child, target_child, source.get(key));
                if !matches!(cov, BaseCoverage::Uncovered) {
                    entries.insert(key.clone(), cov);
                }
            }
            if entries.is_empty() {
                BaseCoverage::Uncovered
            } else {
                BaseCoverage::PartialMap {
                    guarded_present: false,
                    entries,
                }
            }
        }
    }
}

fn project_base_guarded(
    base: &GuardedOptic,
    target: &GuardedOptic,
    clean_base: Option<&Val>,
) -> BaseCoverage {
    if guarded_subsumes(base, target) {
        return BaseCoverage::Covered(
            clean_base.map(|value| project_guarded_canonical(target, value)),
        );
    }
    let GuardedOptic::Map(base_children) = base else {
        return BaseCoverage::Uncovered;
    };
    if matches!(target, GuardedOptic::Array(_)) {
        return BaseCoverage::Uncovered;
    }
    let Some(Val::Map(source)) = clean_base else {
        return BaseCoverage::Uncovered;
    };
    let keys: BTreeSet<&String> = base_children.keys().chain(source.keys()).collect();
    let mut entries = BTreeMap::new();
    for key in keys {
        let Some(target_child) = target_guarded_child(target, key) else {
            continue;
        };
        match base_children.get(key) {
            Some(GuardedChild::RuntimeHole) => {
                entries.insert(key.clone(), BaseCoverage::Uncovered);
            }
            Some(GuardedChild::Subtree(base_sub)) => {
                let cov = project_base_guarded(base_sub, target_child, source.get(key));
                if !matches!(cov, BaseCoverage::Covered(None)) {
                    entries.insert(key.clone(), cov);
                }
            }
            None => {
                if let Some(value) = source.get(key) {
                    entries.insert(
                        key.clone(),
                        BaseCoverage::Covered(Some(project_guarded_canonical(target_child, value))),
                    );
                }
            }
        }
    }
    BaseCoverage::PartialMap {
        guarded_present: true,
        entries,
    }
}

/// Infallibly strips `D_new` runtime holes from an already-canonicalized baseline value.
fn project_guarded_canonical(guarded: &GuardedOptic, tree: &Val) -> Val {
    match guarded {
        GuardedOptic::Opaque => tree.clone(),
        GuardedOptic::Array(element) => {
            let Val::Array(items) = tree else {
                return tree.clone();
            };
            Val::Array(
                items
                    .iter()
                    .map(|item| project_guarded_canonical(element, item))
                    .collect(),
            )
        }
        GuardedOptic::Map(children) => {
            let Val::Map(source) = tree else {
                return tree.clone();
            };
            let mut projected = BTreeMap::new();
            for (key, value) in source {
                let child_val = match children.get(key) {
                    Some(GuardedChild::RuntimeHole) => continue,
                    Some(GuardedChild::Subtree(subtree)) => {
                        project_guarded_canonical(subtree, value)
                    }
                    None => value.clone(),
                };
                projected.insert(key.clone(), child_val);
            }
            Val::Map(projected)
        }
    }
}

/// Returns the child optic for `key` under a non-array `target`, or `None` when `key` is a
/// `D_new` runtime hole (must be skipped for zero-leakage).
fn target_guarded_child<'a>(target: &'a GuardedOptic, key: &str) -> Option<&'a GuardedOptic> {
    match target {
        GuardedOptic::Opaque | GuardedOptic::Array(_) => Some(&GuardedOptic::Opaque),
        GuardedOptic::Map(children) => match children.get(key) {
            Some(GuardedChild::RuntimeHole) => None,
            Some(GuardedChild::Subtree(subtree)) => Some(subtree),
            None => Some(&GuardedOptic::Opaque),
        },
    }
}
