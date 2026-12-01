//! Single-pass grafting replacing guarded subtrees while preserving siblings and runtime holes.

use std::collections::BTreeMap;
use std::convert::Infallible;

use crate::domain::{AliasMode, AmbiguousAlias, PointerBuilder, Val};

use super::alias::{
    build_alias_map, check_map_collisions, has_key_alias_collision, lookup_live_key,
};
use super::trie::OpticNode;

/// Grafts `desired` onto optional `live`, preserving unguarded siblings and `runtimePaths` holes.
pub(super) fn graft_tree(
    node: &OpticNode,
    desired: &Val,
    live: Option<&Val>,
    mode: AliasMode,
) -> Result<Val, AmbiguousAlias> {
    graft_node(
        node,
        desired,
        live,
        mode,
        &PointerBuilder::root(),
        FailOnConflict,
    )
}

/// Grafts `desired` during `reset`, dropping only ambiguous live runtime holes while keeping siblings.
pub(super) fn graft_tree_for_reset(
    node: &OpticNode,
    desired: &Val,
    live: Option<&Val>,
    mode: AliasMode,
) -> Val {
    match graft_node(
        node,
        desired,
        live,
        mode,
        &PointerBuilder::root(),
        DropConflictingHole,
    ) {
        Ok(val) => val,
        Err(infallible) => match infallible {},
    }
}

fn graft_node<M: AliasConflictMode>(
    node: &OpticNode,
    desired: &Val,
    live: Option<&Val>,
    mode: AliasMode,
    pointer: &PointerBuilder,
    conflict_mode: M,
) -> Result<Val, M::Error> {
    match node {
        OpticNode::GuardedOpaque => Ok(desired.clone()),
        OpticNode::RuntimeHole => Ok(live.cloned().unwrap_or_else(|| desired.clone())),
        OpticNode::ArrayTemplate(element) => {
            graft_array_template(element, desired, live, mode, pointer, conflict_mode)
        }
        OpticNode::Record {
            guarded_default,
            children,
        } => graft_record(
            *guarded_default,
            children,
            desired,
            live,
            mode,
            pointer,
            conflict_mode,
        ),
    }
}

fn graft_array_template<M: AliasConflictMode>(
    element: &OpticNode,
    desired: &Val,
    live: Option<&Val>,
    mode: AliasMode,
    pointer: &PointerBuilder,
    conflict_mode: M,
) -> Result<Val, M::Error> {
    let Val::Array(desired_items) = desired else {
        return Ok(desired.clone());
    };
    let live_items = live.and_then(|value| match value {
        Val::Array(items) => Some(items.as_slice()),
        _ => None,
    });
    let mut grafted = Vec::with_capacity(desired_items.len());
    for (index, desired_item) in desired_items.iter().enumerate() {
        let live_item = live_items.and_then(|items| items.get(index));
        let elem_pointer = pointer.child(&index.to_string());
        grafted.push(graft_node(
            element,
            desired_item,
            live_item,
            mode,
            &elem_pointer,
            conflict_mode,
        )?);
    }
    Ok(Val::Array(grafted))
}

fn graft_record<M: AliasConflictMode>(
    guarded_default: bool,
    children: &BTreeMap<String, OpticNode>,
    desired: &Val,
    live: Option<&Val>,
    mode: AliasMode,
    pointer: &PointerBuilder,
    conflict_mode: M,
) -> Result<Val, M::Error> {
    let Val::Map(desired_entries) = desired else {
        return Ok(desired.clone());
    };
    let live_entries = live.and_then(|value| match value {
        Val::Map(entries) => Some(entries),
        _ => None,
    });

    if guarded_default
        && mode == AliasMode::Protojson
        && let Some(existing_live) = live_entries
    {
        conflict_mode.check_record(existing_live, pointer)?;
    }

    let child_aliases = if guarded_default && mode == AliasMode::Protojson {
        build_alias_map(children.keys().map(String::as_str))
    } else {
        BTreeMap::new()
    };

    let mut result = BTreeMap::new();

    if !guarded_default && let Some(existing_live) = live_entries {
        for (key, live_value) in existing_live {
            if !children.contains_key(key) {
                result.insert(key.clone(), live_value.clone());
            }
        }
    }

    for (raw_key, desired_value) in desired_entries {
        let effective_key = child_aliases
            .get(raw_key)
            .map_or(raw_key.as_str(), String::as_str);
        match children.get(effective_key) {
            Some(OpticNode::RuntimeHole) => {
                if let Some(existing_live) = live_entries {
                    let dropped = guarded_default
                        && mode == AliasMode::Protojson
                        && conflict_mode.should_drop_hole(existing_live, effective_key);
                    if !dropped
                        && let Some(live_hole) =
                            lookup_live_key(mode, guarded_default, existing_live, effective_key)
                    {
                        result.insert(effective_key.to_owned(), live_hole.clone());
                    }
                } else {
                    result.insert(effective_key.to_owned(), desired_value.clone());
                }
            }
            Some(child_node) => {
                let child_live = live_entries.and_then(|existing| {
                    let dropped = guarded_default
                        && mode == AliasMode::Protojson
                        && conflict_mode.should_drop_hole(existing, effective_key);
                    if dropped {
                        None
                    } else {
                        lookup_live_key(mode, guarded_default, existing, effective_key)
                    }
                });
                let child_pointer = pointer.child(effective_key);
                let grafted_child = graft_node(
                    child_node,
                    desired_value,
                    child_live,
                    mode,
                    &child_pointer,
                    conflict_mode,
                )?;
                result.insert(effective_key.to_owned(), grafted_child);
            }
            None => {
                if guarded_default {
                    result.insert(raw_key.clone(), desired_value.clone());
                }
            }
        }
    }

    if let Some(existing_live) = live_entries {
        for (child_key, child_node) in children {
            let dropped = guarded_default
                && mode == AliasMode::Protojson
                && conflict_mode.should_drop_hole(existing_live, child_key);
            if matches!(child_node, OpticNode::RuntimeHole)
                && !result.contains_key(child_key)
                && !dropped
                && let Some(live_hole) =
                    lookup_live_key(mode, guarded_default, existing_live, child_key)
            {
                result.insert(child_key.clone(), live_hole.clone());
            }
        }
    }

    Ok(Val::Map(result))
}

trait AliasConflictMode: Copy {
    type Error;

    fn check_record(
        self,
        existing_live: &BTreeMap<String, Val>,
        pointer: &PointerBuilder,
    ) -> Result<(), Self::Error>;

    fn should_drop_hole(self, existing_live: &BTreeMap<String, Val>, canonical_key: &str) -> bool;
}

#[derive(Clone, Copy)]
struct FailOnConflict;

impl AliasConflictMode for FailOnConflict {
    type Error = AmbiguousAlias;

    fn check_record(
        self,
        existing_live: &BTreeMap<String, Val>,
        pointer: &PointerBuilder,
    ) -> Result<(), Self::Error> {
        check_map_collisions(existing_live).map_err(|collision| AmbiguousAlias {
            pointer: pointer.clone().into_string(),
            canonical: collision.canonical,
            alias: collision.alias,
        })
    }

    fn should_drop_hole(
        self,
        _existing_live: &BTreeMap<String, Val>,
        _canonical_key: &str,
    ) -> bool {
        false
    }
}

#[derive(Clone, Copy)]
struct DropConflictingHole;

impl AliasConflictMode for DropConflictingHole {
    type Error = Infallible;

    fn check_record(
        self,
        _existing_live: &BTreeMap<String, Val>,
        _pointer: &PointerBuilder,
    ) -> Result<(), Self::Error> {
        Ok(())
    }

    fn should_drop_hole(self, existing_live: &BTreeMap<String, Val>, canonical_key: &str) -> bool {
        has_key_alias_collision(existing_live, canonical_key)
    }
}
