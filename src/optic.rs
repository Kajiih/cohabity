//! Compiled bidirectional ownership optic enforcing `I2` validation and `I3` projection/grafting.

omnicoach_arch::architecture_component!(Optic);

mod alias;
mod graft;
mod project;
mod trie;

pub use self::project::{BaseCoverage, ProjectError};
pub use self::trie::{I2Violation, OwnershipOptic};

use std::collections::BTreeMap;

use self::alias::{EntryMatch, lookup_entry, lookup_key_name};
use self::trie::{GuardedChild, GuardedOptic, OpticNode};
use crate::domain::{
    AliasMode, AmbiguousAlias, PointerBuilder, TargetDomain, Val, parse_rfc6901_array_index,
};

/// Single-pointer override spliced into a desired tree or projection for an active drift ignore.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OverrideAction {
    /// Insert or replace the value at the pointer.
    Set(Val),
    /// Remove the mapping entry at the pointer.
    Remove,
}

/// Result of resolving literal mapping segments against a [`Val`] under an [`OwnershipOptic`]'s
/// aliasing mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathLookup<'a> {
    /// Every segment resolved cleanly to this value.
    Found(&'a Val),
    /// A mapping segment was absent.
    Absent {
        /// Canonical RFC 6901 pointer to the first missing segment.
        pointer: String,
    },
    /// Traversal reached a non-mapping value before consuming all segments.
    NonMapping {
        /// Canonical RFC 6901 pointer to the non-mapping value.
        pointer: String,
    },
    /// Both `camelCase` and `snake_case` spellings exist simultaneously under `protojson` mode.
    Ambiguous(AmbiguousAlias),
}

/// Desired document proven to satisfy the `(guardedPaths, runtimePaths, aliasMode)` portion of
/// Invariant `I2` (`analysis::desired::analyze_desired` validates `setPaths`), with its compiled
/// optic and projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedDesired {
    optic: OwnershipOptic,
    tree: Val,
    projection: Val,
}

impl ValidatedDesired {
    /// Returns the compiled ownership optic of the target domain.
    #[must_use]
    pub const fn optic(&self) -> &OwnershipOptic {
        &self.optic
    }

    /// Returns the full validated desired document.
    #[must_use]
    pub const fn tree(&self) -> &Val {
        &self.tree
    }

    /// Returns the guarded projection `Project(D, G, R)`.
    #[must_use]
    pub const fn projection(&self) -> &Val {
        &self.projection
    }

    /// Grafts this validated desired tree onto `live`, preserving unguarded siblings and
    /// `runtimePaths` holes while halting on guarded/hole protojson alias collisions.
    pub fn put(&self, live: &Val) -> Result<Val, AmbiguousAlias> {
        graft::graft_tree(&self.optic.root, &self.tree, live, self.optic.alias_mode)
    }

    /// Grafts this validated desired tree with active drift-ignore `overrides` spliced into a
    /// cloned copy of the raw desired tree (preserving missing-parent `runtimePaths` hole seeds),
    /// pruning any emptied unowned routing ancestor that is also absent from `live`.
    pub fn put_with_overrides(
        &self,
        live: &Val,
        overrides: &[(Vec<String>, OverrideAction)],
    ) -> Result<Val, AmbiguousAlias> {
        if overrides.is_empty() {
            return self.put(live);
        }
        let mut effective = self.tree.clone();
        for (segments, action) in overrides {
            splice_override(&mut effective, segments, action, self.optic.alias_mode);
        }
        let mut grafted =
            graft::graft_tree(&self.optic.root, &effective, live, self.optic.alias_mode)?;
        prune_absent_empty_routing(
            &self.optic.root,
            &mut grafted,
            Some(live),
            self.optic.alias_mode,
        );
        Ok(grafted)
    }

    /// Returns a cloned copy of [`Self::projection`] with canonical-key `overrides` applied,
    /// pruning any emptied unowned routing ancestor that is absent from `live_projection`.
    #[must_use]
    pub fn project_with_overrides(
        &self,
        live_projection: &Val,
        overrides: &[(Vec<String>, OverrideAction)],
    ) -> Val {
        let mut effective = self.projection.clone();
        for (segments, action) in overrides {
            splice_override(&mut effective, segments, action, AliasMode::None);
        }
        prune_absent_empty_routing(
            &self.optic.root,
            &mut effective,
            Some(live_projection),
            AliasMode::None,
        );
        effective
    }

    /// Grafts this validated desired tree during `reset`, dropping only colliding live branches
    /// while preserving unguarded siblings and non-colliding holes.
    #[must_use]
    pub fn put_for_reset(&self, live: &Val) -> Val {
        graft::graft_tree_for_reset(&self.optic.root, &self.tree, live, self.optic.alias_mode)
    }
}

impl OwnershipOptic {
    /// Compiles `(guardedPaths, runtimePaths, aliasMode)` into an ownership optic trie.
    #[must_use]
    pub fn from_domain(domain: &TargetDomain) -> Self {
        trie::compile_domain(domain)
    }

    /// Proves the `(guardedPaths, runtimePaths, aliasMode)` portion of Invariant `I2` (and, under
    /// protojson, alias unambiguity) for `desired`, collecting every violation before projecting.
    /// Callers must validate `setPaths` separately via `analysis::desired::analyze_desired`.
    pub fn validate(self, desired: Val) -> Result<ValidatedDesired, Vec<I2Violation>> {
        let violations = trie::collect_desired_errors(&self.root, &desired, self.alias_mode);
        if !violations.is_empty() {
            return Err(violations);
        }
        let projection = project::project_tree(&self.root, &desired, self.alias_mode)
            .map_err(|error| vec![project_error_to_violation(error)])?;
        Ok(ValidatedDesired {
            optic: self,
            projection,
            tree: desired,
        })
    }

    /// Projects `tree` onto owned `guardedPaths` while stripping `runtimePaths` holes and siblings.
    ///
    /// Returns [`ProjectError::NonMappingAncestor`] when an unowned routing ancestor holds a
    /// non-mapping value on disk, without leaking the unowned payload.
    pub fn project(&self, tree: &Val) -> Result<Val, ProjectError> {
        project::project_tree(&self.root, tree, self.alias_mode)
    }

    /// Projects a prior baseline value (recorded under `base_optic`) onto this optic's ownership
    /// shape, preserving per-pointer coverage across narrowing, widening, and hole removal.
    #[must_use]
    pub fn project_base(&self, base_optic: &Self, base_val: &Val) -> BaseCoverage {
        project::project_base(self, base_optic, base_val)
    }

    /// Returns an empty [`BaseCoverage`] tree matching this optic's ownership shape (`D_old = ∅`).
    #[must_use]
    pub fn uncovered_base(&self) -> BaseCoverage {
        project::uncovered_base(&self.root)
    }

    /// Resolves literal mapping `segments` inside `tree` under this optic's aliasing mode.
    #[must_use]
    pub fn lookup_path<'a>(&self, tree: &'a Val, segments: &[String]) -> PathLookup<'a> {
        let mut current = tree;
        let mut pointer = PointerBuilder::root();
        for segment in segments {
            let Val::Map(entries) = current else {
                return PathLookup::NonMapping {
                    pointer: pointer.into_string(),
                };
            };
            let storage_key = self.alias_mode.storage_key(segment);
            match lookup_entry(self.alias_mode, entries, storage_key.as_ref()) {
                EntryMatch::Absent => {
                    return PathLookup::Absent {
                        pointer: pointer.child(storage_key.as_ref()).into_string(),
                    };
                }
                EntryMatch::Unique(value) => {
                    pointer = pointer.child(storage_key.as_ref());
                    current = value;
                }
                EntryMatch::Ambiguous {
                    canonical, alias, ..
                } => {
                    return PathLookup::Ambiguous(AmbiguousAlias {
                        pointer: pointer.into_string(),
                        canonical: canonical.to_owned(),
                        alias: alias.to_owned(),
                    });
                }
            }
        }
        PathLookup::Found(current)
    }

    /// Validates that canonical `segments` address a spliceable strict guarded location whose
    /// `desired_projection` and `live_projection` match `expected_desired` and `expected_live`,
    /// returning the corresponding [`OverrideAction`] while the waiver remains active.
    ///
    /// Prefix segments must stay aligned in container kind (`Map` vs. `Array`), except across
    /// `OpticNode::Routing` ancestors where an absent live mapping is permitted when
    /// `expected_live` is `None`. Array-element waivers require equal-length arrays and present
    /// elements on both sides, and root waivers disallow removal.
    #[must_use]
    pub fn resolve_value_override(
        &self,
        desired_projection: &Val,
        live_projection: &Val,
        segments: &[String],
        expected_desired: Option<&Val>,
        expected_live: Option<&Val>,
    ) -> Option<OverrideAction> {
        let Some((last, prefix)) = segments.split_last() else {
            let (Some(desired_val), Some(live_val)) = (expected_desired, expected_live) else {
                return None;
            };
            return (matches!(self.root, OpticNode::Guarded(_))
                && desired_projection == desired_val
                && live_projection == live_val)
                .then(|| OverrideAction::Set(live_val.clone()));
        };
        let mut cursor = WalkState {
            node: WalkNode::from_optic(&self.root),
            desired: desired_projection,
            live: Some(live_projection),
        };
        for segment in prefix {
            cursor = step_walk_prefix(&cursor, segment, self.alias_mode)?;
        }
        resolve_walk_leaf(
            &cursor,
            last,
            expected_desired,
            expected_live,
            self.alias_mode,
        )
    }
}

struct WalkState<'a> {
    node: WalkNode<'a>,
    desired: &'a Val,
    live: Option<&'a Val>,
}

enum WalkNode<'a> {
    Routing(&'a BTreeMap<String, OpticNode>),
    Guarded(&'a GuardedOptic),
}

impl<'a> WalkNode<'a> {
    const fn from_optic(node: &'a OpticNode) -> Self {
        match node {
            OpticNode::Routing(children) => Self::Routing(children),
            OpticNode::Guarded(guarded) => Self::Guarded(guarded),
        }
    }
}

fn step_walk_prefix<'a>(
    state: &WalkState<'a>,
    segment: &str,
    mode: AliasMode,
) -> Option<WalkState<'a>> {
    match state.node {
        WalkNode::Routing(children) => {
            if mode.storage_key(segment).as_ref() != segment {
                return None;
            }
            let child_node = children.get(segment)?;
            let Val::Map(desired_fields) = state.desired else {
                return None;
            };
            let next_live = match state.live {
                None => None,
                Some(Val::Map(live_fields)) => live_fields.get(segment),
                Some(_) => return None,
            };
            Some(WalkState {
                node: WalkNode::from_optic(child_node),
                desired: desired_fields.get(segment)?,
                live: next_live,
            })
        }
        WalkNode::Guarded(guarded) => {
            let live_val = state.live?;
            let (next_guarded, next_desired, next_live) = match (guarded, state.desired, live_val) {
                (
                    GuardedOptic::Map(_) | GuardedOptic::Opaque,
                    Val::Map(desired_fields),
                    Val::Map(live_fields),
                ) => {
                    if mode.storage_key(segment).as_ref() != segment {
                        return None;
                    }
                    let next = match guarded {
                        GuardedOptic::Map(children) => match children.get(segment) {
                            Some(GuardedChild::RuntimeHole) => return None,
                            Some(GuardedChild::Subtree(subtree)) => subtree,
                            None => &GuardedOptic::Opaque,
                        },
                        GuardedOptic::Opaque => &GuardedOptic::Opaque,
                        GuardedOptic::Array(_) => return None,
                    };
                    (
                        next,
                        desired_fields.get(segment)?,
                        live_fields.get(segment)?,
                    )
                }
                (
                    GuardedOptic::Array(_) | GuardedOptic::Opaque,
                    Val::Array(desired_items),
                    Val::Array(live_items),
                ) => {
                    if desired_items.len() != live_items.len() {
                        return None;
                    }
                    let index = parse_rfc6901_array_index(segment)?;
                    let next = match guarded {
                        GuardedOptic::Array(element) => element.as_ref(),
                        GuardedOptic::Opaque => &GuardedOptic::Opaque,
                        GuardedOptic::Map(_) => return None,
                    };
                    (next, desired_items.get(index)?, live_items.get(index)?)
                }
                _ => return None,
            };
            Some(WalkState {
                node: WalkNode::Guarded(next_guarded),
                desired: next_desired,
                live: Some(next_live),
            })
        }
    }
}

fn resolve_walk_leaf(
    state: &WalkState<'_>,
    last: &str,
    expected_desired: Option<&Val>,
    expected_live: Option<&Val>,
    mode: AliasMode,
) -> Option<OverrideAction> {
    match state.node {
        WalkNode::Routing(children) => {
            if mode.storage_key(last).as_ref() != last
                || !matches!(children.get(last), Some(OpticNode::Guarded(_)))
            {
                return None;
            }
            let Val::Map(desired_fields) = state.desired else {
                return None;
            };
            let actual_live = match state.live {
                None => None,
                Some(Val::Map(live_fields)) => live_fields.get(last),
                Some(_) => return None,
            };
            match_map_leaf(
                desired_fields.get(last),
                actual_live,
                expected_desired,
                expected_live,
            )
        }
        WalkNode::Guarded(guarded) => {
            let live_val = state.live?;
            match (guarded, state.desired, live_val) {
                (
                    GuardedOptic::Map(_) | GuardedOptic::Opaque,
                    Val::Map(desired_fields),
                    Val::Map(live_fields),
                ) => {
                    if mode.storage_key(last).as_ref() != last {
                        return None;
                    }
                    if let GuardedOptic::Map(children) = guarded
                        && matches!(children.get(last), Some(GuardedChild::RuntimeHole))
                    {
                        return None;
                    }
                    match_map_leaf(
                        desired_fields.get(last),
                        live_fields.get(last),
                        expected_desired,
                        expected_live,
                    )
                }
                (
                    GuardedOptic::Opaque | GuardedOptic::Array(_),
                    Val::Array(desired_items),
                    Val::Array(live_items),
                ) => {
                    if desired_items.len() != live_items.len() {
                        return None;
                    }
                    let index = parse_rfc6901_array_index(last)?;
                    let actual_desired = desired_items.get(index)?;
                    let actual_live = live_items.get(index)?;
                    (expected_desired == Some(actual_desired) && expected_live == Some(actual_live))
                        .then(|| OverrideAction::Set(actual_live.clone()))
                }
                _ => None,
            }
        }
    }
}

fn match_map_leaf(
    actual_desired: Option<&Val>,
    actual_live: Option<&Val>,
    expected_desired: Option<&Val>,
    expected_live: Option<&Val>,
) -> Option<OverrideAction> {
    if actual_desired != expected_desired || actual_live != expected_live {
        return None;
    }
    Some(expected_live.map_or(OverrideAction::Remove, |value| {
        OverrideAction::Set(value.clone())
    }))
}

fn prune_absent_empty_routing(
    node: &OpticNode,
    tree: &mut Val,
    live: Option<&Val>,
    mode: AliasMode,
) {
    let (OpticNode::Routing(children), Val::Map(tree_entries)) = (node, tree) else {
        return;
    };
    let live_entries = match live {
        Some(Val::Map(entries)) => Some(entries),
        _ => None,
    };
    for (storage_key, child_node) in children {
        if !matches!(child_node, OpticNode::Routing(_)) {
            continue;
        }
        let Some(tree_key) = lookup_key_name(mode, tree_entries, storage_key).map(str::to_owned)
        else {
            continue;
        };
        let live_child =
            live_entries.and_then(|entries| match lookup_entry(mode, entries, storage_key) {
                EntryMatch::Unique(value) => Some(value),
                EntryMatch::Absent | EntryMatch::Ambiguous { .. } => None,
            });
        if let Some(child_tree) = tree_entries.get_mut(&tree_key) {
            prune_absent_empty_routing(child_node, child_tree, live_child, mode);
            if live_child.is_none() && matches!(child_tree, Val::Map(map) if map.is_empty()) {
                tree_entries.remove(&tree_key);
            }
        }
    }
}

fn splice_override(node: &mut Val, segments: &[String], action: &OverrideAction, mode: AliasMode) {
    let Some((head, tail)) = segments.split_first() else {
        if let OverrideAction::Set(value) = action {
            *node = value.clone();
        }
        return;
    };
    match node {
        Val::Map(entries) => {
            let storage_key = mode.storage_key(head);
            let existing_key =
                lookup_key_name(mode, entries, storage_key.as_ref()).map(str::to_owned);
            if tail.is_empty() {
                match action {
                    OverrideAction::Set(value) => {
                        let target_key = existing_key.unwrap_or_else(|| storage_key.into_owned());
                        entries.insert(target_key, value.clone());
                    }
                    OverrideAction::Remove => {
                        if let Some(key) = existing_key {
                            entries.remove(&key);
                        }
                    }
                }
            } else if let Some(key) = existing_key
                && let Some(child) = entries.get_mut(&key)
            {
                splice_override(child, tail, action, mode);
            }
        }
        Val::Array(items) => {
            if let Some(index) = parse_rfc6901_array_index(head)
                && let Some(slot) = items.get_mut(index)
            {
                splice_override(slot, tail, action, mode);
            }
        }
        _ => {}
    }
}

fn project_error_to_violation(error: ProjectError) -> I2Violation {
    match error {
        ProjectError::AmbiguousAlias(conflict) => I2Violation::from(conflict),
        ProjectError::NonMappingAncestor { pointer } => I2Violation {
            pointer,
            message: "expected a mapping container".to_owned(),
        },
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use proptest::prelude::*;

    use super::*;
    use crate::domain::{AliasMode, GuardedPath, IntVal, RuntimePath};

    fn test_optic(guarded: &[&str], runtime: &[&str], mode: AliasMode) -> OwnershipOptic {
        let domain = TargetDomain::new(
            guarded
                .iter()
                .map(|raw| GuardedPath::parse(raw).unwrap())
                .collect(),
            runtime
                .iter()
                .map(|raw| RuntimePath::parse(raw).unwrap())
                .collect(),
            Vec::new(),
            mode,
        )
        .unwrap();
        OwnershipOptic::from_domain(&domain)
    }

    fn map_of(entries: Vec<(&str, Val)>) -> Val {
        Val::Map(
            entries
                .into_iter()
                .map(|(key, value)| (key.to_owned(), value))
                .collect(),
        )
    }

    #[test]
    fn protojson_normalizes_guarded_aliases_and_runtime_leaves_leaving_siblings_untouched() {
        let optic = test_optic(
            &["/userSettings"],
            &["/userSettings/localHostname", "/userSettings/pluginState"],
            AliasMode::Protojson,
        );
        let desired = map_of(vec![
            (
                "userSettings",
                map_of(vec![("autoCompact", Val::Bool(true))]),
            ),
            (
                "otherSection",
                map_of(vec![("foo_bar", Val::String("keep".to_owned()))]),
            ),
        ]);
        let live = map_of(vec![
            (
                "userSettings",
                map_of(vec![
                    ("auto_compact", Val::Bool(true)),
                    ("local_hostname", Val::String("workstation".to_owned())),
                    (
                        "pluginState",
                        map_of(vec![
                            ("cachedToken", Val::Int(IntVal::from_i64(1))),
                            ("cached_token", Val::Int(IntVal::from_i64(2))),
                        ]),
                    ),
                ]),
            ),
            (
                "otherSection",
                map_of(vec![
                    ("fooBar", Val::Bool(false)),
                    ("foo_bar", Val::String("untouched".to_owned())),
                ]),
            ),
        ]);

        let validated = optic.validate(desired).unwrap();
        let live_proj = validated.optic().project(&live).unwrap();
        let grafted = validated.put(&live).unwrap();
        let expected_graft = map_of(vec![
            (
                "userSettings",
                map_of(vec![
                    ("autoCompact", Val::Bool(true)),
                    ("localHostname", Val::String("workstation".to_owned())),
                    (
                        "pluginState",
                        map_of(vec![
                            ("cachedToken", Val::Int(IntVal::from_i64(1))),
                            ("cached_token", Val::Int(IntVal::from_i64(2))),
                        ]),
                    ),
                ]),
            ),
            (
                "otherSection",
                map_of(vec![
                    ("fooBar", Val::Bool(false)),
                    ("foo_bar", Val::String("untouched".to_owned())),
                ]),
            ),
        ]);

        assert_eq!(&live_proj, validated.projection());
        assert_eq!(grafted, expected_graft);
    }

    #[test]
    fn protojson_rejects_ambiguous_aliases_in_guarded_and_runtime_leaf_keys() {
        let optic = test_optic(
            &["/userSettings"],
            &["/userSettings/localHostname"],
            AliasMode::Protojson,
        );
        let desired = map_of(vec![(
            "userSettings",
            map_of(vec![("autoCompact", Val::Bool(false))]),
        )]);
        let ambiguous_guarded = map_of(vec![(
            "userSettings",
            map_of(vec![
                ("autoCompact", Val::Bool(false)),
                ("auto_compact", Val::Bool(true)),
            ]),
        )]);
        let ambiguous_hole = map_of(vec![(
            "userSettings",
            map_of(vec![
                ("autoCompact", Val::Bool(false)),
                ("localHostname", Val::String("a".to_owned())),
                ("local_hostname", Val::String("b".to_owned())),
            ]),
        )]);

        let validated = optic.validate(desired).unwrap();
        assert!(matches!(
            validated.optic().project(&ambiguous_guarded),
            Err(ProjectError::AmbiguousAlias(_))
        ));
        assert!(matches!(
            validated.optic().project(&ambiguous_hole),
            Err(ProjectError::AmbiguousAlias(_))
        ));
        assert!(matches!(
            validated.put(&ambiguous_guarded),
            Err(AmbiguousAlias { .. })
        ));
        assert!(matches!(
            validated.put(&ambiguous_hole),
            Err(AmbiguousAlias { .. })
        ));
    }

    #[test]
    fn put_for_reset_drops_only_conflicting_hole_preserving_siblings_and_clean_holes() {
        let optic = test_optic(
            &["/userSettings"],
            &["/userSettings/localHostname", "/userSettings/keepHole"],
            AliasMode::Protojson,
        );
        let desired = map_of(vec![(
            "userSettings",
            map_of(vec![("autoCompact", Val::Bool(true))]),
        )]);
        let live = map_of(vec![
            (
                "userSettings",
                map_of(vec![
                    ("localHostname", Val::String("a".to_owned())),
                    ("local_hostname", Val::String("b".to_owned())),
                    ("keepHole", Val::String("safe".to_owned())),
                ]),
            ),
            ("unguardedSibling", Val::String("preserve".to_owned())),
        ]);

        let reset = optic.validate(desired).unwrap().put_for_reset(&live);
        let expected = map_of(vec![
            (
                "userSettings",
                map_of(vec![
                    ("autoCompact", Val::Bool(true)),
                    ("keepHole", Val::String("safe".to_owned())),
                ]),
            ),
            ("unguardedSibling", Val::String("preserve".to_owned())),
        ]);
        assert_eq!(reset, expected);
    }

    #[test]
    fn desired_snake_case_runtime_seed_canonicalizes_under_protojson_and_preserves_i3() {
        let optic = test_optic(
            &["/userSettings"],
            &["/userSettings/localHostname"],
            AliasMode::Protojson,
        );
        let desired = map_of(vec![(
            "userSettings",
            map_of(vec![
                ("autoCompact", Val::Bool(true)),
                ("local_hostname", Val::String("seed-host".to_owned())),
            ]),
        )]);
        let live = map_of(vec![(
            "userSettings",
            map_of(vec![("localHostname", Val::String("live-host".to_owned()))]),
        )]);

        let validated = optic.validate(desired).unwrap();
        let missing_section = map_of(vec![]);
        let seeded = validated.put(&missing_section).unwrap();
        let updated = validated.put(&live).unwrap();
        let expected_proj = validated.projection().clone();

        assert_eq!(
            seeded,
            map_of(vec![(
                "userSettings",
                map_of(vec![
                    ("autoCompact", Val::Bool(true)),
                    ("localHostname", Val::String("seed-host".to_owned())),
                ]),
            )])
        );
        assert_eq!(validated.optic().project(&seeded).unwrap(), expected_proj);
        assert_eq!(validated.optic().project(&updated).unwrap(), expected_proj);
    }

    #[test]
    fn project_base_handles_alias_mismatch_hole_removal_and_widening() {
        let proto = test_optic(&["/userSettings"], &[], AliasMode::Protojson);
        let plain = test_optic(&["/userSettings"], &[], AliasMode::None);
        let with_hole = test_optic(
            &["/userSettings"],
            &["/userSettings/cache"],
            AliasMode::None,
        );
        let two_paths = test_optic(&["/userSettings", "/extra"], &[], AliasMode::None);
        let base_val = map_of(vec![(
            "userSettings",
            map_of(vec![
                ("theme", Val::String("dark".to_owned())),
                ("cache", Val::String("stale-hole".to_owned())),
            ]),
        )]);

        assert_eq!(
            plain.project_base(&proto, &base_val),
            plain.uncovered_base()
        );
        assert_eq!(
            plain.project_base(&with_hole, &base_val),
            BaseCoverage::PartialMap {
                guarded_present: false,
                entries: BTreeMap::from([(
                    "userSettings".to_owned(),
                    BaseCoverage::PartialMap {
                        guarded_present: true,
                        entries: BTreeMap::from([
                            ("cache".to_owned(), BaseCoverage::Uncovered),
                            (
                                "theme".to_owned(),
                                BaseCoverage::Covered(Some(Val::String("dark".to_owned()))),
                            ),
                        ]),
                    },
                )]),
            }
        );
        assert_eq!(
            two_paths.project_base(&plain, &base_val),
            BaseCoverage::PartialMap {
                guarded_present: false,
                entries: BTreeMap::from([
                    ("extra".to_owned(), BaseCoverage::Uncovered),
                    (
                        "userSettings".to_owned(),
                        BaseCoverage::Covered(Some(map_of(vec![
                            ("theme", Val::String("dark".to_owned())),
                            ("cache", Val::String("stale-hole".to_owned())),
                        ]))),
                    ),
                ]),
            }
        );
    }

    #[test]
    fn array_wildcard_rejects_literal_star_map_and_preserves_literal_star_sibling() {
        let optic = test_optic(&[""], &["/profiles/*/selected"], AliasMode::None);
        let invalid_desired = map_of(vec![(
            "profiles",
            map_of(vec![("*", map_of(vec![("selected", Val::Bool(true))]))]),
        )]);
        let valid_with_star_sibling = map_of(vec![
            (
                "profiles",
                Val::Array(vec![map_of(vec![(
                    "name",
                    Val::String("default".to_owned()),
                )])]),
            ),
            ("*", Val::String("keep-star".to_owned())),
        ]);
        let live_with_hole = map_of(vec![
            (
                "profiles",
                Val::Array(vec![map_of(vec![
                    ("name", Val::String("old".to_owned())),
                    ("selected", Val::Bool(true)),
                ])]),
            ),
            ("*", Val::String("changed-star".to_owned())),
        ]);

        let invalid_result = optic.clone().validate(invalid_desired);
        let validated = optic.validate(valid_with_star_sibling).unwrap();
        let reprojected = validated
            .optic()
            .project(&validated.put(&live_with_hole).unwrap())
            .unwrap();

        assert!(invalid_result.is_err());
        assert_eq!(&reprojected, validated.projection());
    }

    #[test]
    fn array_template_non_array_fallback_detects_protojson_alias_ambiguity() {
        let optic = test_optic(
            &["/profiles"],
            &["/profiles/*/selected"],
            AliasMode::Protojson,
        );
        let conflicted_live = map_of(vec![(
            "profiles",
            map_of(vec![
                ("fooBar", Val::Int(IntVal::from_i64(1))),
                ("foo_bar", Val::Int(IntVal::from_i64(2))),
            ]),
        )]);
        let ProjectError::AmbiguousAlias(error) = optic.project(&conflicted_live).unwrap_err()
        else {
            panic!("expected AmbiguousAlias");
        };
        assert_eq!(error.pointer, "/profiles");
        assert_eq!(error.canonical, "fooBar");
        assert_eq!(error.alias, "foo_bar");
    }

    #[test]
    fn protojson_snake_case_runtime_path_strips_camel_case_live_hole_and_preserves_it() {
        let optic = test_optic(
            &["/userSettings"],
            &["/userSettings/local_hostname"],
            AliasMode::Protojson,
        );
        let desired = map_of(vec![(
            "userSettings",
            map_of(vec![
                ("autoCompact", Val::Bool(true)),
                ("localHostname", Val::String("seed".to_owned())),
            ]),
        )]);
        let live = map_of(vec![(
            "userSettings",
            map_of(vec![
                ("auto_compact", Val::Bool(true)),
                ("localHostname", Val::String("secret-host".to_owned())),
            ]),
        )]);

        let validated = optic.validate(desired).unwrap();
        let live_proj = validated.optic().project(&live).unwrap();
        let grafted = validated.put(&live).unwrap();
        assert_eq!(&live_proj, validated.projection());
        assert_eq!(
            grafted,
            map_of(vec![(
                "userSettings",
                map_of(vec![
                    ("autoCompact", Val::Bool(true)),
                    ("localHostname", Val::String("secret-host".to_owned())),
                ]),
            )])
        );
    }

    #[test]
    fn protojson_merges_alias_equivalent_runtime_parents_into_single_trie_node() {
        let optic = test_optic(
            &[""],
            &["/myGroup/firstHole", "/my_group/secondHole"],
            AliasMode::Protojson,
        );
        let desired = map_of(vec![("myGroup", map_of(vec![("flag", Val::Bool(true))]))]);
        let live = map_of(vec![(
            "my_group",
            map_of(vec![
                ("flag", Val::Bool(false)),
                ("first_hole", Val::Int(IntVal::from_i64(1))),
                ("secondHole", Val::Int(IntVal::from_i64(2))),
            ]),
        )]);

        let validated = optic.validate(desired).unwrap();
        assert_eq!(
            validated.put(&live).unwrap(),
            map_of(vec![(
                "myGroup",
                map_of(vec![
                    ("flag", Val::Bool(true)),
                    ("firstHole", Val::Int(IntVal::from_i64(1))),
                    ("secondHole", Val::Int(IntVal::from_i64(2))),
                ]),
            )])
        );
    }

    #[test]
    fn put_for_reset_does_not_reseed_nested_holes_under_colliding_parent_container() {
        let optic = test_optic(&[""], &["/myGroup/secretToken"], AliasMode::Protojson);
        let desired = map_of(vec![(
            "myGroup",
            map_of(vec![
                ("flag", Val::Bool(true)),
                ("secretToken", Val::String("seed-token".to_owned())),
            ]),
        )]);
        let live = map_of(vec![
            (
                "myGroup",
                map_of(vec![("secretToken", Val::String("one".to_owned()))]),
            ),
            (
                "my_group",
                map_of(vec![("secretToken", Val::String("two".to_owned()))]),
            ),
        ]);

        assert_eq!(
            optic.validate(desired).unwrap().put_for_reset(&live),
            map_of(vec![("myGroup", map_of(vec![("flag", Val::Bool(true))]))])
        );
    }

    #[test]
    fn put_rejects_live_alias_collision_inside_guarded_opaque_subtree() {
        let optic = test_optic(&["/userSettings"], &[], AliasMode::Protojson);
        let desired = map_of(vec![("userSettings", map_of(vec![("a", Val::Bool(true))]))]);
        let live = map_of(vec![(
            "userSettings",
            map_of(vec![(
                "nested",
                map_of(vec![("fooBar", Val::Null), ("foo_bar", Val::Null)]),
            )]),
        )]);

        let error = optic.validate(desired).unwrap().put(&live).unwrap_err();
        assert_eq!(error.pointer, "/userSettings/nested");
    }

    #[test]
    fn validate_collects_multiple_protojson_collisions_and_project_base_leaves_removed_hole_uncovered()
     {
        let optic = test_optic(&[""], &["/myGroup/hole"], AliasMode::Protojson);
        let narrow = test_optic(&["/myGroup"], &[], AliasMode::Protojson);
        let bad_desired = map_of(vec![
            (
                "myGroup",
                map_of(vec![("oneTwo", Val::Null), ("one_two", Val::Null)]),
            ),
            (
                "other",
                map_of(vec![("threeFour", Val::Null), ("three_four", Val::Null)]),
            ),
        ]);
        let base = map_of(vec![(
            "myGroup",
            map_of(vec![("keep", Val::Bool(true)), ("hole", Val::Null)]),
        )]);

        let violations = optic.clone().validate(bad_desired).unwrap_err();
        assert_eq!(violations.len(), 2);
        assert_eq!(
            narrow.project_base(&optic, &base),
            BaseCoverage::PartialMap {
                guarded_present: false,
                entries: BTreeMap::from([(
                    "myGroup".to_owned(),
                    BaseCoverage::PartialMap {
                        guarded_present: true,
                        entries: BTreeMap::from([
                            ("hole".to_owned(), BaseCoverage::Uncovered),
                            (
                                "keep".to_owned(),
                                BaseCoverage::Covered(Some(Val::Bool(true)))
                            ),
                        ]),
                    },
                )]),
            }
        );
    }

    #[test]
    fn protojson_snake_runtime_path_with_camel_seed_and_snake_live_emits_single_key() {
        let optic = test_optic(
            &["/userSettings"],
            &["/userSettings/local_hostname"],
            AliasMode::Protojson,
        );
        let desired = map_of(vec![(
            "userSettings",
            map_of(vec![
                ("autoCompact", Val::Bool(true)),
                ("localHostname", Val::String("seed".to_owned())),
            ]),
        )]);
        let live = map_of(vec![(
            "userSettings",
            map_of(vec![
                ("auto_compact", Val::Bool(true)),
                ("local_hostname", Val::String("live-val".to_owned())),
            ]),
        )]);
        let expected = map_of(vec![(
            "userSettings",
            map_of(vec![
                ("autoCompact", Val::Bool(true)),
                ("localHostname", Val::String("live-val".to_owned())),
            ]),
        )]);

        let validated = optic.validate(desired).unwrap();
        let applied = validated.put(&live).unwrap();
        let reset = validated.put_for_reset(&live);
        assert_eq!(applied, expected);
        assert_eq!(reset, expected);
        assert_eq!(
            validated.optic().project(&applied).unwrap(),
            *validated.projection()
        );
    }

    #[test]
    fn protojson_applies_to_guarded_path_segments() {
        let colliding = TargetDomain::new(
            vec![
                GuardedPath::parse("/userSettings").unwrap(),
                GuardedPath::parse("/user_settings").unwrap(),
            ],
            Vec::new(),
            Vec::new(),
            AliasMode::Protojson,
        );
        let optic = test_optic(&["/autoCompact"], &[], AliasMode::Protojson);
        let desired = map_of(vec![("autoCompact", Val::Bool(true))]);
        let snake_live = map_of(vec![
            ("auto_compact", Val::Bool(true)),
            ("other", Val::Int(IntVal::from_i64(1))),
        ]);
        let colliding_live = map_of(vec![
            ("autoCompact", Val::Bool(true)),
            ("auto_compact", Val::Bool(false)),
            ("other", Val::Int(IntVal::from_i64(1))),
        ]);

        assert!(colliding.is_err());
        assert_eq!(
            optic.project(&snake_live).unwrap(),
            optic.project(&desired).unwrap()
        );
        assert!(optic.project(&colliding_live).is_err());
    }

    #[test]
    fn protojson_project_base_canonicalizes_and_strips_narrow_holes() {
        let broad = test_optic(&[""], &["/myGroup/secret"], AliasMode::Protojson);
        let narrow = test_optic(&["/my_group"], &["/my_group/secret"], AliasMode::Protojson);
        let tree = map_of(vec![(
            "my_group",
            map_of(vec![
                ("a", Val::Int(IntVal::from_i64(1))),
                ("secret", Val::String("x".to_owned())),
            ]),
        )]);
        let broad_proj = broad.project(&tree).unwrap();
        let expected_narrow = narrow.project(&tree).unwrap();

        assert_eq!(
            narrow.project_base(&broad, &broad_proj),
            BaseCoverage::PartialMap {
                guarded_present: false,
                entries: BTreeMap::from([(
                    "myGroup".to_owned(),
                    BaseCoverage::Covered(Some(map_of(vec![("a", Val::Int(IntVal::from_i64(1)))]))),
                )]),
            }
        );
        assert_eq!(narrow.project(&broad_proj).unwrap(), expected_narrow);
    }

    #[test]
    fn protojson_put_and_reset_replace_snake_case_guarded_key_under_unguarded_parent() {
        let optic = test_optic(&["/autoCompact"], &[], AliasMode::Protojson);
        let desired = map_of(vec![("autoCompact", Val::Bool(true))]);
        let snake_live = map_of(vec![
            ("auto_compact", Val::Bool(false)),
            ("other", Val::Int(IntVal::from_i64(1))),
        ]);
        let colliding_live = map_of(vec![
            ("autoCompact", Val::Bool(false)),
            ("auto_compact", Val::Bool(true)),
            ("other", Val::Int(IntVal::from_i64(1))),
        ]);
        let expected = map_of(vec![
            ("autoCompact", Val::Bool(true)),
            ("other", Val::Int(IntVal::from_i64(1))),
        ]);

        let validated = optic.validate(desired).unwrap();
        assert_eq!(validated.put(&snake_live).unwrap(), expected);
        assert_eq!(validated.put_for_reset(&snake_live), expected);
        assert!(validated.put(&colliding_live).is_err());
        assert_eq!(validated.put_for_reset(&colliding_live), expected);
    }

    #[test]
    fn put_for_reset_drops_array_conflict_and_project_rejects_non_map_root() {
        let array_optic = test_optic(&[""], &["/myProfiles/*/selected"], AliasMode::Protojson);
        let array_desired = map_of(vec![(
            "myProfiles",
            Val::Array(vec![map_of(vec![
                ("name", Val::String("p1".to_owned())),
                ("selected", Val::Bool(true)),
            ])]),
        )]);
        let array_live = map_of(vec![
            (
                "myProfiles",
                Val::Array(vec![map_of(vec![("selected", Val::Bool(false))])]),
            ),
            (
                "my_profiles",
                Val::Array(vec![map_of(vec![("selected", Val::Bool(true))])]),
            ),
        ]);
        let partial = test_optic(&["/userSettings"], &[], AliasMode::None);

        assert_eq!(
            array_optic
                .validate(array_desired)
                .unwrap()
                .put_for_reset(&array_live),
            map_of(vec![(
                "myProfiles",
                Val::Array(vec![map_of(vec![("name", Val::String("p1".to_owned()))])]),
            )])
        );
        assert_eq!(
            partial.project(&Val::Array(vec![Val::Bool(true)])),
            Err(ProjectError::NonMappingAncestor {
                pointer: String::new(),
            })
        );
        assert_eq!(
            test_optic(&[""], &[], AliasMode::None)
                .project(&Val::Null)
                .unwrap(),
            Val::Null
        );
    }

    #[test]
    fn project_reports_nested_non_mapping_routing_ancestor_and_project_base_collapses_widening() {
        let nested = test_optic(&["/a", "/u/v/b"], &[], AliasMode::None);
        let obstructed = map_of(vec![
            ("a", Val::Int(IntVal::from_i64(1))),
            ("u", map_of(vec![("v", Val::String("SECRET".to_owned()))])),
        ]);
        let narrow = test_optic(&["/u/a"], &[], AliasMode::None);
        let wide = test_optic(&["/u"], &[], AliasMode::None);
        let wide_with_hole = test_optic(&["/u"], &["/u/a"], AliasMode::None);
        let narrow_base = map_of(vec![(
            "u",
            map_of(vec![("a", Val::Int(IntVal::from_i64(1)))]),
        )]);

        assert_eq!(
            nested.project(&obstructed),
            Err(ProjectError::NonMappingAncestor {
                pointer: "/u/v".to_owned(),
            })
        );
        assert_eq!(
            wide.project_base(&narrow, &narrow_base),
            BaseCoverage::PartialMap {
                guarded_present: false,
                entries: BTreeMap::from([(
                    "u".to_owned(),
                    BaseCoverage::PartialMap {
                        guarded_present: false,
                        entries: BTreeMap::from([(
                            "a".to_owned(),
                            BaseCoverage::Covered(Some(Val::Int(IntVal::from_i64(1)))),
                        )]),
                    },
                )]),
            }
        );
        assert_eq!(
            wide_with_hole.project_base(&narrow, &narrow_base),
            wide_with_hole.uncovered_base()
        );
    }

    #[test]
    fn project_base_degrades_removed_array_wildcard_hole_to_uncovered_keeping_siblings() {
        let old = test_optic(&["/g", "/p"], &["/p/*/sel"], AliasMode::None);
        let new = test_optic(&["/g", "/p"], &[], AliasMode::None);
        let base = map_of(vec![
            ("g", Val::Int(IntVal::from_i64(1))),
            (
                "p",
                Val::Array(vec![map_of(vec![("n", Val::String("a".to_owned()))])]),
            ),
        ]);

        assert_eq!(
            new.project_base(&old, &base),
            BaseCoverage::PartialMap {
                guarded_present: false,
                entries: BTreeMap::from([
                    (
                        "g".to_owned(),
                        BaseCoverage::Covered(Some(Val::Int(IntVal::from_i64(1))))
                    ),
                    ("p".to_owned(), BaseCoverage::Uncovered),
                ]),
            }
        );
    }

    #[test]
    fn put_rejects_opaque_record_sibling_and_trailing_array_collisions_ignoring_hole_payload() {
        let record_optic = test_optic(
            &["/userSettings"],
            &["/userSettings/hole"],
            AliasMode::Protojson,
        );
        let record_desired = map_of(vec![("userSettings", map_of(vec![("a", Val::Bool(true))]))]);
        let record_live = map_of(vec![(
            "userSettings",
            map_of(vec![(
                "nested",
                map_of(vec![("fooBar", Val::Null), ("foo_bar", Val::Null)]),
            )]),
        )]);
        let array_optic = test_optic(
            &["/profiles"],
            &["/profiles/*/selected"],
            AliasMode::Protojson,
        );
        let array_desired = map_of(vec![("profiles", Val::Array(vec![map_of(vec![])]))]);
        let trailing_bad = map_of(vec![(
            "profiles",
            Val::Array(vec![
                map_of(vec![]),
                map_of(vec![("fooBar", Val::Null), ("foo_bar", Val::Null)]),
            ]),
        )]);
        let trailing_hole_only = map_of(vec![(
            "profiles",
            Val::Array(vec![
                map_of(vec![]),
                map_of(vec![(
                    "selected",
                    map_of(vec![("fooBar", Val::Null), ("foo_bar", Val::Null)]),
                )]),
            ]),
        )]);

        let validated_record = record_optic.validate(record_desired).unwrap();
        let validated_array = array_optic.validate(array_desired).unwrap();

        assert!(validated_record.put(&record_live).is_err());
        assert!(validated_array.put(&trailing_bad).is_err());
        assert!(validated_array.put(&trailing_hole_only).is_ok());
    }

    fn arb_val(depth: u32) -> impl Strategy<Value = Val> {
        let leaf = prop_oneof![
            Just(Val::Null),
            any::<bool>().prop_map(Val::Bool),
            any::<i32>().prop_map(|integer| Val::Int(IntVal::from_i64(i64::from(integer)))),
            "[a-zA-Z0-9_*]{0,8}".prop_map(Val::String),
        ];
        leaf.prop_recursive(depth, 24, 4, |inner| {
            prop_oneof![
                prop::collection::vec(inner.clone(), 0..4).prop_map(Val::Array),
                prop::collection::btree_map("[a-zA-Z_*]{1,8}", inner, 0..4).prop_map(Val::Map),
            ]
        })
    }

    fn check_i3_get_put_law(
        optic: &OwnershipOptic,
        desired: &Val,
        live: &Val,
    ) -> Result<Val, TestCaseError> {
        let validated = optic
            .clone()
            .validate(desired.clone())
            .map_err(|errors| TestCaseError::fail(format!("{errors:?}")))?;
        let grafted = validated
            .put(live)
            .map_err(|error| TestCaseError::fail(error.to_string()))?;
        let re_projected = optic
            .project(&grafted)
            .map_err(|error| TestCaseError::fail(format!("{error:?}")))?;
        let expected = validated.projection().clone();
        prop_assert_eq!(&re_projected, &expected);
        let reset = validated.put_for_reset(live);
        let reset_projected = optic
            .project(&reset)
            .map_err(|error| TestCaseError::fail(format!("{error:?}")))?;
        prop_assert_eq!(&reset_projected, &expected);
        Ok(grafted)
    }

    fn check_narrow_coverage_law(
        broad: &OwnershipOptic,
        narrow: &OwnershipOptic,
        tree: &Val,
    ) -> Result<(), TestCaseError> {
        let broad_projected = broad
            .project(tree)
            .map_err(|error| TestCaseError::fail(format!("{error:?}")))?;
        let narrow_direct = narrow
            .project(tree)
            .map_err(|error| TestCaseError::fail(format!("{error:?}")))?;
        let Val::Map(narrow_fields) = narrow_direct else {
            prop_assert!(false);
            return Ok(());
        };
        let expected_cov = BaseCoverage::PartialMap {
            guarded_present: false,
            entries: narrow_fields
                .into_iter()
                .map(|(key, value)| (key, BaseCoverage::Covered(Some(value))))
                .collect(),
        };
        prop_assert_eq!(narrow.project_base(broad, &broad_projected), expected_cov);
        Ok(())
    }

    proptest! {
        #[test]
        fn prop_i3_get_put_identity_holds_across_partial_and_wildcard_trees(
            d_theme in "[a-z]{1,8}",
            d_profiles in prop::collection::vec(("[a-z]{1,6}", any::<Option<bool>>()), 0..4),
            live_profiles in prop::collection::vec(("[a-z]{1,6}", any::<Option<bool>>()), 0..4),
            d_extra in arb_val(2),
            desired_star in arb_val(2),
            live_star in arb_val(2),
            live_other in arb_val(2),
        ) {
            let optic = test_optic(
                &["/userSettings", "/profiles"],
                &["/profiles/*/selected"],
                AliasMode::None,
            );
            let build_profiles = |specs: Vec<(String, Option<bool>)>| {
                Val::Array(
                    specs
                        .into_iter()
                        .map(|(name, selected)| {
                            let mut map = BTreeMap::from([("name".to_owned(), Val::String(name))]);
                            if let Some(flag) = selected {
                                map.insert("selected".to_owned(), Val::Bool(flag));
                            }
                            Val::Map(map)
                        })
                        .collect(),
                )
            };
            let desired = map_of(vec![
                ("userSettings", map_of(vec![("theme", Val::String(d_theme)), ("extra", d_extra)])),
                ("profiles", build_profiles(d_profiles)),
                ("*", desired_star),
            ]);
            let live = map_of(vec![
                ("userSettings", map_of(vec![("theme", Val::String("stale".to_owned()))])),
                ("profiles", build_profiles(live_profiles)),
                ("unguardedSibling", live_other.clone()),
                ("*", live_star.clone()),
            ]);
            let grafted = check_i3_get_put_law(&optic, &desired, &live)?;
            let Val::Map(grafted_map) = grafted else {
                prop_assert!(false);
                return Ok(());
            };
            prop_assert_eq!(grafted_map.get("unguardedSibling"), Some(&live_other));
            prop_assert_eq!(grafted_map.get("*"), Some(&live_star));
        }

        #[test]
        fn prop_project_base_narrowing_matches_direct_projection(
            star_val in arb_val(2),
            secret_val in arb_val(2),
            theme_val in arb_val(2),
            extra_val in arb_val(2),
            use_snake in any::<bool>(),
        ) {
            let broad = test_optic(&[""], &["/userSettings/cache"], AliasMode::Protojson);
            let narrow = test_optic(
                &["/userSettings"],
                &["/userSettings/cache", "/userSettings/secret"],
                AliasMode::Protojson,
            );
            let section_key = if use_snake { "user_settings" } else { "userSettings" };
            let tree = BTreeMap::from([
                (section_key.to_owned(), map_of(vec![
                    ("theme", theme_val),
                    ("cache", extra_val),
                    ("secret", secret_val),
                ])),
                ("*".to_owned(), star_val),
            ]);
            if broad.project(&Val::Map(tree.clone())).is_ok() {
                check_narrow_coverage_law(&broad, &narrow, &Val::Map(tree))?;
            }
        }

        #[test]
        fn prop_i3_protojson_get_put_identity_holds_across_snake_and_camel_seeds(
            auto_compact in any::<bool>(),
            section_live_snake in any::<bool>(),
            seed_snake in any::<bool>(),
            live_hole in any::<Option<(bool, bool)>>(),
            seed_host in "[a-z0-9]{1,8}",
            live_host in "[a-z0-9]{1,8}",
            sibling in arb_val(1),
        ) {
            let optic = test_optic(
                &["/userSettings"],
                &["/userSettings/localHostname"],
                AliasMode::Protojson,
            );
            let hole_seed_key = if seed_snake { "local_hostname" } else { "localHostname" };
            let section_live_key = if section_live_snake { "user_settings" } else { "userSettings" };
            let desired = map_of(vec![(
                "userSettings",
                map_of(vec![
                    ("autoCompact", Val::Bool(auto_compact)),
                    (hole_seed_key, Val::String(seed_host)),
                ]),
            )]);
            let mut live_section = BTreeMap::from([("auto_compact".to_owned(), Val::Bool(!auto_compact))]);
            if let Some((hole_snake, _)) = live_hole {
                let hole_live_key = if hole_snake { "local_hostname" } else { "localHostname" };
                live_section.insert(hole_live_key.to_owned(), Val::String(live_host));
            }
            let live = map_of(vec![
                (section_live_key, Val::Map(live_section)),
                ("sibling", sibling),
            ]);
            check_i3_get_put_law(&optic, &desired, &live)?;
        }

        #[test]
        fn prop_protojson_canonical_key_is_idempotent_and_exact_bijection(
            key in "[a-zA-Z0-9_./-]{0,16}",
        ) {
            let canonical = crate::domain::protojson_canonical_key(&key).into_owned();
            let twice = crate::domain::protojson_canonical_key(&canonical).into_owned();
            prop_assert_eq!(&canonical, &twice);
            if let Some(snake) = crate::domain::protojson_camel_to_snake(&canonical) {
                let round_tripped = crate::domain::protojson_canonical_key(&snake).into_owned();
                prop_assert_eq!(round_tripped, canonical);
            }
        }
    }

    #[test]
    fn protojson_alias_collision_pointers_are_canonical_across_validate_project_and_put() {
        let optic = test_optic(&["/user_settings"], &[], AliasMode::Protojson);
        let colliding = map_of(vec![(
            "user_settings",
            map_of(vec![(
                "nested_group",
                map_of(vec![
                    ("fooBar", Val::Bool(true)),
                    ("foo_bar", Val::Bool(false)),
                ]),
            )]),
        )]);
        let clean_desired = map_of(vec![(
            "userSettings",
            map_of(vec![(
                "nestedGroup",
                map_of(vec![("fooBar", Val::Bool(true))]),
            )]),
        )]);

        let ProjectError::AmbiguousAlias(project_error) = optic.project(&colliding).unwrap_err()
        else {
            panic!("expected AmbiguousAlias");
        };
        let put_error = optic
            .clone()
            .validate(clean_desired)
            .unwrap()
            .put(&colliding)
            .unwrap_err();
        let validate_errors = optic.validate(colliding).unwrap_err();

        assert_eq!(project_error.pointer, "/userSettings/nestedGroup");
        assert_eq!(put_error.pointer, project_error.pointer);
        assert_eq!(validate_errors[0].pointer, project_error.pointer);
    }

    #[test]
    fn lookup_path_handles_protojson_aliases_non_mapping_and_ambiguity() {
        let optic = test_optic(&["/userSettings"], &[], AliasMode::Protojson);
        let segments = ["user_settings".to_owned(), "allow_list".to_owned()];
        let found_tree = map_of(vec![(
            "userSettings",
            map_of(vec![("allowList", Val::Array(vec![Val::Bool(true)]))]),
        )]);
        let non_map_tree = map_of(vec![("userSettings", Val::Bool(false))]);
        let ambiguous_tree = map_of(vec![(
            "userSettings",
            map_of(vec![
                ("allowList", Val::Bool(true)),
                ("allow_list", Val::Bool(false)),
            ]),
        )]);

        assert_eq!(
            optic.lookup_path(&found_tree, &segments),
            PathLookup::Found(&Val::Array(vec![Val::Bool(true)]))
        );
        assert_eq!(
            optic.lookup_path(&non_map_tree, &segments),
            PathLookup::NonMapping {
                pointer: "/userSettings".to_owned(),
            }
        );
        assert!(matches!(
            optic.lookup_path(&ambiguous_tree, &segments),
            PathLookup::Ambiguous(AmbiguousAlias { ref pointer, .. }) if pointer == "/userSettings"
        ));
        assert_eq!(
            optic.lookup_path(&map_of(Vec::new()), &segments),
            PathLookup::Absent {
                pointer: "/userSettings".to_owned(),
            }
        );
    }

    #[test]
    fn resolve_value_override_rejects_mismatched_containers_and_unremovable_slots() {
        let optic = test_optic(&[""], &["/hole"], AliasMode::None);
        let one = Val::Int(IntVal::from_i64(1));
        let two = Val::Int(IntVal::from_i64(2));
        let missing_parent = optic.resolve_value_override(
            &map_of(Vec::new()),
            &map_of(vec![("a", map_of(vec![("b", one.clone())]))]),
            &["a".to_owned(), "b".to_owned()],
            None,
            Some(&one),
        );
        let kind_mismatch = optic.resolve_value_override(
            &map_of(vec![("items", map_of(vec![("0", one.clone())]))]),
            &map_of(vec![("items", Val::Array(vec![one.clone(), two.clone()]))]),
            &["items".to_owned(), "1".to_owned()],
            None,
            Some(&two),
        );
        let array_remove = optic.resolve_value_override(
            &map_of(vec![("items", Val::Array(vec![one.clone(), two.clone()]))]),
            &map_of(vec![("items", Val::Array(vec![one.clone(), two.clone()]))]),
            &["items".to_owned(), "1".to_owned()],
            Some(&two),
            None,
        );
        let length_mismatch = optic.resolve_value_override(
            &map_of(vec![("items", Val::Array(vec![one.clone()]))]),
            &map_of(vec![("items", Val::Array(vec![two.clone(), one.clone()]))]),
            &["items".to_owned(), "0".to_owned()],
            Some(&one),
            Some(&two),
        );

        assert_eq!(missing_parent, None);
        assert_eq!(kind_mismatch, None);
        assert_eq!(array_remove, None);
        assert_eq!(length_mismatch, None);
    }

    #[test]
    fn overrides_prune_absent_empty_routing_ancestors_and_keep_present_ones() {
        let optic = test_optic(&["/a/b"], &[], AliasMode::None);
        let validated = optic
            .validate(map_of(vec![(
                "a",
                map_of(vec![("b", Val::Bool(true)), ("skeleton", Val::Bool(false))]),
            )]))
            .unwrap();
        let overrides = vec![(vec!["a".to_owned(), "b".to_owned()], OverrideAction::Remove)];
        let absent_live = map_of(vec![("keep", Val::Bool(true))]);
        let present_empty_live = map_of(vec![("a", map_of(Vec::new())), ("keep", Val::Bool(true))]);

        let projected_absent = validated.project_with_overrides(&map_of(Vec::new()), &overrides);
        let grafted_absent = validated
            .put_with_overrides(&absent_live, &overrides)
            .unwrap();
        let grafted_present = validated
            .put_with_overrides(&present_empty_live, &overrides)
            .unwrap();

        assert_eq!(projected_absent, map_of(Vec::new()));
        assert_eq!(grafted_absent, absent_live);
        assert_eq!(grafted_present, present_empty_live);
    }
}
