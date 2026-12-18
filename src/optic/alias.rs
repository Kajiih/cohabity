//! Bidirectional protojson field-casing equivalence (`camelCase` <-> `snake_case`) inside guarded scopes.

use std::collections::BTreeMap;
use std::ops::ControlFlow;

use crate::domain::{
    AliasMode, AmbiguousAlias, PointerBuilder, Val, protojson_camel_to_snake,
    protojson_canonical_key,
};

/// Conflicting alias key spellings discovered inside a single JSON/YAML/TOML mapping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct AliasCollision {
    pub(super) canonical: String,
    pub(super) alias: String,
}

/// Result of looking up a canonical key in a mapping under [`AliasMode`].
#[derive(Debug, Clone, Copy)]
pub(super) enum EntryMatch<'entry, V> {
    /// Neither spelling is present.
    Absent,
    /// Exactly one spelling matched.
    Unique(&'entry V),
    /// Both `lowerCamelCase` and `snake_case` spellings exist simultaneously.
    Ambiguous {
        canonical: &'entry str,
        alias: &'entry str,
        value: &'entry V,
    },
}

/// Rejects mappings holding both a canonical key and its `snake_case` alias simultaneously.
pub(super) fn check_map_collisions(entries: &BTreeMap<String, Val>) -> Result<(), AliasCollision> {
    match visit_map_collisions(entries, &mut ControlFlow::Break) {
        ControlFlow::Continue(()) => Ok(()),
        ControlFlow::Break(collision) => Err(collision),
    }
}

/// Collects every `lowerCamelCase` / `snake_case` collision inside `entries` in deterministic order.
pub(super) fn collect_map_collisions(entries: &BTreeMap<String, Val>) -> Vec<AliasCollision> {
    let mut collisions = Vec::new();
    let _ = visit_map_collisions(entries, &mut |collision| {
        collisions.push(collision);
        ControlFlow::<()>::Continue(())
    });
    collisions
}

/// Collects every protojson alias collision inside an opaque guarded subtree.
pub(super) fn collect_subtree_collisions(
    tree: &Val,
    pointer: &PointerBuilder,
    collisions: &mut Vec<AmbiguousAlias>,
) {
    let _ = visit_subtree_collisions(tree, pointer, &mut |conflict| {
        collisions.push(conflict);
        ControlFlow::<()>::Continue(())
    });
}

/// Checks an opaque guarded subtree, stopping at the first protojson alias collision.
pub(super) fn check_subtree_collisions(
    tree: &Val,
    pointer: &PointerBuilder,
) -> Result<(), AmbiguousAlias> {
    match visit_subtree_collisions(tree, pointer, &mut ControlFlow::Break) {
        ControlFlow::Continue(()) => Ok(()),
        ControlFlow::Break(conflict) => Err(conflict),
    }
}

/// Returns the existing map key matching canonical `storage_key`, preferring the canonical spelling
/// over its `snake_case` alias when `mode == AliasMode::Protojson`.
pub(super) fn lookup_key_name<'entry, V>(
    mode: AliasMode,
    entries: &'entry BTreeMap<String, V>,
    storage_key: &str,
) -> Option<&'entry str> {
    if let Some((canonical_key, _)) = entries.get_key_value(storage_key) {
        return Some(canonical_key.as_str());
    }
    if mode == AliasMode::Protojson {
        return protojson_camel_to_snake(storage_key)
            .and_then(|candidate| entries.get_key_value(&candidate))
            .map(|(snake_key, _)| snake_key.as_str());
    }
    None
}

/// Looks up canonical `storage_key` in `entries`, using `O(log n)` bidirectional equivalence when active.
pub(super) fn lookup_entry<'entry, V>(
    mode: AliasMode,
    entries: &'entry BTreeMap<String, V>,
    storage_key: &str,
) -> EntryMatch<'entry, V> {
    if mode != AliasMode::Protojson {
        return entries
            .get(storage_key)
            .map_or(EntryMatch::Absent, EntryMatch::Unique);
    }

    let canonical = entries.get_key_value(storage_key);
    let snake = protojson_camel_to_snake(storage_key)
        .and_then(|candidate| entries.get_key_value(&candidate));
    match (canonical, snake) {
        (Some((canonical_key, canonical_value)), Some((snake_key, _))) => EntryMatch::Ambiguous {
            canonical: canonical_key.as_str(),
            alias: snake_key.as_str(),
            value: canonical_value,
        },
        (Some((_, canonical_value)), None) => EntryMatch::Unique(canonical_value),
        (None, Some((_, snake_value))) => EntryMatch::Unique(snake_value),
        (None, None) => EntryMatch::Absent,
    }
}

/// Builds an [`AmbiguousAlias`] from a mapping-local [`AliasCollision`] and its pointer.
pub(super) fn ambiguous_at(pointer: &PointerBuilder, collision: AliasCollision) -> AmbiguousAlias {
    AmbiguousAlias {
        pointer: pointer.as_str().to_owned(),
        canonical: collision.canonical,
        alias: collision.alias,
    }
}

fn visit_subtree_collisions<B>(
    tree: &Val,
    pointer: &PointerBuilder,
    visit: &mut impl FnMut(AmbiguousAlias) -> ControlFlow<B>,
) -> ControlFlow<B> {
    match tree {
        Val::Map(entries) => {
            visit_map_collisions(entries, &mut |collision| {
                visit(ambiguous_at(pointer, collision))
            })?;
            for (key, value) in entries {
                let child_pointer = pointer.child(protojson_canonical_key(key).as_ref());
                visit_subtree_collisions(value, &child_pointer, visit)?;
            }
            ControlFlow::Continue(())
        }
        Val::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                let item_pointer = pointer.child_index(index);
                visit_subtree_collisions(item, &item_pointer, visit)?;
            }
            ControlFlow::Continue(())
        }
        _ => ControlFlow::Continue(()),
    }
}

fn visit_map_collisions<B>(
    entries: &BTreeMap<String, Val>,
    visit: &mut impl FnMut(AliasCollision) -> ControlFlow<B>,
) -> ControlFlow<B> {
    for key in entries.keys() {
        if let Some(snake_alias) = protojson_camel_to_snake(key)
            && entries.contains_key(&snake_alias)
        {
            visit(AliasCollision {
                canonical: key.clone(),
                alias: snake_alias,
            })?;
        }
    }
    ControlFlow::Continue(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_colliding_canonical_and_snake_keys() {
        let entries = BTreeMap::from([
            ("localHostname".to_owned(), Val::Null),
            ("local_hostname".to_owned(), Val::Null),
        ]);
        let collision = check_map_collisions(&entries).unwrap_err();
        assert_eq!(collision.canonical, "localHostname");
        assert_eq!(collision.alias, "local_hostname");
    }

    #[test]
    fn canonical_key_inverts_only_valid_protojson_pairs() {
        assert_eq!(protojson_canonical_key("auto_compact"), "autoCompact");
        assert_eq!(protojson_canonical_key("a_b_c"), "aBC");
        assert_eq!(protojson_canonical_key("_private"), "_private");
        assert_eq!(protojson_canonical_key("foo__bar"), "foo__bar");
    }
}
