//! Protojson field-casing equivalence (`camelCase` <-> `snake_case`) inside guarded scopes.

use std::collections::BTreeMap;

use crate::domain::{AliasMode, Val, protojson_camel_to_snake};

/// Conflicting alias key spellings discovered inside a single JSON/YAML/TOML mapping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct AliasCollision {
    pub(super) canonical: String,
    pub(super) alias: String,
}

/// Builds a reverse lookup table from `snake_case` aliases onto known canonical `lowerCamelCase` keys.
pub(super) fn build_alias_map<'a>(
    known_canonicals: impl IntoIterator<Item = &'a str>,
) -> BTreeMap<String, String> {
    let mut aliases = BTreeMap::new();
    for canonical in known_canonicals {
        if let Some(snake) = protojson_camel_to_snake(canonical) {
            aliases.insert(snake, canonical.to_owned());
        }
    }
    aliases
}

/// Rejects mappings holding both a canonical key and its `snake_case` alias simultaneously.
pub(super) fn check_map_collisions(entries: &BTreeMap<String, Val>) -> Result<(), AliasCollision> {
    for key in entries.keys() {
        if let Some(snake_alias) = protojson_camel_to_snake(key)
            && entries.contains_key(&snake_alias)
        {
            return Err(AliasCollision {
                canonical: key.clone(),
                alias: snake_alias,
            });
        }
    }
    Ok(())
}

/// Returns `true` when `entries` holds both `canonical` and its `snake_case` alias.
pub(super) fn has_key_alias_collision(entries: &BTreeMap<String, Val>, canonical: &str) -> bool {
    entries.contains_key(canonical)
        && protojson_camel_to_snake(canonical)
            .is_some_and(|snake_alias| entries.contains_key(&snake_alias))
}

/// Looks up `canonical_key` in `live`, falling back to its `snake_case` alias in guarded `protojson` scopes.
pub(super) fn lookup_live_key<'map, V>(
    mode: AliasMode,
    guarded_default: bool,
    live: &'map BTreeMap<String, V>,
    canonical_key: &str,
) -> Option<&'map V> {
    if let Some(exact) = live.get(canonical_key) {
        return Some(exact);
    }
    if guarded_default && mode == AliasMode::Protojson {
        return protojson_camel_to_snake(canonical_key).and_then(|snake| live.get(&snake));
    }
    None
}

/// Extracts aligned child values for `key` across mapping `references`.
pub(super) fn collect_child_references<'a>(key: &str, references: &[&'a Val]) -> Vec<&'a Val> {
    references
        .iter()
        .filter_map(|reference| match reference {
            Val::Map(entries) => entries.get(key),
            _ => None,
        })
        .collect()
}

/// Extracts aligned child values at `index` across array `references`.
pub(super) fn collect_array_element_references<'a>(
    index: usize,
    references: &[&'a Val],
) -> Vec<&'a Val> {
    references
        .iter()
        .filter_map(|reference| match reference {
            Val::Array(items) => items.get(index),
            _ => None,
        })
        .collect()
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
}
