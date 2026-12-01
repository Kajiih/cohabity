//! Compiled bidirectional ownership optic enforcing `I2` validation and `I3` projection/grafting.

architecture_component!(Optic);

mod alias;
mod graft;
mod project;
mod trie;

pub use self::trie::{OpticError, OwnershipOptic};

use crate::domain::{AliasMode, AmbiguousAlias, TargetDomain, Val};

impl OwnershipOptic {
    /// Compiles `(guardedPaths, runtimePaths, aliasMode)` into an ownership optic trie.
    #[must_use]
    pub fn from_domain(domain: &TargetDomain) -> Self {
        trie::compile_domain(domain)
    }

    /// Validates **Invariant I2** against `desired` and rejects ambiguous protojson keys in `desired`.
    pub fn validate_desired(&self, desired: &Val) -> Result<(), OpticError> {
        trie::validate_desired(&self.root, desired)?;
        if self.alias_mode == AliasMode::Protojson {
            let _ = project::project_tree(&self.root, desired, &[desired], self.alias_mode)
                .map_err(|conflict| OpticError::InvalidDesired(conflict.to_string()))?;
        }
        Ok(())
    }

    /// Projects `tree` onto owned `guardedPaths` while stripping `runtimePaths` holes and siblings.
    pub fn get(&self, tree: &Val) -> Result<Val, AmbiguousAlias> {
        self.get_with_references(tree, &[])
    }

    /// Projects `tree` using known canonical field names gathered from aligned `references`.
    pub fn get_with_references(
        &self,
        tree: &Val,
        references: &[&Val],
    ) -> Result<Val, AmbiguousAlias> {
        Ok(
            project::project_tree(&self.root, tree, references, self.alias_mode)?
                .unwrap_or(Val::Null),
        )
    }

    /// Grafts `desired` onto optional `live`, preserving unguarded siblings and `runtimePaths` holes.
    pub fn put(&self, desired: &Val, live: Option<&Val>) -> Result<Val, AmbiguousAlias> {
        graft::graft_tree(&self.root, desired, live, self.alias_mode)
    }

    /// Grafts `desired` during `reset`, dropping only conflicting live `runtimePaths` holes while preserving siblings.
    #[must_use]
    pub fn put_for_reset(&self, desired: &Val, live: Option<&Val>) -> Val {
        graft::graft_tree_for_reset(&self.root, desired, live, self.alias_mode)
    }

    /// Returns `true` when `self` owns every path guarded by `narrower` under the same `AliasMode`.
    #[must_use]
    pub fn subsumes(&self, narrower: &Self) -> bool {
        trie::subsumes(self, narrower)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use proptest::prelude::*;

    use super::*;
    use crate::domain::{GuardedPath, IntVal, RuntimePath};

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

        let desired_proj = optic.get(&desired).unwrap();
        let live_proj = optic.get_with_references(&live, &[&desired]).unwrap();
        let grafted = optic.put(&desired, Some(&live)).unwrap();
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

        assert_eq!(live_proj, desired_proj);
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

        assert!(matches!(
            optic.get_with_references(&ambiguous_guarded, &[&desired]),
            Err(AmbiguousAlias { .. })
        ));
        assert!(matches!(
            optic.get_with_references(&ambiguous_hole, &[&desired]),
            Err(AmbiguousAlias { .. })
        ));
        assert!(matches!(
            optic.put(&desired, Some(&ambiguous_guarded)),
            Err(AmbiguousAlias { .. })
        ));
        assert!(matches!(
            optic.put(&desired, Some(&ambiguous_hole)),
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

        let reset = optic.put_for_reset(&desired, Some(&live));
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

        let created = optic.put(&desired, None).unwrap();
        let updated = optic.put(&desired, Some(&live)).unwrap();
        let expected_proj = optic.get(&desired).unwrap();

        assert_eq!(
            created,
            map_of(vec![(
                "userSettings",
                map_of(vec![
                    ("autoCompact", Val::Bool(true)),
                    ("localHostname", Val::String("seed-host".to_owned())),
                ]),
            )])
        );
        assert_eq!(optic.get(&created).unwrap(), expected_proj);
        assert_eq!(optic.get(&updated).unwrap(), expected_proj);
    }

    #[test]
    fn subsumes_rejects_alias_mismatch_widening_and_unguarded_expansion() {
        let proto = test_optic(&["/userSettings"], &[], AliasMode::Protojson);
        let plain = test_optic(&["/userSettings"], &[], AliasMode::None);
        let hole_in_broad = test_optic(
            &["/userSettings"],
            &["/userSettings/cache"],
            AliasMode::None,
        );
        let two_paths = test_optic(&["/userSettings", "/extra"], &[], AliasMode::None);

        assert!(!proto.subsumes(&plain));
        assert!(!hole_in_broad.subsumes(&plain));
        assert!(!plain.subsumes(&two_paths));
        assert!(two_paths.subsumes(&plain));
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

        assert!(optic.validate_desired(&invalid_desired).is_err());
        assert!(optic.validate_desired(&valid_with_star_sibling).is_ok());
        assert_eq!(
            optic
                .get(
                    &optic
                        .put(&valid_with_star_sibling, Some(&live_with_hole))
                        .unwrap()
                )
                .unwrap(),
            optic.get(&valid_with_star_sibling).unwrap()
        );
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
        let error = optic.get(&conflicted_live).unwrap_err();
        assert_eq!(error.pointer, "/profiles");
        assert_eq!(error.canonical, "fooBar");
        assert_eq!(error.alias, "foo_bar");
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
    ) -> Result<(), TestCaseError> {
        prop_assert!(optic.validate_desired(desired).is_ok());
        let grafted = optic
            .put(desired, Some(live))
            .map_err(|error| TestCaseError::fail(error.to_string()))?;
        let re_projected = optic
            .get(&grafted)
            .map_err(|error| TestCaseError::fail(error.to_string()))?;
        let expected = optic
            .get(desired)
            .map_err(|error| TestCaseError::fail(error.to_string()))?;
        prop_assert_eq!(re_projected, expected);
        Ok(())
    }

    fn check_subsumption_laws(
        broad: &OwnershipOptic,
        narrow: &OwnershipOptic,
        tree: &Val,
    ) -> Result<(), TestCaseError> {
        prop_assert!(broad.subsumes(broad));
        prop_assert!(narrow.subsumes(narrow));
        prop_assert!(broad.subsumes(narrow));
        let narrow_of_broad = narrow
            .get(
                &broad
                    .get(tree)
                    .map_err(|error| TestCaseError::fail(error.to_string()))?,
            )
            .map_err(|error| TestCaseError::fail(error.to_string()))?;
        let narrow_direct = narrow
            .get(tree)
            .map_err(|error| TestCaseError::fail(error.to_string()))?;
        prop_assert_eq!(narrow_of_broad, narrow_direct);
        Ok(())
    }

    proptest! {
        #[test]
        fn prop_i3_get_put_identity_holds_across_partial_and_wildcard_trees(
            d_theme in "[a-z]{1,8}",
            d_selected in any::<bool>(),
            d_extra in arb_val(2),
            live_sibling in arb_val(2),
            live_selected in any::<bool>(),
            live_other in arb_val(2),
        ) {
            let optic = test_optic(
                &["/userSettings", "/profiles"],
                &["/profiles/*/selected"],
                AliasMode::None,
            );
            let desired = map_of(vec![
                ("userSettings", map_of(vec![("theme", Val::String(d_theme)), ("extra", d_extra)])),
                ("profiles", Val::Array(vec![map_of(vec![("name", Val::String("p1".to_owned())), ("selected", Val::Bool(d_selected))])])),
                ("*", live_sibling.clone()),
            ]);
            let live = map_of(vec![
                ("userSettings", map_of(vec![("theme", Val::String("stale".to_owned()))])),
                ("profiles", Val::Array(vec![map_of(vec![("name", Val::String("old".to_owned())), ("selected", Val::Bool(live_selected))])])),
                ("unguardedSibling", live_other),
                ("*", live_sibling),
            ]);
            check_i3_get_put_law(&optic, &desired, &live)?;
        }

        #[test]
        fn prop_subsumption_is_reflexive_and_homomorphic(
            star_val in arb_val(2),
            secret_val in arb_val(2),
            theme_val in arb_val(2),
            extra_val in arb_val(2),
        ) {
            let broad = test_optic(&[""], &["/userSettings/cache"], AliasMode::None);
            let narrow = test_optic(
                &["/userSettings"],
                &["/userSettings/cache", "/userSettings/secret"],
                AliasMode::None,
            );
            let tree = BTreeMap::from([
                ("userSettings".to_owned(), map_of(vec![
                    ("theme", theme_val),
                    ("cache", extra_val),
                    ("secret", secret_val),
                ])),
                ("*".to_owned(), star_val),
            ]);
            check_subsumption_laws(&broad, &narrow, &Val::Map(tree))?;
        }

        #[test]
        fn prop_i3_protojson_get_put_identity_holds_across_snake_and_camel_seeds(
            auto_compact in any::<bool>(),
            seed_snake in any::<bool>(),
            live_snake in any::<bool>(),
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
            let hole_live_key = if live_snake { "local_hostname" } else { "localHostname" };
            let desired = map_of(vec![(
                "userSettings",
                map_of(vec![
                    ("autoCompact", Val::Bool(auto_compact)),
                    (hole_seed_key, Val::String(seed_host)),
                ]),
            )]);
            let live = map_of(vec![
                (
                    "userSettings",
                    map_of(vec![
                        ("auto_compact", Val::Bool(!auto_compact)),
                        (hole_live_key, Val::String(live_host)),
                    ]),
                ),
                ("sibling", sibling),
            ]);
            check_i3_get_put_law(&optic, &desired, &live)?;
        }
    }
}
