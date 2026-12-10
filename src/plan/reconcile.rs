//! Unified single-pass 3-way reconciliation for active targets and retired orphans.

use std::collections::{BTreeMap, BTreeSet};

use crate::diff::{Patch, arrays_index_aligned, diff_patch};
use crate::domain::{PointerBuilder, Val};
use crate::optic::BaseCoverage;

/// Epistemic baseline observation for one 3-way structural conflict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BaseObservation {
    /// Pointer was not covered by a compatible prior baseline (outside `D_old`, removed hole,
    /// or no compatible baseline existed).
    Uncovered,
    /// Pointer was inside `D_old` and absent from `Base`.
    Absent,
    /// Pointer was inside `D_old` with this value (distinct from `Absent` even for `Val::Null`).
    Present(Val),
}

impl BaseObservation {
    fn from_covered(base: Option<&Val>) -> Self {
        base.cloned().map_or(Self::Absent, Self::Present)
    }
}

/// One structural conflict located by canonical RFC 6901 pointer.
///
/// Absent `desired` or `live` sides are represented by `None`, distinct from literal
/// `Some(Val::Null)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConflictEntry {
    /// Canonical RFC 6901 pointer built with [`PointerBuilder`].
    pub pointer: String,
    /// Epistemic baseline coverage and value at this pointer.
    pub base: BaseObservation,
    /// Desired projected value (`None` when absent in desired or for retired orphans).
    pub desired: Option<Val>,
    /// Live projected value (`None` when absent on disk).
    pub live: Option<Val>,
}

/// Non-empty ordered list of 3-way structural conflicts in deterministic pointer order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conflict {
    entries: Vec<ConflictEntry>,
}

impl Conflict {
    /// Wraps non-empty 3-way conflict entries for unit and reporting tests.
    #[cfg(test)]
    #[must_use]
    pub fn from_entries(entries: Vec<ConflictEntry>) -> Self {
        assert!(
            !entries.is_empty(),
            "Conflict must contain at least one entry"
        );
        Self { entries }
    }

    /// Returns the conflict entries in deterministic pointer order.
    #[must_use]
    pub fn as_slice(&self) -> &[ConflictEntry] {
        &self.entries
    }
}

/// Reconciles an active regular target's projected live tree against `base` and `desired` in one
/// canonical pass.
///
/// Returns `Ok(Patch)` when every guarded pointer either matches `desired`, matches its covered
/// `base`, or is newly claimed (`Uncovered`) and absent on disk; otherwise returns `Err(Conflict)`
/// with a guaranteed non-empty list of minimal conflicts in deterministic pointer order.
pub(super) fn reconcile_active(
    base: &BaseCoverage,
    desired: &Val,
    live: &Val,
) -> Result<Patch, Conflict> {
    let mut entries = Vec::new();
    collect_val(
        base,
        Some(desired),
        Some(live),
        &PointerBuilder::root(),
        &mut entries,
    );
    if entries.is_empty() {
        Ok(diff_patch(live, desired))
    } else {
        Err(Conflict { entries })
    }
}

/// Reconciles a retired whole-file orphan's projected live tree against its optional baseline.
///
/// Returns `Ok(())` when `live` matches a valid baseline (safe to unlink without backup), or
/// `Err(Conflict)` with a non-empty conflict list (`desired` always `None`).
pub(super) fn reconcile_orphan(base: Option<&Val>, live: &Val) -> Result<(), Conflict> {
    if let Some(base_val) = base {
        if base_val == live {
            return Ok(());
        }
        let mut entries = Vec::new();
        diff_two_way(
            Some(base_val),
            Some(live),
            &PointerBuilder::root(),
            &mut |pointer, base_side, live_side| {
                entries.push(ConflictEntry {
                    pointer: pointer.as_str().to_owned(),
                    base: BaseObservation::from_covered(base_side),
                    desired: None,
                    live: live_side.cloned(),
                });
            },
        );
        Err(Conflict { entries })
    } else {
        Err(Conflict {
            entries: vec![ConflictEntry {
                pointer: String::new(),
                base: BaseObservation::Uncovered,
                desired: None,
                live: Some(live.clone()),
            }],
        })
    }
}

fn collect_val(
    base: &BaseCoverage,
    desired: Option<&Val>,
    live: Option<&Val>,
    pointer: &PointerBuilder,
    out: &mut Vec<ConflictEntry>,
) {
    match base {
        BaseCoverage::Uncovered => collect_uncovered(desired, live, pointer, out),
        BaseCoverage::Covered(base_opt) => {
            collect_covered(base_opt.as_ref(), desired, live, pointer, out);
        }
        BaseCoverage::PartialMap {
            guarded_present,
            entries,
        } => collect_partial_map(*guarded_present, entries, desired, live, pointer, out),
    }
}

fn collect_uncovered(
    desired: Option<&Val>,
    live: Option<&Val>,
    pointer: &PointerBuilder,
    out: &mut Vec<ConflictEntry>,
) {
    let Some(live_val) = live else {
        return;
    };
    if Some(live_val) == desired {
        return;
    }
    diff_two_way(
        desired,
        Some(live_val),
        pointer,
        &mut |ptr, desired_side, live_side| {
            out.push(ConflictEntry {
                pointer: ptr.as_str().to_owned(),
                base: BaseObservation::Uncovered,
                desired: desired_side.cloned(),
                live: live_side.cloned(),
            });
        },
    );
}

fn collect_covered(
    base: Option<&Val>,
    desired: Option<&Val>,
    live: Option<&Val>,
    pointer: &PointerBuilder,
    out: &mut Vec<ConflictEntry>,
) {
    if live == desired || live == base {
        return;
    }
    if let (
        Some(Val::Map(base_fields)),
        Some(Val::Map(desired_fields)),
        Some(Val::Map(live_fields)),
    ) = (base, desired, live)
    {
        let keys: BTreeSet<&str> = base_fields
            .keys()
            .chain(desired_fields.keys())
            .chain(live_fields.keys())
            .map(String::as_str)
            .collect();
        for key in keys {
            let child = pointer.child(key);
            collect_covered(
                base_fields.get(key),
                desired_fields.get(key),
                live_fields.get(key),
                &child,
                out,
            );
        }
        return;
    }
    if let (
        Some(Val::Array(base_items)),
        Some(Val::Array(desired_items)),
        Some(Val::Array(live_items)),
    ) = (base, desired, live)
        && arrays_index_aligned(base_items, desired_items)
        && arrays_index_aligned(base_items, live_items)
        && arrays_index_aligned(desired_items, live_items)
    {
        for index in 0..desired_items.len() {
            let child = pointer.child_index(index);
            collect_covered(
                Some(&base_items[index]),
                Some(&desired_items[index]),
                Some(&live_items[index]),
                &child,
                out,
            );
        }
        return;
    }
    out.push(ConflictEntry {
        pointer: pointer.as_str().to_owned(),
        base: BaseObservation::from_covered(base),
        desired: desired.cloned(),
        live: live.cloned(),
    });
}

fn collect_partial_map(
    guarded_present: bool,
    entries: &BTreeMap<String, BaseCoverage>,
    desired: Option<&Val>,
    live: Option<&Val>,
    pointer: &PointerBuilder,
    out: &mut Vec<ConflictEntry>,
) {
    if live == desired {
        return;
    }
    if guarded_present
        && let Some(Val::Map(live_fields)) = live
        && live_matches_guarded_partial_base(entries, live_fields)
    {
        return;
    }
    if let Some(Val::Map(desired_fields)) = desired {
        if let Some(Val::Map(live_fields)) = live {
            let default_cov = if guarded_present {
                BaseCoverage::Covered(None)
            } else {
                BaseCoverage::Uncovered
            };
            let keys: BTreeSet<&str> = entries
                .keys()
                .chain(desired_fields.keys())
                .chain(live_fields.keys())
                .map(String::as_str)
                .collect();
            for key in keys {
                let child = pointer.child(key);
                collect_val(
                    entries.get(key).unwrap_or(&default_cov),
                    desired_fields.get(key),
                    live_fields.get(key),
                    &child,
                    out,
                );
            }
            return;
        }
        if live.is_none() && !guarded_present {
            let keys: BTreeSet<&str> = entries
                .keys()
                .chain(desired_fields.keys())
                .map(String::as_str)
                .collect();
            for key in keys {
                let child = pointer.child(key);
                collect_val(
                    entries.get(key).unwrap_or(&BaseCoverage::Uncovered),
                    desired_fields.get(key),
                    None,
                    &child,
                    out,
                );
            }
            return;
        }
    }
    out.push(ConflictEntry {
        pointer: pointer.as_str().to_owned(),
        base: BaseObservation::Uncovered,
        desired: desired.cloned(),
        live: live.cloned(),
    });
}

fn live_matches_guarded_partial_base(
    entries: &BTreeMap<String, BaseCoverage>,
    live_fields: &BTreeMap<String, Val>,
) -> bool {
    let keys: BTreeSet<&str> = entries
        .keys()
        .chain(live_fields.keys())
        .map(String::as_str)
        .collect();
    keys.into_iter().all(|key| {
        let live_val = live_fields.get(key);
        match entries.get(key).unwrap_or(&BaseCoverage::Covered(None)) {
            BaseCoverage::Uncovered => live_val.is_none(),
            BaseCoverage::Covered(base_opt) => live_val == base_opt.as_ref(),
            BaseCoverage::PartialMap {
                guarded_present: true,
                entries: child_entries,
            } => matches!(
                live_val,
                Some(Val::Map(child_live))
                    if live_matches_guarded_partial_base(child_entries, child_live)
            ),
            BaseCoverage::PartialMap {
                guarded_present: false,
                ..
            } => false,
        }
    })
}

/// Minimal 2-way structural diff over maps and strictly index-aligned arrays, shared by
/// uncovered active conflicts and retired orphan conflicts.
fn diff_two_way(
    left: Option<&Val>,
    right: Option<&Val>,
    pointer: &PointerBuilder,
    emit: &mut impl FnMut(&PointerBuilder, Option<&Val>, Option<&Val>),
) {
    if left == right {
        return;
    }
    match (left, right) {
        (Some(Val::Map(left_fields)), Some(Val::Map(right_fields))) => {
            let keys: BTreeSet<&str> = left_fields
                .keys()
                .chain(right_fields.keys())
                .map(String::as_str)
                .collect();
            for key in keys {
                let child = pointer.child(key);
                diff_two_way(left_fields.get(key), right_fields.get(key), &child, emit);
            }
        }
        (Some(Val::Array(left_items)), Some(Val::Array(right_items)))
            if arrays_index_aligned(left_items, right_items) =>
        {
            for index in 0..left_items.len() {
                let child = pointer.child_index(index);
                diff_two_way(
                    Some(&left_items[index]),
                    Some(&right_items[index]),
                    &child,
                    emit,
                );
            }
        }
        _ => emit(pointer, left, right),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diff::PatchOp;
    use crate::domain::{FiniteF64, IntVal};

    const KEY_THEME: &str = "theme";

    fn map_of(entries: Vec<(&str, Val)>) -> Val {
        Val::Map(
            entries
                .into_iter()
                .map(|(key, value)| (key.to_owned(), value))
                .collect(),
        )
    }

    fn int_val(number: i64) -> Val {
        Val::Int(IntVal::from_i64(number))
    }

    #[test]
    fn equal_numeric_variants_and_mixed_promoted_edit_converge_cleanly() {
        let base = BaseCoverage::Covered(Some(map_of(vec![
            ("a", int_val(1)),
            ("b", int_val(1)),
            ("count", Val::Float(FiniteF64::new(5.0).unwrap())),
        ])));
        let desired = map_of(vec![
            ("a", int_val(2)),
            ("b", int_val(2)),
            ("count", int_val(5)),
        ]);
        let live = map_of(vec![
            ("a", int_val(2)),
            ("b", int_val(1)),
            ("count", Val::Float(FiniteF64::new(5.0).unwrap())),
        ]);

        let patch = reconcile_active(&base, &desired, &live).unwrap();
        assert_eq!(
            patch.as_slice(),
            &[PatchOp::Replace {
                pointer: "/b".to_owned(),
                old: int_val(1),
                new: int_val(2),
            }]
        );
    }

    #[test]
    fn covered_absent_does_not_recurse_into_locally_authored_empty_map() {
        let base = BaseCoverage::Covered(Some(map_of(vec![("alpha", int_val(1))])));
        let desired = map_of(vec![("alpha", int_val(2)), ("sub", map_of(Vec::new()))]);
        let live = map_of(vec![
            ("alpha", int_val(1)),
            ("sub", map_of(vec![("local", int_val(9))])),
        ]);

        let conflict = reconcile_active(&base, &desired, &live).unwrap_err();
        assert_eq!(
            conflict.as_slice(),
            &[ConflictEntry {
                pointer: "/sub".to_owned(),
                base: BaseObservation::Absent,
                desired: Some(map_of(Vec::new())),
                live: Some(map_of(vec![("local", int_val(9))])),
            }]
        );
    }

    #[test]
    fn clean_siblings_are_omitted_from_conflicts_and_null_stays_distinct_from_absent() {
        let base = BaseCoverage::Covered(Some(map_of(vec![
            ("clean", int_val(1)),
            (KEY_THEME, Val::String("base".to_owned())),
        ])));
        let desired = map_of(vec![
            ("clean", int_val(2)),
            (KEY_THEME, Val::String("desired".to_owned())),
            ("nullable", Val::Null),
        ]);
        let live = map_of(vec![
            ("clean", int_val(1)),
            (KEY_THEME, Val::String("live".to_owned())),
            ("nullable", Val::String("edited".to_owned())),
        ]);

        let conflict = reconcile_active(&base, &desired, &live).unwrap_err();
        assert_eq!(
            conflict.as_slice(),
            &[
                ConflictEntry {
                    pointer: "/nullable".to_owned(),
                    base: BaseObservation::Absent,
                    desired: Some(Val::Null),
                    live: Some(Val::String("edited".to_owned())),
                },
                ConflictEntry {
                    pointer: "/theme".to_owned(),
                    base: BaseObservation::Present(Val::String("base".to_owned())),
                    desired: Some(Val::String("desired".to_owned())),
                    live: Some(Val::String("live".to_owned())),
                },
            ]
        );
    }

    #[test]
    fn shifted_arrays_report_whole_array_conflict_for_active_and_orphan() {
        let base = Val::Array(
            ["a", "b", "c", "d"]
                .map(|text| Val::String(text.to_owned()))
                .to_vec(),
        );
        let live = Val::Array(vec![Val::String("c".to_owned())]);

        let active =
            reconcile_active(&BaseCoverage::Covered(Some(base.clone())), &base, &live).unwrap_err();
        let orphan = reconcile_orphan(Some(&base), &live).unwrap_err();
        assert_eq!(active.as_slice().len(), 1);
        assert_eq!(active.as_slice()[0].pointer, "");
        assert_eq!(orphan.as_slice().len(), 1);
        assert_eq!(orphan.as_slice()[0].desired, None);
    }

    #[test]
    fn guarded_present_partial_map_halts_on_deleted_empty_map_and_non_map_desired() {
        let removed_hole_on_empty = BaseCoverage::PartialMap {
            guarded_present: true,
            entries: BTreeMap::from([("h".to_owned(), BaseCoverage::Uncovered)]),
        };
        let desired = map_of(vec![("h", int_val(1))]);
        let live_present = map_of(Vec::new());
        let parent_cov = BaseCoverage::PartialMap {
            guarded_present: false,
            entries: BTreeMap::from([("u".to_owned(), removed_hole_on_empty)]),
        };

        let converged = reconcile_active(
            &parent_cov,
            &map_of(vec![("u", desired.clone())]),
            &map_of(vec![("u", live_present)]),
        );
        let deleted = reconcile_active(
            &parent_cov,
            &map_of(vec![("u", desired)]),
            &map_of(Vec::new()),
        )
        .unwrap_err();
        let non_map_desired = reconcile_active(
            &parent_cov,
            &map_of(vec![("u", Val::Bool(false))]),
            &map_of(Vec::new()),
        )
        .unwrap_err();

        assert!(converged.is_ok());
        assert_eq!(deleted.as_slice()[0].pointer, "/u");
        assert_eq!(deleted.as_slice()[0].base, BaseObservation::Uncovered);
        assert_eq!(non_map_desired.as_slice()[0].pointer, "/u");
    }

    #[test]
    fn guarded_present_partial_map_converges_on_upstream_replace_or_delete_when_untouched() {
        let nested_hole = BaseCoverage::PartialMap {
            guarded_present: true,
            entries: BTreeMap::from([
                ("x".to_owned(), BaseCoverage::Covered(Some(int_val(7)))),
                ("innerHole".to_owned(), BaseCoverage::Uncovered),
            ]),
        };
        let parent_cov = BaseCoverage::PartialMap {
            guarded_present: false,
            entries: BTreeMap::from([(
                "u".to_owned(),
                BaseCoverage::PartialMap {
                    guarded_present: true,
                    entries: BTreeMap::from([
                        ("a".to_owned(), BaseCoverage::Covered(Some(int_val(1)))),
                        ("h".to_owned(), BaseCoverage::Uncovered),
                        ("sub".to_owned(), nested_hole),
                    ]),
                },
            )]),
        };
        let untouched_live = map_of(vec![(
            "u",
            map_of(vec![
                ("a", int_val(1)),
                ("sub", map_of(vec![("x", int_val(7))])),
            ]),
        )]);

        let replaced = reconcile_active(
            &parent_cov,
            &map_of(vec![("u", Val::Bool(false))]),
            &untouched_live,
        )
        .unwrap();
        let deleted = reconcile_active(&parent_cov, &map_of(Vec::new()), &untouched_live).unwrap();

        assert_eq!(
            replaced.as_slice(),
            &[PatchOp::Replace {
                pointer: "/u".to_owned(),
                old: map_of(vec![
                    ("a", int_val(1)),
                    ("sub", map_of(vec![("x", int_val(7))]))
                ]),
                new: Val::Bool(false),
            }]
        );
        assert_eq!(
            deleted.as_slice(),
            &[PatchOp::Remove {
                pointer: "/u".to_owned(),
                old: map_of(vec![
                    ("a", int_val(1)),
                    ("sub", map_of(vec![("x", int_val(7))]))
                ]),
            }]
        );
    }

    #[test]
    fn guarded_present_partial_map_halts_on_upstream_replace_when_removed_hole_is_populated() {
        let parent_cov = BaseCoverage::PartialMap {
            guarded_present: false,
            entries: BTreeMap::from([(
                "u".to_owned(),
                BaseCoverage::PartialMap {
                    guarded_present: true,
                    entries: BTreeMap::from([
                        ("a".to_owned(), BaseCoverage::Covered(Some(int_val(1)))),
                        ("h".to_owned(), BaseCoverage::Uncovered),
                    ]),
                },
            )]),
        };
        let live_with_hole = map_of(vec![(
            "u",
            map_of(vec![("a", int_val(1)), ("h", int_val(9))]),
        )]);
        let live_with_edit = map_of(vec![("u", map_of(vec![("a", int_val(2))]))]);

        let hole_conflict = reconcile_active(
            &parent_cov,
            &map_of(vec![("u", Val::Bool(false))]),
            &live_with_hole,
        )
        .unwrap_err();
        let edit_conflict =
            reconcile_active(&parent_cov, &map_of(Vec::new()), &live_with_edit).unwrap_err();

        assert_eq!(hole_conflict.as_slice()[0].pointer, "/u");
        assert_eq!(hole_conflict.as_slice()[0].base, BaseObservation::Uncovered);
        assert_eq!(edit_conflict.as_slice()[0].pointer, "/u");
        assert_eq!(edit_conflict.as_slice()[0].base, BaseObservation::Uncovered);
    }

    #[test]
    fn guarded_present_partial_map_marks_unmentioned_local_additions_as_absent_in_base() {
        let base = BaseCoverage::PartialMap {
            guarded_present: true,
            entries: BTreeMap::from([
                ("a".to_owned(), BaseCoverage::Covered(Some(int_val(1)))),
                ("h".to_owned(), BaseCoverage::Uncovered),
            ]),
        };
        let desired = map_of(vec![("a", int_val(2)), ("h", int_val(3))]);
        let live = map_of(vec![
            ("a", int_val(1)),
            ("h", int_val(9)),
            ("localExtra", int_val(42)),
        ]);

        let conflict = reconcile_active(&base, &desired, &live).unwrap_err();
        assert_eq!(
            conflict.as_slice(),
            &[
                ConflictEntry {
                    pointer: "/h".to_owned(),
                    base: BaseObservation::Uncovered,
                    desired: Some(int_val(3)),
                    live: Some(int_val(9)),
                },
                ConflictEntry {
                    pointer: "/localExtra".to_owned(),
                    base: BaseObservation::Absent,
                    desired: None,
                    live: Some(int_val(42)),
                },
            ]
        );
    }

    #[test]
    fn orphan_without_base_emits_single_uncovered_root_conflict() {
        let live = map_of(vec![("k", int_val(1))]);
        let conflict = reconcile_orphan(None, &live).unwrap_err();
        assert_eq!(
            conflict.as_slice(),
            &[ConflictEntry {
                pointer: String::new(),
                base: BaseObservation::Uncovered,
                desired: None,
                live: Some(live),
            }]
        );
    }
}
