//! Unified single-pass 3-way reconciliation for active targets and retired orphans.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use crate::diff::{Patch, arrays_index_aligned, diff_patch};
use crate::domain::{PointerBuilder, Val};
use crate::optic::BaseCoverage;

/// Empty `setPaths` view passed into `Val::Array` recursion so numeric indices never alias map keys.
const EMPTY_SET_PATHS: BTreeSet<String> = BTreeSet::new();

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
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConflictEntry {
    /// Strict value or container conflict (absent `desired` or `live` sides are `None`, distinct
    /// from literal `Some(Val::Null)`).
    Value {
        /// Canonical RFC 6901 pointer built with [`PointerBuilder`].
        pointer: String,
        /// Epistemic baseline coverage and value at this pointer.
        base: BaseObservation,
        /// Desired projected value (`None` when absent in desired or for retired orphans).
        desired: Option<Val>,
        /// Live projected value (`None` when absent on disk).
        live: Option<Val>,
    },
    /// Element-level conflict on a `setPaths` array of non-null scalars (at least one of `missing`
    /// or `extra` is non-empty).
    Set {
        /// Canonical RFC 6901 pointer built with [`PointerBuilder`].
        pointer: String,
        /// Whether this pointer was covered by a compatible prior baseline domain.
        base_covered: bool,
        /// Expected scalar elements absent from `live` (and present in `Base` when `Base` held a
        /// scalar array; all of `expected \ live` when `Base` was uncovered, absent, or non-scalar,
        /// or for retired orphans where `expected` is `Base`), in `expected` order.
        missing: Vec<Val>,
        /// Deduplicated live scalar elements absent from `expected` (and absent from `Base` when
        /// `Base` held a scalar array; all of `live \ expected` when `Base` was uncovered, absent,
        /// or non-scalar, or for retired orphans where `expected` is `Base`), in first-seen `live`
        /// order.
        extra: Vec<Val>,
    },
}

impl ConflictEntry {
    /// Returns the canonical RFC 6901 pointer of this conflict entry.
    #[cfg(test)]
    #[must_use]
    pub const fn pointer(&self) -> &str {
        match self {
            Self::Value { pointer, .. } | Self::Set { pointer, .. } => pointer.as_str(),
        }
    }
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
/// canonical pass, comparing `set_paths` entries as strict unordered sets of non-null scalars.
///
/// Returns `Ok(Patch)` (empty when `desired` and `live` are already semantically equal under
/// `set_paths`) when every guarded pointer either matches `desired`, matches its covered `base`, or
/// is newly claimed (`Uncovered`) and absent on disk; otherwise returns `Err(Conflict)` with a
/// guaranteed non-empty list of minimal conflicts in deterministic pointer order.
pub(super) fn reconcile_active(
    base: &BaseCoverage,
    desired: &Val,
    live: &Val,
    set_paths: &BTreeSet<String>,
) -> Result<Patch, Conflict> {
    let mut entries = Vec::new();
    collect_val(
        base,
        Some(desired),
        Some(live),
        set_paths,
        &PointerBuilder::root(),
        &mut entries,
    );
    if !entries.is_empty() {
        return Err(Conflict { entries });
    }
    if values_semantically_equal(desired, live, set_paths) {
        Ok(Patch::default())
    } else {
        Ok(diff_patch(live, desired))
    }
}

/// Reconciles a retired whole-file orphan's projected live tree against its optional baseline.
///
/// Returns `Ok(())` when `live` matches a valid baseline semantically (treating `set_paths` as
/// unordered scalar sets; safe to unlink without backup), or `Err(Conflict)` with a non-empty
/// conflict list (`desired` always `None` on strict entries).
pub(super) fn reconcile_orphan(
    base: Option<&Val>,
    live: &Val,
    set_paths: &BTreeSet<String>,
) -> Result<(), Conflict> {
    let Some(base_val) = base else {
        return Err(Conflict {
            entries: vec![ConflictEntry::Value {
                pointer: String::new(),
                base: BaseObservation::Uncovered,
                desired: None,
                live: Some(live.clone()),
            }],
        });
    };
    if base_val == live {
        return Ok(());
    }
    let mut entries = Vec::new();
    diff_two_way(
        Some(base_val),
        Some(live),
        set_paths,
        true,
        &PointerBuilder::root(),
        &mut |pointer, base_side, live_side| ConflictEntry::Value {
            pointer: pointer.as_str().to_owned(),
            base: BaseObservation::from_covered(base_side),
            desired: None,
            live: live_side.cloned(),
        },
        &mut entries,
    );
    if entries.is_empty() {
        Ok(())
    } else {
        Err(Conflict { entries })
    }
}

/// Returns `true` when `live` matches `expected` semantically, treating every pointer in
/// `set_paths` as an unordered set of non-null scalars (ignoring element order and duplicates).
pub(super) fn values_semantically_equal(
    expected: &Val,
    live: &Val,
    set_paths: &BTreeSet<String>,
) -> bool {
    if set_paths.is_empty() {
        return expected == live;
    }
    values_equal_at(expected, live, set_paths, &PointerBuilder::root())
}

fn collect_val(
    base: &BaseCoverage,
    desired: Option<&Val>,
    live: Option<&Val>,
    set_paths: &BTreeSet<String>,
    pointer: &PointerBuilder,
    out: &mut Vec<ConflictEntry>,
) {
    match base {
        BaseCoverage::Uncovered => collect_uncovered(desired, live, set_paths, pointer, out),
        BaseCoverage::Covered(base_opt) => {
            collect_covered(base_opt.as_ref(), desired, live, set_paths, pointer, out);
        }
        BaseCoverage::PartialMap {
            guarded_present,
            entries,
        } => collect_partial_map(
            *guarded_present,
            entries,
            desired,
            live,
            set_paths,
            pointer,
            out,
        ),
    }
}

fn collect_uncovered(
    desired: Option<&Val>,
    live: Option<&Val>,
    set_paths: &BTreeSet<String>,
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
        set_paths,
        false,
        pointer,
        &mut |ptr, desired_side, live_side| ConflictEntry::Value {
            pointer: ptr.as_str().to_owned(),
            base: BaseObservation::Uncovered,
            desired: desired_side.cloned(),
            live: live_side.cloned(),
        },
        out,
    );
}

fn collect_covered(
    base: Option<&Val>,
    desired: Option<&Val>,
    live: Option<&Val>,
    set_paths: &BTreeSet<String>,
    pointer: &PointerBuilder,
    out: &mut Vec<ConflictEntry>,
) {
    let is_set_path = set_paths.contains(pointer.as_str());
    if !is_set_path
        && let (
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
                set_paths,
                &child,
                out,
            );
        }
        return;
    }
    if optional_values_equal_at(desired, live, set_paths, pointer)
        || optional_values_equal_at(base, live, set_paths, pointer)
    {
        return;
    }
    if is_set_path {
        let set_base = base
            .and_then(as_scalar_array)
            .map_or(SetBase::CoveredOpaque, SetBase::CoveredScalars);
        if !try_push_set_diff(desired, live, set_base, pointer, out) {
            out.push(ConflictEntry::Value {
                pointer: pointer.as_str().to_owned(),
                base: BaseObservation::from_covered(base),
                desired: desired.cloned(),
                live: live.cloned(),
            });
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
                &EMPTY_SET_PATHS,
                &child,
                out,
            );
        }
        return;
    }
    out.push(ConflictEntry::Value {
        pointer: pointer.as_str().to_owned(),
        base: BaseObservation::from_covered(base),
        desired: desired.cloned(),
        live: live.cloned(),
    });
}

fn optional_values_equal_at(
    expected: Option<&Val>,
    live: Option<&Val>,
    set_paths: &BTreeSet<String>,
    pointer: &PointerBuilder,
) -> bool {
    if set_paths.is_empty() {
        return expected == live;
    }
    match (expected, live) {
        (Some(expected_val), Some(live_val)) => {
            values_equal_at(expected_val, live_val, set_paths, pointer)
        }
        (None, None) => true,
        _ => false,
    }
}

fn values_equal_at(
    expected: &Val,
    live: &Val,
    set_paths: &BTreeSet<String>,
    pointer: &PointerBuilder,
) -> bool {
    if set_paths.is_empty() {
        return expected == live;
    }
    if set_paths.contains(pointer.as_str()) {
        return scalar_sets_equal(expected, live);
    }
    let (Val::Map(expected_fields), Val::Map(live_fields)) = (expected, live) else {
        return expected == live;
    };
    expected_fields.len() == live_fields.len()
        && expected_fields.iter().all(|(key, expected_val)| {
            live_fields.get(key).is_some_and(|live_val| {
                values_equal_at(expected_val, live_val, set_paths, &pointer.child(key))
            })
        })
}

fn scalar_sets_equal(left: &Val, right: &Val) -> bool {
    if left == right {
        return true;
    }
    let (Some(left_items), Some(right_items)) = (as_scalar_array(left), as_scalar_array(right))
    else {
        return false;
    };
    let left_members: HashSet<&Val> = left_items.iter().collect();
    let right_members: HashSet<&Val> = right_items.iter().collect();
    left_members == right_members
}

fn collect_partial_map(
    guarded_present: bool,
    entries: &BTreeMap<String, BaseCoverage>,
    desired: Option<&Val>,
    live: Option<&Val>,
    set_paths: &BTreeSet<String>,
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
    if set_paths.contains(pointer.as_str()) {
        if !try_push_set_diff(desired, live, SetBase::Uncovered, pointer, out) {
            out.push(ConflictEntry::Value {
                pointer: pointer.as_str().to_owned(),
                base: BaseObservation::Uncovered,
                desired: desired.cloned(),
                live: live.cloned(),
            });
        }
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
                    set_paths,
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
                    set_paths,
                    &child,
                    out,
                );
            }
            return;
        }
    }
    out.push(ConflictEntry::Value {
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

/// Minimal 2-way structural diff over maps, strictly index-aligned arrays, and `set_paths` scalar
/// sets, shared by uncovered active conflicts and retired orphan conflicts.
fn diff_two_way(
    left: Option<&Val>,
    right: Option<&Val>,
    set_paths: &BTreeSet<String>,
    base_covered: bool,
    pointer: &PointerBuilder,
    make_value: &mut impl FnMut(&PointerBuilder, Option<&Val>, Option<&Val>) -> ConflictEntry,
    out: &mut Vec<ConflictEntry>,
) {
    if left == right {
        return;
    }
    if set_paths.contains(pointer.as_str()) {
        let set_base = if base_covered {
            SetBase::CoveredOpaque
        } else {
            SetBase::Uncovered
        };
        if !try_push_set_diff(left, right, set_base, pointer, out) {
            out.push(make_value(pointer, left, right));
        }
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
                diff_two_way(
                    left_fields.get(key),
                    right_fields.get(key),
                    set_paths,
                    base_covered,
                    &child,
                    make_value,
                    out,
                );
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
                    &EMPTY_SET_PATHS,
                    base_covered,
                    &child,
                    make_value,
                    out,
                );
            }
        }
        _ => out.push(make_value(pointer, left, right)),
    }
}

#[derive(Clone, Copy)]
enum SetBase<'a> {
    Uncovered,
    CoveredOpaque,
    CoveredScalars(&'a [Val]),
}

fn try_push_set_diff(
    expected: Option<&Val>,
    live: Option<&Val>,
    base: SetBase<'_>,
    pointer: &PointerBuilder,
    out: &mut Vec<ConflictEntry>,
) -> bool {
    let (Some(expected_val), Some(live_val)) = (expected, live) else {
        return false;
    };
    let (Some(expected_items), Some(live_items)) =
        (as_scalar_array(expected_val), as_scalar_array(live_val))
    else {
        return false;
    };
    push_set_diff(expected_items, live_items, base, pointer, out);
    true
}

fn push_set_diff(
    expected_items: &[Val],
    live_items: &[Val],
    base: SetBase<'_>,
    pointer: &PointerBuilder,
    out: &mut Vec<ConflictEntry>,
) {
    let expected_members: HashSet<&Val> = expected_items.iter().collect();
    let live_members: HashSet<&Val> = live_items.iter().collect();
    if expected_members == live_members {
        return;
    }
    let (base_covered, base_members) = match base {
        SetBase::Uncovered => (false, None),
        SetBase::CoveredOpaque => (true, None),
        SetBase::CoveredScalars(items) => (true, Some(items.iter().collect::<HashSet<&Val>>())),
    };
    let missing = collect_unique_matching(expected_items, |item| {
        !live_members.contains(item)
            && base_members
                .as_ref()
                .is_none_or(|members| members.contains(item))
    });
    let extra = collect_unique_matching(live_items, |item| {
        !expected_members.contains(item)
            && base_members
                .as_ref()
                .is_none_or(|members| !members.contains(item))
    });
    if !missing.is_empty() || !extra.is_empty() {
        out.push(ConflictEntry::Set {
            pointer: pointer.as_str().to_owned(),
            base_covered,
            missing,
            extra,
        });
    }
}

fn collect_unique_matching(items: &[Val], mut keep: impl FnMut(&Val) -> bool) -> Vec<Val> {
    let mut seen = HashSet::new();
    let mut matched = Vec::new();
    for item in items {
        if keep(item) && seen.insert(item) {
            matched.push(item.clone());
        }
    }
    matched
}

// `None` signals non-arrays or arrays holding nulls/containers, distinct from an empty `Some(&[])`.
fn as_scalar_array(value: &Val) -> Option<&[Val]> {
    let Val::Array(items) = value else {
        return None;
    };
    items.iter().all(Val::is_set_scalar).then_some(items)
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

    fn no_sets() -> BTreeSet<String> {
        BTreeSet::new()
    }

    fn text_array(items: &[&str]) -> Val {
        Val::Array(
            items
                .iter()
                .map(|text| Val::String((*text).to_owned()))
                .collect(),
        )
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

        let patch = reconcile_active(&base, &desired, &live, &no_sets()).unwrap();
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

        let conflict = reconcile_active(&base, &desired, &live, &no_sets()).unwrap_err();
        assert_eq!(
            conflict.as_slice(),
            &[ConflictEntry::Value {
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

        let conflict = reconcile_active(&base, &desired, &live, &no_sets()).unwrap_err();
        assert_eq!(
            conflict.as_slice(),
            &[
                ConflictEntry::Value {
                    pointer: "/nullable".to_owned(),
                    base: BaseObservation::Absent,
                    desired: Some(Val::Null),
                    live: Some(Val::String("edited".to_owned())),
                },
                ConflictEntry::Value {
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
        let base = text_array(&["a", "b", "c", "d"]);
        let live = text_array(&["c"]);
        let sets = no_sets();

        let active = reconcile_active(
            &BaseCoverage::Covered(Some(base.clone())),
            &base,
            &live,
            &sets,
        )
        .unwrap_err();
        let orphan = reconcile_orphan(Some(&base), &live, &sets).unwrap_err();
        assert_eq!(active.as_slice().len(), 1);
        assert_eq!(active.as_slice()[0].pointer(), "");
        assert_eq!(orphan.as_slice().len(), 1);
        assert!(matches!(
            orphan.as_slice()[0],
            ConflictEntry::Value { desired: None, .. }
        ));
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
        let sets = no_sets();

        let converged = reconcile_active(
            &parent_cov,
            &map_of(vec![("u", desired.clone())]),
            &map_of(vec![("u", live_present)]),
            &sets,
        );
        let deleted = reconcile_active(
            &parent_cov,
            &map_of(vec![("u", desired)]),
            &map_of(Vec::new()),
            &sets,
        )
        .unwrap_err();
        let non_map_desired = reconcile_active(
            &parent_cov,
            &map_of(vec![("u", Val::Bool(false))]),
            &map_of(Vec::new()),
            &sets,
        )
        .unwrap_err();

        assert!(converged.is_ok());
        assert!(matches!(
            deleted.as_slice()[0],
            ConflictEntry::Value {
                ref pointer,
                base: BaseObservation::Uncovered,
                ..
            } if pointer == "/u"
        ));
        assert_eq!(non_map_desired.as_slice()[0].pointer(), "/u");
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
        let sets = no_sets();

        let replaced = reconcile_active(
            &parent_cov,
            &map_of(vec![("u", Val::Bool(false))]),
            &untouched_live,
            &sets,
        )
        .unwrap();
        let deleted =
            reconcile_active(&parent_cov, &map_of(Vec::new()), &untouched_live, &sets).unwrap();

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
        let sets = no_sets();

        let hole_conflict = reconcile_active(
            &parent_cov,
            &map_of(vec![("u", Val::Bool(false))]),
            &live_with_hole,
            &sets,
        )
        .unwrap_err();
        let edit_conflict =
            reconcile_active(&parent_cov, &map_of(Vec::new()), &live_with_edit, &sets).unwrap_err();

        assert!(matches!(
            hole_conflict.as_slice()[0],
            ConflictEntry::Value {
                ref pointer,
                base: BaseObservation::Uncovered,
                ..
            } if pointer == "/u"
        ));
        assert!(matches!(
            edit_conflict.as_slice()[0],
            ConflictEntry::Value {
                ref pointer,
                base: BaseObservation::Uncovered,
                ..
            } if pointer == "/u"
        ));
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

        let conflict = reconcile_active(&base, &desired, &live, &no_sets()).unwrap_err();
        assert_eq!(
            conflict.as_slice(),
            &[
                ConflictEntry::Value {
                    pointer: "/h".to_owned(),
                    base: BaseObservation::Uncovered,
                    desired: Some(int_val(3)),
                    live: Some(int_val(9)),
                },
                ConflictEntry::Value {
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
        let conflict = reconcile_orphan(None, &live, &no_sets()).unwrap_err();
        assert_eq!(
            conflict.as_slice(),
            &[ConflictEntry::Value {
                pointer: String::new(),
                base: BaseObservation::Uncovered,
                desired: None,
                live: Some(live),
            }]
        );
    }

    #[test]
    fn set_path_three_way_reconciles_reorders_upstream_updates_and_local_drift() {
        let sets = BTreeSet::from(["/allow".to_owned()]);
        let base = BaseCoverage::Covered(Some(map_of(vec![("allow", text_array(&["a", "b"]))])));
        let desired = map_of(vec![("allow", text_array(&["a", "c"]))]);
        let reordered_live = map_of(vec![("allow", text_array(&["b", "a", "a"]))]);
        let drifted_live = map_of(vec![("allow", text_array(&["a", "x", "x"]))]);

        let clean = reconcile_active(&base, &desired, &reordered_live, &sets).unwrap();
        let conflict = reconcile_active(&base, &desired, &drifted_live, &sets).unwrap_err();
        assert_eq!(
            reconcile_active(
                &base,
                &map_of(vec![("allow", text_array(&["a", "b"]))]),
                &reordered_live,
                &sets,
            )
            .unwrap()
            .as_slice(),
            &[]
        );
        assert_ne!(clean.as_slice(), []);
        assert_eq!(
            conflict.as_slice(),
            &[ConflictEntry::Set {
                pointer: "/allow".to_owned(),
                base_covered: true,
                missing: Vec::new(),
                extra: vec![Val::String("x".to_owned())],
            }]
        );
    }

    #[test]
    fn set_path_fails_closed_when_uncovered_absent_in_base_or_non_scalar() {
        let sets = BTreeSet::from(["/allow".to_owned()]);
        let desired = map_of(vec![("allow", text_array(&["a", "b"]))]);
        let subset_live = map_of(vec![("allow", text_array(&["a"]))]);
        let null_live = map_of(vec![("allow", Val::Array(vec![Val::Null]))]);

        let uncovered =
            reconcile_active(&BaseCoverage::Uncovered, &desired, &subset_live, &sets).unwrap_err();
        let absent = reconcile_active(
            &BaseCoverage::Covered(Some(map_of(Vec::new()))),
            &desired,
            &subset_live,
            &sets,
        )
        .unwrap_err();
        let non_scalar =
            reconcile_active(&BaseCoverage::Uncovered, &desired, &null_live, &sets).unwrap_err();

        assert_eq!(
            uncovered.as_slice(),
            &[ConflictEntry::Set {
                pointer: "/allow".to_owned(),
                base_covered: false,
                missing: vec![Val::String("b".to_owned())],
                extra: Vec::new(),
            }]
        );
        assert_eq!(
            absent.as_slice(),
            &[ConflictEntry::Set {
                pointer: "/allow".to_owned(),
                base_covered: true,
                missing: vec![Val::String("b".to_owned())],
                extra: Vec::new(),
            }]
        );
        assert!(matches!(
            non_scalar.as_slice()[0],
            ConflictEntry::Value { .. }
        ));
    }

    #[test]
    fn set_path_non_scalar_base_and_partial_map_fail_closed_as_set_conflicts() {
        let sets = BTreeSet::from(["/allow".to_owned()]);
        let desired = map_of(vec![("allow", text_array(&["a", "b"]))]);
        let live_reordered = map_of(vec![
            ("allow", text_array(&["b", "a", "a"])),
            ("theme", Val::String("dark".to_owned())),
        ]);
        let desired_with_sibling = map_of(vec![
            ("allow", text_array(&["a", "b"])),
            ("theme", Val::String("light".to_owned())),
        ]);
        let string_base = BaseCoverage::Covered(Some(map_of(vec![
            ("allow", Val::String("legacy".to_owned())),
            ("theme", Val::String("dark".to_owned())),
        ])));
        let partial_base = BaseCoverage::PartialMap {
            guarded_present: true,
            entries: BTreeMap::from([(
                "allow".to_owned(),
                BaseCoverage::PartialMap {
                    guarded_present: false,
                    entries: BTreeMap::from([(
                        "k".to_owned(),
                        BaseCoverage::Covered(Some(int_val(1))),
                    )]),
                },
            )]),
        };
        let live_diff = map_of(vec![("allow", text_array(&["b", "c"]))]);

        assert!(
            reconcile_active(&string_base, &desired_with_sibling, &live_reordered, &sets).is_ok()
        );
        assert_eq!(
            reconcile_active(
                &BaseCoverage::Covered(Some(map_of(vec![(
                    "allow",
                    Val::String("legacy".to_owned()),
                )]))),
                &desired,
                &live_diff,
                &sets,
            )
            .unwrap_err()
            .as_slice(),
            &[ConflictEntry::Set {
                pointer: "/allow".to_owned(),
                base_covered: true,
                missing: vec![Val::String("a".to_owned())],
                extra: vec![Val::String("c".to_owned())],
            }]
        );
        assert_eq!(
            reconcile_active(&partial_base, &desired, &live_diff, &sets)
                .unwrap_err()
                .as_slice(),
            &[ConflictEntry::Set {
                pointer: "/allow".to_owned(),
                base_covered: false,
                missing: vec![Val::String("a".to_owned())],
                extra: vec![Val::String("c".to_owned())],
            }]
        );
    }

    #[test]
    fn set_path_aligned_non_scalar_reports_set_pointer_and_arrays_never_alias_set_paths() {
        let sets = BTreeSet::from(["/allow".to_owned()]);
        let desired = map_of(vec![("allow", text_array(&["a", "b"]))]);
        let covered = BaseCoverage::Covered(Some(desired.clone()));
        let live_null = map_of(vec![(
            "allow",
            Val::Array(vec![Val::String("a".to_owned()), Val::Null]),
        )]);
        let array_sets = BTreeSet::from(["/arr/0".to_owned()]);
        let array_base = map_of(vec![("arr", Val::Array(vec![text_array(&["a", "b"])]))]);
        let array_live = map_of(vec![("arr", Val::Array(vec![text_array(&["b", "a"])]))]);

        assert!(matches!(
            reconcile_active(&covered, &desired, &live_null, &sets)
                .unwrap_err()
                .as_slice(),
            [ConflictEntry::Value { pointer, .. }] if pointer == "/allow"
        ));
        assert!(matches!(
            reconcile_orphan(Some(&desired), &live_null, &sets)
                .unwrap_err()
                .as_slice(),
            [ConflictEntry::Value { pointer, .. }] if pointer == "/allow"
        ));
        assert!(reconcile_orphan(Some(&array_base), &array_live, &array_sets).is_err());
        assert!(
            reconcile_active(
                &BaseCoverage::Covered(Some(array_base.clone())),
                &array_base,
                &array_live,
                &array_sets,
            )
            .is_err()
        );
    }

    #[test]
    fn set_path_inside_absent_or_non_map_ancestor_and_guarded_partial_map_converges() {
        let nested_sets = BTreeSet::from(["/g/allow".to_owned()]);
        let desired = map_of(vec![
            ("g", map_of(vec![("allow", text_array(&["a", "b"]))])),
            ("theme", Val::String("light".to_owned())),
        ]);
        let live = map_of(vec![
            ("g", map_of(vec![("allow", text_array(&["b", "a"]))])),
            ("theme", Val::String("dark".to_owned())),
        ]);
        let absent_base = BaseCoverage::Covered(Some(map_of(vec![(
            "theme",
            Val::String("dark".to_owned()),
        )])));
        let scalar_base = BaseCoverage::Covered(Some(map_of(vec![
            ("g", Val::String("legacy".to_owned())),
            ("theme", Val::String("dark".to_owned())),
        ])));
        let guarded_partial = BaseCoverage::PartialMap {
            guarded_present: true,
            entries: BTreeMap::from([(
                "allow".to_owned(),
                BaseCoverage::PartialMap {
                    guarded_present: true,
                    entries: BTreeMap::from([(
                        "k".to_owned(),
                        BaseCoverage::Covered(Some(int_val(1))),
                    )]),
                },
            )]),
        };
        let sets = BTreeSet::from(["/allow".to_owned()]);
        let set_desired = map_of(vec![("allow", text_array(&["a"]))]);
        let matching_map_live = map_of(vec![("allow", map_of(vec![("k", int_val(1))]))]);
        let differing_set_live = map_of(vec![("allow", text_array(&["b"]))]);

        assert!(reconcile_active(&absent_base, &desired, &live, &nested_sets).is_ok());
        assert!(reconcile_active(&scalar_base, &desired, &live, &nested_sets).is_ok());
        assert!(
            reconcile_active(&guarded_partial, &set_desired, &matching_map_live, &sets).is_ok()
        );
        assert_eq!(
            reconcile_active(&guarded_partial, &set_desired, &differing_set_live, &sets)
                .unwrap_err()
                .as_slice(),
            &[ConflictEntry::Set {
                pointer: "/allow".to_owned(),
                base_covered: false,
                missing: vec![Val::String("a".to_owned())],
                extra: vec![Val::String("b".to_owned())],
            }]
        );
    }

    #[test]
    fn set_path_asymmetric_three_way_root_and_numeric_equivalence() {
        use crate::domain::FiniteF64;

        let sets = BTreeSet::from(["/allow".to_owned()]);
        let base = BaseCoverage::Covered(Some(map_of(vec![(
            "allow",
            text_array(&["keep", "removed_upstream", "deleted_local"]),
        )])));
        let desired = map_of(vec![(
            "allow",
            text_array(&["keep", "added_upstream", "deleted_local"]),
        )]);
        let live = map_of(vec![(
            "allow",
            text_array(&["keep", "removed_upstream", "added_local"]),
        )]);
        let root_sets = BTreeSet::from([String::new()]);
        let desired_numbers = Val::Array(vec![int_val(1), int_val(0)]);
        let live_numbers = Val::Array(vec![
            Val::Float(FiniteF64::new(-0.0).unwrap()),
            Val::Float(FiniteF64::new(1.0).unwrap()),
        ]);

        assert_eq!(
            reconcile_active(&base, &desired, &live, &sets)
                .unwrap_err()
                .as_slice(),
            &[ConflictEntry::Set {
                pointer: "/allow".to_owned(),
                base_covered: true,
                missing: vec![Val::String("deleted_local".to_owned())],
                extra: vec![Val::String("added_local".to_owned())],
            }]
        );
        assert!(values_semantically_equal(
            &desired_numbers,
            &live_numbers,
            &root_sets
        ));
        assert!(
            reconcile_orphan(
                Some(&map_of(vec![("allow", text_array(&["a", "b"]))])),
                &map_of(vec![("allow", text_array(&["b", "a", "b"]))]),
                &sets,
            )
            .is_ok()
        );
        assert_eq!(
            reconcile_orphan(
                Some(&map_of(vec![("allow", text_array(&["a", "b"]))])),
                &map_of(vec![("allow", text_array(&["a", "c"]))]),
                &sets,
            )
            .unwrap_err()
            .as_slice(),
            &[ConflictEntry::Set {
                pointer: "/allow".to_owned(),
                base_covered: true,
                missing: vec![Val::String("b".to_owned())],
                extra: vec![Val::String("c".to_owned())],
            }]
        );
    }

    fn arb_set_scalars() -> impl proptest::strategy::Strategy<Value = Vec<Val>> {
        use crate::domain::{FiniteF64, Temporal, TemporalKind};
        use proptest::prelude::*;
        let scalar = prop_oneof![
            any::<bool>().prop_map(Val::Bool),
            (-3i64..=3).prop_map(int_val),
            prop::sample::select(vec![-0.0_f64, 0.0, 1.0, 1.5, -2.0])
                .prop_map(|number| Val::Float(FiniteF64::new(number).unwrap())),
            prop::sample::select(vec!["2026-01-01", "2026-06-15"]).prop_map(|raw| {
                Val::Datetime(Temporal::new(TemporalKind::LocalDate, raw.to_owned()))
            }),
            "[a-e]{1,2}".prop_map(Val::String),
        ];
        prop::collection::vec(scalar, 0..6)
    }

    proptest::proptest! {
        #[test]
        fn prop_set_path_conflict_is_invariant_to_duplicates_and_order(
            base_items in arb_set_scalars(),
            desired_items in arb_set_scalars(),
            live_items in arb_set_scalars(),
        ) {
            let sets = BTreeSet::from(["/allow".to_owned()]);
            let base = BaseCoverage::Covered(Some(map_of(vec![("allow", Val::Array(base_items))])));
            let desired = map_of(vec![("allow", Val::Array(desired_items))]);
            let mut duplicated_rev = live_items.clone();
            duplicated_rev.reverse();
            duplicated_rev.extend(live_items.iter().cloned());
            let live = map_of(vec![("allow", Val::Array(live_items))]);
            let alt_live = map_of(vec![("allow", Val::Array(duplicated_rev))]);

            let left = reconcile_active(&base, &desired, &live, &sets);
            let right = reconcile_active(&base, &desired, &alt_live, &sets);
            match (left, right) {
                (Ok(_), Ok(_)) => {}
                (Err(left_err), Err(right_err)) => {
                    proptest::prop_assert_eq!(left_err.as_slice().len(), 1);
                    proptest::prop_assert_eq!(right_err.as_slice().len(), 1);
                    match (&left_err.as_slice()[0], &right_err.as_slice()[0]) {
                        (
                            ConflictEntry::Set {
                                missing: left_missing,
                                extra: left_extra,
                                ..
                            },
                            ConflictEntry::Set {
                                missing: right_missing,
                                extra: right_extra,
                                ..
                            },
                        ) => {
                            let left_m: HashSet<&Val> = left_missing.iter().collect();
                            let left_e: HashSet<&Val> = left_extra.iter().collect();
                            let right_e: HashSet<&Val> = right_extra.iter().collect();
                            proptest::prop_assert_eq!(left_missing, right_missing);
                            proptest::prop_assert_eq!(left_missing.len(), left_m.len());
                            proptest::prop_assert_eq!(left_extra.len(), left_e.len());
                            proptest::prop_assert_eq!(&left_e, &right_e);
                            proptest::prop_assert!(!left_m.is_empty() || !left_e.is_empty());
                            proptest::prop_assert!(left_m.is_disjoint(&left_e));
                        }
                        other => proptest::prop_assert!(false, "expected Set conflicts, got {other:?}"),
                    }
                }
                other => proptest::prop_assert!(false, "mismatched outcomes: {other:?}"),
            }
        }
    }
}
