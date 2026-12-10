//! 3-way structural conflict analysis for active targets and retired orphans.

use std::collections::{BTreeMap, BTreeSet};

use crate::diff::arrays_index_aligned;
use crate::domain::{PointerBuilder, Val};

/// One 3-way structural conflict located by canonical RFC 6901 pointer.
///
/// Absent sides are represented by `None`, distinct from a literal `Some(Val::Null)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConflictEntry {
    /// Canonical RFC 6901 pointer built with [`PointerBuilder`].
    pub pointer: String,
    /// Baseline projected value (`None` when absent in the baseline or when `has_base` is `false`).
    pub base: Option<Val>,
    /// Desired projected value (`None` when absent in desired or for retired orphans).
    pub desired: Option<Val>,
    /// Live projected value (`None` when absent on disk).
    pub live: Option<Val>,
}

/// Ordered list of 3-way structural conflicts across `base`, `desired`, and `live`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conflict {
    has_base: bool,
    entries: Vec<ConflictEntry>,
}

impl Conflict {
    /// Wraps explicit 3-way conflict entries with baseline presence flag.
    #[cfg(test)]
    #[must_use]
    pub const fn from_entries(has_base: bool, entries: Vec<ConflictEntry>) -> Self {
        Self { has_base, entries }
    }

    /// Returns `true` when a compatible baseline existed for this comparison.
    #[must_use]
    pub const fn has_base(&self) -> bool {
        self.has_base
    }

    /// Returns the conflict entries in deterministic pointer order.
    #[must_use]
    pub fn as_slice(&self) -> &[ConflictEntry] {
        &self.entries
    }
}

/// Computes deterministic conflicts for an active drifted target against optional `base`, `desired`, and optional `live`.
#[must_use]
pub(super) fn diff_active_conflict(
    base: Option<&Val>,
    desired: &Val,
    live: Option<&Val>,
) -> Conflict {
    let has_base = base.is_some();
    let base_side = base.map_or(BaseSide::None, |value| BaseSide::Present(Some(value)));
    let mut entries = Vec::new();
    conflict_active(
        base_side,
        Some(desired),
        live,
        &PointerBuilder::root(),
        &mut entries,
    );
    Conflict { has_base, entries }
}

/// Computes deterministic conflicts for a retired whole-file orphan (`desired` omitted).
#[must_use]
pub(super) fn diff_orphan_conflict(base: Option<&Val>, live: Option<&Val>) -> Conflict {
    let has_base = base.is_some();
    let mut entries = Vec::new();
    if has_base {
        conflict_orphan(base, live, &PointerBuilder::root(), &mut entries);
    } else {
        push_conflict(&PointerBuilder::root(), None, None, live, &mut entries);
    }
    Conflict { has_base, entries }
}

#[derive(Clone, Copy)]
enum BaseSide<'val> {
    None,
    Present(Option<&'val Val>),
}

impl<'val> BaseSide<'val> {
    const fn value(self) -> Option<&'val Val> {
        match self {
            Self::None => None,
            Self::Present(value) => value,
        }
    }

    fn agrees_with(self, live: Option<&Val>) -> bool {
        match self {
            Self::None => true,
            Self::Present(base) => live == base,
        }
    }
}

#[derive(Clone, Copy)]
struct ArrayView<'val> {
    value: &'val Val,
    items: &'val [Val],
}

fn conflict_active(
    base: BaseSide<'_>,
    desired: Option<&Val>,
    live: Option<&Val>,
    pointer: &PointerBuilder,
    entries: &mut Vec<ConflictEntry>,
) {
    if live == desired && base.agrees_with(live) {
        return;
    }
    if let (Some(Val::Map(desired_entries)), Some(Val::Map(live_entries))) = (desired, live) {
        let base_entries = match base {
            BaseSide::None => None,
            BaseSide::Present(Some(Val::Map(fields))) => Some(fields),
            BaseSide::Present(_) => {
                push_conflict(pointer, base.value(), desired, live, entries);
                return;
            }
        };
        walk_map_keys(
            base_entries,
            Some(desired_entries),
            live_entries,
            pointer,
            |key, child| {
                conflict_active(
                    base_entries
                        .map_or(BaseSide::None, |fields| BaseSide::Present(fields.get(key))),
                    desired_entries.get(key),
                    live_entries.get(key),
                    child,
                    entries,
                );
            },
        );
        return;
    }
    if let (
        Some(desired_value @ Val::Array(desired_items)),
        Some(live_value @ Val::Array(live_items)),
    ) = (desired, live)
    {
        conflict_active_arrays(
            base,
            ArrayView {
                value: desired_value,
                items: desired_items,
            },
            ArrayView {
                value: live_value,
                items: live_items,
            },
            pointer,
            entries,
        );
        return;
    }
    push_conflict(pointer, base.value(), desired, live, entries);
}

/// Recurses element-by-element only when indices stay strictly aligned across every present side;
/// otherwise reports the whole array rather than fabricating shifted or duplicate pointers.
fn conflict_active_arrays(
    base: BaseSide<'_>,
    desired: ArrayView<'_>,
    live: ArrayView<'_>,
    pointer: &PointerBuilder,
    entries: &mut Vec<ConflictEntry>,
) {
    let base_items = match base {
        BaseSide::None => None,
        BaseSide::Present(Some(Val::Array(items))) => Some(items.as_slice()),
        BaseSide::Present(_) => {
            push_conflict(
                pointer,
                base.value(),
                Some(desired.value),
                Some(live.value),
                entries,
            );
            return;
        }
    };
    let base_aligned = base_items.is_none_or(|items| {
        arrays_index_aligned(items, desired.items) && arrays_index_aligned(items, live.items)
    });
    if !base_aligned || !arrays_index_aligned(desired.items, live.items) {
        push_conflict(
            pointer,
            base.value(),
            Some(desired.value),
            Some(live.value),
            entries,
        );
        return;
    }
    walk_aligned_indices(desired.items.len(), pointer, |index, child| {
        conflict_active(
            base_items.map_or(BaseSide::None, |items| {
                BaseSide::Present(Some(&items[index]))
            }),
            Some(&desired.items[index]),
            Some(&live.items[index]),
            child,
            entries,
        );
    });
}

fn conflict_orphan(
    base: Option<&Val>,
    live: Option<&Val>,
    pointer: &PointerBuilder,
    entries: &mut Vec<ConflictEntry>,
) {
    if base == live {
        return;
    }
    match (base, live) {
        (Some(Val::Map(base_entries)), Some(Val::Map(live_entries))) => {
            walk_map_keys(
                Some(base_entries),
                None,
                live_entries,
                pointer,
                |key, child| {
                    conflict_orphan(base_entries.get(key), live_entries.get(key), child, entries);
                },
            );
        }
        (Some(Val::Array(base_items)), Some(Val::Array(live_items)))
            if arrays_index_aligned(base_items, live_items) =>
        {
            walk_aligned_indices(base_items.len(), pointer, |index, child| {
                conflict_orphan(
                    Some(&base_items[index]),
                    Some(&live_items[index]),
                    child,
                    entries,
                );
            });
        }
        _ => push_conflict(pointer, base, None, live, entries),
    }
}

fn walk_map_keys(
    base: Option<&BTreeMap<String, Val>>,
    desired: Option<&BTreeMap<String, Val>>,
    live: &BTreeMap<String, Val>,
    pointer: &PointerBuilder,
    mut visit: impl FnMut(&str, &PointerBuilder),
) {
    let keys: BTreeSet<&str> = live
        .keys()
        .chain(base.into_iter().flat_map(BTreeMap::keys))
        .chain(desired.into_iter().flat_map(BTreeMap::keys))
        .map(String::as_str)
        .collect();
    for key in keys {
        let child = pointer.child(key);
        visit(key, &child);
    }
}

fn walk_aligned_indices(
    len: usize,
    pointer: &PointerBuilder,
    mut visit: impl FnMut(usize, &PointerBuilder),
) {
    for index in 0..len {
        let child = pointer.child_index(index);
        visit(index, &child);
    }
}

fn push_conflict(
    pointer: &PointerBuilder,
    base: Option<&Val>,
    desired: Option<&Val>,
    live: Option<&Val>,
    entries: &mut Vec<ConflictEntry>,
) {
    entries.push(ConflictEntry {
        pointer: pointer.as_str().to_owned(),
        base: base.cloned(),
        desired: desired.cloned(),
        live: live.cloned(),
    });
}

#[cfg(test)]
mod tests {
    use super::*;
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

    #[test]
    fn equal_numeric_variants_produce_empty_conflict() {
        let live = map_of(vec![("count", Val::Float(FiniteF64::new(5.0).unwrap()))]);
        let desired = map_of(vec![("count", Val::Int(IntVal::from_i64(5)))]);

        assert_eq!(
            diff_active_conflict(Some(&desired), &desired, Some(&live)).as_slice(),
            &[]
        );
    }

    #[test]
    fn conflict_reports_empty_map_absent_in_base_when_added_on_both_sides() {
        let base = map_of(vec![("alpha", Val::Int(IntVal::from_i64(1)))]);
        let desired = map_of(vec![
            ("alpha", Val::Int(IntVal::from_i64(2))),
            ("sub", map_of(Vec::new())),
        ]);
        let live = map_of(vec![
            ("alpha", Val::Int(IntVal::from_i64(1))),
            ("sub", map_of(Vec::new())),
        ]);

        let conflict = diff_active_conflict(Some(&base), &desired, Some(&live));
        assert!(conflict.has_base());
        assert_eq!(conflict.as_slice().len(), 2);
        assert_eq!(conflict.as_slice()[1].pointer, "/sub");
        assert_eq!(conflict.as_slice()[1].base, None);
    }

    #[test]
    fn shifted_arrays_report_whole_array_conflict_without_duplicate_pointers() {
        let base = Val::Array(
            ["a", "b", "c", "d"]
                .map(|text| Val::String(text.to_owned()))
                .to_vec(),
        );
        let live = Val::Array(vec![Val::String("c".to_owned())]);

        let active = diff_active_conflict(Some(&base), &base, Some(&live));
        let orphan = diff_orphan_conflict(Some(&base), Some(&live));
        assert_eq!(active.as_slice().len(), 1);
        assert_eq!(active.as_slice()[0].pointer, "");
        assert_eq!(orphan.as_slice().len(), 1);
        assert_eq!(orphan.as_slice()[0].desired, None);
    }

    #[test]
    fn conflict_preserves_three_way_sides_and_literal_null_distinct_from_absent() {
        let base = map_of(vec![(KEY_THEME, Val::String("base".to_owned()))]);
        let desired = map_of(vec![
            (KEY_THEME, Val::String("desired".to_owned())),
            ("nullable", Val::Null),
        ]);
        let live = map_of(vec![(KEY_THEME, Val::String("live".to_owned()))]);

        let conflict = diff_active_conflict(Some(&base), &desired, Some(&live));
        assert_eq!(
            conflict.as_slice(),
            &[
                ConflictEntry {
                    pointer: "/nullable".to_owned(),
                    base: None,
                    desired: Some(Val::Null),
                    live: None,
                },
                ConflictEntry {
                    pointer: "/theme".to_owned(),
                    base: Some(Val::String("base".to_owned())),
                    desired: Some(Val::String("desired".to_owned())),
                    live: Some(Val::String("live".to_owned())),
                },
            ]
        );
    }
}
