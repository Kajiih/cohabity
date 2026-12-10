//! Structural Myers tree diffing for sequential forward patches (`live -> desired`) and 3-way conflicts.

architecture_component!(Diff);

use std::collections::{BTreeMap, BTreeSet};

use similar::{Algorithm, DiffOp, capture_diff_slices};

use crate::domain::{PointerBuilder, Val};

/// Single sequential forward edit moving a live document toward a desired document (`live -> desired`).
///
/// Array indices follow sequential RFC 6902 semantics: applying the operations in order turns
/// `live` into `desired`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PatchOp {
    /// Entry absent in `live` that `desired` adds.
    Add {
        /// Canonical RFC 6901 pointer built with [`PointerBuilder`].
        pointer: String,
        /// Value introduced by `desired`.
        value: Val,
    },
    /// Entry present in `live` that `desired` removes.
    Remove {
        /// Canonical RFC 6901 pointer built with [`PointerBuilder`].
        pointer: String,
        /// Previous value removed from `live`.
        old: Val,
    },
    /// Entry present in both `live` and `desired` with different values.
    Replace {
        /// Canonical RFC 6901 pointer built with [`PointerBuilder`].
        pointer: String,
        /// Previous value in `live`.
        old: Val,
        /// Replacement value in `desired`.
        new: Val,
    },
}

/// Ordered list of sequential forward structural edits (`live -> desired`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Patch(Vec<PatchOp>);

impl Patch {
    /// Wraps explicit forward patch operations.
    #[cfg(test)]
    #[must_use]
    pub const fn from_ops(ops: Vec<PatchOp>) -> Self {
        Self(ops)
    }

    /// Returns sequential forward patch operations (`live -> desired`).
    #[must_use]
    pub fn as_slice(&self) -> &[PatchOp] {
        &self.0
    }
}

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

/// Computes minimal sequential forward structural edits moving `live` to `desired`.
#[must_use]
pub fn diff_patch(live: &Val, desired: &Val) -> Patch {
    let mut ops = Vec::new();
    patch_node(live, desired, &PointerBuilder::root(), &mut ops);
    Patch(ops)
}

/// Computes deterministic conflicts for an active drifted target against optional `base`, `desired`, and optional `live`.
#[must_use]
pub fn diff_active_conflict(base: Option<&Val>, desired: &Val, live: Option<&Val>) -> Conflict {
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
pub fn diff_orphan_conflict(base: Option<&Val>, live: Option<&Val>) -> Conflict {
    let has_base = base.is_some();
    let mut entries = Vec::new();
    if has_base {
        conflict_orphan(base, live, &PointerBuilder::root(), &mut entries);
    } else {
        push_conflict(&PointerBuilder::root(), None, None, live, &mut entries);
    }
    Conflict { has_base, entries }
}

fn patch_node(live: &Val, desired: &Val, pointer: &PointerBuilder, ops: &mut Vec<PatchOp>) {
    if live == desired {
        return;
    }
    match (live, desired) {
        (Val::Map(live_entries), Val::Map(desired_entries)) => {
            patch_maps(live_entries, desired_entries, pointer, ops);
        }
        (Val::Array(live_items), Val::Array(desired_items)) => {
            patch_arrays(live_items, desired_items, pointer, ops);
        }
        _ => ops.push(PatchOp::Replace {
            pointer: pointer.as_str().to_owned(),
            old: live.clone(),
            new: desired.clone(),
        }),
    }
}

fn patch_maps(
    live_entries: &BTreeMap<String, Val>,
    desired_entries: &BTreeMap<String, Val>,
    pointer: &PointerBuilder,
    ops: &mut Vec<PatchOp>,
) {
    let keys: BTreeSet<&String> = live_entries.keys().chain(desired_entries.keys()).collect();
    for key in keys {
        let child = pointer.child(key);
        match (live_entries.get(key), desired_entries.get(key)) {
            (Some(live_value), Some(desired_value)) => {
                patch_node(live_value, desired_value, &child, ops);
            }
            (None, Some(desired_value)) => ops.push(PatchOp::Add {
                pointer: child.into_string(),
                value: desired_value.clone(),
            }),
            (Some(live_value), None) => ops.push(PatchOp::Remove {
                pointer: child.into_string(),
                old: live_value.clone(),
            }),
            (None, None) => {}
        }
    }
}

/// Maintains sequential invariant: before each op, the working array equals
/// `desired[0..new_index] ++ live[old_index..]`. Consecutive deletions therefore target
/// the same post-edit index (`new_index` / `new_index + paired`) rather than advancing it.
fn patch_arrays(
    live_items: &[Val],
    desired_items: &[Val],
    pointer: &PointerBuilder,
    ops: &mut Vec<PatchOp>,
) {
    for diff_op in capture_diff_slices(Algorithm::Myers, live_items, desired_items) {
        let (old_index, old_len, new_index, new_len) = match diff_op {
            DiffOp::Equal { .. } => continue,
            DiffOp::Replace {
                old_index,
                old_len,
                new_index,
                new_len,
            } => (old_index, old_len, new_index, new_len),
            DiffOp::Delete {
                old_index,
                old_len,
                new_index,
            } => (old_index, old_len, new_index, 0),
            DiffOp::Insert {
                old_index,
                new_index,
                new_len,
            } => (old_index, 0, new_index, new_len),
        };
        let paired = old_len.min(new_len);
        for offset in 0..paired {
            let child = pointer.child_index(new_index + offset);
            patch_node(
                &live_items[old_index + offset],
                &desired_items[new_index + offset],
                &child,
                ops,
            );
        }
        let delete_pointer = pointer.child_index(new_index + paired);
        for offset in paired..old_len {
            ops.push(PatchOp::Remove {
                pointer: delete_pointer.as_str().to_owned(),
                old: live_items[old_index + offset].clone(),
            });
        }
        for offset in paired..new_len {
            let child = pointer.child_index(new_index + offset);
            ops.push(PatchOp::Add {
                pointer: child.into_string(),
                value: desired_items[new_index + offset].clone(),
            });
        }
    }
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

fn arrays_index_aligned(left: &[Val], right: &[Val]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    capture_diff_slices(Algorithm::Myers, left, right)
        .into_iter()
        .all(|diff_op| match diff_op {
            DiffOp::Equal { .. } => true,
            DiffOp::Replace {
                old_len, new_len, ..
            } => old_len == new_len,
            DiffOp::Delete { .. } | DiffOp::Insert { .. } => false,
        })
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
    use proptest::prelude::*;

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

    fn decode_pointer(pointer: &str) -> Vec<String> {
        if pointer.is_empty() {
            return Vec::new();
        }
        pointer
            .strip_prefix('/')
            .expect("non-root pointer must start with `/`")
            .split('/')
            .map(|segment| segment.replace("~1", "/").replace("~0", "~"))
            .collect()
    }

    fn apply_patch(root: &Val, patch: &Patch) -> Val {
        let mut current = root.clone();
        for patch_op in patch.as_slice() {
            match patch_op {
                PatchOp::Add { pointer, value } => {
                    let tokens = decode_pointer(pointer);
                    apply_add(&mut current, &tokens, value.clone());
                }
                PatchOp::Remove { pointer, .. } => {
                    let tokens = decode_pointer(pointer);
                    apply_remove(&mut current, &tokens);
                }
                PatchOp::Replace { pointer, new, .. } => {
                    let tokens = decode_pointer(pointer);
                    apply_replace(&mut current, &tokens, new.clone());
                }
            }
        }
        current
    }

    fn apply_add(node: &mut Val, tokens: &[String], value: Val) {
        let (head, tail) = tokens.split_first().expect("add pointer must be non-root");
        match (node, tail.is_empty()) {
            (Val::Map(entries), true) => {
                entries.insert(head.clone(), value);
            }
            (Val::Array(items), true) => {
                let index: usize = head.parse().unwrap();
                items.insert(index, value);
            }
            (Val::Map(entries), false) => apply_add(entries.get_mut(head).unwrap(), tail, value),
            (Val::Array(items), false) => {
                let index: usize = head.parse().unwrap();
                apply_add(&mut items[index], tail, value);
            }
            _ => panic!("invalid add target"),
        }
    }

    fn apply_remove(node: &mut Val, tokens: &[String]) {
        let (head, tail) = tokens
            .split_first()
            .expect("remove pointer must be non-root");
        match (node, tail.is_empty()) {
            (Val::Map(entries), true) => {
                entries.remove(head).expect("removed map key must exist");
            }
            (Val::Array(items), true) => {
                let index: usize = head.parse().unwrap();
                items.remove(index);
            }
            (Val::Map(entries), false) => apply_remove(entries.get_mut(head).unwrap(), tail),
            (Val::Array(items), false) => {
                let index: usize = head.parse().unwrap();
                apply_remove(&mut items[index], tail);
            }
            _ => panic!("invalid remove target"),
        }
    }

    fn apply_replace(node: &mut Val, tokens: &[String], value: Val) {
        let Some((head, tail)) = tokens.split_first() else {
            *node = value;
            return;
        };
        match node {
            Val::Map(entries) => apply_replace(entries.get_mut(head).unwrap(), tail, value),
            Val::Array(items) => {
                let index: usize = head.parse().unwrap();
                apply_replace(&mut items[index], tail, value);
            }
            _ => panic!("invalid replace target"),
        }
    }

    fn arb_val(depth: u32) -> impl Strategy<Value = Val> {
        let leaf = prop_oneof![
            Just(Val::Null),
            any::<bool>().prop_map(Val::Bool),
            (-5i64..=5).prop_map(|number| Val::Int(IntVal::from_i64(number))),
            "[a-z~/]{0,4}".prop_map(Val::String),
        ];
        leaf.prop_recursive(depth, 24, 5, |inner| {
            prop_oneof![
                prop::collection::vec(inner.clone(), 0..6).prop_map(Val::Array),
                prop::collection::btree_map("[a-z~/]{1,4}", inner, 0..4).prop_map(Val::Map),
            ]
        })
    }

    #[test]
    fn equal_numeric_variants_produce_empty_patch_and_conflict() {
        let live = map_of(vec![("count", Val::Float(FiniteF64::new(5.0).unwrap()))]);
        let desired = map_of(vec![("count", Val::Int(IntVal::from_i64(5)))]);

        assert_eq!(diff_patch(&live, &desired).as_slice(), &[]);
        assert_eq!(
            diff_active_conflict(Some(&desired), &desired, Some(&live)).as_slice(),
            &[]
        );
    }

    #[test]
    fn patch_is_forward_from_live_to_desired_and_distinguishes_null_from_absent() {
        let live = map_of(vec![
            ("drop", Val::Null),
            (KEY_THEME, Val::String("dark".to_owned())),
        ]);
        let desired = map_of(vec![
            ("add", Val::Null),
            (KEY_THEME, Val::String("solarized".to_owned())),
        ]);

        let patch = diff_patch(&live, &desired);
        assert_eq!(
            patch.as_slice(),
            &[
                PatchOp::Add {
                    pointer: "/add".to_owned(),
                    value: Val::Null,
                },
                PatchOp::Remove {
                    pointer: "/drop".to_owned(),
                    old: Val::Null,
                },
                PatchOp::Replace {
                    pointer: "/theme".to_owned(),
                    old: Val::String("dark".to_owned()),
                    new: Val::String("solarized".to_owned()),
                },
            ]
        );
    }

    #[test]
    fn consecutive_array_deletions_emit_valid_sequential_indices() {
        let live = Val::Array(
            ["a", "b", "c", "d", "e"]
                .map(|text| Val::String(text.to_owned()))
                .to_vec(),
        );
        let desired = Val::Array(["d", "z"].map(|text| Val::String(text.to_owned())).to_vec());

        let patch = diff_patch(&live, &desired);
        assert_eq!(apply_patch(&live, &patch), desired);
        assert_eq!(
            patch.as_slice()[0],
            PatchOp::Remove {
                pointer: "/0".to_owned(),
                old: Val::String("a".to_owned()),
            }
        );
        assert_eq!(
            patch.as_slice()[1],
            PatchOp::Remove {
                pointer: "/0".to_owned(),
                old: Val::String("b".to_owned()),
            }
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

    proptest! {
        #[test]
        fn prop_apply_patch_reconstructs_desired(live in arb_val(3), desired in arb_val(3)) {
            let patch = diff_patch(&live, &desired);
            prop_assert_eq!(apply_patch(&live, &patch), desired);
        }
    }
}
