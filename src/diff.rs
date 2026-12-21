//! Pure 2-way structural Myers tree diffing for sequential forward patches (`live -> desired`)
//! and index-aligned array comparison.

omnicoach_arch::architecture_component!(Diff);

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

/// Computes minimal sequential forward structural edits moving `live` to `desired`.
#[must_use]
pub fn diff_patch(live: &Val, desired: &Val) -> Patch {
    let mut ops = Vec::new();
    patch_node(live, desired, &PointerBuilder::root(), &mut ops);
    Patch(ops)
}

/// Returns `true` when `left` and `right` have equal length and Myers alignment matches them
/// strictly index-for-index (every diff op is either `Equal` or an equal-length `Replace`).
///
/// Shifted or rotated arrays of the same length return `false` so callers never emit misleading
/// per-index diffs across misaligned elements.
#[must_use]
pub fn arrays_index_aligned(left: &[Val], right: &[Val]) -> bool {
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
    fn equal_numeric_variants_produce_empty_patch() {
        let live = map_of(vec![("count", Val::Float(FiniteF64::new(5.0).unwrap()))]);
        let desired = map_of(vec![("count", Val::Int(IntVal::from_i64(5)))]);

        assert_eq!(diff_patch(&live, &desired).as_slice(), &[]);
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
    fn arrays_index_aligned_accepts_in_place_edits_and_rejects_shifts_and_length_changes() {
        let base: Vec<Val> = ["a", "b", "c"]
            .map(|text| Val::String(text.to_owned()))
            .to_vec();
        let in_place: Vec<Val> = ["a", "x", "c"]
            .map(|text| Val::String(text.to_owned()))
            .to_vec();
        let rotated: Vec<Val> = ["b", "c", "a"]
            .map(|text| Val::String(text.to_owned()))
            .to_vec();
        let shorter: Vec<Val> = ["a", "b"].map(|text| Val::String(text.to_owned())).to_vec();

        assert!(arrays_index_aligned(&base, &base));
        assert!(arrays_index_aligned(&base, &in_place));
        assert!(!arrays_index_aligned(&base, &rotated));
        assert!(!arrays_index_aligned(&base, &shorter));
    }

    proptest! {
        #[test]
        fn prop_apply_patch_reconstructs_desired(live in arb_val(3), desired in arb_val(3)) {
            let patch = diff_patch(&live, &desired);
            prop_assert_eq!(apply_patch(&live, &patch), desired);
        }
    }
}
