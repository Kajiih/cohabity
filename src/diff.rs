//! Structural tree diffing using Myers alignment and deterministic RFC 6901 pointers.

architecture_component!(Diff);

use std::collections::{BTreeMap, BTreeSet};

use similar::{Algorithm, DiffOp, capture_diff_slices};

use crate::domain::{PointerBuilder, Val};

/// Classification of one structural diff entry (`Added`, `Removed`, or `Changed`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiffKind {
    /// Extra key or array element present on disk.
    Added,
    /// Expected declarative key or array element missing on disk.
    Removed,
    /// Value mismatch between expected and live nodes.
    Changed,
}

impl DiffKind {
    /// Returns lowercase wire string for `--format json` reports.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Removed => "removed",
            Self::Changed => "changed",
        }
    }
}

/// Typed diff payload eliminating impossible `Option<Val>` combinations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiffChange {
    /// Unexpected extra live entry.
    Added {
        /// Actual live value found on disk.
        actual: Val,
    },
    /// Missing expected declarative entry.
    Removed {
        /// Expected declarative value.
        expected: Val,
    },
    /// Conflicting declarative vs. live values.
    Changed {
        /// Expected declarative value.
        expected: Val,
        /// Actual live value found on disk.
        actual: Val,
    },
}

/// Single structural difference located by canonical RFC 6901 pointer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffEntry {
    /// Canonical RFC 6901 pointer built with [`PointerBuilder`].
    pub pointer: String,
    /// Typed change payload.
    pub change: DiffChange,
}

impl DiffEntry {
    /// Derives [`DiffKind`] from the change payload.
    #[must_use]
    pub const fn kind(&self) -> DiffKind {
        match self.change {
            DiffChange::Added { .. } => DiffKind::Added,
            DiffChange::Removed { .. } => DiffKind::Removed,
            DiffChange::Changed { .. } => DiffKind::Changed,
        }
    }
}

/// Computes minimal sorted structural differences between `expected` and `actual`.
#[must_use]
pub fn diff_trees(expected: &Val, actual: &Val) -> Vec<DiffEntry> {
    let mut entries = Vec::new();
    diff_node(expected, actual, &PointerBuilder::root(), &mut entries);
    entries
}

fn diff_node(expected: &Val, actual: &Val, pointer: &PointerBuilder, entries: &mut Vec<DiffEntry>) {
    if expected == actual {
        return;
    }
    match (expected, actual) {
        (Val::Map(expected_entries), Val::Map(actual_entries)) => {
            diff_maps(expected_entries, actual_entries, pointer, entries);
        }
        (Val::Array(expected_items), Val::Array(actual_items)) => {
            diff_arrays(expected_items, actual_items, pointer, entries);
        }
        _ => entries.push(DiffEntry {
            pointer: pointer.clone().into_string(),
            change: DiffChange::Changed {
                expected: expected.clone(),
                actual: actual.clone(),
            },
        }),
    }
}

fn diff_maps(
    expected_entries: &BTreeMap<String, Val>,
    actual_entries: &BTreeMap<String, Val>,
    pointer: &PointerBuilder,
    entries: &mut Vec<DiffEntry>,
) {
    let keys: BTreeSet<&String> = expected_entries
        .keys()
        .chain(actual_entries.keys())
        .collect();

    for key in keys {
        let child_pointer = pointer.child(key);
        match (expected_entries.get(key), actual_entries.get(key)) {
            (Some(exp), Some(act)) => diff_node(exp, act, &child_pointer, entries),
            (Some(exp), None) => entries.push(DiffEntry {
                pointer: child_pointer.into_string(),
                change: DiffChange::Removed {
                    expected: exp.clone(),
                },
            }),
            (None, Some(act)) => entries.push(DiffEntry {
                pointer: child_pointer.into_string(),
                change: DiffChange::Added {
                    actual: act.clone(),
                },
            }),
            (None, None) => {}
        }
    }
}

fn diff_arrays(
    expected_items: &[Val],
    actual_items: &[Val],
    pointer: &PointerBuilder,
    entries: &mut Vec<DiffEntry>,
) {
    let ops = capture_diff_slices(Algorithm::Myers, expected_items, actual_items);
    for op in ops {
        match op {
            DiffOp::Equal { .. } => {}
            DiffOp::Replace {
                old_index,
                old_len,
                new_index,
                new_len,
            } => {
                let paired_len = old_len.min(new_len);
                for offset in 0..paired_len {
                    let child_pointer = pointer.child(&(new_index + offset).to_string());
                    diff_node(
                        &expected_items[old_index + offset],
                        &actual_items[new_index + offset],
                        &child_pointer,
                        entries,
                    );
                }
                for offset in paired_len..old_len {
                    let child_pointer = pointer.child(&(new_index + offset).to_string());
                    entries.push(DiffEntry {
                        pointer: child_pointer.into_string(),
                        change: DiffChange::Removed {
                            expected: expected_items[old_index + offset].clone(),
                        },
                    });
                }
                for offset in paired_len..new_len {
                    let child_pointer = pointer.child(&(new_index + offset).to_string());
                    entries.push(DiffEntry {
                        pointer: child_pointer.into_string(),
                        change: DiffChange::Added {
                            actual: actual_items[new_index + offset].clone(),
                        },
                    });
                }
            }
            DiffOp::Delete {
                old_index,
                old_len,
                new_index,
            } => {
                for offset in 0..old_len {
                    let child_pointer = pointer.child(&(new_index + offset).to_string());
                    entries.push(DiffEntry {
                        pointer: child_pointer.into_string(),
                        change: DiffChange::Removed {
                            expected: expected_items[old_index + offset].clone(),
                        },
                    });
                }
            }
            DiffOp::Insert {
                new_index, new_len, ..
            } => {
                for offset in 0..new_len {
                    let child_pointer = pointer.child(&(new_index + offset).to_string());
                    entries.push(DiffEntry {
                        pointer: child_pointer.into_string(),
                        change: DiffChange::Added {
                            actual: actual_items[new_index + offset].clone(),
                        },
                    });
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{FiniteF64, IntVal};

    #[test]
    fn equal_numeric_variants_produce_no_diffs() {
        let mut expected = BTreeMap::new();
        expected.insert("count".to_owned(), Val::Int(IntVal::from_i64(5)));

        let mut actual = BTreeMap::new();
        actual.insert("count".to_owned(), Val::Float(FiniteF64::new(5.0).unwrap()));

        assert_eq!(
            diff_trees(&Val::Map(expected), &Val::Map(actual)),
            Vec::new()
        );
    }

    #[test]
    fn array_diff_uses_myers_alignment_before_recursing_into_modified_elements() {
        let mut modified_expected = BTreeMap::new();
        modified_expected.insert("name".to_owned(), Val::String("alpha".to_owned()));
        let mut modified_actual = BTreeMap::new();
        modified_actual.insert("name".to_owned(), Val::String("beta".to_owned()));

        let expected = Val::Array(vec![
            Val::String("keep".to_owned()),
            Val::Map(modified_expected),
        ]);
        let actual = Val::Array(vec![
            Val::String("inserted".to_owned()),
            Val::String("keep".to_owned()),
            Val::Map(modified_actual),
        ]);

        let diffs = diff_trees(&expected, &actual);
        let expected_diffs = vec![
            DiffEntry {
                pointer: "/0".to_owned(),
                change: DiffChange::Added {
                    actual: Val::String("inserted".to_owned()),
                },
            },
            DiffEntry {
                pointer: "/2/name".to_owned(),
                change: DiffChange::Changed {
                    expected: Val::String("alpha".to_owned()),
                    actual: Val::String("beta".to_owned()),
                },
            },
        ];
        assert_eq!(diffs, expected_diffs);
    }
}
