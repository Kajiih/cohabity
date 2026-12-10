//! One collision rule for managed slots (targets and their backups), generic over slot identity.
//!
//! Offline validation identifies slots by lexical path; runtime preflight additionally uses
//! symlink-resolved paths and physical `(dev, ino, tail)` keys. The rule is the same for all:
//! no two targets may overlap, no backup may overlap another target, and no slot may overlap
//! `<stateDir>`.

use crate::domain::{
    BackupSuffix, Diagnostic, DiagnosticCode, DiagnosticSubject, PhysicalTargetKey, RelPath,
    ResolvedTargetLocation,
};

/// Identity under which two slots can collide.
pub(super) trait SlotKey {
    /// Verb phrase describing a collision between two targets (for messages).
    const RELATION: &'static str;

    /// Returns `true` when the two slots cannot both exist independently.
    fn collides_with(&self, other: &Self) -> bool;
}

impl SlotKey for RelPath {
    const RELATION: &'static str = "overlap as the same path or ancestor and descendant";

    fn collides_with(&self, other: &Self) -> bool {
        self.overlaps(other)
    }
}

impl SlotKey for PhysicalTargetKey {
    const RELATION: &'static str = "resolve to the same or overlapping path on disk";

    fn collides_with(&self, other: &Self) -> bool {
        self.overlaps(other)
    }
}

/// Managed target owning a target slot and a backup slot, with its diagnostic location.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SlotOwner {
    /// Target path relative to the home directory.
    pub(super) path: RelPath,
    /// Entity reported in diagnostics.
    pub(super) subject: DiagnosticSubject,
    /// Pointer reported in diagnostics.
    pub(super) pointer: Option<String>,
}

/// One target owner paired with its target slot and optional sibling backup slot.
#[derive(Debug, Clone)]
pub(super) struct OwnedSlot<'owner, K> {
    /// Target owning both slots.
    pub(super) owner: &'owner SlotOwner,
    /// Identity of the managed target itself.
    pub(super) target: K,
    /// Identity of the sibling backup slot when `backupSuffix` parsed cleanly.
    pub(super) backup: Option<K>,
}

/// Returns one diagnostic per colliding slot pair and per slot overlapping `state_dir`.
pub(super) fn slot_collisions<K: SlotKey>(
    slots: &[OwnedSlot<'_, K>],
    state_dir: Option<&K>,
    code: DiagnosticCode,
) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    let mut reported_duplicates = vec![false; slots.len()];
    for (position, first) in slots.iter().enumerate() {
        if let Some(state) = state_dir {
            push_state_dir_overlap(first, state, code, &mut diagnostics);
        }
        for (offset, second) in slots[position + 1..].iter().enumerate() {
            push_pair_collisions(
                first,
                second,
                position + 1 + offset,
                &mut reported_duplicates,
                code,
                &mut diagnostics,
            );
        }
    }
    diagnostics
}

/// Checks lexical overlap of active targets and their backups against `<stateDir>` in `O(n)` with zero I/O.
#[must_use]
pub fn lexical_state_dir_collisions(
    paths: &[&RelPath],
    backup_suffix: &BackupSuffix,
    state_dir_under_home: &RelPath,
) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    for &path in paths {
        let owner = SlotOwner {
            path: path.clone(),
            subject: DiagnosticSubject::Target { path: path.clone() },
            pointer: None,
        };
        let slot = OwnedSlot {
            owner: &owner,
            target: path.clone(),
            backup: Some(backup_suffix.backup_of(path)),
        };
        push_state_dir_overlap(
            &slot,
            state_dir_under_home,
            DiagnosticCode::TargetCollision,
            &mut diagnostics,
        );
    }
    diagnostics
}

/// Live identity of one managed target or retired whole-file orphan.
#[derive(Debug, Clone, Copy)]
pub struct RuntimeTarget<'a> {
    /// Path as written in the manifest or baseline.
    pub path: &'a RelPath,
    /// Resolved and physical location inspected on disk.
    pub location: &'a ResolvedTargetLocation,
}

/// Checks runtime slots by lexical path, then symlink-resolved path, then physical key,
/// stopping at the first identity that reports collisions without constructing later passes.
#[must_use]
pub fn runtime_collisions(
    targets: &[RuntimeTarget<'_>],
    backup_suffix: &BackupSuffix,
    state_dir_under_home: Option<&RelPath>,
) -> Vec<Diagnostic> {
    let owners: Vec<SlotOwner> = targets
        .iter()
        .map(|target| SlotOwner {
            path: target.path.clone(),
            subject: DiagnosticSubject::Target {
                path: target.path.clone(),
            },
            pointer: None,
        })
        .collect();
    let code = DiagnosticCode::TargetCollision;

    let lexical = path_slots(&owners, Some(backup_suffix), |position| {
        targets[position].path
    });
    let lexical_issues = slot_collisions(&lexical, state_dir_under_home, code);
    if !lexical_issues.is_empty() {
        return lexical_issues;
    }

    let resolved = path_slots(&owners, Some(backup_suffix), |position| {
        &targets[position].location.resolved_rel
    });
    let resolved_issues = slot_collisions(&resolved, state_dir_under_home, code);
    if !resolved_issues.is_empty() {
        return resolved_issues;
    }

    let physical: Vec<OwnedSlot<'_, PhysicalTargetKey>> = owners
        .iter()
        .zip(targets)
        .map(|(owner, target)| {
            let key = &target.location.physical;
            OwnedSlot {
                owner,
                target: key.clone(),
                backup: Some(key.with_backup_suffix(backup_suffix)),
            }
        })
        .collect();
    slot_collisions(&physical, None, code)
}

/// Builds per-target [`OwnedSlot`] entries keyed by `path_of(position)`.
pub(super) fn path_slots<'owner, 'path>(
    owners: &'owner [SlotOwner],
    backup_suffix: Option<&BackupSuffix>,
    path_of: impl Fn(usize) -> &'path RelPath,
) -> Vec<OwnedSlot<'owner, RelPath>> {
    owners
        .iter()
        .enumerate()
        .map(|(position, owner)| {
            let path = path_of(position);
            OwnedSlot {
                owner,
                target: path.clone(),
                backup: backup_suffix.map(|suffix| suffix.backup_of(path)),
            }
        })
        .collect()
}

fn push_state_dir_overlap<K: SlotKey>(
    slot: &OwnedSlot<'_, K>,
    state: &K,
    code: DiagnosticCode,
    diagnostics: &mut Vec<Diagnostic>,
) {
    if slot.target.collides_with(state) {
        diagnostics.push(collision(
            slot.owner,
            code,
            format!(
                "managed target `{}` overlaps `<stateDir>`",
                slot.owner.path.as_str()
            ),
        ));
    } else if slot
        .backup
        .as_ref()
        .is_some_and(|backup| backup.collides_with(state))
    {
        diagnostics.push(collision(
            slot.owner,
            code,
            format!(
                "the backup of `{}` overlaps `<stateDir>`",
                slot.owner.path.as_str()
            ),
        ));
    }
}

fn push_pair_collisions<K: SlotKey>(
    first: &OwnedSlot<'_, K>,
    second: &OwnedSlot<'_, K>,
    second_index: usize,
    reported_duplicates: &mut [bool],
    code: DiagnosticCode,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let (first_path, second_path) = (first.owner.path.as_str(), second.owner.path.as_str());
    if first.target.collides_with(&second.target) {
        if first_path == second_path {
            if !reported_duplicates[second_index] {
                reported_duplicates[second_index] = true;
                diagnostics.push(collision(
                    second.owner,
                    code,
                    format!("duplicate managed target `{second_path}`"),
                ));
            }
        } else {
            diagnostics.push(collision(
                first.owner,
                code,
                format!(
                    "managed targets `{first_path}` and `{second_path}` {}",
                    K::RELATION
                ),
            ));
        }
        return;
    }
    if first
        .backup
        .as_ref()
        .is_some_and(|backup| backup.collides_with(&second.target))
    {
        diagnostics.push(collision(
            first.owner,
            code,
            format!("the backup of `{first_path}` collides with managed target `{second_path}`"),
        ));
    }
    if second
        .backup
        .as_ref()
        .is_some_and(|backup| first.target.collides_with(backup))
    {
        diagnostics.push(collision(
            second.owner,
            code,
            format!("the backup of `{second_path}` collides with managed target `{first_path}`"),
        ));
    }
}

fn collision(owner: &SlotOwner, code: DiagnosticCode, message: String) -> Diagnostic {
    Diagnostic::new(code, owner.subject.clone(), message).with_pointer(owner.pointer.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHARED_TAIL: &str = "a.json";

    fn location(resolved: &str, anchor_ino: u64, tail: &str) -> ResolvedTargetLocation {
        ResolvedTargetLocation {
            physical: PhysicalTargetKey {
                anchor: crate::domain::DevIno {
                    dev: 9,
                    ino: anchor_ino,
                },
                tail: RelPath::parse(tail).unwrap(),
            },
            resolved_rel: RelPath::parse(resolved).unwrap(),
        }
    }

    #[test]
    fn symlinked_aliases_and_nested_physical_tails_collide_while_distinct_files_do_not() {
        let (first, second) = (
            RelPath::parse("dir/a.json").unwrap(),
            RelPath::parse("alias/a.json").unwrap(),
        );
        let (shared, nested, distinct) = (
            location("dir/a.json", 42, SHARED_TAIL),
            location("other/a.json/child", 42, "a.json/child"),
            location("other/a.json", 7, SHARED_TAIL),
        );
        let aliased = [
            RuntimeTarget {
                path: &first,
                location: &shared,
            },
            RuntimeTarget {
                path: &second,
                location: &shared,
            },
        ];
        let overlapping_tail = [
            RuntimeTarget {
                path: &first,
                location: &shared,
            },
            RuntimeTarget {
                path: &second,
                location: &nested,
            },
        ];
        let separate = [
            RuntimeTarget {
                path: &first,
                location: &shared,
            },
            RuntimeTarget {
                path: &second,
                location: &distinct,
            },
        ];

        assert_eq!(
            runtime_collisions(&aliased, &BackupSuffix::default(), None).len(),
            1
        );
        assert_eq!(
            runtime_collisions(&overlapping_tail, &BackupSuffix::default(), None).len(),
            1
        );
        assert_eq!(
            runtime_collisions(&separate, &BackupSuffix::default(), None),
            Vec::new()
        );
    }

    #[test]
    fn backup_slot_and_state_dir_overlap_are_reported_against_their_owner() {
        let target = RelPath::parse("cfg.json").unwrap();
        let squatter = RelPath::parse("cfg.json.cohabity-old").unwrap();
        let (target_location, squatter_location) = (
            location("cfg.json", 1, SHARED_TAIL),
            location(".local/state/cohabity/x", 2, SHARED_TAIL),
        );
        let targets = [
            RuntimeTarget {
                path: &target,
                location: &target_location,
            },
            RuntimeTarget {
                path: &squatter,
                location: &squatter_location,
            },
        ];
        let state_dir = RelPath::parse(".local/state/cohabity").unwrap();

        let lexical = runtime_collisions(&targets, &BackupSuffix::default(), None);
        let resolved =
            runtime_collisions(&targets[1..], &BackupSuffix::default(), Some(&state_dir));
        assert_eq!(
            lexical[0].subject,
            DiagnosticSubject::Target { path: target }
        );
        assert_eq!(resolved[0].code, DiagnosticCode::TargetCollision);
    }

    #[test]
    fn duplicate_target_paths_attribute_each_subsequent_entry_once() {
        let path = RelPath::parse("dup.json").unwrap();
        let owners: Vec<SlotOwner> = (0..3)
            .map(|index| SlotOwner {
                path: path.clone(),
                subject: DiagnosticSubject::manifest_entry(index, Some(path.clone()), None),
                pointer: Some(format!("/files/{index}/relPath")),
            })
            .collect();
        let slots = path_slots(&owners, Some(&BackupSuffix::default()), |position| {
            &owners[position].path
        });

        let diagnostics = slot_collisions(&slots, None, DiagnosticCode::ManifestCollision);
        let pointers: Vec<Option<&str>> = diagnostics
            .iter()
            .map(|diagnostic| diagnostic.pointer.as_deref())
            .collect();
        assert_eq!(
            pointers,
            vec![Some("/files/1/relPath"), Some("/files/2/relPath")]
        );
    }
}
