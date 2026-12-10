//! Offline validation: manifest analysis plus desired-source analysis for every parsed entry.

use std::fmt;

use crate::codec::{FIELD_DESIRED_SOURCE_PATH, manifest_entry_pointer};
use crate::domain::{Cancel, Diagnostic, DiagnosticCode, GroupName, Interrupted, ManifestFile};

use super::desired::analyze_desired;
use super::manifest::{ManifestAnalysis, entry_subject, unique_groups};

/// Outcome of offline validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Validation {
    /// Number of schema-valid manifest entries.
    pub target_count: usize,
    /// Sorted unique groups across schema-valid entries.
    pub groups: Vec<GroupName>,
    /// Every diagnostic found.
    pub diagnostics: Vec<Diagnostic>,
}

impl Validation {
    /// Builds the outcome for a manifest that could not be read at all.
    #[must_use]
    pub fn unreadable(diagnostic: Diagnostic) -> Self {
        Self {
            target_count: 0,
            groups: Vec::new(),
            diagnostics: vec![diagnostic],
        }
    }
}

/// Validates every schema-valid entry's desired source, checking `cancel` before each read.
pub fn validate<E: fmt::Display>(
    analysis: ManifestAnalysis,
    cancel: &dyn Cancel,
    mut read_desired: impl FnMut(&ManifestFile) -> Result<String, E>,
) -> Result<Validation, Interrupted> {
    let analyzed = analysis.into_entries_and_diagnostics();
    let entries = analyzed.entries;
    let mut diagnostics = analyzed.diagnostics;

    for entry in &entries {
        cancel.checkpoint()?;
        let file = &entry.file;
        let subject = entry_subject(entry.index, file);
        match read_desired(file) {
            Ok(text) => {
                if let Err(found) = analyze_desired(file, &subject, &text) {
                    diagnostics.extend(found);
                }
            }
            Err(reason) => diagnostics.push(
                Diagnostic::new(
                    DiagnosticCode::DesiredIo,
                    subject,
                    format!("`{}`: {reason}", file.rel_path.as_str()),
                )
                .at(manifest_entry_pointer(
                    entry.index,
                    FIELD_DESIRED_SOURCE_PATH,
                )),
            ),
        }
    }

    let groups = unique_groups(entries.iter().map(|entry| &entry.file));
    Ok(Validation {
        target_count: entries.len(),
        groups,
        diagnostics,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::analyze_manifest;
    use crate::domain::{CancelAfterPolls, DiagnosticSubject, NeverCancel};

    fn validate_with(raw: &str, desired: &str) -> Validation {
        validate(analyze_manifest(raw), &NeverCancel, |_| {
            Ok::<_, &str>(desired.to_owned())
        })
        .unwrap()
    }

    fn codes(validation: &Validation) -> Vec<DiagnosticCode> {
        validation
            .diagnostics
            .iter()
            .map(|diagnostic| diagnostic.code)
            .collect()
    }

    #[test]
    fn accumulates_schema_collision_and_desired_diagnostics_in_one_pass() {
        let raw = r#"{"version": 2, "files": [{"relPath": "a.json", "stateKey": "dup", "guardedPaths": ["/x"], "desiredSourcePath": "/a"}, {"relPath": "b.json", "stateKey": "DUP", "desiredSourcePath": "/b"}, {"relPath": "bad.json", "stateKey": "bad", "group": "BadGroup", "desiredSourcePath": "/c"}]}"#;
        let validation = validate_with(raw, "{\"z\": 1}");

        assert_eq!(
            codes(&validation),
            [
                DiagnosticCode::ManifestSchema,
                DiagnosticCode::ManifestCollision,
                DiagnosticCode::DesiredI2,
            ]
        );
    }

    #[test]
    fn unreadable_desired_source_is_reported_without_stopping_validation() {
        let raw = r#"{"version": 2, "files": [{"relPath": "a.json", "stateKey": "a", "desiredSourcePath": "/a"}, {"relPath": "b.json", "stateKey": "b", "group": "editors", "desiredSourcePath": "/b"}]}"#;
        let validation = validate(analyze_manifest(raw), &NeverCancel, |file| {
            if file.state_key.as_str() == "a" {
                Err("cannot stat")
            } else {
                Ok("{}".to_owned())
            }
        })
        .unwrap();

        assert_eq!(codes(&validation), [DiagnosticCode::DesiredIo]);
        assert_eq!(validation.groups[0].as_str(), "editors");
    }

    #[test]
    fn preserves_original_manifest_indices_after_invalid_entry_and_invalid_root_setting() {
        let raw = r#"{"version": 2, "backupSuffix": "", "files": [{"relPath": "bad.json", "stateKey": "bad", "group": "BadGroup", "desiredSourcePath": "/bad"}, {"relPath": "second.json", "stateKey": "second", "desiredSourcePath": "/second"}]}"#;
        let validation = validate(analyze_manifest(raw), &NeverCancel, |_| Err("missing")).unwrap();
        let io_diagnostic = validation
            .diagnostics
            .iter()
            .find(|diagnostic| diagnostic.code == DiagnosticCode::DesiredIo)
            .unwrap();

        assert_eq!(validation.target_count, 1);
        assert_eq!(
            io_diagnostic.pointer.as_deref(),
            Some("/files/1/desiredSourcePath")
        );
        assert!(matches!(
            io_diagnostic.subject,
            DiagnosticSubject::ManifestEntry { index: 1, .. }
        ));
    }

    #[test]
    fn empty_manifest_is_valid_and_mid_loop_cancellation_stops_remaining_reads() {
        let empty = validate_with(r#"{"version": 2, "files": []}"#, "{}");
        let two_entries = r#"{"version": 2, "files": [{"relPath": "a.json", "stateKey": "a", "desiredSourcePath": "/a"}, {"relPath": "b.json", "stateKey": "b", "desiredSourcePath": "/b"}]}"#;
        let mut read_count = 0usize;
        let cancel = CancelAfterPolls::new(1);
        let cancelled = validate(analyze_manifest(two_entries), &cancel, |_| {
            read_count += 1;
            Ok::<_, &str>("{}".to_owned())
        });

        assert_eq!(codes(&empty), []);
        assert_eq!(empty.target_count, 0);
        assert_eq!(cancelled, Err(Interrupted));
        assert_eq!(read_count, 1);
    }
}
