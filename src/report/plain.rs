//! Concise human-readable plain-text status summaries, 88-char diffs, and remediation footers.

use std::borrow::Cow;
use std::fmt::Write as _;

use crate::codec::to_json_value;
use crate::diff::{DiffChange, DiffEntry};
use crate::domain::Val;
use crate::plan::{
    CommandKind, DriftDetail, EvaluationReport, FileEvaluation, FileOutcome, OrphanEvaluation,
    OrphanOutcome,
};

const PREVIEW_CHAR_LIMIT: usize = 88;
const TRUNCATION_SUFFIX: &str = "...";
const ROOT_POINTER_LABEL: &str = "<root>";
const STATUS_CLEAN: &str = "clean";
const STATUS_DRIFT: &str = "drift";
const PREFIX_PENDING: &str = "pending ";
const SUFFIX_BACKUP_0600: &str = " (0600 backup)";

/// Formats `report` for interactive terminals and human logs.
#[must_use]
pub fn render_plain(report: &EvaluationReport) -> String {
    let mut out = String::new();
    let mut drifted_paths = Vec::new();
    let mut has_dash_target = false;
    let is_preview =
        report.dry_run || matches!(report.command, CommandKind::Status | CommandKind::Check);

    for file in &report.files {
        append_file_summary(&mut out, file, is_preview);
        if needs_remediation_hint(file, report.dry_run) {
            has_dash_target |= file.rel_path.as_str().starts_with('-');
            drifted_paths.push(quote_remediation_arg(file.rel_path.as_str()));
        }
    }

    for orphan in &report.orphans {
        append_orphan_summary(&mut out, orphan, is_preview);
        if orphan_needs_remediation_hint(orphan, report.dry_run) {
            has_dash_target |= orphan.rel_path.as_str().starts_with('-');
            drifted_paths.push(quote_remediation_arg(orphan.rel_path.as_str()));
        }
    }

    if !drifted_paths.is_empty() {
        let separator = if has_dash_target { " -- " } else { " " };
        let joined: String = drifted_paths
            .iter()
            .map(Cow::as_ref)
            .collect::<Vec<_>>()
            .join(" ");
        let _ = writeln!(
            out,
            "\nRun `{}{separator}{joined}` to reset drifted targets.",
            report.remediation_command
        );
    }

    out
}

fn quote_remediation_arg(arg: &str) -> Cow<'_, str> {
    let is_shell_safe = !arg.is_empty()
        && arg.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(byte, b'.' | b'_' | b'/' | b'@' | b':' | b'+' | b'-')
        });
    if is_shell_safe {
        return Cow::Borrowed(arg);
    }
    let mut quoted = String::with_capacity(arg.len() + 2);
    quoted.push('\'');
    for character in arg.chars() {
        if character == '\'' {
            quoted.push_str("'\\''");
        } else {
            quoted.push(character);
        }
    }
    quoted.push('\'');
    Cow::Owned(quoted)
}

const fn needs_remediation_hint(file: &FileEvaluation, dry_run: bool) -> bool {
    matches!(file.outcome, FileOutcome::Drift(_))
        || (dry_run && matches!(file.outcome, FileOutcome::Reset { backed_up: true }))
}

const fn orphan_needs_remediation_hint(orphan: &OrphanEvaluation, dry_run: bool) -> bool {
    matches!(orphan.outcome, OrphanOutcome::Drift(_))
        || (dry_run && matches!(orphan.outcome, OrphanOutcome::Reset { backed_up: true }))
}

fn append_orphan_summary(out: &mut String, orphan: &OrphanEvaluation, is_preview: bool) {
    let path_label = orphan.rel_path.as_str();
    match &orphan.outcome {
        OrphanOutcome::PartialRetired => {
            let label = if is_preview {
                "pending (retire partial orphan)"
            } else {
                "retired partial orphan (kept live file)"
            };
            let _ = writeln!(out, "{path_label}: {label}");
        }
        OrphanOutcome::AbsentOrSymlink => {
            let label = if is_preview {
                "pending (drop stale orphan baseline)"
            } else {
                "dropped stale orphan baseline"
            };
            let _ = writeln!(out, "{path_label}: {label}");
        }
        OrphanOutcome::CleanWholeFile => {
            let label = if is_preview {
                "pending (remove whole-file orphan)"
            } else {
                "removed whole-file orphan"
            };
            let _ = writeln!(out, "{path_label}: {label}");
        }
        OrphanOutcome::Reset { backed_up } => {
            let prefix = if is_preview { PREFIX_PENDING } else { "" };
            let detail = if *backed_up { SUFFIX_BACKUP_0600 } else { "" };
            let _ = writeln!(out, "{path_label}: {prefix}reset orphan removed{detail}");
        }
        OrphanOutcome::Drift(detail) => {
            let _ = writeln!(out, "{path_label}: orphan {STATUS_DRIFT}");
            append_drift_detail(out, detail);
        }
    }
}

fn append_file_summary(out: &mut String, file: &FileEvaluation, is_preview: bool) {
    let path_label = file.rel_path.as_str();
    match &file.outcome {
        FileOutcome::Clean => {
            let _ = writeln!(out, "{path_label}: {STATUS_CLEAN}");
        }
        FileOutcome::Chmod { target_mode } => {
            let target = target_mode.format_octal();
            if is_preview {
                let _ = writeln!(out, "{path_label}: chmod (needs {target})");
            } else {
                let _ = writeln!(out, "{path_label}: chmod ({target})");
            }
        }
        FileOutcome::Create => {
            let label = if is_preview {
                "pending (create)"
            } else {
                "created"
            };
            let _ = writeln!(out, "{path_label}: {label}");
        }
        FileOutcome::Update => {
            let label = if is_preview {
                "pending (update)"
            } else {
                "updated"
            };
            let _ = writeln!(out, "{path_label}: {label}");
        }
        FileOutcome::RetireSymlink => {
            let label = if is_preview {
                "pending (retire-symlink)"
            } else {
                "retired symlink"
            };
            let _ = writeln!(out, "{path_label}: {label}");
        }
        FileOutcome::Reset { backed_up } => {
            let prefix = if is_preview { PREFIX_PENDING } else { "" };
            let detail = if *backed_up { SUFFIX_BACKUP_0600 } else { "" };
            let _ = writeln!(out, "{path_label}: {prefix}reset{detail}");
        }
        FileOutcome::Drift(detail) => {
            let _ = writeln!(out, "{path_label}: {STATUS_DRIFT}");
            append_drift_detail(out, detail);
        }
    }
}

fn append_drift_detail(out: &mut String, detail: &DriftDetail) {
    match detail {
        DriftDetail::ParseError(message) => {
            let _ = writeln!(out, "  ! parse error: {message}");
        }
        DriftDetail::AmbiguousAlias(alias) => {
            let location = display_pointer(&alias.pointer);
            let _ = writeln!(
                out,
                "  ! ambiguous alias at {location}: both `{}` and `{}` exist",
                alias.canonical, alias.alias
            );
        }
        DriftDetail::Structural(entries) => {
            for entry in entries {
                append_diff_line(out, entry);
            }
        }
    }
}

fn append_diff_line(out: &mut String, entry: &DiffEntry) {
    let pointer = display_pointer(&entry.pointer);
    match &entry.change {
        DiffChange::Added { actual } => {
            let preview = format_preview(actual);
            let _ = writeln!(out, "  + {pointer}: live has {preview}");
        }
        DiffChange::Removed { expected } => {
            let preview = format_preview(expected);
            let _ = writeln!(out, "  - {pointer}: expected {preview} (missing on disk)");
        }
        DiffChange::Changed { expected, actual } => {
            let expected_preview = format_preview(expected);
            let actual_preview = format_preview(actual);
            let _ = writeln!(
                out,
                "  ~ {pointer}: expected {expected_preview}, live has {actual_preview}"
            );
        }
    }
}

const fn display_pointer(pointer: &str) -> &str {
    if pointer.is_empty() {
        ROOT_POINTER_LABEL
    } else {
        pointer
    }
}

fn format_preview(value: &Val) -> String {
    if let Val::Datetime(temporal) = value {
        return truncate_preview(temporal.as_str(), PREVIEW_CHAR_LIMIT);
    }
    let single_line = serde_json::to_string(&to_json_value(value))
        .unwrap_or_else(|_| "<unrenderable>".to_owned());
    truncate_preview(&single_line, PREVIEW_CHAR_LIMIT)
}

fn truncate_preview(text: &str, max_chars: usize) -> String {
    let char_count = text.chars().count();
    if char_count <= max_chars {
        return text.to_owned();
    }
    let prefix_len = max_chars.saturating_sub(TRUNCATION_SUFFIX.len());
    let mut clipped: String = text.chars().take(prefix_len).collect();
    clipped.push_str(TRUNCATION_SUFFIX);
    clipped
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::domain::{ExitCode, FileMode, IntVal, RelPath, StateKey};

    fn make_report(
        command: CommandKind,
        dry_run: bool,
        outcomes: Vec<(&str, FileOutcome)>,
    ) -> EvaluationReport {
        EvaluationReport {
            command,
            exit_code: ExitCode::Clean,
            dry_run,
            home_dir: PathBuf::from("/home/alice"),
            state_dir: PathBuf::from("/home/alice/.local/state/cohabity"),
            remediation_command: "cohabity reset".to_owned(),
            files: outcomes
                .into_iter()
                .map(|(path, outcome)| FileEvaluation {
                    rel_path: RelPath::parse(path).unwrap(),
                    state_key: StateKey::parse("cfg").unwrap(),
                    outcome,
                })
                .collect(),
            orphans: Vec::new(),
        }
    }

    #[test]
    fn renders_concise_diffs_truncated_at_88_chars_with_remediation_footer() {
        let long_text = "x".repeat(120);
        let diff = DiffEntry {
            pointer: "/userSettings/theme".to_owned(),
            change: DiffChange::Changed {
                expected: Val::String("dark".to_owned()),
                actual: Val::String(long_text),
            },
        };
        let report = EvaluationReport {
            command: CommandKind::Check,
            exit_code: ExitCode::Drift,
            dry_run: false,
            home_dir: PathBuf::from("/home/alice"),
            state_dir: PathBuf::from("/home/alice/.local/state/cohabity"),
            remediation_command: "cohabity reset".to_owned(),
            files: vec![FileEvaluation {
                rel_path: RelPath::parse("config.json").unwrap(),
                state_key: StateKey::parse("cfg").unwrap(),
                outcome: FileOutcome::Drift(DriftDetail::Structural(vec![diff])),
            }],
            orphans: Vec::new(),
        };

        let rendered = render_plain(&report);
        assert!(rendered.contains("config.json: drift"));
        assert!(rendered.contains("..."));
        assert!(rendered.contains("Run `cohabity reset config.json` to reset drifted targets."));
    }

    #[test]
    fn distinguishes_preview_and_applied_action_wording() {
        let chmod = FileOutcome::Chmod {
            target_mode: FileMode::from_u32(0o600).unwrap(),
        };
        let preview = render_plain(&make_report(
            CommandKind::Status,
            false,
            vec![
                ("a.json", chmod.clone()),
                ("b.json", FileOutcome::Create),
                ("c.json", FileOutcome::Update),
                ("d.json", FileOutcome::RetireSymlink),
            ],
        ));
        let applied = render_plain(&make_report(
            CommandKind::Apply,
            false,
            vec![
                ("a.json", chmod),
                ("b.json", FileOutcome::Create),
                ("c.json", FileOutcome::Update),
                ("d.json", FileOutcome::RetireSymlink),
            ],
        ));

        assert_eq!(
            preview,
            concat!(
                "a.json: chmod (needs 0600)\n",
                "b.json: pending (create)\n",
                "c.json: pending (update)\n",
                "d.json: pending (retire-symlink)\n",
            )
        );
        assert_eq!(
            applied,
            concat!(
                "a.json: chmod (0600)\n",
                "b.json: created\n",
                "c.json: updated\n",
                "d.json: retired symlink\n",
            )
        );
    }
    #[test]
    fn truncates_preview_strictly_at_88_chars() {
        let under_limit = "a".repeat(88);
        let over_limit = "a".repeat(89);
        let kept = truncate_preview(&under_limit, 88);
        let clipped = truncate_preview(&over_limit, 88);
        assert_eq!(kept.chars().count(), 88);
        assert_eq!(clipped.chars().count(), 88);
        assert!(clipped.ends_with(TRUNCATION_SUFFIX));
    }

    #[test]
    fn renders_root_pointer_and_quotes_remediation_shell_args() {
        let diff = DiffEntry {
            pointer: String::new(),
            change: DiffChange::Changed {
                expected: Val::Int(IntVal::from_i64(1)),
                actual: Val::Int(IntVal::from_i64(2)),
            },
        };
        let mut report = make_report(
            CommandKind::Check,
            false,
            vec![(
                "dir with space/it's.json",
                FileOutcome::Drift(DriftDetail::Structural(vec![diff])),
            )],
        );
        report.exit_code = ExitCode::Drift;

        let rendered = render_plain(&report);
        assert!(rendered.contains("  ~ <root>: expected 1, live has 2"));
        assert!(rendered.contains("cohabity reset 'dir with space/it'\\''s.json'"));
    }
    #[test]
    fn renders_double_dash_before_remediation_targets_starting_with_hyphen() {
        let diff = DiffEntry {
            pointer: "/k".to_owned(),
            change: DiffChange::Changed {
                expected: Val::Int(IntVal::from_i64(1)),
                actual: Val::Int(IntVal::from_i64(2)),
            },
        };
        let mut report = make_report(
            CommandKind::Check,
            false,
            vec![
                (
                    "-dash.json",
                    FileOutcome::Drift(DriftDetail::Structural(vec![diff.clone()])),
                ),
                (
                    "-spaced dash.json",
                    FileOutcome::Drift(DriftDetail::Structural(vec![diff])),
                ),
            ],
        );
        report.exit_code = ExitCode::Drift;

        let rendered = render_plain(&report);
        assert!(rendered.contains("Run `cohabity reset -- -dash.json '-spaced dash.json'`"));
    }

    #[test]
    fn renders_unquoted_temporal_diff_preview_distinct_from_plain_string() {
        use crate::domain::{Temporal, TemporalKind};

        let temporal = Val::Datetime(Temporal::new(
            TemporalKind::LocalDate,
            "2026-11-30".to_owned(),
        ));
        let plain_text = Val::String("2026-11-30".to_owned());

        assert_eq!(format_preview(&temporal), "2026-11-30");
        assert_eq!(format_preview(&plain_text), "\"2026-11-30\"");
    }

    #[test]
    fn renders_orphan_summaries_and_suppresses_footer_on_committed_reset() {
        let mut dry_reset = make_report(
            CommandKind::Reset,
            true,
            vec![("active.json", FileOutcome::Reset { backed_up: true })],
        );
        dry_reset.orphans = vec![
            OrphanEvaluation {
                rel_path: RelPath::parse("orphan.json").unwrap(),
                state_key: StateKey::parse("orp").unwrap(),
                outcome: OrphanOutcome::Reset { backed_up: true },
            },
            OrphanEvaluation {
                rel_path: RelPath::parse("partial.json").unwrap(),
                state_key: StateKey::parse("part").unwrap(),
                outcome: OrphanOutcome::PartialRetired,
            },
        ];
        let mut committed_reset = dry_reset.clone();
        committed_reset.dry_run = false;

        let dry_rendered = render_plain(&dry_reset);
        let committed_rendered = render_plain(&committed_reset);

        assert!(dry_rendered.contains("orphan.json: pending reset orphan removed (0600 backup)"));
        assert!(dry_rendered.contains("Run `cohabity reset active.json orphan.json`"));
        assert!(committed_rendered.contains("orphan.json: reset orphan removed (0600 backup)"));
        assert!(!committed_rendered.contains("Run `cohabity reset"));
    }
}
