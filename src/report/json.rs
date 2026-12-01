//! Structured single-document JSON report and fatal envelopes (`schema_version: 1`).

use std::path::Path;

use serde::Serialize;
use serde_json::Value as JsonValue;

use crate::codec::to_json_value;
use crate::diff::{DiffChange, DiffEntry};
use crate::plan::{CommandKind, DriftDetail, EvaluationReport, FileEvaluation, FileOutcome};

const SCHEMA_VERSION_V1: u32 = 1;
const STATUS_CLEAN: &str = "clean";
const STATUS_DRIFT: &str = "drift";
const STATUS_RESET: &str = "reset";

/// Serializes an [`EvaluationReport`] using `schema_version: 1`.
pub fn render_json_report(report: &EvaluationReport) -> Result<String, String> {
    let files: Vec<JsonFileItem<'_>> = report.files.iter().map(JsonFileItem::from_eval).collect();
    let envelope = JsonReportEnvelope {
        schema_version: SCHEMA_VERSION_V1,
        command: report.command.as_str(),
        exit_code: report.exit_code.as_u8(),
        home_dir: report.home_dir.to_string_lossy().into_owned(),
        state_dir: report.state_dir.to_string_lossy().into_owned(),
        files,
        orphans: &[],
    };
    let mut rendered = serde_json::to_string_pretty(&envelope)
        .map_err(|error| format!("JSON report serialization failed: {error}"))?;
    rendered.push('\n');
    Ok(rendered)
}

/// Serializes a post-parse fatal error envelope (`exit_code: 2`) with nullable path/command fields.
#[must_use]
pub fn render_json_fatal(
    command: Option<CommandKind>,
    home_dir: Option<&Path>,
    state_dir: Option<&Path>,
    error_message: &str,
) -> String {
    let envelope = JsonFatalEnvelope {
        schema_version: SCHEMA_VERSION_V1,
        command: command.map(CommandKind::as_str),
        exit_code: 2,
        home_dir: home_dir.map(|path| path.to_string_lossy().into_owned()),
        state_dir: state_dir.map(|path| path.to_string_lossy().into_owned()),
        error: error_message,
        files: &[],
        orphans: &[],
    };
    serde_json::to_string_pretty(&envelope).map_or_else(
        |_| "{\"schema_version\":1,\"exit_code\":2,\"error\":\"JSON serialization failed\",\"files\":[],\"orphans\":[]}\n".to_owned(),
        |mut text| {
            text.push('\n');
            text
        },
    )
}

#[derive(Serialize)]
struct JsonReportEnvelope<'report> {
    schema_version: u32,
    command: &'static str,
    exit_code: u8,
    home_dir: String,
    state_dir: String,
    files: Vec<JsonFileItem<'report>>,
    orphans: &'static [()],
}

#[derive(Serialize)]
struct JsonFatalEnvelope<'msg> {
    schema_version: u32,
    command: Option<&'static str>,
    exit_code: u8,
    home_dir: Option<String>,
    state_dir: Option<String>,
    error: &'msg str,
    files: &'static [()],
    orphans: &'static [()],
}

#[derive(Serialize)]
struct JsonFileItem<'eval> {
    rel_path: &'eval str,
    state_key: &'eval str,
    status: &'static str,
    reason: Option<&'static str>,
    parse_error: Option<&'eval str>,
    diffs: Vec<JsonDiffItem<'eval>>,
}

impl<'eval> JsonFileItem<'eval> {
    fn from_eval(eval: &'eval FileEvaluation) -> Self {
        let (status, reason, parse_error, diffs) = match &eval.outcome {
            FileOutcome::Clean => (STATUS_CLEAN, None, None, Vec::new()),
            FileOutcome::Chmod { .. } => ("chmod", None, None, Vec::new()),
            FileOutcome::Create => ("create", None, None, Vec::new()),
            FileOutcome::Update => ("update", None, None, Vec::new()),
            FileOutcome::RetireSymlink => ("retire_symlink", None, None, Vec::new()),
            FileOutcome::Reset { .. } => (STATUS_RESET, None, None, Vec::new()),
            FileOutcome::Drift(DriftDetail::Structural(entries)) => (
                STATUS_DRIFT,
                None,
                None,
                entries.iter().map(JsonDiffItem::from_entry).collect(),
            ),
            FileOutcome::Drift(DriftDetail::ParseError(message)) => (
                STATUS_DRIFT,
                Some("parse_error"),
                Some(message.as_str()),
                Vec::new(),
            ),
            FileOutcome::Drift(DriftDetail::AmbiguousAlias(_)) => {
                (STATUS_DRIFT, Some("ambiguous_alias"), None, Vec::new())
            }
        };
        Self {
            rel_path: eval.rel_path.as_str(),
            state_key: eval.state_key.as_str(),
            status,
            reason,
            parse_error,
            diffs,
        }
    }
}

#[derive(Serialize)]
struct JsonDiffItem<'entry> {
    kind: &'static str,
    pointer: &'entry str,
    expected: Option<JsonValue>,
    actual: Option<JsonValue>,
}

impl<'entry> JsonDiffItem<'entry> {
    fn from_entry(entry: &'entry DiffEntry) -> Self {
        let (expected, actual) = match &entry.change {
            DiffChange::Added { actual } => (None, Some(to_json_value(actual))),
            DiffChange::Removed { expected } => (Some(to_json_value(expected)), None),
            DiffChange::Changed { expected, actual } => {
                (Some(to_json_value(expected)), Some(to_json_value(actual)))
            }
        };
        Self {
            kind: entry.kind().as_str(),
            pointer: &entry.pointer,
            expected,
            actual,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::domain::{ExitCode, RelPath, StateKey};

    #[test]
    fn json_report_preserves_schema_v1_and_null_absent_diff_sides() {
        let report = EvaluationReport {
            command: CommandKind::Check,
            exit_code: ExitCode::Drift,
            dry_run: false,
            home_dir: PathBuf::from("/home/alice"),
            state_dir: PathBuf::from("/home/alice/.local/state/cohabity"),
            remediation_command: "cohabity reset".to_owned(),
            files: vec![FileEvaluation {
                rel_path: RelPath::parse("a.json").unwrap(),
                state_key: StateKey::parse("a").unwrap(),
                outcome: FileOutcome::Drift(DriftDetail::Structural(vec![DiffEntry {
                    pointer: "/extra".to_owned(),
                    change: DiffChange::Added {
                        actual: crate::domain::Val::Bool(true),
                    },
                }])),
            }],
        };

        let rendered = render_json_report(&report).unwrap();
        let parsed: JsonValue = serde_json::from_str(&rendered).unwrap();
        assert_eq!(parsed["schema_version"], 1);
        assert_eq!(parsed["files"][0]["diffs"][0]["expected"], JsonValue::Null);
        assert_eq!(parsed["files"][0]["diffs"][0]["actual"], true);
        assert_eq!(parsed["orphans"], serde_json::json!([]));
    }

    #[test]
    fn json_report_emits_distinct_pending_action_statuses() {
        let report = EvaluationReport {
            command: CommandKind::Status,
            exit_code: ExitCode::Clean,
            dry_run: false,
            home_dir: PathBuf::from("/home/alice"),
            state_dir: PathBuf::from("/home/alice/.local/state/cohabity"),
            remediation_command: "cohabity reset".to_owned(),
            files: vec![
                FileEvaluation {
                    rel_path: RelPath::parse("a.json").unwrap(),
                    state_key: StateKey::parse("a").unwrap(),
                    outcome: FileOutcome::Create,
                },
                FileEvaluation {
                    rel_path: RelPath::parse("b.json").unwrap(),
                    state_key: StateKey::parse("b").unwrap(),
                    outcome: FileOutcome::Update,
                },
                FileEvaluation {
                    rel_path: RelPath::parse("c.json").unwrap(),
                    state_key: StateKey::parse("c").unwrap(),
                    outcome: FileOutcome::RetireSymlink,
                },
            ],
        };

        let rendered = render_json_report(&report).unwrap();
        let parsed: JsonValue = serde_json::from_str(&rendered).unwrap();
        assert_eq!(parsed["files"][0]["status"], "create");
        assert_eq!(parsed["files"][1]["status"], "update");
        assert_eq!(parsed["files"][2]["status"], "retire_symlink");
    }
}
