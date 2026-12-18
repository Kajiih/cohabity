//! Structured single-document JSON report envelopes (`schema_version: 2`).

use std::borrow::Cow;
use std::path::Path;

use serde::ser::{SerializeMap as _, SerializeSeq as _};
use serde::{Serialize, Serializer};

use crate::analysis::{Discovery, DiscoveryOutcome, HostState, ProbedStateDir, Validation};
use crate::diff::PatchOp;
use crate::domain::{
    Diagnostic, DiagnosticCode, DiagnosticSubject, DriftIgnore, DriftIgnoreKind, GroupName,
    IntRepr, Scope, StateKey, TargetSelector, Val,
};
use crate::locate::{HostContext, PathSource};
use crate::plan::{
    BaseObservation, BaselineActionSummary, Change, Condition, ConflictEntry, Drift, EntryResult,
    ExecutedAction, ExecutedItem, PlanCounts, PlanSummary, TargetId,
};

use super::{CommandName, ExitCode, FailureView, NextStep, ReconcileView};

const SCHEMA_VERSION: u32 = 2;
const OUTCOME_OK: &str = "ok";
const OUTCOME_DRIFT: &str = "drift";
const OUTCOME_PENDING: &str = "pending";
const OUTCOME_ERROR: &str = "error";
const OUTCOME_INTERRUPTED: &str = "interrupted";

/// Serializes a completed reconciliation invocation using `schema_version: 2`.
pub fn render_reconcile(
    view: &ReconcileView<'_>,
    summary: &PlanSummary,
    planned_exit: ExitCode,
) -> Result<String, String> {
    let envelope = JsonEnvelope::new(
        Some(view.verb.as_str()),
        planned_exit,
        view.host,
        Some(view.scope),
        JsonReconcileBody {
            mode: view.executed.mode.as_str(),
            summary: JsonSummary::from_summary(*summary),
            entries: view
                .executed
                .items
                .iter()
                .map(JsonEntry::from_item)
                .collect(),
            next_steps: view
                .next_steps
                .iter()
                .map(JsonNextStep::from_step)
                .collect(),
        },
        Vec::new(),
    );
    pretty_json(&envelope, "JSON reconciliation serialization failed")
}

/// Serializes an `info` discovery invocation using `schema_version: 2`.
pub fn render_discovery(
    discovery: &Discovery,
    host: &HostContext,
    diagnostics: &[&Diagnostic],
    planned_exit: ExitCode,
) -> Result<String, String> {
    let envelope = JsonEnvelope::new(
        Some(CommandName::Info.as_str()),
        planned_exit,
        host,
        None,
        JsonDiscoveryBody {
            host_state: discovery.host_state().as_str(),
            manifest: JsonManifestDiscovery::from_outcome(&discovery.outcome),
            state_dir: JsonStateDir::from_probed(discovery.state_dir()),
        },
        diagnostics
            .iter()
            .copied()
            .map(JsonDiagnostic::from_domain)
            .collect(),
    );
    pretty_json(&envelope, "JSON info serialization failed")
}

/// Serializes an offline `validate` invocation using `schema_version: 2`.
pub fn render_validation(
    host: &HostContext,
    validation: &Validation,
    planned_exit: ExitCode,
) -> Result<String, String> {
    let envelope = JsonEnvelope::new(
        Some(CommandName::Validate.as_str()),
        planned_exit,
        host,
        None,
        JsonValidationBody {
            target_count: validation.target_count,
            groups: validation.groups.iter().map(GroupName::as_str).collect(),
        },
        validation
            .diagnostics
            .iter()
            .map(JsonDiagnostic::from_domain)
            .collect(),
    );
    pretty_json(&envelope, "JSON validation serialization failed")
}

/// Serializes a fatal, usage, interrupted, or partial-commit error envelope (`schema_version: 2`).
#[must_use]
pub fn render_failure(view: &FailureView<'_>, exit_code: ExitCode) -> String {
    let command = view.command.map(CommandName::as_str);
    let diagnostics: Vec<JsonDiagnostic<'_>> = view
        .diagnostics
        .iter()
        .map(JsonDiagnostic::from_domain)
        .collect();
    let encoded = if let Some(partial) = view.partial {
        let envelope = JsonEnvelope::new(
            command,
            exit_code,
            view.host,
            view.scope,
            JsonReconcileBody {
                mode: partial.mode.as_str(),
                summary: JsonSummary::from_summary(partial.summary()),
                entries: partial.items.iter().map(JsonEntry::from_item).collect(),
                next_steps: Vec::new(),
            },
            diagnostics,
        );
        serde_json::to_string_pretty(&envelope)
    } else {
        let envelope = JsonEnvelope::new(
            command,
            exit_code,
            view.host,
            view.scope,
            JsonEmptyBody {},
            diagnostics,
        );
        serde_json::to_string_pretty(&envelope)
    };
    encoded.map_or_else(
        |_| fallback_fatal_json(view.command, exit_code),
        |mut text| {
            text.push('\n');
            text
        },
    )
}

#[derive(Serialize)]
struct JsonEnvelope<'a, Body> {
    schema_version: u32,
    command: Option<&'static str>,
    exit_code: u8,
    outcome: &'static str,
    context: JsonContext<'a>,
    #[serde(flatten)]
    body: Body,
    diagnostics: Vec<JsonDiagnostic<'a>>,
}

impl<'a, Body> JsonEnvelope<'a, Body> {
    fn new(
        command: Option<&'static str>,
        exit_code: ExitCode,
        host: &'a HostContext,
        scope: Option<&'a Scope>,
        body: Body,
        diagnostics: Vec<JsonDiagnostic<'a>>,
    ) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            command,
            exit_code: exit_code.as_u8(),
            outcome: exit_code_outcome(exit_code),
            context: JsonContext::from_parts(host, scope),
            body,
            diagnostics,
        }
    }
}

#[derive(Serialize)]
struct JsonEmptyBody {}

#[derive(Serialize)]
struct JsonReconcileBody<'a> {
    mode: &'static str,
    summary: JsonSummary,
    entries: Vec<JsonEntry<'a>>,
    next_steps: Vec<JsonNextStep<'a>>,
}

#[derive(Serialize)]
struct JsonNextStep<'a> {
    action: &'static str,
    argv: &'a [String],
    command: &'a str,
}

impl<'a> JsonNextStep<'a> {
    fn from_step(step: &'a NextStep) -> Self {
        Self {
            action: step.action.as_str(),
            argv: &step.argv,
            command: &step.command,
        }
    }
}

#[derive(Serialize)]
struct JsonDiscoveryBody<'a> {
    host_state: &'static str,
    manifest: JsonManifestDiscovery<'a>,
    state_dir: JsonStateDir,
}

#[derive(Serialize)]
struct JsonValidationBody<'a> {
    target_count: usize,
    groups: Vec<&'a str>,
}

#[derive(Serialize)]
struct JsonContext<'a> {
    home: Option<JsonResolvedPath<'a>>,
    manifest: Option<JsonResolvedPath<'a>>,
    state_dir: Option<JsonResolvedPath<'a>>,
    scope: Option<JsonScope<'a>>,
}

impl<'a> JsonContext<'a> {
    fn from_parts(host: &'a HostContext, scope: Option<&'a Scope>) -> Self {
        Self {
            home: host
                .home
                .as_ref()
                .map(|resolved| JsonResolvedPath::new(resolved.value.as_path(), resolved.source)),
            manifest: host
                .manifest
                .as_ref()
                .map(|resolved| JsonResolvedPath::new(resolved.value.as_path(), resolved.source)),
            state_dir: host
                .state_dir
                .as_ref()
                .map(|resolved| JsonResolvedPath::new(resolved.value.as_path(), resolved.source)),
            scope: scope.map(JsonScope::from_scope),
        }
    }
}

#[derive(Serialize)]
struct JsonResolvedPath<'a> {
    path: Cow<'a, str>,
    source: &'static str,
}

impl<'a> JsonResolvedPath<'a> {
    fn new(path: &'a Path, source: PathSource) -> Self {
        Self {
            path: path.to_string_lossy(),
            source: source.as_str(),
        }
    }
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum JsonScope<'a> {
    All,
    Selected { selectors: Vec<JsonSelector<'a>> },
}

impl<'a> JsonScope<'a> {
    fn from_scope(scope: &'a Scope) -> Self {
        match scope {
            Scope::All => Self::All,
            Scope::Selected(selected) => Self::Selected {
                selectors: selected
                    .as_slice()
                    .iter()
                    .map(JsonSelector::from_selector)
                    .collect(),
            },
        }
    }
}

#[derive(Serialize)]
struct JsonSummary {
    verdict: &'static str,
    counts: JsonCounts,
}

impl JsonSummary {
    const fn from_summary(summary: PlanSummary) -> Self {
        Self {
            verdict: summary.verdict.as_str(),
            counts: JsonCounts::from_counts(summary.counts),
        }
    }
}

#[derive(Serialize)]
struct JsonCounts {
    total: usize,
    converged: usize,
    pending: usize,
    drifted: usize,
    retired: usize,
    target_mutations: usize,
    housekeeping: usize,
    blocked: usize,
}

impl JsonCounts {
    const fn from_counts(counts: PlanCounts) -> Self {
        Self {
            total: counts.total,
            converged: counts.converged,
            pending: counts.pending,
            drifted: counts.drifted,
            retired: counts.retired,
            target_mutations: counts.target_mutations,
            housekeeping: counts.housekeeping,
            blocked: counts.blocked,
        }
    }
}

#[derive(Serialize)]
struct JsonEntry<'a> {
    target: JsonTarget<'a>,
    condition: JsonCondition<'a>,
    action: JsonAction<'a>,
    result: JsonEntryResult<'a>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    active_ignores: Vec<JsonDriftIgnore<'a>>,
}

impl<'a> JsonEntry<'a> {
    fn from_item(executed: &'a ExecutedItem) -> Self {
        Self {
            target: JsonTarget::from_id(&executed.target),
            condition: JsonCondition::from_condition(&executed.condition),
            action: JsonAction::from_action(&executed.action),
            result: JsonEntryResult::from_result(&executed.result),
            active_ignores: executed
                .active_ignores
                .iter()
                .map(JsonDriftIgnore::from_ignore)
                .collect(),
        }
    }
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum JsonDriftIgnore<'a> {
    SetAdd {
        pointer: &'a str,
        value: JsonVal<'a>,
    },
    SetRemove {
        pointer: &'a str,
        value: JsonVal<'a>,
    },
    Value {
        pointer: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        desired: Option<JsonVal<'a>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        live: Option<JsonVal<'a>>,
    },
}

impl<'a> JsonDriftIgnore<'a> {
    fn from_ignore(ignore: &'a DriftIgnore) -> Self {
        let pointer = ignore.pointer();
        match ignore.kind() {
            DriftIgnoreKind::SetAdd(value) => Self::SetAdd {
                pointer,
                value: JsonVal(value),
            },
            DriftIgnoreKind::SetRemove(value) => Self::SetRemove {
                pointer,
                value: JsonVal(value),
            },
            DriftIgnoreKind::Value { desired, live } => Self::Value {
                pointer,
                desired: desired.as_ref().map(JsonVal),
                live: live.as_ref().map(JsonVal),
            },
        }
    }
}

#[derive(Serialize)]
struct JsonTarget<'a> {
    key: &'a str,
    path: &'a str,
    group: Option<&'a str>,
    retired: bool,
}

impl<'a> JsonTarget<'a> {
    fn from_id(id: &'a TargetId) -> Self {
        Self {
            key: id.key.as_str(),
            path: id.path.as_str(),
            group: id.group.as_ref().map(GroupName::as_str),
            retired: id.retired,
        }
    }
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum JsonCondition<'a> {
    Converged,
    Pending { change: JsonChange<'a> },
    Drifted { drift: JsonDrift<'a> },
}

impl<'a> JsonCondition<'a> {
    fn from_condition(condition: &'a Condition) -> Self {
        match condition {
            Condition::Converged => Self::Converged,
            Condition::Pending(change) => Self::Pending {
                change: JsonChange::from_change(change),
            },
            Condition::Drifted(drift) => Self::Drifted {
                drift: JsonDrift::from_drift(drift),
            },
        }
    }
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum JsonChange<'a> {
    Create,
    RetireSymlink,
    Chmod { from: String, to: String },
    Update { patch: Vec<JsonPatchOp<'a>> },
    Unlink,
    DropBaseline { reason: &'static str },
}

impl<'a> JsonChange<'a> {
    fn from_change(change: &'a Change) -> Self {
        match change {
            Change::Create => Self::Create,
            Change::RetireSymlink => Self::RetireSymlink,
            Change::Chmod { from, to } => Self::Chmod {
                from: from.format_octal(),
                to: to.format_octal(),
            },
            Change::Update(patch) => Self::Update {
                patch: patch.as_slice().iter().map(JsonPatchOp::from_op).collect(),
            },
            Change::Unlink => Self::Unlink,
            Change::DropBaseline(reason) => Self::DropBaseline {
                reason: reason.as_str(),
            },
        }
    }
}

#[derive(Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum JsonPatchOp<'a> {
    Add {
        pointer: &'a str,
        value: JsonVal<'a>,
    },
    Remove {
        pointer: &'a str,
        old: JsonVal<'a>,
    },
    Replace {
        pointer: &'a str,
        old: JsonVal<'a>,
        new: JsonVal<'a>,
    },
}

impl<'a> JsonPatchOp<'a> {
    const fn from_op(op: &'a PatchOp) -> Self {
        match op {
            PatchOp::Add { pointer, value } => Self::Add {
                pointer: pointer.as_str(),
                value: JsonVal(value),
            },
            PatchOp::Remove { pointer, old } => Self::Remove {
                pointer: pointer.as_str(),
                old: JsonVal(old),
            },
            PatchOp::Replace { pointer, old, new } => Self::Replace {
                pointer: pointer.as_str(),
                old: JsonVal(old),
                new: JsonVal(new),
            },
        }
    }
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum JsonDrift<'a> {
    Structural {
        conflicts: Vec<JsonConflictEntry<'a>>,
    },
    ParseError {
        message: &'a str,
    },
    AmbiguousAlias {
        pointer: &'a str,
        canonical: &'a str,
        alias: &'a str,
    },
    NonMappingAncestor {
        pointer: &'a str,
    },
}

impl<'a> JsonDrift<'a> {
    fn from_drift(drift: &'a Drift) -> Self {
        match drift {
            Drift::Structural(conflict) => Self::Structural {
                conflicts: conflict
                    .as_slice()
                    .iter()
                    .map(JsonConflictEntry::from_entry)
                    .collect(),
            },
            Drift::ParseError(message) => Self::ParseError { message },
            Drift::AmbiguousAlias(conflict) => Self::AmbiguousAlias {
                pointer: &conflict.pointer,
                canonical: &conflict.canonical,
                alias: &conflict.alias,
            },
            Drift::NonMappingAncestor { pointer } => Self::NonMappingAncestor { pointer },
        }
    }
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum JsonConflictEntry<'a> {
    Value {
        pointer: &'a str,
        base_covered: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        base: Option<JsonVal<'a>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        desired: Option<JsonVal<'a>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        live: Option<JsonVal<'a>>,
    },
    Set {
        pointer: &'a str,
        base_covered: bool,
        missing: Vec<JsonVal<'a>>,
        extra: Vec<JsonVal<'a>>,
    },
}

impl<'a> JsonConflictEntry<'a> {
    fn from_entry(entry: &'a ConflictEntry) -> Self {
        match entry {
            ConflictEntry::Value {
                pointer,
                base,
                desired,
                live,
            } => {
                let (base_covered, base) = match base {
                    BaseObservation::Uncovered => (false, None),
                    BaseObservation::Absent => (true, None),
                    BaseObservation::Present(value) => (true, Some(JsonVal(value))),
                };
                Self::Value {
                    pointer,
                    base_covered,
                    base,
                    desired: desired.as_ref().map(JsonVal),
                    live: live.as_ref().map(JsonVal),
                }
            }
            ConflictEntry::Set {
                pointer,
                base_covered,
                missing,
                extra,
            } => Self::Set {
                pointer,
                base_covered: *base_covered,
                missing: missing.iter().map(JsonVal).collect(),
                extra: extra.iter().map(JsonVal).collect(),
            },
        }
    }
}

struct JsonVal<'a>(&'a Val);

impl Serialize for JsonVal<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            Val::Null => serializer.serialize_unit(),
            Val::Bool(flag) => serializer.serialize_bool(*flag),
            Val::Int(integer) => match integer.to_repr() {
                IntRepr::Negative(number) => serializer.serialize_i64(number),
                IntRepr::NonNegative(number) => serializer.serialize_u64(number),
            },
            Val::Float(float) => serializer.serialize_f64(float.get()),
            Val::String(text) => serializer.serialize_str(text),
            Val::Datetime(temporal) => serializer.serialize_str(temporal.as_str()),
            Val::Array(items) => {
                let mut seq = serializer.serialize_seq(Some(items.len()))?;
                for item in items {
                    seq.serialize_element(&Self(item))?;
                }
                seq.end()
            }
            Val::Map(entries) => {
                let mut map = serializer.serialize_map(Some(entries.len()))?;
                for (key, value) in entries {
                    map.serialize_entry(key, &Self(value))?;
                }
                map.end()
            }
        }
    }
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum JsonAction<'a> {
    None,
    Baseline {
        baseline: JsonBaselineAction<'a>,
    },
    Target {
        op: &'static str,
        backup: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        baseline: Option<JsonBaselineAction<'a>>,
    },
    Blocked,
}

impl<'a> JsonAction<'a> {
    fn from_action(action: &'a ExecutedAction) -> Self {
        match action {
            ExecutedAction::None => Self::None,
            ExecutedAction::Baseline(baseline) => Self::Baseline {
                baseline: JsonBaselineAction::from_summary(baseline),
            },
            ExecutedAction::Target {
                kind,
                backup,
                baseline,
            } => Self::Target {
                op: kind.as_str(),
                backup: *backup,
                baseline: baseline.as_ref().map(JsonBaselineAction::from_summary),
            },
            ExecutedAction::Blocked => Self::Blocked,
        }
    }
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum JsonBaselineAction<'a> {
    Upsert,
    Remove { key: &'a str },
    Migrate { remove_key: &'a str },
}

impl<'a> JsonBaselineAction<'a> {
    fn from_summary(summary: &'a BaselineActionSummary) -> Self {
        match summary {
            BaselineActionSummary::Upsert => Self::Upsert,
            BaselineActionSummary::Remove(key) => Self::Remove { key: key.as_str() },
            BaselineActionSummary::Migrate { remove, .. } => Self::Migrate {
                remove_key: remove.as_str(),
            },
        }
    }
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum JsonEntryResult<'a> {
    NotAttempted,
    Applied,
    Partial {
        #[serde(skip_serializing_if = "Option::is_none")]
        diagnostic: Option<JsonDiagnostic<'a>>,
    },
    Failed {
        diagnostic: JsonDiagnostic<'a>,
    },
}

impl<'a> JsonEntryResult<'a> {
    fn from_result(result: &'a EntryResult) -> Self {
        match result {
            EntryResult::NotAttempted => Self::NotAttempted,
            EntryResult::Applied => Self::Applied,
            EntryResult::Partial { diagnostic } => Self::Partial {
                diagnostic: diagnostic.as_ref().map(JsonDiagnostic::from_domain),
            },
            EntryResult::Failed(diagnostic) => Self::Failed {
                diagnostic: JsonDiagnostic::from_domain(diagnostic),
            },
        }
    }
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum JsonManifestDiscovery<'a> {
    Missing,
    Defective {
        defect: &'static str,
    },
    Valid {
        target_count: usize,
        groups: Vec<&'a str>,
    },
}

impl<'a> JsonManifestDiscovery<'a> {
    fn from_outcome(outcome: &'a DiscoveryOutcome) -> Self {
        match outcome {
            DiscoveryOutcome::Missing { .. } => Self::Missing,
            DiscoveryOutcome::DefectiveManifest { defect, .. } => Self::Defective {
                defect: defect.as_str(),
            },
            DiscoveryOutcome::Valid { summary, .. } => Self::Valid {
                target_count: summary.target_count,
                groups: summary.groups.iter().map(GroupName::as_str).collect(),
            },
        }
    }
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum JsonStateDir {
    Unknown { reason: &'static str },
    Probed { health: &'static str },
}

impl JsonStateDir {
    const fn from_probed(probed: Option<&ProbedStateDir>) -> Self {
        match probed {
            None => Self::Unknown {
                reason: HostState::InvalidManifest.as_str(),
            },
            Some(probed) => Self::Probed {
                health: probed.health.as_str(),
            },
        }
    }
}

#[derive(Serialize)]
struct JsonDiagnostic<'a> {
    code: &'static str,
    subject: JsonDiagnosticSubject<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pointer: Option<&'a str>,
    message: &'a str,
}

impl<'a> JsonDiagnostic<'a> {
    fn from_domain(diagnostic: &'a Diagnostic) -> Self {
        Self {
            code: diagnostic.code.as_str(),
            subject: JsonDiagnosticSubject::from_subject(&diagnostic.subject),
            pointer: diagnostic.pointer.as_deref(),
            message: &diagnostic.message,
        }
    }
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum JsonDiagnosticSubject<'a> {
    Invocation,
    Home,
    Manifest,
    ManifestEntry {
        index: usize,
        #[serde(skip_serializing_if = "Option::is_none")]
        path: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        key: Option<&'a str>,
    },
    StateDir,
    Target {
        path: &'a str,
    },
    Baseline {
        key: &'a str,
    },
    Selector {
        selector: JsonSelector<'a>,
    },
}

impl<'a> JsonDiagnosticSubject<'a> {
    fn from_subject(subject: &'a DiagnosticSubject) -> Self {
        match subject {
            DiagnosticSubject::Invocation => Self::Invocation,
            DiagnosticSubject::Home => Self::Home,
            DiagnosticSubject::Manifest => Self::Manifest,
            DiagnosticSubject::ManifestEntry { index, path, key } => Self::ManifestEntry {
                index: *index,
                path: path.as_ref().map(crate::domain::RelPath::as_str),
                key: key.as_ref().map(StateKey::as_str),
            },
            DiagnosticSubject::StateDir => Self::StateDir,
            DiagnosticSubject::Target { path } => Self::Target {
                path: path.as_str(),
            },
            DiagnosticSubject::Baseline { key } => Self::Baseline { key: key.as_str() },
            DiagnosticSubject::Selector(selector) => Self::Selector {
                selector: JsonSelector::from_selector(selector),
            },
        }
    }
}

#[derive(Serialize)]
struct JsonSelector<'a> {
    kind: &'static str,
    value: Cow<'a, str>,
}

impl<'a> JsonSelector<'a> {
    fn from_selector(selector: &'a TargetSelector) -> Self {
        match selector {
            TargetSelector::Exact(path) => Self {
                kind: "exact",
                value: Cow::Borrowed(path.as_str()),
            },
            TargetSelector::Under(path) => Self {
                kind: "under",
                value: Cow::Owned(format!("{}/", path.as_str())),
            },
            TargetSelector::Key(key) => Self {
                kind: "key",
                value: Cow::Borrowed(key.as_str()),
            },
            TargetSelector::Group(group) => Self {
                kind: "group",
                value: Cow::Borrowed(group.as_str()),
            },
        }
    }
}

fn pretty_json<T: Serialize>(value: &T, context: &str) -> Result<String, String> {
    let mut rendered =
        serde_json::to_string_pretty(value).map_err(|error| format!("{context}: {error}"))?;
    rendered.push('\n');
    Ok(rendered)
}

fn fallback_fatal_json(command: Option<CommandName>, exit_code: ExitCode) -> String {
    let code = exit_code.as_u8();
    let outcome = exit_code_outcome(exit_code);
    let io_code = DiagnosticCode::Io.as_str();
    let command_json = command.map_or_else(
        || "null".to_owned(),
        |name| format!("\"{}\"", name.as_str()),
    );
    let diagnostics_json = if exit_code == ExitCode::Interrupted {
        let interrupted_code = DiagnosticCode::Interrupted.as_str();
        format!(
            "[{{\"code\":\"{interrupted_code}\",\"subject\":{{\"kind\":\"invocation\"}},\"message\":\"interrupted\"}},{{\"code\":\"{io_code}\",\"subject\":{{\"kind\":\"invocation\"}},\"message\":\"JSON serialization failed\"}}]"
        )
    } else {
        format!(
            "[{{\"code\":\"{io_code}\",\"subject\":{{\"kind\":\"invocation\"}},\"message\":\"JSON serialization failed\"}}]"
        )
    };
    format!(
        "{{\"schema_version\":{SCHEMA_VERSION},\"command\":{command_json},\"exit_code\":{code},\"outcome\":\"{outcome}\",\"context\":{{\"home\":null,\"manifest\":null,\"state_dir\":null,\"scope\":null}},\"diagnostics\":{diagnostics_json}}}\n"
    )
}

const fn exit_code_outcome(exit_code: ExitCode) -> &'static str {
    match exit_code {
        ExitCode::Clean => OUTCOME_OK,
        ExitCode::Drift => OUTCOME_DRIFT,
        ExitCode::Fatal => OUTCOME_ERROR,
        ExitCode::PendingWrites => OUTCOME_PENDING,
        ExitCode::Interrupted => OUTCOME_INTERRUPTED,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::path::PathBuf;

    use serde_json::Value as JsonValue;

    use super::*;
    use crate::analysis::StateDirHealth;
    use crate::diff::Patch;
    use crate::domain::{AbsDir, RelPath, Val};
    use crate::locate::Resolved;
    use crate::plan::{Conflict, ExecutedPlan, ExecutionMode, TargetOpKind};
    use crate::report::Verb;

    fn object_keys(value: &JsonValue) -> BTreeSet<String> {
        value.as_object().unwrap().keys().cloned().collect()
    }

    #[test]
    fn conflict_omits_absent_sides_preserves_literal_null_and_per_entry_base_covered() {
        let conflict = Conflict::from_entries(vec![
            ConflictEntry::Value {
                pointer: "/absent".to_owned(),
                base: BaseObservation::Absent,
                desired: Some(Val::Bool(true)),
                live: Some(Val::Bool(false)),
            },
            ConflictEntry::Value {
                pointer: "/nullable".to_owned(),
                base: BaseObservation::Uncovered,
                desired: Some(Val::Null),
                live: None,
            },
            ConflictEntry::Value {
                pointer: "/presentNull".to_owned(),
                base: BaseObservation::Present(Val::Null),
                desired: Some(Val::Bool(true)),
                live: Some(Val::Bool(false)),
            },
            ConflictEntry::Set {
                pointer: "/allow".to_owned(),
                base_covered: true,
                missing: vec![Val::String("a".to_owned())],
                extra: vec![Val::String("x".to_owned())],
            },
        ]);
        let executed = ExecutedPlan {
            mode: ExecutionMode::Inspect,
            items: vec![
                ExecutedItem {
                    target: TargetId {
                        path: RelPath::parse("a.json").unwrap(),
                        key: StateKey::parse("a").unwrap(),
                        group: None,
                        retired: false,
                    },
                    condition: Condition::Drifted(Drift::Structural(conflict)),
                    action: ExecutedAction::Blocked,
                    result: EntryResult::NotAttempted,
                    active_ignores: Vec::new(),
                    stored_ignore_count: 0,
                    ignore_eligible: false,
                },
                ExecutedItem {
                    target: TargetId {
                        path: RelPath::parse("b.json").unwrap(),
                        key: StateKey::parse("b").unwrap(),
                        group: None,
                        retired: false,
                    },
                    condition: Condition::Drifted(Drift::NonMappingAncestor {
                        pointer: "/u".to_owned(),
                    }),
                    action: ExecutedAction::Blocked,
                    result: EntryResult::NotAttempted,
                    active_ignores: Vec::new(),
                    stored_ignore_count: 0,
                    ignore_eligible: false,
                },
            ],
        };
        let host = HostContext::default();
        let summary = executed.summary();
        let raw = render_reconcile(
            &ReconcileView {
                verb: Verb::Check,
                host: &host,
                scope: &Scope::All,
                executed: &executed,
                next_steps: &[],
            },
            &summary,
            ExitCode::Drift,
        )
        .unwrap();
        let parsed: JsonValue = serde_json::from_str(&raw).unwrap();
        let drift = &parsed["entries"][0]["condition"]["drift"];
        let obstructed_drift = &parsed["entries"][1]["condition"]["drift"];

        assert_eq!(parsed["outcome"], "drift");
        assert_eq!(
            *drift,
            serde_json::json!({
                "kind": "structural",
                "conflicts": [
                    { "kind": "value", "pointer": "/absent", "base_covered": true, "desired": true, "live": false },
                    { "kind": "value", "pointer": "/nullable", "base_covered": false, "desired": null },
                    { "kind": "value", "pointer": "/presentNull", "base_covered": true, "base": null, "desired": true, "live": false },
                    { "kind": "set", "pointer": "/allow", "base_covered": true, "missing": ["a"], "extra": ["x"] },
                ],
            })
        );
        assert_eq!(
            *obstructed_drift,
            serde_json::json!({ "kind": "non_mapping_ancestor", "pointer": "/u" })
        );
    }

    #[test]
    fn patch_uses_tagged_forward_ops_and_partial_failure_preserves_entries() {
        let patch = Patch::from_ops(vec![PatchOp::Add {
            pointer: "/nullKey".to_owned(),
            value: Val::Null,
        }]);
        let failure_diagnostic = Diagnostic::new(
            DiagnosticCode::Conflict,
            DiagnosticSubject::Target {
                path: RelPath::parse("b.json").unwrap(),
            },
            "changed concurrently",
        );
        let partial = ExecutedPlan {
            mode: ExecutionMode::Execute,
            items: vec![
                ExecutedItem {
                    target: TargetId {
                        path: RelPath::parse("a.json").unwrap(),
                        key: StateKey::parse("a").unwrap(),
                        group: None,
                        retired: false,
                    },
                    condition: Condition::Pending(Change::Update(patch)),
                    action: ExecutedAction::Target {
                        kind: TargetOpKind::Create,
                        backup: false,
                        baseline: None,
                    },
                    result: EntryResult::Partial { diagnostic: None },
                    active_ignores: Vec::new(),
                    stored_ignore_count: 0,
                    ignore_eligible: false,
                },
                ExecutedItem {
                    target: TargetId {
                        path: RelPath::parse("b.json").unwrap(),
                        key: StateKey::parse("b").unwrap(),
                        group: None,
                        retired: false,
                    },
                    condition: Condition::Pending(Change::Create),
                    action: ExecutedAction::Target {
                        kind: TargetOpKind::Create,
                        backup: false,
                        baseline: None,
                    },
                    result: EntryResult::Failed(failure_diagnostic.clone()),
                    active_ignores: Vec::new(),
                    stored_ignore_count: 0,
                    ignore_eligible: false,
                },
            ],
        };
        let host = HostContext::default();
        let raw = render_failure(
            &FailureView {
                command: Some(CommandName::Reconcile(Verb::Apply)),
                host: &host,
                scope: Some(&Scope::All),
                diagnostics: &[failure_diagnostic],
                partial: Some(&partial),
            },
            ExitCode::Fatal,
        );
        let parsed: JsonValue = serde_json::from_str(&raw).unwrap();

        assert_eq!(parsed["outcome"], "error");
        assert_eq!(
            parsed["entries"][0]["condition"]["change"]["patch"][0]["op"],
            "add"
        );
        assert_eq!(parsed["entries"][0]["result"]["kind"], "partial");
        assert_eq!(parsed["entries"][1]["result"]["kind"], "failed");
    }

    #[test]
    fn fallback_fatal_json_matches_render_failure_schema_and_interrupted_codes() {
        let host = HostContext::default();
        let interrupted = [Diagnostic::interrupted(DiagnosticSubject::Invocation)];
        let rendered: JsonValue = serde_json::from_str(&render_failure(
            &FailureView::invocation(
                Some(CommandName::Reconcile(Verb::Apply)),
                &host,
                &interrupted,
            ),
            ExitCode::Interrupted,
        ))
        .unwrap();
        let fallback: JsonValue = serde_json::from_str(&fallback_fatal_json(
            Some(CommandName::Reconcile(Verb::Apply)),
            ExitCode::Interrupted,
        ))
        .unwrap();

        assert_eq!(object_keys(&fallback), object_keys(&rendered));
        assert_eq!(
            object_keys(&fallback["context"]),
            object_keys(&rendered["context"])
        );
        assert_eq!(
            object_keys(&fallback["diagnostics"][0]),
            object_keys(&rendered["diagnostics"][0])
        );
        assert_eq!(fallback["diagnostics"][0]["code"], "interrupted");
    }

    #[test]
    fn action_serializes_tagged_baseline_and_discovery_flattens_state_dir_health() {
        let migrate = BaselineActionSummary::Migrate {
            upsert: StateKey::parse("new").unwrap(),
            remove: StateKey::parse("old").unwrap(),
        };
        let baseline_action =
            serde_json::to_value(JsonAction::from_action(&ExecutedAction::Baseline(migrate)))
                .unwrap();
        let target_action =
            serde_json::to_value(JsonAction::from_action(&ExecutedAction::Target {
                kind: TargetOpKind::Create,
                backup: false,
                baseline: None,
            }))
            .unwrap();
        let discovery = Discovery {
            home: Resolved {
                value: AbsDir::parse(Path::new("/tmp/h")).unwrap(),
                source: PathSource::CliFlag,
            },
            manifest: Resolved {
                value: PathBuf::from("/tmp/m.json"),
                source: PathSource::CliFlag,
            },
            outcome: DiscoveryOutcome::Missing {
                state_dir: ProbedStateDir {
                    location: Resolved {
                        value: AbsDir::parse(Path::new("/tmp/s")).unwrap(),
                        source: PathSource::CliFlag,
                    },
                    health: StateDirHealth::Missing,
                },
            },
        };
        let host = discovery.host_context();
        let info_json: JsonValue = serde_json::from_str(
            &render_discovery(&discovery, &host, &[], ExitCode::Clean).unwrap(),
        )
        .unwrap();

        assert_eq!(baseline_action["baseline"]["kind"], "migrate");
        assert_eq!(baseline_action["baseline"]["remove_key"], "old");
        assert!(target_action.get("baseline").is_none());
        assert_eq!(info_json["state_dir"]["health"], "missing");
    }
}
