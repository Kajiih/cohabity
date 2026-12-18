//! Concise human-readable plain-text summaries, forward patches, 3-way conflicts, and diagnostics.

use std::borrow::Cow;
use std::fmt::Write as _;

use crate::analysis::{Discovery, DiscoveryOutcome, HostState, Validation};
use crate::diff::PatchOp;
use crate::domain::{Diagnostic, DriftIgnore, DriftIgnoreKind, GroupName, Val};
use crate::plan::{
    BaseObservation, BaselineActionSummary, Change, Condition, ConflictEntry, Drift, DropReason,
    EntryResult, ExecutedAction, ExecutedItem, ExecutedPlan, Verdict,
};

use super::{FailureView, NextStep, NextStepAction, ReconcileView, Verb, Verbosity};

const PREVIEW_CHAR_LIMIT: usize = 88;
const TRUNCATION_SUFFIX: &str = "...";
const LIST_SEPARATOR: &str = ", ";
const ROOT_POINTER_LABEL: &str = "<root>";
const ABSENT_VALUE_LABEL: &str = "<absent>";
const PREFIX_ORPHAN: &str = "orphan ";
const SUFFIX_BACKUP_0600: &str = " (0600 backup)";

/// Formats a reconciliation run for humans according to `view.verb` and `verbosity`.
#[must_use]
pub fn render_reconcile(view: &ReconcileView<'_>, verbosity: Verbosity) -> String {
    match view.verb {
        Verb::Check => render_check(view, verbosity),
        Verb::Diff => render_diff(view, verbosity),
        Verb::Ignore => render_ignore(view, verbosity),
        Verb::Status | Verb::Apply | Verb::Reset => render_standard(view, verbosity),
    }
}

/// Formats healthy `cohabity info` output as stable `key: value` lines.
#[must_use]
pub fn render_discovery_ok(discovery: &Discovery, verbosity: Verbosity) -> String {
    if verbosity == Verbosity::Quiet {
        return String::new();
    }
    let mut out = String::new();
    let _ = writeln!(out, "host_state: {}", discovery.host_state().as_str());
    let _ = writeln!(
        out,
        "home_dir: {}",
        discovery.home.value.as_path().display()
    );
    let manifest_detail = match &discovery.outcome {
        DiscoveryOutcome::Missing { .. } => "missing".to_owned(),
        DiscoveryOutcome::Valid { summary, .. } if summary.target_count == 1 => {
            "valid, 1 target".to_owned()
        }
        DiscoveryOutcome::Valid { summary, .. } => {
            format!("valid, {} targets", summary.target_count)
        }
        DiscoveryOutcome::DefectiveManifest { defect, .. } => defect.as_str().to_owned(),
    };
    let _ = writeln!(
        out,
        "manifest: {} ({manifest_detail})",
        discovery.manifest.value.display()
    );
    match discovery.state_dir() {
        Some(probed) => {
            let _ = writeln!(
                out,
                "state_dir: {} ({})",
                probed.location.value.as_path().display(),
                probed.health.as_str(),
            );
        }
        None => {
            let _ = writeln!(
                out,
                "state_dir: (unknown: {})",
                HostState::InvalidManifest.as_str()
            );
        }
    }
    if let DiscoveryOutcome::Valid { summary, .. } = &discovery.outcome
        && !summary.groups.is_empty()
    {
        let joined = summary
            .groups
            .iter()
            .map(GroupName::as_str)
            .collect::<Vec<_>>()
            .join(LIST_SEPARATOR);
        let _ = writeln!(out, "groups: {joined}");
    }
    out
}

/// Formats successful `cohabity validate` output for stdout.
#[must_use]
pub fn render_validation_ok(validation: &Validation, verbosity: Verbosity) -> String {
    if verbosity == Verbosity::Quiet {
        return String::new();
    }
    match validation.target_count {
        1 => "Manifest valid (1 target).\n".to_owned(),
        count => format!("Manifest valid ({count} targets).\n"),
    }
}

/// Formats structured diagnostics consistently as `error[<code>]: <message>` (with optional pointer).
#[must_use]
pub fn render_diagnostics<'a>(diagnostics: impl IntoIterator<Item = &'a Diagnostic>) -> String {
    let mut out = String::new();
    for diagnostic in diagnostics {
        match diagnostic.pointer.as_deref() {
            Some(pointer) => {
                let _ = writeln!(
                    out,
                    "error[{}]: {} ({})",
                    diagnostic.code.as_str(),
                    diagnostic.message,
                    display_pointer(pointer),
                );
            }
            None => {
                let _ = writeln!(
                    out,
                    "error[{}]: {}",
                    diagnostic.code.as_str(),
                    diagnostic.message,
                );
            }
        }
    }
    out
}

/// Formats a fatal, usage, or mid-commit failure including any partial commit progress.
#[must_use]
pub fn render_failure(view: &FailureView<'_>) -> String {
    let mut out = render_diagnostics(view.diagnostics);
    if let Some(partial) = view.partial {
        append_partial_summary(&mut out, partial);
    }
    out
}

fn render_check(view: &ReconcileView<'_>, verbosity: Verbosity) -> String {
    if view.executed.summary().verdict != Verdict::Drift && verbosity != Verbosity::Verbose {
        return String::new();
    }
    let mut out = String::new();
    for executed in &view.executed.items {
        if verbosity == Verbosity::Verbose || matches!(executed.condition, Condition::Drifted(_)) {
            append_executed_item(&mut out, executed);
        }
    }
    append_next_steps(&mut out, view.next_steps);
    out
}

fn render_diff(view: &ReconcileView<'_>, verbosity: Verbosity) -> String {
    let mut out = String::new();
    let show_pending = verbosity != Verbosity::Quiet;
    let show_all = verbosity == Verbosity::Verbose;

    for executed in &view.executed.items {
        let path = executed.target.path.as_str();
        let has_ignores = !executed.active_ignores.is_empty();
        let mut printed_header = false;
        match &executed.condition {
            Condition::Drifted(drift) => {
                append_blocked_drift(
                    &mut out,
                    path,
                    drift,
                    executed.target.retired,
                    executed.active_ignores.len(),
                );
                printed_header = true;
            }
            Condition::Pending(change) if !executed.action.is_target() && show_all => {
                let _ = writeln!(out, "{path}: {}", pending_change_noun(change));
                printed_header = true;
            }
            Condition::Pending(change) if show_pending && executed.action.is_target() => {
                let _ = writeln!(out, "{path}: {}", pending_change_noun(change));
                if let Change::Update(forward_patch) = change {
                    for patch_op in forward_patch.as_slice() {
                        append_patch_line(&mut out, patch_op);
                    }
                }
                printed_header = true;
            }
            Condition::Converged if show_all => {
                append_converged_item(
                    &mut out,
                    path,
                    &executed.action,
                    false,
                    executed.active_ignores.len(),
                );
                printed_header = true;
            }
            Condition::Converged | Condition::Pending(_) => {}
        }
        if show_pending && has_ignores {
            if !printed_header {
                let count = executed.active_ignores.len();
                let _ = writeln!(out, "{path}: {} ({count} ignored)", Verdict::Clean.as_str());
            }
            append_active_ignore_lines(&mut out, &executed.active_ignores);
        }
    }

    append_next_steps(&mut out, view.next_steps);
    out
}

fn render_ignore(view: &ReconcileView<'_>, verbosity: Verbosity) -> String {
    if verbosity == Verbosity::Quiet {
        return String::new();
    }
    let mut out = String::new();
    for executed in &view.executed.items {
        let path = executed.target.path.as_str();
        let applied = matches!(executed.result, EntryResult::Applied);
        let active = executed.active_ignores.len();
        let stored = executed.stored_ignore_count;
        let changed = matches!(executed.action, ExecutedAction::Baseline(_));
        let converged = matches!(executed.condition, Condition::Converged);
        let count_note = if active == stored {
            format!("{active} ignored")
        } else {
            format!("{stored} stored")
        };
        let summary = match (changed, applied, stored, converged) {
            (true, true, 0, _) => "ignores cleared".to_owned(),
            (true, true, _, _) => format!("ignores updated ({count_note})"),
            (true, false, 0, _) => "pending ignore clear".to_owned(),
            (true, false, _, _) => format!("pending ignore update ({count_note})"),
            (false, _, 0, true) => "clean".to_owned(),
            (false, _, _, true) => format!("clean ({count_note})"),
            (false, _, 0, false) => "unchanged".to_owned(),
            (false, _, _, false) => format!("unchanged ({count_note})"),
        };
        let _ = writeln!(out, "{path}: {summary}");
        if let Condition::Drifted(drift) = &executed.condition {
            append_drift_detail(&mut out, drift, executed.target.retired);
        }
    }
    out
}

fn render_standard(view: &ReconcileView<'_>, verbosity: Verbosity) -> String {
    let mut out = String::new();
    let mut rendered_any = false;

    for executed in &view.executed.items {
        let should_render = match verbosity {
            Verbosity::Verbose => true,
            Verbosity::Normal => {
                !matches!(executed.condition, Condition::Converged)
                    || !executed.active_ignores.is_empty()
            }
            Verbosity::Quiet => {
                matches!(executed.condition, Condition::Drifted(_))
                    && !matches!(executed.result, EntryResult::Applied)
            }
        };
        if !should_render {
            continue;
        }
        append_executed_item(&mut out, executed);
        rendered_any = true;
    }

    if !rendered_any && verbosity != Verbosity::Quiet {
        let active_count = view
            .executed
            .items
            .iter()
            .filter(|executed| !executed.target.retired)
            .count();
        match active_count {
            0 => {
                let _ = writeln!(out, "No managed targets.");
            }
            1 => {
                let _ = writeln!(out, "All 1 target clean.");
            }
            total => {
                let _ = writeln!(out, "All {total} targets clean.");
            }
        }
    }

    append_next_steps(&mut out, view.next_steps);
    out
}

fn append_partial_summary(out: &mut String, partial: &ExecutedPlan) {
    let mut skipped_targets = 0usize;
    let mut skipped_baselines = 0usize;
    for executed in &partial.items {
        let path = executed.target.path.as_str();
        match &executed.result {
            EntryResult::Applied => {
                let _ = writeln!(out, "  applied: {path}");
            }
            EntryResult::Partial {
                diagnostic: Some(diagnostic),
            } => {
                let _ = writeln!(out, "  partial: {path} ({})", diagnostic.code.as_str());
            }
            EntryResult::Partial { diagnostic: None } => {
                let _ = writeln!(out, "  partial: {path} (baseline incomplete)");
            }
            EntryResult::Failed(diagnostic) => {
                let _ = writeln!(out, "  failed: {path} ({})", diagnostic.code.as_str());
            }
            EntryResult::NotAttempted => match &executed.action {
                ExecutedAction::Target { .. } => skipped_targets += 1,
                ExecutedAction::Baseline(_) => skipped_baselines += 1,
                ExecutedAction::None | ExecutedAction::Blocked => {}
            },
        }
    }
    if skipped_targets > 0 {
        let _ = writeln!(out, "  not attempted: {skipped_targets} target(s)");
    }
    if skipped_baselines > 0 {
        let _ = writeln!(out, "  not attempted: {skipped_baselines} baseline(s)");
    }
}

fn append_executed_item(out: &mut String, executed: &ExecutedItem) {
    let path = executed.target.path.as_str();
    let applied = matches!(executed.result, EntryResult::Applied);
    let ignore_count = executed.active_ignores.len();
    match &executed.condition {
        Condition::Converged => {
            append_converged_item(out, path, &executed.action, applied, ignore_count);
        }
        Condition::Pending(change) => {
            append_pending_item(
                out,
                path,
                change,
                applied,
                executed.action.needs_backup(),
                ignore_count,
            );
        }
        Condition::Drifted(drift) => append_drifted_item(out, executed, drift, applied),
    }
}

fn append_converged_item(
    out: &mut String,
    path: &str,
    action: &ExecutedAction,
    applied: bool,
    ignore_count: usize,
) {
    let mut notes = Vec::new();
    if let ExecutedAction::Baseline(summary) = action {
        notes.push(Cow::Borrowed(baseline_summary_label(summary, applied)));
    }
    if ignore_count > 0 {
        notes.push(Cow::Owned(format!("{ignore_count} ignored")));
    }
    if notes.is_empty() {
        let _ = writeln!(out, "{path}: {}", Verdict::Clean.as_str());
    } else {
        let _ = writeln!(
            out,
            "{path}: {} ({})",
            Verdict::Clean.as_str(),
            notes.join(LIST_SEPARATOR)
        );
    }
}

const fn baseline_summary_label(summary: &BaselineActionSummary, applied: bool) -> &'static str {
    match (summary, applied) {
        (BaselineActionSummary::Upsert, false) => "pending baseline update",
        (BaselineActionSummary::Upsert, true) => "baseline updated",
        (BaselineActionSummary::Remove(_), false) => "pending baseline removal",
        (BaselineActionSummary::Remove(_), true) => "baseline removed",
        (BaselineActionSummary::Migrate { .. }, false) => "pending baseline migration",
        (BaselineActionSummary::Migrate { .. }, true) => "baseline migrated",
    }
}

fn append_pending_item(
    out: &mut String,
    path: &str,
    change: &Change,
    applied: bool,
    backup: bool,
    ignore_count: usize,
) {
    let mut suffix = String::new();
    if backup {
        suffix.push_str(SUFFIX_BACKUP_0600);
    }
    if ignore_count > 0 {
        let _ = write!(suffix, " ({ignore_count} ignored)");
    }
    if !applied {
        let _ = writeln!(
            out,
            "{path}: pending ({}){suffix}",
            pending_change_noun(change)
        );
        return;
    }
    match change {
        Change::Create => {
            let _ = writeln!(out, "{path}: created{suffix}");
        }
        Change::Update(_) => {
            let _ = writeln!(out, "{path}: updated{suffix}");
        }
        Change::RetireSymlink => {
            let _ = writeln!(out, "{path}: retired symlink{suffix}");
        }
        Change::Chmod { to, .. } => {
            let _ = writeln!(out, "{path}: chmod ({}){suffix}", to.format_octal());
        }
        Change::Unlink => {
            let _ = writeln!(out, "{path}: removed whole-file orphan{suffix}");
        }
        Change::DropBaseline(DropReason::PartialOrphan) => {
            let _ = writeln!(out, "{path}: retired partial orphan (kept live file)");
        }
        Change::DropBaseline(DropReason::AbsentOrSymlink) => {
            let _ = writeln!(out, "{path}: dropped stale orphan baseline");
        }
    }
}

fn pending_change_noun(change: &Change) -> Cow<'static, str> {
    match change {
        Change::Create => Cow::Borrowed("create"),
        Change::Update(_) => Cow::Borrowed("update"),
        Change::RetireSymlink => Cow::Borrowed("retire-symlink"),
        Change::Chmod { from, to } => Cow::Owned(format!(
            "chmod {} -> {}",
            from.format_octal(),
            to.format_octal()
        )),
        Change::Unlink => Cow::Borrowed("remove whole-file orphan"),
        Change::DropBaseline(DropReason::PartialOrphan) => Cow::Borrowed("retire partial orphan"),
        Change::DropBaseline(DropReason::AbsentOrSymlink) => {
            Cow::Borrowed("drop stale orphan baseline")
        }
    }
}

fn append_drifted_item(out: &mut String, executed: &ExecutedItem, drift: &Drift, applied: bool) {
    let path = executed.target.path.as_str();
    if executed.action.needs_backup() {
        let label = match (executed.target.retired, applied) {
            (true, true) => "reset orphan removed",
            (true, false) => "pending reset (remove orphan)",
            (false, true) => "reset",
            (false, false) => "pending reset",
        };
        let _ = writeln!(out, "{path}: {label}{SUFFIX_BACKUP_0600}");
        if !applied {
            append_drift_detail(out, drift, executed.target.retired);
        }
        return;
    }
    append_blocked_drift(
        out,
        path,
        drift,
        executed.target.retired,
        executed.active_ignores.len(),
    );
}

fn append_blocked_drift(
    out: &mut String,
    path: &str,
    drift: &Drift,
    retired: bool,
    ignore_count: usize,
) {
    let prefix = if retired { PREFIX_ORPHAN } else { "" };
    if ignore_count > 0 {
        let _ = writeln!(
            out,
            "{path}: {prefix}{} ({ignore_count} ignored)",
            Verdict::Drift.as_str()
        );
    } else {
        let _ = writeln!(out, "{path}: {prefix}{}", Verdict::Drift.as_str());
    }
    append_drift_detail(out, drift, retired);
}

fn append_active_ignore_lines(out: &mut String, ignores: &[DriftIgnore]) {
    for ignore in ignores {
        let location = display_pointer(ignore.pointer());
        match ignore.kind() {
            DriftIgnoreKind::SetAdd(value) => {
                let _ = writeln!(out, "  ignored {location}: + {}", format_full(value));
            }
            DriftIgnoreKind::SetRemove(value) => {
                let _ = writeln!(out, "  ignored {location}: - {}", format_full(value));
            }
            DriftIgnoreKind::Value { desired, live } => {
                let live_text = live
                    .as_ref()
                    .map_or_else(|| ABSENT_VALUE_LABEL.to_owned(), format_full);
                let desired_text = desired
                    .as_ref()
                    .map_or_else(|| ABSENT_VALUE_LABEL.to_owned(), format_full);
                let _ = writeln!(
                    out,
                    "  ignored {location}: {live_text} (desired {desired_text})"
                );
            }
        }
    }
}

fn append_next_steps(out: &mut String, next_steps: &[NextStep]) {
    for (index, step) in next_steps.iter().enumerate() {
        let leading = if index == 0 { "\n" } else { "" };
        match step.action {
            NextStepAction::Reset => {
                let _ = writeln!(
                    out,
                    "{leading}Run `{}` to reset drifted targets.",
                    step.command
                );
            }
            NextStepAction::Ignore => {
                let _ = writeln!(
                    out,
                    "{leading}Run `{}` to ignore current drift on this host.",
                    step.command
                );
            }
        }
    }
}

fn append_drift_detail(out: &mut String, drift: &Drift, retired: bool) {
    match drift {
        Drift::ParseError(message) => {
            let _ = writeln!(out, "  ! parse error: {message}");
        }
        Drift::AmbiguousAlias(alias) => {
            let location = display_pointer(&alias.pointer);
            let _ = writeln!(
                out,
                "  ! ambiguous alias at {location}: both `{}` and `{}` exist",
                escape_control_chars(&alias.canonical),
                escape_control_chars(&alias.alias)
            );
        }
        Drift::NonMappingAncestor { pointer } => {
            let location = display_pointer(pointer);
            let _ = writeln!(
                out,
                "  ! non-mapping ancestor at {location}: expected a mapping container on disk"
            );
        }
        Drift::Structural(conflict) => {
            for entry in conflict.as_slice() {
                append_conflict_line(out, entry, retired);
            }
        }
    }
}

fn append_conflict_line(out: &mut String, entry: &ConflictEntry, retired: bool) {
    match entry {
        ConflictEntry::Value {
            pointer,
            base,
            desired,
            live,
        } => {
            append_value_conflict_line(
                out,
                pointer,
                base,
                desired.as_ref(),
                live.as_ref(),
                retired,
            );
        }
        ConflictEntry::Set {
            pointer,
            base_covered: _,
            missing,
            extra,
        } => {
            let location = display_pointer(pointer);
            for item in missing {
                let _ = writeln!(out, "  - {location}: missing {}", format_full(item));
            }
            for item in extra {
                let _ = writeln!(out, "  + {location}: extra {}", format_full(item));
            }
        }
    }
}

fn append_value_conflict_line(
    out: &mut String,
    pointer: &str,
    base_obs: &BaseObservation,
    desired: Option<&Val>,
    live: Option<&Val>,
    retired: bool,
) {
    let pointer = display_pointer(pointer);
    let base = match base_obs {
        BaseObservation::Present(value) => Some(value),
        BaseObservation::Absent | BaseObservation::Uncovered => None,
    };
    let marker = match (base, desired, live) {
        (None, None, Some(_)) => '+',
        (Some(_), _, None) | (_, Some(_), None) => '-',
        _ => '~',
    };
    let mut sides = Vec::new();
    if let Some(base_val) = base
        && desired != Some(base_val)
    {
        sides.push(format!("base {}", format_preview(base_val)));
    }
    if let Some(desired_val) = desired {
        sides.push(format!("desired {}", format_preview(desired_val)));
    }
    if let Some(live_val) = live {
        sides.push(format!("live {}", format_preview(live_val)));
    }
    let mut notes = Vec::new();
    if *base_obs == BaseObservation::Absent && desired.is_some() {
        notes.push("absent in base");
    }
    if !retired && base.is_some() && desired.is_none() {
        notes.push("removed in desired");
    }
    if live.is_none() && (base.is_some() || desired.is_some()) {
        notes.push("missing on disk");
    }
    let summary = if sides.is_empty() {
        "absent on all sides".to_owned()
    } else if notes.is_empty() {
        sides.join(LIST_SEPARATOR)
    } else {
        format!(
            "{} ({})",
            sides.join(LIST_SEPARATOR),
            notes.join(LIST_SEPARATOR)
        )
    };
    let _ = writeln!(out, "  {marker} {pointer}: {summary}");
}

fn append_patch_line(out: &mut String, patch_op: &PatchOp) {
    match patch_op {
        PatchOp::Add { pointer, value } => {
            let _ = writeln!(
                out,
                "  + {}: {}",
                display_pointer(pointer),
                format_preview(value)
            );
        }
        PatchOp::Remove { pointer, old } => {
            let _ = writeln!(
                out,
                "  - {}: {}",
                display_pointer(pointer),
                format_preview(old)
            );
        }
        PatchOp::Replace { pointer, old, new } => {
            let _ = writeln!(
                out,
                "  ~ {}: {} -> {}",
                display_pointer(pointer),
                format_preview(old),
                format_preview(new)
            );
        }
    }
}

fn display_pointer(pointer: &str) -> Cow<'_, str> {
    if pointer.is_empty() {
        Cow::Borrowed(ROOT_POINTER_LABEL)
    } else {
        escape_control_chars(pointer)
    }
}

fn escape_control_chars(text: &str) -> Cow<'_, str> {
    if !text.bytes().any(|byte| byte.is_ascii_control()) {
        return Cow::Borrowed(text);
    }
    let mut escaped = String::with_capacity(text.len() + 8);
    for character in text.chars() {
        match character {
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            control if control.is_ascii_control() => {
                let _ = write!(escaped, "\\u{:04x}", control as u32);
            }
            other => escaped.push(other),
        }
    }
    Cow::Owned(escaped)
}

fn format_preview(value: &Val) -> String {
    let mut preview = BoundedPreview::new(Some(PREVIEW_CHAR_LIMIT));
    write_preview_val(&mut preview, value);
    preview.finish()
}

fn format_full(value: &Val) -> String {
    let mut preview = BoundedPreview::new(None);
    write_preview_val(&mut preview, value);
    preview.finish()
}

struct BoundedPreview {
    buffer: String,
    char_count: usize,
    cut_offset: usize,
    prefix_limit: usize,
    max_chars: Option<usize>,
    truncated: bool,
}

impl BoundedPreview {
    fn new(max_chars: Option<usize>) -> Self {
        Self {
            buffer: max_chars.map_or_else(String::new, String::with_capacity),
            char_count: 0,
            cut_offset: 0,
            prefix_limit: max_chars.map_or(usize::MAX, |limit| {
                limit.saturating_sub(TRUNCATION_SUFFIX.len())
            }),
            max_chars,
            truncated: false,
        }
    }

    const fn is_truncated(&self) -> bool {
        self.truncated
    }

    fn push_str(&mut self, text: &str) {
        for character in text.chars() {
            self.push_char(character);
            if self.truncated {
                return;
            }
        }
    }

    fn push_char(&mut self, character: char) {
        if self.truncated {
            return;
        }
        if self.max_chars.is_some_and(|limit| self.char_count == limit) {
            self.truncated = true;
            return;
        }
        self.buffer.push(character);
        self.char_count += 1;
        if self.char_count == self.prefix_limit {
            self.cut_offset = self.buffer.len();
        }
    }

    fn finish(mut self) -> String {
        if self.truncated {
            self.buffer.truncate(self.cut_offset);
            self.buffer.push_str(TRUNCATION_SUFFIX);
        }
        self.buffer
    }
}

fn write_preview_val(preview: &mut BoundedPreview, value: &Val) {
    if preview.is_truncated() {
        return;
    }
    match value {
        Val::Null => preview.push_str("null"),
        Val::Bool(flag) => preview.push_str(if *flag { "true" } else { "false" }),
        Val::Int(integer) => preview.push_str(&integer.to_string()),
        Val::Float(float) => {
            let formatted =
                serde_json::to_string(&float.get()).unwrap_or_else(|_| "<unrenderable>".to_owned());
            preview.push_str(&formatted);
        }
        Val::String(text) => push_json_string(preview, text),
        Val::Datetime(temporal) => preview.push_str(temporal.as_str()),
        Val::Array(items) => {
            preview.push_char('[');
            for (index, item) in items.iter().enumerate() {
                if preview.is_truncated() {
                    return;
                }
                if index > 0 {
                    preview.push_char(',');
                }
                write_preview_val(preview, item);
            }
            preview.push_char(']');
        }
        Val::Map(entries) => {
            preview.push_char('{');
            for (index, (key, entry_value)) in entries.iter().enumerate() {
                if preview.is_truncated() {
                    return;
                }
                if index > 0 {
                    preview.push_char(',');
                }
                push_json_string(preview, key);
                preview.push_char(':');
                write_preview_val(preview, entry_value);
            }
            preview.push_char('}');
        }
    }
}

fn push_json_string(preview: &mut BoundedPreview, text: &str) {
    preview.push_char('"');
    for character in text.chars() {
        if preview.is_truncated() {
            return;
        }
        match character {
            '"' => preview.push_str("\\\""),
            '\\' => preview.push_str("\\\\"),
            '\x08' => preview.push_str("\\b"),
            '\x0c' => preview.push_str("\\f"),
            '\n' => preview.push_str("\\n"),
            '\r' => preview.push_str("\\r"),
            '\t' => preview.push_str("\\t"),
            control if (control as u32) < 0x20 => {
                preview.push_str(&format!("\\u{:04x}", control as u32));
            }
            plain => preview.push_char(plain),
        }
    }
    preview.push_char('"');
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diff::Patch;
    use crate::domain::{
        DiagnosticCode, DiagnosticSubject, FileMode, ObservedMode, RelPath, Scope, StateKey,
        Temporal, TemporalKind,
    };
    use crate::locate::HostContext;
    use crate::plan::{Conflict, ExecutionMode, TargetId, TargetOpKind};

    fn make_item(
        path: &str,
        key: &str,
        condition: Condition,
        action: ExecutedAction,
        result: EntryResult,
    ) -> ExecutedItem {
        ExecutedItem {
            target: TargetId {
                path: RelPath::parse(path).unwrap(),
                key: StateKey::parse(key).unwrap(),
                group: None,
                retired: false,
            },
            condition,
            action,
            result,
            active_ignores: Vec::new(),
            stored_ignore_count: 0,
            ignore_eligible: false,
        }
    }

    fn render(
        verb: Verb,
        mode: ExecutionMode,
        items: Vec<ExecutedItem>,
        next_steps: &[NextStep],
        verbosity: Verbosity,
    ) -> String {
        let host = HostContext::default();
        let executed = ExecutedPlan { items, mode };
        render_reconcile(
            &ReconcileView {
                verb,
                host: &host,
                scope: &Scope::All,
                executed: &executed,
                next_steps,
            },
            verbosity,
        )
    }

    fn create_action() -> ExecutedAction {
        ExecutedAction::Target {
            kind: TargetOpKind::Create,
            backup: false,
            baseline: None,
        }
    }

    fn chmod_action() -> ExecutedAction {
        ExecutedAction::Target {
            kind: TargetOpKind::ChmodRegular,
            backup: false,
            baseline: None,
        }
    }

    #[test]
    fn check_is_silent_when_safe_and_renders_three_way_conflict_with_next_step() {
        let clean = make_item(
            "ok.json",
            "ok",
            Condition::Pending(Change::Create),
            create_action(),
            EntryResult::NotAttempted,
        );
        let conflict = Conflict::from_entries(vec![ConflictEntry::Value {
            pointer: "/theme".to_owned(),
            base: BaseObservation::Present(Val::String("base".to_owned())),
            desired: Some(Val::String("dark".to_owned())),
            live: Some(Val::String("x".repeat(120))),
        }]);
        let drifted = make_item(
            "app.json",
            "app",
            Condition::Drifted(Drift::Structural(conflict)),
            ExecutedAction::Blocked,
            EntryResult::NotAttempted,
        );
        let steps = [NextStep {
            action: NextStepAction::Reset,
            argv: vec!["cohabity", "reset", "-k", "app"]
                .into_iter()
                .map(str::to_owned)
                .collect(),
            command: "cohabity reset -k app".to_owned(),
        }];

        let clean_text = render(
            Verb::Check,
            ExecutionMode::Inspect,
            vec![clean],
            &[],
            Verbosity::Normal,
        );
        let text = render(
            Verb::Check,
            ExecutionMode::Inspect,
            vec![drifted],
            &steps,
            Verbosity::Normal,
        );
        assert_eq!(clean_text, "");
        assert!(text.contains("base \"base\", desired \"dark\", live "));
        assert!(text.contains(TRUNCATION_SUFFIX));
        assert!(text.contains("Run `cohabity reset -k app` to reset drifted targets."));
    }

    #[test]
    fn status_honors_quiet_normal_and_verbose_modes() {
        let items = vec![
            make_item(
                "a.json",
                "a",
                Condition::Converged,
                ExecutedAction::None,
                EntryResult::NotAttempted,
            ),
            make_item(
                "b.json",
                "b",
                Condition::Pending(Change::Create),
                create_action(),
                EntryResult::NotAttempted,
            ),
        ];

        assert_eq!(
            render(
                Verb::Status,
                ExecutionMode::Inspect,
                items.clone(),
                &[],
                Verbosity::Quiet
            ),
            ""
        );
        assert_eq!(
            render(
                Verb::Status,
                ExecutionMode::Inspect,
                items.clone(),
                &[],
                Verbosity::Normal
            ),
            "b.json: pending (create)\n"
        );
        assert_eq!(
            render(
                Verb::Status,
                ExecutionMode::Inspect,
                items,
                &[],
                Verbosity::Verbose
            ),
            "a.json: clean\nb.json: pending (create)\n"
        );
    }

    #[test]
    fn reset_dry_run_displays_conflict_details_while_applied_reset_uses_past_tense() {
        let conflict = Conflict::from_entries(vec![ConflictEntry::Value {
            pointer: "/k".to_owned(),
            base: BaseObservation::Uncovered,
            desired: Some(Val::Bool(true)),
            live: Some(Val::Bool(false)),
        }]);
        let action = ExecutedAction::Target {
            kind: TargetOpKind::ReplaceRegular,
            backup: true,
            baseline: None,
        };
        let dry = make_item(
            "a.json",
            "a",
            Condition::Drifted(Drift::Structural(conflict.clone())),
            action.clone(),
            EntryResult::NotAttempted,
        );
        let applied = make_item(
            "a.json",
            "a",
            Condition::Drifted(Drift::Structural(conflict)),
            action,
            EntryResult::Applied,
        );

        let dry_text = render(
            Verb::Reset,
            ExecutionMode::DryRun,
            vec![dry],
            &[],
            Verbosity::Normal,
        );
        let applied_text = render(
            Verb::Reset,
            ExecutionMode::Execute,
            vec![applied],
            &[],
            Verbosity::Normal,
        );
        assert!(dry_text.contains("a.json: pending reset (0600 backup)"));
        assert!(dry_text.contains("  ~ /k: desired true, live false"));
        assert_eq!(applied_text, "a.json: reset (0600 backup)\n");
    }

    #[test]
    fn diagnostics_include_pointer_and_partial_summary_reports_baseline_entries() {
        let diagnostic = Diagnostic::new(
            DiagnosticCode::DesiredI2,
            DiagnosticSubject::Manifest,
            "missing guarded path",
        )
        .at("/editor/theme");
        let rendered_diagnostic = render_diagnostics(&[diagnostic]);
        let mut partial_text = String::new();
        let partial = ExecutedPlan {
            mode: ExecutionMode::Execute,
            items: vec![
                make_item(
                    "a.json",
                    "a",
                    Condition::Pending(Change::Create),
                    create_action(),
                    EntryResult::Partial { diagnostic: None },
                ),
                make_item(
                    "b.json",
                    "b",
                    Condition::Converged,
                    ExecutedAction::Baseline(BaselineActionSummary::Remove(
                        StateKey::parse("b").unwrap(),
                    )),
                    EntryResult::NotAttempted,
                ),
            ],
        };
        append_partial_summary(&mut partial_text, &partial);

        assert_eq!(
            rendered_diagnostic,
            "error[desired_i2]: missing guarded path (/editor/theme)\n"
        );
        assert!(partial_text.contains("  partial: a.json (baseline incomplete)\n"));
        assert!(partial_text.contains("  not attempted: 1 baseline(s)\n"));
    }

    #[test]
    fn diff_renders_forward_patch_and_distinguishes_temporal_from_string() {
        let patch = Patch::from_ops(vec![PatchOp::Replace {
            pointer: "/theme".to_owned(),
            old: Val::String("dark".to_owned()),
            new: Val::String("solarized".to_owned()),
        }]);
        let item = make_item(
            "app.json",
            "app",
            Condition::Pending(Change::Update(patch)),
            create_action(),
            EntryResult::NotAttempted,
        );
        let temporal = Val::Datetime(Temporal::new(
            TemporalKind::LocalDate,
            "2026-11-30".to_owned(),
        ));

        assert_eq!(
            render(
                Verb::Diff,
                ExecutionMode::Inspect,
                vec![item],
                &[],
                Verbosity::Normal
            ),
            "app.json: update\n  ~ /theme: \"dark\" -> \"solarized\"\n"
        );
        assert_eq!(format_preview(&temporal), "2026-11-30");
        assert_eq!(
            format_preview(&Val::String("2026-11-30".to_owned())),
            "\"2026-11-30\""
        );
    }

    #[test]
    fn plain_marks_absent_in_base_and_diff_verbose_shows_baseline_housekeeping() {
        let conflict = Conflict::from_entries(vec![ConflictEntry::Value {
            pointer: "/sub".to_owned(),
            base: BaseObservation::Absent,
            desired: Some(Val::Map(std::collections::BTreeMap::new())),
            live: Some(Val::Map(std::collections::BTreeMap::new())),
        }]);
        let drifted = make_item(
            "a.json",
            "a",
            Condition::Drifted(Drift::Structural(conflict)),
            ExecutedAction::Blocked,
            EntryResult::NotAttempted,
        );
        let housekeeping = make_item(
            "b.json",
            "b",
            Condition::Converged,
            ExecutedAction::Baseline(BaselineActionSummary::Remove(StateKey::parse("b").unwrap())),
            EntryResult::NotAttempted,
        );
        let rendered = render(
            Verb::Diff,
            ExecutionMode::Inspect,
            vec![drifted, housekeeping],
            &[],
            Verbosity::Verbose,
        );

        assert!(rendered.contains("  ~ /sub: desired {}, live {} (absent in base)\n"));
        assert!(rendered.contains("b.json: clean (pending baseline removal)\n"));
    }

    #[test]
    fn pending_chmod_diff_drop_baseline_absent_missing_and_nested_temporal_preview() {
        let chmod_item = make_item(
            "perm.json",
            "perm",
            Condition::Pending(Change::Chmod {
                from: ObservedMode::from_raw(0o644),
                to: FileMode::from_u32(0o600).unwrap(),
            }),
            chmod_action(),
            EntryResult::NotAttempted,
        );
        let drop_item = make_item(
            "old.json",
            "old",
            Condition::Pending(Change::DropBaseline(DropReason::PartialOrphan)),
            ExecutedAction::Baseline(BaselineActionSummary::Remove(
                StateKey::parse("old").unwrap(),
            )),
            EntryResult::NotAttempted,
        );
        let conflict = Conflict::from_entries(vec![ConflictEntry::Value {
            pointer: "/added".to_owned(),
            base: BaseObservation::Absent,
            desired: Some(Val::Bool(true)),
            live: None,
        }]);
        let missing_item = make_item(
            "miss.json",
            "miss",
            Condition::Drifted(Drift::Structural(conflict)),
            ExecutedAction::Blocked,
            EntryResult::NotAttempted,
        );
        let nested_temporal = Val::Array(vec![Val::Datetime(Temporal::new(
            TemporalKind::LocalDate,
            "2026-11-30".to_owned(),
        ))]);

        let status_text = render(
            Verb::Status,
            ExecutionMode::Inspect,
            vec![chmod_item],
            &[],
            Verbosity::Normal,
        );
        let diff_text = render(
            Verb::Diff,
            ExecutionMode::Inspect,
            vec![drop_item, missing_item],
            &[],
            Verbosity::Verbose,
        );
        assert_eq!(status_text, "perm.json: pending (chmod 0644 -> 0600)\n");
        assert!(diff_text.contains("old.json: retire partial orphan\n"));
        assert!(diff_text.contains("  - /added: desired true (absent in base, missing on disk)\n"));
        assert_eq!(format_preview(&nested_temporal), "[2026-11-30]");
    }

    #[test]
    fn plain_renders_uncovered_conflict_without_base_note_and_non_mapping_ancestor() {
        let uncovered_item = make_item(
            "widen.json",
            "widen",
            Condition::Drifted(Drift::Structural(Conflict::from_entries(vec![
                ConflictEntry::Value {
                    pointer: "/newKey".to_owned(),
                    base: BaseObservation::Uncovered,
                    desired: Some(Val::Bool(true)),
                    live: Some(Val::Bool(false)),
                },
            ]))),
            ExecutedAction::Blocked,
            EntryResult::NotAttempted,
        );
        let obstructed_item = make_item(
            "obstructed.json",
            "obstructed",
            Condition::Drifted(Drift::NonMappingAncestor {
                pointer: "/u".to_owned(),
            }),
            ExecutedAction::Blocked,
            EntryResult::NotAttempted,
        );

        let rendered = render(
            Verb::Check,
            ExecutionMode::Inspect,
            vec![uncovered_item, obstructed_item],
            &[],
            Verbosity::Normal,
        );
        assert!(rendered.contains("  ~ /newKey: desired true, live false\n"));
        assert!(
            rendered
                .contains("  ! non-mapping ancestor at /u: expected a mapping container on disk\n")
        );
    }

    #[test]
    fn plain_renders_set_conflict_members_without_truncation() {
        let long_extra = format!("read:{}", "a".repeat(120));
        let item = make_item(
            "cfg.json",
            "cfg",
            Condition::Drifted(Drift::Structural(Conflict::from_entries(vec![
                ConflictEntry::Set {
                    pointer: "/allow".to_owned(),
                    base_covered: true,
                    missing: vec![Val::String("write:/tmp/x".to_owned())],
                    extra: vec![Val::String(long_extra.clone())],
                },
            ]))),
            ExecutedAction::Blocked,
            EntryResult::NotAttempted,
        );

        let rendered = render(
            Verb::Check,
            ExecutionMode::Inspect,
            vec![item],
            &[],
            Verbosity::Normal,
        );
        assert!(rendered.contains("  - /allow: missing \"write:/tmp/x\"\n"));
        assert!(rendered.contains(&format!("  + /allow: extra \"{long_extra}\"\n")));
    }

    #[test]
    fn plain_renders_unchanged_and_stored_ignore_counts_and_pending_backup_suffix() {
        let broken = make_item(
            "broken.json",
            "broken",
            Condition::Drifted(Drift::ParseError("invalid".to_owned())),
            ExecutedAction::None,
            EntryResult::NotAttempted,
        );
        let mut partial_clear = make_item(
            "partial.json",
            "partial",
            Condition::Drifted(Drift::ParseError("invalid".to_owned())),
            ExecutedAction::Baseline(BaselineActionSummary::Upsert),
            EntryResult::Applied,
        );
        partial_clear.stored_ignore_count = 1;
        let pending_backup = make_item(
            "reset.json",
            "reset",
            Condition::Pending(Change::Update(Patch::default())),
            ExecutedAction::Target {
                kind: TargetOpKind::ReplaceRegular,
                backup: true,
                baseline: None,
            },
            EntryResult::Applied,
        );

        let ignore_text = render(
            Verb::Ignore,
            ExecutionMode::Execute,
            vec![broken, partial_clear],
            &[],
            Verbosity::Normal,
        );
        let reset_text = render(
            Verb::Reset,
            ExecutionMode::Execute,
            vec![pending_backup],
            &[],
            Verbosity::Normal,
        );

        assert!(ignore_text.contains("broken.json: unchanged\n"));
        assert!(ignore_text.contains("partial.json: ignores updated (1 stored)\n"));
        assert!(reset_text.contains("reset.json: updated (0600 backup)\n"));
    }
}
