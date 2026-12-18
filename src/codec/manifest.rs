//! Strict `manifest.json` (`version = 2`) schema parser accumulating every schema diagnostic.
//!
//! The parser owns per-field syntax only. Cross-entry rules (unique paths and keys, overlaps,
//! backups, `<stateDir>`) belong to static analysis, which consumes [`ManifestDraft`].

use std::collections::BTreeMap;
use std::path::Path;

use crate::domain::{
    AliasMode, BackupSuffix, ConfigFormat, DesiredSourcePath, Diagnostic, DiagnosticCode,
    DiagnosticSubject, FileMode, GroupName, GuardedPath, ManifestFile, ManifestSettings,
    PointerBuilder, RelPath, RemediationArgv, RetireSymlinkPrefix, RuntimePath, SetPath,
    StateDirSpec, StateKey, TargetDomain, Val, ValidationError,
};

use super::{json, map_optional_string, map_require_string_array, map_required_string};

const MANIFEST_VERSION: i128 = 2;
const MANIFEST_CONTEXT: &str = "manifest";
const FIELD_VERSION: &str = "version";
const FIELD_STATE_DIR: &str = "stateDir";
const FIELD_BACKUP_SUFFIX: &str = "backupSuffix";
const FIELD_RETIRE_PREFIXES: &str = "retireSymlinkPrefixes";
const FIELD_REMEDIATION_CMD: &str = "remediationCommand";
const FIELD_FILES: &str = "files";
/// Manifest entry field holding the home-relative target path (`relPath`).
pub const FIELD_REL_PATH: &str = "relPath";
/// Manifest entry field holding the baseline state key (`stateKey`).
pub const FIELD_STATE_KEY: &str = "stateKey";
const FIELD_GROUP: &str = "group";
const FIELD_FORMAT: &str = "format";
const FIELD_MODE: &str = "mode";
const FIELD_CREATE_IF_MISSING: &str = "createIfMissing";
const FIELD_ALIAS_MODE: &str = "aliasMode";
const FIELD_GUARDED_PATHS: &str = "guardedPaths";
const FIELD_RUNTIME_PATHS: &str = "runtimePaths";
const FIELD_SET_PATHS: &str = "setPaths";
/// Manifest entry field holding the immutable desired source file path (`desiredSourcePath`).
pub const FIELD_DESIRED_SOURCE_PATH: &str = "desiredSourcePath";
const ALLOWED_ROOT_FIELDS: &[&str] = &[
    FIELD_VERSION,
    FIELD_STATE_DIR,
    FIELD_BACKUP_SUFFIX,
    FIELD_RETIRE_PREFIXES,
    FIELD_REMEDIATION_CMD,
    FIELD_FILES,
];
const ALLOWED_FILE_FIELDS: &[&str] = &[
    FIELD_REL_PATH,
    FIELD_STATE_KEY,
    FIELD_GROUP,
    FIELD_FORMAT,
    FIELD_MODE,
    FIELD_CREATE_IF_MISSING,
    FIELD_ALIAS_MODE,
    FIELD_GUARDED_PATHS,
    FIELD_RUNTIME_PATHS,
    FIELD_SET_PATHS,
    FIELD_DESIRED_SOURCE_PATH,
];

/// Builds the canonical RFC 6901 pointer `/files/<index>/<field>`.
#[must_use]
pub fn manifest_entry_pointer(index: usize, field: &str) -> String {
    PointerBuilder::root()
        .child(FIELD_FILES)
        .child_index(index)
        .child(field)
        .into_string()
}

/// One schema-valid `files[]` entry and its manifest index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedFile {
    /// Zero-based index into `manifest.files`.
    pub index: usize,
    /// Parsed entry.
    pub file: ManifestFile,
}

/// Three-state parse outcome for the optional root `stateDir` field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedStateDir {
    /// `stateDir` failed schema validation (diagnostic already recorded).
    Invalid,
    /// `stateDir` was validly omitted from the manifest.
    Unset,
    /// `stateDir` was present and valid.
    Set(StateDirSpec),
}

impl ParsedStateDir {
    /// Returns the parsed specification when present and valid.
    #[must_use]
    pub const fn as_spec(&self) -> Option<&StateDirSpec> {
        match self {
            Self::Set(spec) => Some(spec),
            Self::Invalid | Self::Unset => None,
        }
    }
}

/// Consumed components of a [`ManifestDraft`] produced atomically by [`ManifestDraft::into_parts`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestDraftParts {
    /// Complete root settings when every root setting parsed cleanly.
    pub settings: Option<ManifestSettings>,
    /// Schema-valid `files[]` entries in manifest order.
    pub files: Vec<IndexedFile>,
    /// Every schema diagnostic, in document order.
    pub diagnostics: Vec<Diagnostic>,
}

/// Schema-level parse of a manifest: independent valid root fields plus every schema diagnostic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestDraft {
    /// Parsed `stateDir` distinguishing validly omitted from invalid.
    pub state_dir: ParsedStateDir,
    /// Parsed `backupSuffix` (`None` when invalid; defaulted when validly omitted).
    pub backup_suffix: Option<BackupSuffix>,
    /// Parsed `retireSymlinkPrefixes` (`None` when invalid).
    pub retire_symlink_prefixes: Option<Vec<RetireSymlinkPrefix>>,
    /// Parsed `remediationCommand` (`None` when invalid).
    pub remediation_command: Option<RemediationArgv>,
    /// Schema-valid `files[]` entries in manifest order.
    pub files: Vec<IndexedFile>,
    /// Every schema diagnostic, in document order.
    pub diagnostics: Vec<Diagnostic>,
}

impl ManifestDraft {
    /// Atomically consumes this draft, assembling [`ManifestSettings`] iff every root field passed.
    #[must_use]
    pub fn into_parts(self) -> ManifestDraftParts {
        let state_dir = match self.state_dir {
            ParsedStateDir::Invalid => None,
            ParsedStateDir::Unset => Some(None),
            ParsedStateDir::Set(spec) => Some(Some(spec)),
        };
        let settings = match (
            state_dir,
            self.backup_suffix,
            self.retire_symlink_prefixes,
            self.remediation_command,
        ) {
            (
                Some(state_dir),
                Some(backup_suffix),
                Some(retire_symlink_prefixes),
                Some(remediation_command),
            ) => Some(ManifestSettings {
                state_dir,
                backup_suffix,
                retire_symlink_prefixes,
                remediation_command,
            }),
            _ => None,
        };
        ManifestDraftParts {
            settings,
            files: self.files,
            diagnostics: self.diagnostics,
        }
    }
}

/// Parses strict JSON manifest text, accumulating every root and per-entry schema diagnostic.
#[must_use]
pub fn parse_manifest_draft(raw: &str) -> ManifestDraft {
    let mut issues = Issues::default();
    let root_pointer = PointerBuilder::root();
    let whole_manifest = |pointer: Option<String>| Location {
        subject: DiagnosticSubject::Manifest,
        pointer,
    };
    let root_value = match json::parse(raw) {
        Ok(value) => value,
        Err(error) => {
            issues.push(
                whole_manifest(None),
                format!("invalid manifest JSON: {error}"),
            );
            return issues.into_empty_draft();
        }
    };
    let Val::Map(entries) = root_value else {
        issues.push(
            whole_manifest(Some(String::new())),
            "manifest root must be a JSON object".to_owned(),
        );
        return issues.into_empty_draft();
    };

    issues.unknown_keys(
        &entries,
        ALLOWED_ROOT_FIELDS,
        "manifest root",
        &DiagnosticSubject::Manifest,
        &root_pointer,
    );
    let root_field = |field: &str| whole_manifest(Some(root_pointer.child(field).into_string()));
    if let Err(message) = validate_version(&entries) {
        issues.push(root_field(FIELD_VERSION), message);
    }
    let state_dir = match issues.record(parse_state_dir(&entries), root_field(FIELD_STATE_DIR)) {
        None => ParsedStateDir::Invalid,
        Some(None) => ParsedStateDir::Unset,
        Some(Some(spec)) => ParsedStateDir::Set(spec),
    };
    let backup_suffix = issues.record(
        parse_backup_suffix(&entries),
        root_field(FIELD_BACKUP_SUFFIX),
    );
    let retire_symlink_prefixes = issues.record(
        parse_retire_prefixes(&entries),
        root_field(FIELD_RETIRE_PREFIXES),
    );
    let remediation_command = issues.record(
        parse_remediation_command(&entries),
        root_field(FIELD_REMEDIATION_CMD),
    );
    let files = collect_manifest_files(&entries, &mut issues);

    ManifestDraft {
        state_dir,
        backup_suffix,
        retire_symlink_prefixes,
        remediation_command,
        files,
        diagnostics: issues.diagnostics,
    }
}

/// Accumulates schema diagnostics.
#[derive(Default)]
struct Issues {
    diagnostics: Vec<Diagnostic>,
}

impl Issues {
    fn into_empty_draft(self) -> ManifestDraft {
        ManifestDraft {
            state_dir: ParsedStateDir::Invalid,
            backup_suffix: None,
            retire_symlink_prefixes: None,
            remediation_command: None,
            files: Vec::new(),
            diagnostics: self.diagnostics,
        }
    }

    fn record<T>(&mut self, result: Result<T, String>, location: Location) -> Option<T> {
        result.map_err(|message| self.push(location, message)).ok()
    }

    fn unknown_keys(
        &mut self,
        entries: &BTreeMap<String, Val>,
        allowed: &[&str],
        context: &str,
        subject: &DiagnosticSubject,
        parent: &PointerBuilder,
    ) {
        for key in entries.keys() {
            if !allowed.contains(&key.as_str()) {
                self.push(
                    Location {
                        subject: subject.clone(),
                        pointer: Some(parent.child(key).into_string()),
                    },
                    format!("unknown field `{key}` in {context}"),
                );
            }
        }
    }

    fn push(&mut self, location: Location, message: String) {
        self.diagnostics.push(
            Diagnostic::new(DiagnosticCode::ManifestSchema, location.subject, message)
                .with_pointer(location.pointer),
        );
    }
}

/// Where a schema diagnostic points.
struct Location {
    subject: DiagnosticSubject,
    pointer: Option<String>,
}

fn validate_version(entries: &BTreeMap<String, Val>) -> Result<(), String> {
    let Some(version_value) = entries.get(FIELD_VERSION) else {
        return Err("manifest missing required `version`".to_owned());
    };
    let Val::Int(version) = version_value else {
        return Err(format!(
            "manifest `version` must be integer `{MANIFEST_VERSION}`"
        ));
    };
    if version.as_i128() != MANIFEST_VERSION {
        return Err(format!(
            "unsupported manifest version `{}` (expected `{MANIFEST_VERSION}`)",
            version.as_i128()
        ));
    }
    Ok(())
}

fn parse_state_dir(entries: &BTreeMap<String, Val>) -> Result<Option<StateDirSpec>, String> {
    map_optional_string(entries, FIELD_STATE_DIR, MANIFEST_CONTEXT)?
        .map(|text| StateDirSpec::parse(Path::new(text)))
        .transpose()
        .map_err(|error| error.to_string())
}

fn parse_backup_suffix(entries: &BTreeMap<String, Val>) -> Result<BackupSuffix, String> {
    map_optional_string(entries, FIELD_BACKUP_SUFFIX, MANIFEST_CONTEXT)?.map_or_else(
        || Ok(BackupSuffix::default()),
        |text| BackupSuffix::parse(text).map_err(|error| error.to_string()),
    )
}

fn parse_retire_prefixes(
    entries: &BTreeMap<String, Val>,
) -> Result<Vec<RetireSymlinkPrefix>, String> {
    let Some(raw_value) = entries.get(FIELD_RETIRE_PREFIXES) else {
        return Ok(Vec::new());
    };
    map_require_string_array(raw_value, FIELD_RETIRE_PREFIXES)?
        .into_iter()
        .map(|text| RetireSymlinkPrefix::parse(text).map_err(|error| error.to_string()))
        .collect()
}

fn parse_remediation_command(entries: &BTreeMap<String, Val>) -> Result<RemediationArgv, String> {
    let Some(raw_value) = entries.get(FIELD_REMEDIATION_CMD) else {
        return Ok(RemediationArgv::default());
    };
    let items = map_require_string_array(raw_value, FIELD_REMEDIATION_CMD)?;
    RemediationArgv::parse(items.into_iter().map(str::to_owned).collect())
        .map_err(|error| error.to_string())
}

fn collect_manifest_files(
    entries: &BTreeMap<String, Val>,
    issues: &mut Issues,
) -> Vec<IndexedFile> {
    let files_field = || Location {
        subject: DiagnosticSubject::Manifest,
        pointer: Some(format!("/{FIELD_FILES}")),
    };
    let Some(files_value) = entries.get(FIELD_FILES) else {
        issues.push(
            files_field(),
            "manifest missing required `files` array".to_owned(),
        );
        return Vec::new();
    };
    let Val::Array(raw_files) = files_value else {
        issues.push(
            files_field(),
            "manifest `files` must be an array".to_owned(),
        );
        return Vec::new();
    };
    raw_files
        .iter()
        .enumerate()
        .filter_map(|(index, entry)| {
            parse_single_file(index, entry, issues).map(|file| IndexedFile { index, file })
        })
        .collect()
}

fn parse_single_file(index: usize, entry: &Val, issues: &mut Issues) -> Option<ManifestFile> {
    let context = format!("manifest files[{index}]");
    let entry_pointer = PointerBuilder::root().child(FIELD_FILES).child_index(index);
    let Val::Map(entries) = entry else {
        issues.push(
            Location {
                subject: DiagnosticSubject::manifest_entry(index, None, None),
                pointer: Some(entry_pointer.into_string()),
            },
            format!("{context} must be a JSON object"),
        );
        return None;
    };

    let in_context = |error: &dyn std::fmt::Display| format!("{context}: {error}");
    let rel_path_result = map_required_string(entries, FIELD_REL_PATH, &context)
        .and_then(|raw| RelPath::parse(raw).map_err(|error| in_context(&error)));
    let state_key_result = map_required_string(entries, FIELD_STATE_KEY, &context)
        .and_then(|raw| StateKey::parse(raw).map_err(|error| in_context(&error)));
    let subject = DiagnosticSubject::manifest_entry(
        index,
        rel_path_result.as_ref().ok().cloned(),
        state_key_result.as_ref().ok().cloned(),
    );
    let field = |name: &str| Location {
        subject: subject.clone(),
        pointer: Some(entry_pointer.child(name).into_string()),
    };

    let rel_path = issues.record(rel_path_result, field(FIELD_REL_PATH));
    let state_key = issues.record(state_key_result, field(FIELD_STATE_KEY));
    issues.unknown_keys(
        entries,
        ALLOWED_FILE_FIELDS,
        &context,
        &subject,
        &entry_pointer,
    );

    let group = issues.record(
        map_optional_string(entries, FIELD_GROUP, &context).and_then(|text| {
            text.map(GroupName::parse)
                .transpose()
                .map_err(|error| in_context(&error))
        }),
        field(FIELD_GROUP),
    );
    let format = issues.record(
        map_optional_string(entries, FIELD_FORMAT, &context).and_then(|text| {
            text.map_or(Ok(ConfigFormat::Json), |label| {
                ConfigFormat::parse(label).map_err(|error| in_context(&error))
            })
        }),
        field(FIELD_FORMAT),
    );
    let mode = issues.record(
        parse_mode(entries.get(FIELD_MODE), &context),
        field(FIELD_MODE),
    );
    let create_if_missing = issues.record(
        optional_bool(entries, FIELD_CREATE_IF_MISSING, &context).map(|flag| flag.unwrap_or(true)),
        field(FIELD_CREATE_IF_MISSING),
    );
    let domain = parse_file_domain(entries, &context, &subject, &entry_pointer, issues);
    let desired_source_path = issues.record(
        map_required_string(entries, FIELD_DESIRED_SOURCE_PATH, &context)
            .and_then(|raw| DesiredSourcePath::parse(raw).map_err(|error| in_context(&error))),
        field(FIELD_DESIRED_SOURCE_PATH),
    );

    Some(ManifestFile {
        rel_path: rel_path?,
        state_key: state_key?,
        group: group?,
        format: format?,
        mode: mode?,
        create_if_missing: create_if_missing?,
        domain: domain?,
        desired_source_path: desired_source_path?,
    })
}

fn parse_file_domain(
    entries: &BTreeMap<String, Val>,
    context: &str,
    subject: &DiagnosticSubject,
    entry_pointer: &PointerBuilder,
    issues: &mut Issues,
) -> Option<TargetDomain> {
    let field = |name: &str| Location {
        subject: subject.clone(),
        pointer: Some(entry_pointer.child(name).into_string()),
    };
    let alias_mode = issues.record(
        map_optional_string(entries, FIELD_ALIAS_MODE, context).and_then(|text| {
            text.map_or(Ok(AliasMode::None), |label| {
                AliasMode::parse(label).map_err(|error| format!("{context}: {error}"))
            })
        }),
        field(FIELD_ALIAS_MODE),
    );
    let guarded_paths = issues.record(
        parse_guarded_paths(entries.get(FIELD_GUARDED_PATHS), context),
        field(FIELD_GUARDED_PATHS),
    );
    let runtime_paths = issues.record(
        parse_optional_path_array(
            entries.get(FIELD_RUNTIME_PATHS),
            FIELD_RUNTIME_PATHS,
            context,
            RuntimePath::parse,
        ),
        field(FIELD_RUNTIME_PATHS),
    );
    let set_paths = issues.record(
        parse_optional_path_array(
            entries.get(FIELD_SET_PATHS),
            FIELD_SET_PATHS,
            context,
            SetPath::parse,
        ),
        field(FIELD_SET_PATHS),
    );
    let (guarded, runtime, set, mode) = (guarded_paths?, runtime_paths?, set_paths?, alias_mode?);
    issues.record(
        TargetDomain::new(guarded, runtime, set, mode)
            .map_err(|error| format!("{context}: {error}")),
        Location {
            subject: subject.clone(),
            pointer: Some(entry_pointer.as_str().to_owned()),
        },
    )
}

fn parse_guarded_paths(raw: Option<&Val>, context: &str) -> Result<Vec<GuardedPath>, String> {
    if raw.is_none() {
        return Ok(vec![GuardedPath::root()]);
    }
    let parsed = parse_optional_path_array(raw, FIELD_GUARDED_PATHS, context, GuardedPath::parse)?;
    if parsed.is_empty() {
        return Err(format!("{context}: `guardedPaths` must not be empty"));
    }
    Ok(parsed)
}

fn parse_optional_path_array<T>(
    raw: Option<&Val>,
    field: &str,
    context: &str,
    parse: fn(&str) -> Result<T, ValidationError>,
) -> Result<Vec<T>, String> {
    let Some(raw_value) = raw else {
        return Ok(Vec::new());
    };
    map_require_string_array(raw_value, &format!("{context}.{field}"))?
        .into_iter()
        .map(|text| parse(text).map_err(|error| format!("{context}: {error}")))
        .collect()
}

fn parse_mode(raw: Option<&Val>, context: &str) -> Result<FileMode, String> {
    let Some(value) = raw else {
        return Ok(FileMode::default());
    };
    match value {
        Val::String(octal_text) => {
            FileMode::from_octal_str(octal_text).map_err(|error| format!("{context}: {error}"))
        }
        Val::Int(raw_bits) => {
            let bits = u32::try_from(raw_bits.as_i128())
                .map_err(|_| format!("{context}.mode integer out of POSIX mode range"))?;
            FileMode::from_u32(bits).map_err(|error| format!("{context}: {error}"))
        }
        _ => Err(format!("{context}.mode must be an octal string or integer")),
    }
}

fn optional_bool(
    entries: &BTreeMap<String, Val>,
    field: &str,
    context: &str,
) -> Result<Option<bool>, String> {
    let Some(value) = entries.get(field) else {
        return Ok(None);
    };
    let Val::Bool(flag) = value else {
        return Err(format!("{context}.{field} must be a boolean"));
    };
    Ok(Some(*flag))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_v2_groups_remediation_argv_integer_mode_and_protojson_wildcards() {
        let raw = r#"{"version": 2, "remediationCommand": ["nix", "run", ".#reset"], "files": [{"relPath": "a.json", "stateKey": "k1", "group": "editors", "mode": 420, "aliasMode": "protojson", "runtimePaths": ["/profiles/*/selected"], "desiredSourcePath": "/d.json"}]}"#;
        let parts = parse_manifest_draft(raw).into_parts();
        let file = &parts.files[0].file;

        assert_eq!(parts.diagnostics, Vec::new());
        assert_eq!(file.mode.bits(), 0o644);
        assert_eq!(file.domain.alias_mode(), AliasMode::Protojson);
        assert_eq!(
            parts.settings.unwrap().remediation_command.as_slice(),
            ["nix", "run", ".#reset"]
        );
    }

    #[test]
    fn rejects_v1_string_remediation_null_fields_and_invalid_entries() {
        let results = [
            r#"{"version": 1, "files": []}"#,
            r#"{"version": true, "files": []}"#,
            r#"{"version": 2, "extra": 1, "files": []}"#,
            r#"{"version": 2, "stateDir": null, "files": []}"#,
            r#"{"version": 2, "remediationCommand": "cohabity reset", "files": []}"#,
            r#"{"version": 2, "files": [{"relPath": "a.json", "stateKey": "k1", "group": "BadCase", "desiredSourcePath": "/d.json"}]}"#,
        ]
        .map(|raw| parse_manifest_draft(raw).diagnostics.is_empty());
        assert_eq!(results, [false; 6]);
    }

    #[test]
    fn accumulates_root_and_entry_issues_while_keeping_valid_entries_and_dropping_settings() {
        let raw = r#"{"version": 1, "backupSuffix": "", "files": [{"relPath": "bad.json", "stateKey": "bad", "group": "BadGroup", "desiredSourcePath": "/d.json"}, {"relPath": "good.json", "stateKey": "good", "desiredSourcePath": "/good.json"}]}"#;
        let parts = parse_manifest_draft(raw).into_parts();

        assert_eq!(parts.diagnostics.len(), 3);
        assert_eq!(parts.files[0].index, 1);
        assert_eq!(parts.files.len(), 1);
        assert_eq!(parts.settings, None);
    }

    #[test]
    fn retains_state_key_on_rel_path_error_and_keeps_entry_with_unknown_keys() {
        let raw = r#"{"version": 2, "files": [{"relPath": "../bad", "stateKey": "k1", "desiredSourcePath": "/d.json"}, {"relPath": "ok.json", "stateKey": "k2", "extra": 1, "desiredSourcePath": "/ok.json"}]}"#;
        let parts = parse_manifest_draft(raw).into_parts();

        assert_eq!(
            parts.diagnostics[0].subject,
            DiagnosticSubject::manifest_entry(0, None, Some(StateKey::parse("k1").unwrap()))
        );
        assert_eq!(parts.files.len(), 1);
        assert_eq!(parts.files[0].index, 1);
    }

    #[test]
    fn escapes_unknown_keys_using_rfc6901_pointer_tokens() {
        let raw = r#"{"version": 2, "a/b~c": 1, "files": []}"#;
        let draft = parse_manifest_draft(raw);

        assert_eq!(draft.diagnostics[0].pointer.as_deref(), Some("/a~1b~0c"));
    }

    #[test]
    fn parses_optional_set_paths_and_rejects_invalid_entries() {
        let valid = r#"{"version": 2, "files": [{"relPath": "a.json", "stateKey": "k1", "guardedPaths": ["/g"], "setPaths": ["/g/allow"], "desiredSourcePath": "/d.json"}]}"#;
        let wildcard = r#"{"version": 2, "files": [{"relPath": "a.json", "stateKey": "k1", "setPaths": ["/g/*/allow"], "desiredSourcePath": "/d.json"}]}"#;
        let wrong_type = r#"{"version": 2, "files": [{"relPath": "a.json", "stateKey": "k1", "setPaths": "/g/allow", "desiredSourcePath": "/d.json"}]}"#;

        let valid_parts = parse_manifest_draft(valid).into_parts();
        assert_eq!(valid_parts.diagnostics, Vec::new());
        assert_eq!(
            valid_parts.files[0].file.domain.set_paths(),
            &[SetPath::parse("/g/allow").unwrap()]
        );
        assert_eq!(
            parse_manifest_draft(wildcard).diagnostics[0]
                .pointer
                .as_deref(),
            Some("/files/0/setPaths")
        );
        assert_eq!(
            parse_manifest_draft(wrong_type).diagnostics[0]
                .pointer
                .as_deref(),
            Some("/files/0/setPaths")
        );
    }
}
