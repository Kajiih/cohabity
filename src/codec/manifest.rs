//! Strict `manifest.json` (`version = 1`) schema parser and validator.

use std::collections::BTreeMap;

use crate::domain::{
    AliasMode, BackupSuffix, ConfigFormat, DesiredSourcePath, FileMode, GuardedPath, Manifest,
    ManifestFile, RelPath, RetireSymlinkPrefix, RuntimePath, StateDirPath, StateKey, TargetDomain,
    Val,
};

use super::CodecError;
use super::json;

const MANIFEST_VERSION: i128 = 1;
const DEFAULT_MODE_BITS: u32 = 0o600;
const DEFAULT_REMEDIATION_COMMAND: &str = "cohabity reset";
const MANIFEST_CONTEXT: &str = "manifest";
const FIELD_VERSION: &str = "version";
const FIELD_STATE_DIR: &str = "stateDir";
const FIELD_BACKUP_SUFFIX: &str = "backupSuffix";
const FIELD_RETIRE_PREFIXES: &str = "retireSymlinkPrefixes";
const FIELD_REMEDIATION_CMD: &str = "remediationCommand";
const FIELD_FILES: &str = "files";

/// Parses strict JSON text into a validated domain [`Manifest`].
pub fn parse_manifest(raw: &str) -> Result<Manifest, CodecError> {
    let root_val = json::parse(raw)
        .map_err(|error| CodecError::Manifest(format!("invalid manifest JSON: {error}")))?;
    let Val::Map(entries) = root_val else {
        return Err(CodecError::Manifest(
            "manifest root must be a JSON object".to_owned(),
        ));
    };

    reject_unknown_keys(
        &entries,
        &[
            FIELD_VERSION,
            FIELD_STATE_DIR,
            FIELD_BACKUP_SUFFIX,
            FIELD_RETIRE_PREFIXES,
            FIELD_REMEDIATION_CMD,
            FIELD_FILES,
        ],
        "manifest root",
    )?;

    validate_version(&entries)?;
    let state_dir = optional_string(&entries, FIELD_STATE_DIR, MANIFEST_CONTEXT)?
        .map(StateDirPath::parse)
        .transpose()
        .map_err(|error| CodecError::Manifest(error.to_string()))?;

    let backup_suffix = match optional_string(&entries, FIELD_BACKUP_SUFFIX, MANIFEST_CONTEXT)? {
        Some(text) => {
            BackupSuffix::parse(text).map_err(|error| CodecError::Manifest(error.to_string()))?
        }
        None => BackupSuffix::default(),
    };

    let retire_symlink_prefixes = parse_retire_prefixes(&entries)?;
    let remediation_command = parse_remediation_command(&entries)?;
    let files = parse_manifest_files(&entries)?;

    Manifest::new(
        state_dir,
        backup_suffix,
        retire_symlink_prefixes,
        remediation_command,
        files,
    )
    .map_err(|error| CodecError::Manifest(error.to_string()))
}

fn validate_version(entries: &BTreeMap<String, Val>) -> Result<(), CodecError> {
    let Some(version_val) = entries.get(FIELD_VERSION) else {
        return Err(CodecError::Manifest(
            "manifest missing required `version`".to_owned(),
        ));
    };
    let Val::Int(version) = version_val else {
        return Err(CodecError::Manifest(
            "manifest `version` must be integer `1`".to_owned(),
        ));
    };
    if version.as_i128() != MANIFEST_VERSION {
        return Err(CodecError::Manifest(format!(
            "unsupported manifest version `{}` (expected `1`)",
            version.as_i128()
        )));
    }
    Ok(())
}

fn parse_retire_prefixes(
    entries: &BTreeMap<String, Val>,
) -> Result<Vec<RetireSymlinkPrefix>, CodecError> {
    let Some(raw_val) = entries.get(FIELD_RETIRE_PREFIXES) else {
        return Ok(Vec::new());
    };
    let items = require_string_array(raw_val, FIELD_RETIRE_PREFIXES)?;
    items
        .into_iter()
        .map(|text| {
            RetireSymlinkPrefix::parse(text)
                .map_err(|error| CodecError::Manifest(error.to_string()))
        })
        .collect()
}

fn parse_remediation_command(entries: &BTreeMap<String, Val>) -> Result<String, CodecError> {
    let Some(text) = optional_string(entries, FIELD_REMEDIATION_CMD, MANIFEST_CONTEXT)? else {
        return Ok(DEFAULT_REMEDIATION_COMMAND.to_owned());
    };
    if text.is_empty() || text.contains('\0') {
        return Err(CodecError::Manifest(
            "manifest `remediationCommand` must be non-empty without NUL bytes".to_owned(),
        ));
    }
    Ok(text.to_owned())
}

fn parse_manifest_files(entries: &BTreeMap<String, Val>) -> Result<Vec<ManifestFile>, CodecError> {
    let Some(files_val) = entries.get(FIELD_FILES) else {
        return Err(CodecError::Manifest(
            "manifest missing required `files` array".to_owned(),
        ));
    };
    let Val::Array(raw_files) = files_val else {
        return Err(CodecError::Manifest(
            "manifest `files` must be an array".to_owned(),
        ));
    };
    raw_files
        .iter()
        .enumerate()
        .map(|(index, entry)| parse_single_file(index, entry))
        .collect()
}

fn parse_single_file(index: usize, entry: &Val) -> Result<ManifestFile, CodecError> {
    const FIELD_REL_PATH: &str = "relPath";
    const FIELD_STATE_KEY: &str = "stateKey";
    const FIELD_FORMAT: &str = "format";
    const FIELD_MODE: &str = "mode";
    const FIELD_CREATE_IF_MISSING: &str = "createIfMissing";
    const FIELD_ALIAS_MODE: &str = "aliasMode";
    const FIELD_GUARDED_PATHS: &str = "guardedPaths";
    const FIELD_RUNTIME_PATHS: &str = "runtimePaths";
    const FIELD_DESIRED_SOURCE_PATH: &str = "desiredSourcePath";

    let context = format!("manifest files[{index}]");
    let Val::Map(entries) = entry else {
        return Err(CodecError::Manifest(format!(
            "{context} must be a JSON object"
        )));
    };
    reject_unknown_keys(
        entries,
        &[
            FIELD_REL_PATH,
            FIELD_STATE_KEY,
            FIELD_FORMAT,
            FIELD_MODE,
            FIELD_CREATE_IF_MISSING,
            FIELD_ALIAS_MODE,
            FIELD_GUARDED_PATHS,
            FIELD_RUNTIME_PATHS,
            FIELD_DESIRED_SOURCE_PATH,
        ],
        &context,
    )?;

    let rel_path = RelPath::parse(required_string(entries, FIELD_REL_PATH, &context)?)
        .map_err(|error| CodecError::Manifest(format!("{context}: {error}")))?;
    let state_key = StateKey::parse(required_string(entries, FIELD_STATE_KEY, &context)?)
        .map_err(|error| CodecError::Manifest(format!("{context}: {error}")))?;
    let format = match optional_string(entries, FIELD_FORMAT, &context)? {
        Some(text) => ConfigFormat::parse(text)
            .map_err(|error| CodecError::Manifest(format!("{context}: {error}")))?,
        None => ConfigFormat::Json,
    };
    let mode = parse_mode(entries.get(FIELD_MODE), &context)?;
    let create_if_missing =
        optional_bool(entries, FIELD_CREATE_IF_MISSING, &context)?.unwrap_or(true);
    let alias_mode = match optional_string(entries, FIELD_ALIAS_MODE, &context)? {
        Some(text) => AliasMode::parse(text)
            .map_err(|error| CodecError::Manifest(format!("{context}: {error}")))?,
        None => AliasMode::None,
    };

    let guarded_paths = match entries.get(FIELD_GUARDED_PATHS) {
        Some(raw_val) => require_string_array(raw_val, &format!("{context}.guardedPaths"))?
            .into_iter()
            .map(|text| {
                GuardedPath::parse(text)
                    .map_err(|error| CodecError::Manifest(format!("{context}: {error}")))
            })
            .collect::<Result<Vec<_>, _>>()?,
        None => {
            vec![GuardedPath::parse("").map_err(|error| CodecError::Manifest(error.to_string()))?]
        }
    };

    let runtime_paths = match entries.get(FIELD_RUNTIME_PATHS) {
        Some(raw_val) => require_string_array(raw_val, &format!("{context}.runtimePaths"))?
            .into_iter()
            .map(|text| {
                RuntimePath::parse(text)
                    .map_err(|error| CodecError::Manifest(format!("{context}: {error}")))
            })
            .collect::<Result<Vec<_>, _>>()?,
        None => Vec::new(),
    };

    let domain = TargetDomain::new(guarded_paths, runtime_paths, alias_mode)
        .map_err(|error| CodecError::Manifest(format!("{context}: {error}")))?;
    let desired_source_path = DesiredSourcePath::parse(required_string(
        entries,
        FIELD_DESIRED_SOURCE_PATH,
        &context,
    )?)
    .map_err(|error| CodecError::Manifest(format!("{context}: {error}")))?;

    Ok(ManifestFile {
        rel_path,
        state_key,
        format,
        mode,
        create_if_missing,
        domain,
        desired_source_path,
    })
}

fn parse_mode(raw: Option<&Val>, context: &str) -> Result<FileMode, CodecError> {
    let Some(value) = raw else {
        return FileMode::from_u32(DEFAULT_MODE_BITS)
            .map_err(|error| CodecError::Manifest(error.to_string()));
    };
    match value {
        Val::String(octal_text) => FileMode::from_octal_str(octal_text)
            .map_err(|error| CodecError::Manifest(format!("{context}: {error}"))),
        Val::Int(raw_bits) => {
            let bits = u32::try_from(raw_bits.as_i128()).map_err(|_| {
                CodecError::Manifest(format!("{context}.mode integer out of POSIX mode range"))
            })?;
            FileMode::from_u32(bits)
                .map_err(|error| CodecError::Manifest(format!("{context}: {error}")))
        }
        _ => Err(CodecError::Manifest(format!(
            "{context}.mode must be an octal string or integer"
        ))),
    }
}

fn reject_unknown_keys(
    entries: &BTreeMap<String, Val>,
    allowed: &[&str],
    context: &str,
) -> Result<(), CodecError> {
    for key in entries.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(CodecError::Manifest(format!(
                "unknown field `{key}` in {context}"
            )));
        }
    }
    Ok(())
}

fn required_string<'a>(
    entries: &'a BTreeMap<String, Val>,
    field: &str,
    context: &str,
) -> Result<&'a str, CodecError> {
    optional_string(entries, field, context)?
        .ok_or_else(|| CodecError::Manifest(format!("{context} missing required string `{field}`")))
}

fn optional_string<'a>(
    entries: &'a BTreeMap<String, Val>,
    field: &str,
    context: &str,
) -> Result<Option<&'a str>, CodecError> {
    let Some(val) = entries.get(field) else {
        return Ok(None);
    };
    let Val::String(text) = val else {
        return Err(CodecError::Manifest(format!(
            "{context}.{field} must be a string (null is forbidden)"
        )));
    };
    Ok(Some(text.as_str()))
}

fn optional_bool(
    entries: &BTreeMap<String, Val>,
    field: &str,
    context: &str,
) -> Result<Option<bool>, CodecError> {
    let Some(val) = entries.get(field) else {
        return Ok(None);
    };
    let Val::Bool(flag) = val else {
        return Err(CodecError::Manifest(format!(
            "{context}.{field} must be a boolean"
        )));
    };
    Ok(Some(*flag))
}

fn require_string_array<'a>(val: &'a Val, field: &str) -> Result<Vec<&'a str>, CodecError> {
    let Val::Array(items) = val else {
        return Err(CodecError::Manifest(format!("{field} must be an array")));
    };
    items
        .iter()
        .enumerate()
        .map(|(index, item)| match item {
            Val::String(text) => Ok(text.as_str()),
            _ => Err(CodecError::Manifest(format!(
                "{field}[{index}] must be a string"
            ))),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_empty_files_and_integer_mode() {
        let raw = r#"{"version": 1, "files": [{"relPath": "a.json", "stateKey": "k1", "mode": 420, "desiredSourcePath": "/d.json"}]}"#;
        let parsed = parse_manifest(raw).unwrap();

        assert_eq!(parsed.files().len(), 1);
        assert_eq!(parsed.files()[0].mode.bits(), 0o644);
        assert!(parse_manifest(r#"{"version": 1, "files": []}"#).is_ok());
    }

    #[test]
    fn rejects_boolean_version_unknown_keys_and_unexpected_nulls() {
        assert!(parse_manifest(r#"{"version": true, "files": []}"#).is_err());
        assert!(parse_manifest(r#"{"version": 1, "extra": 1, "files": []}"#).is_err());
        assert!(parse_manifest(r#"{"version": 1, "stateDir": null, "files": []}"#).is_err());
    }

    #[test]
    fn parses_protojson_alias_mode_and_wildcard_runtime_paths() {
        let raw = r#"{"version": 1, "files": [{"relPath": "karabiner.json", "stateKey": "karabiner", "aliasMode": "protojson", "guardedPaths": [""], "runtimePaths": ["/profiles/*/selected"], "desiredSourcePath": "/d.json"}]}"#;
        let parsed = parse_manifest(raw).unwrap();

        assert_eq!(parsed.files()[0].domain.alias_mode(), AliasMode::Protojson);
        assert_eq!(
            parsed.files()[0].domain.runtime_paths()[0].as_wire_string(),
            "/profiles/*/selected"
        );
    }
}
