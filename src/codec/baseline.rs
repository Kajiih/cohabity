//! Private persisted baseline (`<stateKey>.json`) encoder and bounded decoder.

use std::collections::BTreeMap;

use serde_json::{Map as JsonMap, Number as JsonNumber, Value as JsonValue};

use crate::domain::{
    AliasMode, BaselineRecord, ConfigFormat, GuardedPath, RelPath, RuntimePath, StateKey,
    TargetDomain, Val,
};

use super::CodecError;
use super::json;
use super::seed::to_json_value;

const BASELINE_VERSION: i128 = 1;
const BASELINE_PARSE_MAX_DEPTH: usize = 128;
const BASELINE_PARSE_MAX_NODES: usize = 400_000;
const DECODED_BASE_MAX_DEPTH: usize = 64;
const DECODED_BASE_MAX_NODES: usize = 100_000;
const KEY_VERSION: &str = "version";
const KEY_REL_PATH: &str = "rel_path";
const KEY_STATE_KEY: &str = "state_key";
const KEY_FORMAT: &str = "format";
const KEY_DOMAIN: &str = "domain";
const KEY_BASE: &str = "base";
const KEY_ALIAS_MODE: &str = "alias_mode";
const KEY_GUARDED_PATHS: &str = "guarded_paths";
const KEY_RUNTIME_PATHS: &str = "runtime_paths";

/// Serializes a validated [`BaselineRecord`] as unwrapped pretty JSON for `<stateKey>.json`.
pub fn encode_baseline(record: &BaselineRecord) -> Result<Vec<u8>, CodecError> {
    let mut domain_obj = JsonMap::new();
    domain_obj.insert(
        KEY_ALIAS_MODE.to_owned(),
        JsonValue::String(record.domain.alias_mode().as_str().to_owned()),
    );
    domain_obj.insert(
        KEY_GUARDED_PATHS.to_owned(),
        JsonValue::Array(
            record
                .domain
                .guarded_paths()
                .iter()
                .map(|path| JsonValue::String(path.as_wire_string()))
                .collect(),
        ),
    );
    domain_obj.insert(
        KEY_RUNTIME_PATHS.to_owned(),
        JsonValue::Array(
            record
                .domain
                .runtime_paths()
                .iter()
                .map(|path| JsonValue::String(path.as_wire_string()))
                .collect(),
        ),
    );

    let mut root = JsonMap::new();
    root.insert(
        KEY_VERSION.to_owned(),
        JsonValue::Number(JsonNumber::from(1u64)),
    );
    root.insert(
        KEY_REL_PATH.to_owned(),
        JsonValue::String(record.rel_path.as_str().to_owned()),
    );
    root.insert(
        KEY_STATE_KEY.to_owned(),
        JsonValue::String(record.state_key.as_str().to_owned()),
    );
    root.insert(
        KEY_FORMAT.to_owned(),
        JsonValue::String(record.format.as_str().to_owned()),
    );
    root.insert(KEY_DOMAIN.to_owned(), JsonValue::Object(domain_obj));
    root.insert(KEY_BASE.to_owned(), to_json_value(&record.base_projection));

    let rendered = json::emit_json_value(&JsonValue::Object(root))?;
    Ok(rendered.into_bytes())
}

/// Decodes `<expected_key>.json` using envelope-safe depth bounds and checks schema/key invariants.
pub fn decode_baseline(expected_key: &StateKey, raw: &str) -> Result<BaselineRecord, CodecError> {
    let root_val = json::parse_with_limits(raw, BASELINE_PARSE_MAX_DEPTH, BASELINE_PARSE_MAX_NODES)
        .map_err(|error| {
            CodecError::Baseline(format!(
                "corrupted baseline `{}`: {error}",
                expected_key.as_str()
            ))
        })?;
    let Val::Map(mut entries) = root_val else {
        return Err(CodecError::Baseline(format!(
            "baseline `{}` must be a JSON object",
            expected_key.as_str()
        )));
    };

    reject_unknown_keys(
        &entries,
        &[
            KEY_VERSION,
            KEY_REL_PATH,
            KEY_STATE_KEY,
            KEY_FORMAT,
            KEY_DOMAIN,
            KEY_BASE,
        ],
        expected_key,
    )?;

    validate_version(&entries, expected_key)?;
    let rel_path =
        RelPath::parse(require_string(&entries, KEY_REL_PATH, expected_key)?).map_err(|error| {
            CodecError::Baseline(format!("baseline `{}`: {error}", expected_key.as_str()))
        })?;
    let state_key = StateKey::parse(require_string(&entries, KEY_STATE_KEY, expected_key)?)
        .map_err(|error| {
            CodecError::Baseline(format!("baseline `{}`: {error}", expected_key.as_str()))
        })?;
    if state_key != *expected_key {
        return Err(CodecError::Baseline(format!(
            "baseline `{}` contains mismatched state_key `{}`",
            expected_key.as_str(),
            state_key.as_str()
        )));
    }
    let format = ConfigFormat::parse(require_string(&entries, KEY_FORMAT, expected_key)?).map_err(
        |error| CodecError::Baseline(format!("baseline `{}`: {error}", expected_key.as_str())),
    )?;

    let domain_val = entries.remove(KEY_DOMAIN).ok_or_else(|| {
        CodecError::Baseline(format!(
            "baseline `{}` missing `domain`",
            expected_key.as_str()
        ))
    })?;
    let domain = decode_domain(&domain_val, expected_key)?;

    let base_projection = entries.remove(KEY_BASE).ok_or_else(|| {
        CodecError::Baseline(format!(
            "baseline `{}` missing `base`",
            expected_key.as_str()
        ))
    })?;
    if base_projection.nesting_depth() > DECODED_BASE_MAX_DEPTH {
        return Err(CodecError::Baseline(format!(
            "baseline `{}` decoded projection exceeds max nesting depth {DECODED_BASE_MAX_DEPTH}",
            expected_key.as_str()
        )));
    }
    if base_projection.node_count() > DECODED_BASE_MAX_NODES {
        return Err(CodecError::Baseline(format!(
            "baseline `{}` decoded projection exceeds max node count {DECODED_BASE_MAX_NODES}",
            expected_key.as_str()
        )));
    }

    Ok(BaselineRecord {
        rel_path,
        state_key,
        format,
        domain,
        base_projection,
    })
}

fn validate_version(
    entries: &BTreeMap<String, Val>,
    expected_key: &StateKey,
) -> Result<(), CodecError> {
    let Some(Val::Int(version)) = entries.get(KEY_VERSION) else {
        return Err(CodecError::Baseline(format!(
            "baseline `{}` missing integer version `1`",
            expected_key.as_str()
        )));
    };
    if version.as_i128() != BASELINE_VERSION {
        return Err(CodecError::Baseline(format!(
            "unsupported baseline version `{}` for `{}`",
            version.as_i128(),
            expected_key.as_str()
        )));
    }
    Ok(())
}

fn decode_domain(val: &Val, expected_key: &StateKey) -> Result<TargetDomain, CodecError> {
    let Val::Map(entries) = val else {
        return Err(CodecError::Baseline(format!(
            "baseline `{}` domain must be an object",
            expected_key.as_str()
        )));
    };
    reject_unknown_keys(
        entries,
        &[KEY_ALIAS_MODE, KEY_GUARDED_PATHS, KEY_RUNTIME_PATHS],
        expected_key,
    )?;

    let alias_mode = AliasMode::parse(require_string(entries, KEY_ALIAS_MODE, expected_key)?)
        .map_err(|error| {
            CodecError::Baseline(format!("baseline `{}`: {error}", expected_key.as_str()))
        })?;
    let guarded_paths = require_string_list(entries, KEY_GUARDED_PATHS, expected_key)?
        .into_iter()
        .map(|text| {
            GuardedPath::parse(text).map_err(|error| CodecError::Baseline(error.to_string()))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let runtime_paths = require_string_list(entries, KEY_RUNTIME_PATHS, expected_key)?
        .into_iter()
        .map(|text| {
            RuntimePath::parse(text).map_err(|error| CodecError::Baseline(error.to_string()))
        })
        .collect::<Result<Vec<_>, _>>()?;

    TargetDomain::new(guarded_paths, runtime_paths, alias_mode).map_err(|error| {
        CodecError::Baseline(format!("baseline `{}`: {error}", expected_key.as_str()))
    })
}

fn reject_unknown_keys(
    entries: &BTreeMap<String, Val>,
    allowed: &[&str],
    expected_key: &StateKey,
) -> Result<(), CodecError> {
    for key in entries.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(CodecError::Baseline(format!(
                "unknown field `{key}` in baseline `{}`",
                expected_key.as_str()
            )));
        }
    }
    Ok(())
}

fn require_string<'a>(
    entries: &'a BTreeMap<String, Val>,
    field: &str,
    expected_key: &StateKey,
) -> Result<&'a str, CodecError> {
    let Some(Val::String(text)) = entries.get(field) else {
        return Err(CodecError::Baseline(format!(
            "baseline `{}` missing string `{field}`",
            expected_key.as_str()
        )));
    };
    Ok(text.as_str())
}

fn require_string_list<'a>(
    entries: &'a BTreeMap<String, Val>,
    field: &str,
    expected_key: &StateKey,
) -> Result<Vec<&'a str>, CodecError> {
    let Some(Val::Array(items)) = entries.get(field) else {
        return Err(CodecError::Baseline(format!(
            "baseline `{}` missing array `{field}`",
            expected_key.as_str()
        )));
    };
    items
        .iter()
        .map(|item| match item {
            Val::String(text) => Ok(text.as_str()),
            _ => Err(CodecError::Baseline(format!(
                "baseline `{}` field `{field}` contains non-string entry",
                expected_key.as_str()
            ))),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::FiniteF64;

    fn nest_arrays(layers: usize, value: Val) -> Val {
        if layers == 0 {
            value
        } else {
            Val::Array(vec![nest_arrays(layers - 1, value)])
        }
    }

    #[test]
    fn round_trips_64_depth_baseline_without_self_dos() {
        let deep_tree = nest_arrays(63, Val::Float(FiniteF64::new(0.0).unwrap()));
        let record = BaselineRecord {
            rel_path: RelPath::parse("settings.json").unwrap(),
            state_key: StateKey::parse("settings").unwrap(),
            format: ConfigFormat::Json,
            domain: TargetDomain::new(
                vec![GuardedPath::parse("").unwrap()],
                vec![],
                AliasMode::None,
            )
            .unwrap(),
            base_projection: deep_tree,
        };

        let bytes = encode_baseline(&record).unwrap();
        let text = String::from_utf8(bytes).unwrap();
        let decoded = decode_baseline(&record.state_key, &text).unwrap();

        assert_eq!(record.base_projection.nesting_depth(), 64);
        assert_eq!(decoded, record);
    }

    #[test]
    fn rejects_mismatched_state_key_in_baseline() {
        let record = BaselineRecord {
            rel_path: RelPath::parse("a.json").unwrap(),
            state_key: StateKey::parse("key-a").unwrap(),
            format: ConfigFormat::Json,
            domain: TargetDomain::new(
                vec![GuardedPath::parse("").unwrap()],
                vec![],
                AliasMode::None,
            )
            .unwrap(),
            base_projection: Val::Map(BTreeMap::new()),
        };
        let bytes = encode_baseline(&record).unwrap();
        let text = String::from_utf8(bytes).unwrap();
        let wrong_key = StateKey::parse("key-b").unwrap();

        assert!(decode_baseline(&wrong_key, &text).is_err());
    }

    #[test]
    fn round_trips_protojson_alias_mode_and_wildcard_runtime_paths() {
        let record = BaselineRecord {
            rel_path: RelPath::parse("karabiner.json").unwrap(),
            state_key: StateKey::parse("karabiner").unwrap(),
            format: ConfigFormat::Json,
            domain: TargetDomain::new(
                vec![GuardedPath::parse("").unwrap()],
                vec![RuntimePath::parse("/profiles/*/selected").unwrap()],
                AliasMode::Protojson,
            )
            .unwrap(),
            base_projection: Val::Map(BTreeMap::new()),
        };

        let bytes = encode_baseline(&record).unwrap();
        let text = String::from_utf8(bytes).unwrap();
        let decoded = decode_baseline(&record.state_key, &text).unwrap();

        assert_eq!(decoded, record);
    }
}
