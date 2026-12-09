//! Private persisted baseline (`<stateKey>.json`) encoder and bounded decoder.

use std::collections::BTreeMap;

use serde_json::{Map as JsonMap, Number as JsonNumber, Value as JsonValue};

use crate::domain::{
    AliasMode, BaselineRecord, ConfigFormat, GuardedPath, RelPath, RuntimePath, StateKey,
    TargetDomain, TemporalKind, Val,
};

use super::json;
use super::seed::to_json_value;
use super::toml;
use super::{CodecError, ParseBudget};

const BASELINE_VERSION: i128 = 1;
const DECODED_BASE_MAX_DEPTH: usize = super::MAX_NESTING_DEPTH;
const DECODED_BASE_MAX_NODES: usize = super::MAX_VALUE_NODES;
const TEMPORAL_SENTINEL_NODES: usize = 4;
const BASELINE_ENVELOPE_MAX_NODES: usize = 4_096;
const BASELINE_PARSE_MAX_DEPTH: usize = DECODED_BASE_MAX_DEPTH + 2;
const BASELINE_PARSE_MAX_NODES: usize =
    DECODED_BASE_MAX_NODES * TEMPORAL_SENTINEL_NODES + BASELINE_ENVELOPE_MAX_NODES;
const KEY_VERSION: &str = "version";
const KEY_REL_PATH: &str = "rel_path";
const KEY_STATE_KEY: &str = "state_key";
const KEY_FORMAT: &str = "format";
const KEY_DOMAIN: &str = "domain";
const KEY_BASE: &str = "base";
const KEY_ALIAS_MODE: &str = "alias_mode";
const KEY_GUARDED_PATHS: &str = "guarded_paths";
const KEY_RUNTIME_PATHS: &str = "runtime_paths";
const SENTINEL_MARKER_KEY: &str = "$cohabity";
const SENTINEL_DATETIME_TAG: &str = "datetime";
const SENTINEL_KIND_KEY: &str = "kind";
const SENTINEL_RAW_KEY: &str = "raw";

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
    root.insert(
        KEY_BASE.to_owned(),
        encode_base_val(&record.base_projection),
    );

    let rendered = json::emit_serializable(&JsonValue::Object(root))?;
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

    let raw_base = entries.remove(KEY_BASE).ok_or_else(|| {
        CodecError::Baseline(format!(
            "baseline `{}` missing `base`",
            expected_key.as_str()
        ))
    })?;
    let mut budget = ParseBudget::new(
        "baseline projection",
        DECODED_BASE_MAX_DEPTH,
        DECODED_BASE_MAX_NODES,
    );
    let max_depth = budget.max_depth();
    let base_projection = decode_base_val(raw_base, expected_key, max_depth, &mut budget)?;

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

fn decode_base_val(
    value: Val,
    expected_key: &StateKey,
    remaining_depth: usize,
    budget: &mut ParseBudget,
) -> Result<Val, CodecError> {
    let child_depth = budget.enter(remaining_depth).map_err(|error| {
        CodecError::Baseline(format!("baseline `{}`: {error}", expected_key.as_str()))
    })?;
    match value {
        Val::Array(items) => items
            .into_iter()
            .map(|item| decode_base_val(item, expected_key, child_depth, budget))
            .collect::<Result<Vec<_>, _>>()
            .map(Val::Array),
        Val::Map(entries) => {
            if entries.contains_key(SENTINEL_MARKER_KEY) {
                return decode_sentinel_temporal(&entries, expected_key);
            }
            let mut decoded = BTreeMap::new();
            for (raw_key, child_val) in entries {
                let unescaped = unescape_sentinel_key(raw_key);
                decoded.insert(
                    unescaped,
                    decode_base_val(child_val, expected_key, child_depth, budget)?,
                );
            }
            Ok(Val::Map(decoded))
        }
        other => Ok(other),
    }
}

fn decode_sentinel_temporal(
    entries: &BTreeMap<String, Val>,
    expected_key: &StateKey,
) -> Result<Val, CodecError> {
    let malformed = || {
        CodecError::Baseline(format!(
            "baseline `{}` contains malformed temporal marker",
            expected_key.as_str()
        ))
    };
    if entries.len() != 3 {
        return Err(malformed());
    }
    let Some(Val::String(tag)) = entries.get(SENTINEL_MARKER_KEY) else {
        return Err(malformed());
    };
    if tag != SENTINEL_DATETIME_TAG {
        return Err(malformed());
    }
    let Some(Val::String(kind_text)) = entries.get(SENTINEL_KIND_KEY) else {
        return Err(malformed());
    };
    let Some(kind) = TemporalKind::parse(kind_text) else {
        return Err(malformed());
    };
    let Some(Val::String(raw)) = entries.get(SENTINEL_RAW_KEY) else {
        return Err(malformed());
    };
    let parsed = toml::parse_toml_datetime(raw).map_err(|_| malformed())?;
    if parsed.kind() != kind {
        return Err(malformed());
    }
    Ok(Val::Datetime(parsed))
}

fn unescape_sentinel_key(key: String) -> String {
    if let Some(stripped) = key.strip_prefix('$')
        && is_sentinel_key(stripped)
    {
        return stripped.to_owned();
    }
    key
}

fn encode_base_val(value: &Val) -> JsonValue {
    match value {
        Val::Null | Val::Bool(_) | Val::Int(_) | Val::Float(_) | Val::String(_) => {
            to_json_value(value)
        }
        Val::Datetime(temporal) => {
            let mut marker = JsonMap::new();
            marker.insert(
                SENTINEL_MARKER_KEY.to_owned(),
                JsonValue::String(SENTINEL_DATETIME_TAG.to_owned()),
            );
            marker.insert(
                SENTINEL_KIND_KEY.to_owned(),
                JsonValue::String(temporal.kind().as_str().to_owned()),
            );
            marker.insert(
                SENTINEL_RAW_KEY.to_owned(),
                JsonValue::String(temporal.as_str().to_owned()),
            );
            JsonValue::Object(marker)
        }
        Val::Array(items) => JsonValue::Array(items.iter().map(encode_base_val).collect()),
        Val::Map(entries) => {
            let mut object = JsonMap::with_capacity(entries.len());
            for (key, item) in entries {
                let encoded_key = escape_sentinel_key(key);
                object.insert(encoded_key, encode_base_val(item));
            }
            JsonValue::Object(object)
        }
    }
}

fn escape_sentinel_key(key: &str) -> String {
    if is_sentinel_key(key) {
        format!("${key}")
    } else {
        key.to_owned()
    }
}

fn is_sentinel_key(key: &str) -> bool {
    let remainder = key.trim_start_matches('$');
    remainder == "cohabity" && key.len() > remainder.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{FiniteF64, Temporal};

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

    #[test]
    fn round_trips_temporal_and_escaped_literal_sentinel_map_without_collision() {
        let user_marker = Val::Map(BTreeMap::from([
            (
                SENTINEL_MARKER_KEY.to_owned(),
                Val::String(SENTINEL_DATETIME_TAG.to_owned()),
            ),
            (
                SENTINEL_KIND_KEY.to_owned(),
                Val::String("local_date".to_owned()),
            ),
            (
                SENTINEL_RAW_KEY.to_owned(),
                Val::String("2026-01-01".to_owned()),
            ),
        ]));
        let base_projection = Val::Map(BTreeMap::from([
            (
                "ts".to_owned(),
                Val::Datetime(Temporal::new(
                    TemporalKind::OffsetDateTime,
                    "2026-11-30T10:15:00Z".to_owned(),
                )),
            ),
            (
                "ts_text".to_owned(),
                Val::String("2026-11-30T10:15:00Z".to_owned()),
            ),
            ("user_obj".to_owned(), user_marker),
        ]));
        let record = BaselineRecord {
            rel_path: RelPath::parse("config.toml").unwrap(),
            state_key: StateKey::parse("toml-cfg").unwrap(),
            format: ConfigFormat::Toml,
            domain: TargetDomain::new(
                vec![GuardedPath::parse("").unwrap()],
                vec![],
                AliasMode::None,
            )
            .unwrap(),
            base_projection,
        };

        let bytes = encode_baseline(&record).unwrap();
        let decoded =
            decode_baseline(&record.state_key, std::str::from_utf8(&bytes).unwrap()).unwrap();
        assert_eq!(decoded, record);
    }

    #[test]
    fn rejects_baseline_projection_exceeding_decoded_depth_or_node_limits() {
        let key = StateKey::parse("budget").unwrap();
        let depth_65_base = format!("{}1{}", "[".repeat(64), "]".repeat(64));
        let depth_65_json = format!(
            r#"{{"version":1,"rel_path":"a.json","state_key":"budget","format":"json","domain":{{"alias_mode":"none","guarded_paths":[""],"runtime_paths":[]}},"base":{depth_65_base}}}"#
        );
        let many_ones = std::iter::repeat_n("1", DECODED_BASE_MAX_NODES)
            .collect::<Vec<_>>()
            .join(",");
        let over_nodes_json = format!(
            r#"{{"version":1,"rel_path":"a.json","state_key":"budget","format":"json","domain":{{"alias_mode":"none","guarded_paths":[""],"runtime_paths":[]}},"base":[{many_ones}]}}"#
        );

        let depth_error = decode_baseline(&key, &depth_65_json).unwrap_err();
        let nodes_error = decode_baseline(&key, &over_nodes_json).unwrap_err();

        assert!(depth_error.to_string().contains("nesting depth"));
        assert!(nodes_error.to_string().contains("node count"));
    }
}
