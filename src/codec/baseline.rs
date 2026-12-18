//! Private persisted baseline (`<stateKey>.json`) zero-copy encoder and bounded decoder.

use std::borrow::Cow;
use std::collections::BTreeMap;

use serde::Serialize;
use serde::ser::{SerializeMap as _, SerializeSeq as _, Serializer};

use crate::domain::{
    AliasMode, BaselineRecord, ConfigFormat, GroupName, GuardedPath, RelPath, RuntimePath, SetPath,
    StateKey, TargetDomain, TemporalKind, Val, ValidationError,
};

use super::seed::serialize_int;
use super::{
    CodecError, ParseBudget, json, map_optional_string, map_require_string_array,
    map_required_string, toml,
};

const BASELINE_VERSION_U64: u64 = 2;
const BASELINE_VERSION: i128 = BASELINE_VERSION_U64 as i128;
const DECODED_BASE_MAX_DEPTH: usize = super::MAX_NESTING_DEPTH;
const DECODED_BASE_MAX_NODES: usize = super::MAX_VALUE_NODES;
/// Wrapper JSON nodes added per encoded `Val::Datetime` (`{"$cohabity","kind","raw"}`).
const TEMPORAL_SENTINEL_NODES: usize = 4;
/// Fixed headroom for the outer baseline metadata fields (`version`, `domain`, etc.).
const BASELINE_ENVELOPE_MAX_NODES: usize = 4_096;
/// Exact envelope overhead: `+1` for the outer object, `+1` for a leaf temporal sentinel object.
const BASELINE_PARSE_MAX_DEPTH: usize = DECODED_BASE_MAX_DEPTH + 2;
const BASELINE_PARSE_MAX_NODES: usize =
    DECODED_BASE_MAX_NODES * TEMPORAL_SENTINEL_NODES + BASELINE_ENVELOPE_MAX_NODES;
const KEY_VERSION: &str = "version";
const KEY_REL_PATH: &str = "rel_path";
const KEY_STATE_KEY: &str = "state_key";
const KEY_GROUP: &str = "group";
const KEY_FORMAT: &str = "format";
const KEY_DOMAIN: &str = "domain";
const KEY_BASE: &str = "base";
const KEY_ALIAS_MODE: &str = "alias_mode";
const KEY_GUARDED_PATHS: &str = "guarded_paths";
const KEY_RUNTIME_PATHS: &str = "runtime_paths";
const KEY_SET_PATHS: &str = "set_paths";
const SENTINEL_MARKER_KEY: &str = "$cohabity";
const SENTINEL_DATETIME_TAG: &str = "datetime";
const SENTINEL_KIND_KEY: &str = "kind";
const SENTINEL_RAW_KEY: &str = "raw";
const SENTINEL_FIELD_COUNT: usize = 3;

/// Borrowed view of a baseline record so [`encode_baseline`] never clones projected trees.
#[derive(Debug, Clone, Copy)]
pub struct BaselineRecordRef<'record> {
    /// Relative target path owned by this baseline.
    pub rel_path: &'record RelPath,
    /// State key under which this record is stored.
    pub state_key: &'record StateKey,
    /// Optional group persisted from the owning manifest entry.
    pub group: Option<&'record GroupName>,
    /// Format recorded for this target.
    pub format: ConfigFormat,
    /// Ownership domain active when `base_projection` was computed.
    pub domain: &'record TargetDomain,
    /// Canonical projected declarative state (`Project(D, G, R)`).
    pub base_projection: &'record Val,
}

impl<'record> BaselineRecordRef<'record> {
    /// Borrows a view of an owned [`BaselineRecord`].
    #[must_use]
    pub const fn from_record(record: &'record BaselineRecord) -> Self {
        Self {
            rel_path: &record.rel_path,
            state_key: &record.state_key,
            group: record.group.as_ref(),
            format: record.format,
            domain: &record.domain,
            base_projection: &record.base_projection,
        }
    }
}

/// Serializes a baseline record zero-copy as pretty canonical JSON for `<stateKey>.json`.
pub fn encode_baseline(record: BaselineRecordRef<'_>) -> Result<Vec<u8>, CodecError> {
    let envelope = BaselineEnvelope {
        base: BaselineVal(record.base_projection),
        domain: BaselineDomain {
            alias_mode: record.domain.alias_mode().as_str(),
            guarded_paths: WirePaths(record.domain.guarded_paths()),
            runtime_paths: WirePaths(record.domain.runtime_paths()),
            set_paths: WirePaths(record.domain.set_paths()),
        },
        format: record.format.as_str(),
        group: record.group.map(GroupName::as_str),
        rel_path: record.rel_path.as_str(),
        state_key: record.state_key.as_str(),
        version: BASELINE_VERSION_U64,
    };
    let rendered = json::emit_serializable(&envelope)?;
    Ok(rendered.into_bytes())
}

/// Decodes `<expected_key>.json` using exact envelope depth bounds and verifies schema invariants.
pub fn decode_baseline(expected_key: &StateKey, raw: &str) -> Result<BaselineRecord, CodecError> {
    let context = format!("baseline `{}`", expected_key.as_str());
    let root_value =
        json::parse_with_limits(raw, BASELINE_PARSE_MAX_DEPTH, BASELINE_PARSE_MAX_NODES).map_err(
            |error| {
                CodecError::Baseline(format!(
                    "corrupted baseline `{}`: {error}",
                    expected_key.as_str()
                ))
            },
        )?;
    let Val::Map(mut entries) = root_value else {
        return Err(CodecError::Baseline(format!(
            "{context} must be a JSON object"
        )));
    };

    reject_unknown_keys(
        &entries,
        &[
            KEY_VERSION,
            KEY_REL_PATH,
            KEY_STATE_KEY,
            KEY_GROUP,
            KEY_FORMAT,
            KEY_DOMAIN,
            KEY_BASE,
        ],
        expected_key,
    )?;

    validate_version(&entries, expected_key)?;
    let rel_path_text =
        map_required_string(&entries, KEY_REL_PATH, &context).map_err(CodecError::Baseline)?;
    let rel_path = RelPath::parse(rel_path_text)
        .map_err(|error| CodecError::Baseline(format!("{context}: {error}")))?;
    let state_key_text =
        map_required_string(&entries, KEY_STATE_KEY, &context).map_err(CodecError::Baseline)?;
    let state_key = StateKey::parse(state_key_text)
        .map_err(|error| CodecError::Baseline(format!("{context}: {error}")))?;
    if state_key != *expected_key {
        return Err(CodecError::Baseline(format!(
            "{context} contains mismatched state_key `{}`",
            state_key.as_str()
        )));
    }
    let group = map_optional_string(&entries, KEY_GROUP, &context)
        .map_err(CodecError::Baseline)?
        .map(GroupName::parse)
        .transpose()
        .map_err(|error| CodecError::Baseline(format!("{context}: {error}")))?;
    let format_text =
        map_required_string(&entries, KEY_FORMAT, &context).map_err(CodecError::Baseline)?;
    let format = ConfigFormat::parse(format_text)
        .map_err(|error| CodecError::Baseline(format!("{context}: {error}")))?;

    let domain_value = entries
        .remove(KEY_DOMAIN)
        .ok_or_else(|| CodecError::Baseline(format!("{context} missing `domain`")))?;
    let domain = decode_domain(&domain_value, expected_key, &context)?;

    let raw_base = entries
        .remove(KEY_BASE)
        .ok_or_else(|| CodecError::Baseline(format!("{context} missing `base`")))?;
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
        group,
        format,
        domain,
        base_projection,
    })
}

/// Fields ordered lexicographically to match canonical `BTreeMap` JSON key order.
#[derive(Serialize)]
struct BaselineEnvelope<'record> {
    base: BaselineVal<'record>,
    domain: BaselineDomain<'record>,
    format: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    group: Option<&'record str>,
    rel_path: &'record str,
    state_key: &'record str,
    version: u64,
}

#[derive(Serialize)]
struct BaselineDomain<'record> {
    alias_mode: &'static str,
    guarded_paths: WirePaths<'record, GuardedPath>,
    runtime_paths: WirePaths<'record, RuntimePath>,
    set_paths: WirePaths<'record, SetPath>,
}

struct WirePaths<'record, T>(&'record [T]);

impl<T: WirePath> Serialize for WirePaths<'_, T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
        for path in self.0 {
            seq.serialize_element(&path.wire_string())?;
        }
        seq.end()
    }
}

struct BaselineVal<'val>(&'val Val);

impl Serialize for BaselineVal<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            Val::Null => serializer.serialize_unit(),
            Val::Bool(boolean) => serializer.serialize_bool(*boolean),
            Val::Int(int_val) => serialize_int(*int_val, serializer),
            Val::Float(float_val) => serializer.serialize_f64(float_val.get()),
            Val::String(text) => serializer.serialize_str(text),
            Val::Datetime(temporal) => {
                let mut map = serializer.serialize_map(Some(SENTINEL_FIELD_COUNT))?;
                map.serialize_entry(SENTINEL_MARKER_KEY, SENTINEL_DATETIME_TAG)?;
                map.serialize_entry(SENTINEL_KIND_KEY, temporal.kind().as_str())?;
                map.serialize_entry(SENTINEL_RAW_KEY, temporal.as_str())?;
                map.end()
            }
            Val::Array(items) => {
                let mut seq = serializer.serialize_seq(Some(items.len()))?;
                for item in items {
                    seq.serialize_element(&Self(item))?;
                }
                seq.end()
            }
            Val::Map(entries) => {
                let mut map = serializer.serialize_map(Some(entries.len()))?;
                for (key, item) in entries {
                    map.serialize_entry(&escape_sentinel_key(key), &Self(item))?;
                }
                map.end()
            }
        }
    }
}

fn validate_version(
    entries: &BTreeMap<String, Val>,
    expected_key: &StateKey,
) -> Result<(), CodecError> {
    let Some(Val::Int(version)) = entries.get(KEY_VERSION) else {
        return Err(CodecError::Baseline(format!(
            "baseline `{}` missing integer version `{BASELINE_VERSION_U64}`",
            expected_key.as_str()
        )));
    };
    if version.as_i128() != BASELINE_VERSION {
        return Err(CodecError::Baseline(format!(
            "unsupported baseline version `{}` for `{}` (expected `{BASELINE_VERSION_U64}`)",
            version.as_i128(),
            expected_key.as_str()
        )));
    }
    Ok(())
}

fn decode_domain(
    value: &Val,
    expected_key: &StateKey,
    context: &str,
) -> Result<TargetDomain, CodecError> {
    let Val::Map(entries) = value else {
        return Err(CodecError::Baseline(format!(
            "{context} domain must be an object"
        )));
    };
    reject_unknown_keys(
        entries,
        &[
            KEY_ALIAS_MODE,
            KEY_GUARDED_PATHS,
            KEY_RUNTIME_PATHS,
            KEY_SET_PATHS,
        ],
        expected_key,
    )?;

    let alias_mode_text =
        map_required_string(entries, KEY_ALIAS_MODE, context).map_err(CodecError::Baseline)?;
    let alias_mode = AliasMode::parse(alias_mode_text)
        .map_err(|error| CodecError::Baseline(format!("{context}: {error}")))?;
    let guarded_paths =
        decode_required_paths(entries, KEY_GUARDED_PATHS, context, GuardedPath::parse)?;
    let runtime_paths =
        decode_required_paths(entries, KEY_RUNTIME_PATHS, context, RuntimePath::parse)?;
    let set_paths = decode_required_paths(entries, KEY_SET_PATHS, context, SetPath::parse)?;

    TargetDomain::new(guarded_paths, runtime_paths, set_paths, alias_mode)
        .map_err(|error| CodecError::Baseline(format!("{context}: {error}")))
}

fn decode_required_paths<T>(
    entries: &BTreeMap<String, Val>,
    field: &str,
    context: &str,
    parse: fn(&str) -> Result<T, ValidationError>,
) -> Result<Vec<T>, CodecError> {
    let raw = entries
        .get(field)
        .ok_or_else(|| CodecError::Baseline(format!("{context} missing array `{field}`")))?;
    map_require_string_array(raw, &format!("{context}.{field}"))
        .map_err(CodecError::Baseline)?
        .into_iter()
        .map(|text| {
            parse(text).map_err(|error| CodecError::Baseline(format!("{context}: {error}")))
        })
        .collect()
}

trait WirePath {
    fn wire_string(&self) -> String;
}

impl WirePath for GuardedPath {
    fn wire_string(&self) -> String {
        self.as_wire_string()
    }
}

impl WirePath for RuntimePath {
    fn wire_string(&self) -> String {
        self.as_wire_string()
    }
}

impl WirePath for SetPath {
    fn wire_string(&self) -> String {
        self.as_wire_string()
    }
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
            for (raw_key, child_value) in entries {
                let unescaped = unescape_sentinel_key(raw_key);
                decoded.insert(
                    unescaped,
                    decode_base_val(child_value, expected_key, child_depth, budget)?,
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
    if entries.len() != SENTINEL_FIELD_COUNT {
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
    let temporal = toml::parse_toml_datetime(raw).map_err(|_| malformed())?;
    if temporal.kind() != kind {
        return Err(malformed());
    }
    Ok(Val::Datetime(temporal))
}

fn unescape_sentinel_key(key: String) -> String {
    if let Some(stripped) = key.strip_prefix('$')
        && is_sentinel_key(stripped)
    {
        return stripped.to_owned();
    }
    key
}

fn escape_sentinel_key(key: &str) -> Cow<'_, str> {
    if is_sentinel_key(key) {
        Cow::Owned(format!("${key}"))
    } else {
        Cow::Borrowed(key)
    }
}

fn is_sentinel_key(key: &str) -> bool {
    let remainder = key.trim_start_matches('$');
    SENTINEL_MARKER_KEY.strip_prefix('$') == Some(remainder) && key.len() > remainder.len()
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
    fn round_trips_64_depth_baseline_including_leaf_temporal_without_self_dos() {
        let deep_number = nest_arrays(63, Val::Float(FiniteF64::new(0.0).unwrap()));
        let deep_temporal = nest_arrays(
            63,
            Val::Datetime(Temporal::new(
                TemporalKind::LocalDate,
                "2026-11-30".to_owned(),
            )),
        );
        let domain =
            TargetDomain::new(vec![GuardedPath::root()], vec![], vec![], AliasMode::None).unwrap();
        let number_record = BaselineRecord {
            rel_path: RelPath::parse("settings.json").unwrap(),
            state_key: StateKey::parse("settings").unwrap(),
            group: None,
            format: ConfigFormat::Json,
            domain: domain.clone(),
            base_projection: deep_number,
        };
        let temporal_record = BaselineRecord {
            rel_path: RelPath::parse("settings.toml").unwrap(),
            state_key: StateKey::parse("settings-toml").unwrap(),
            group: None,
            format: ConfigFormat::Toml,
            domain,
            base_projection: deep_temporal,
        };

        let number_text = String::from_utf8(
            encode_baseline(BaselineRecordRef::from_record(&number_record)).unwrap(),
        )
        .unwrap();
        let temporal_text = String::from_utf8(
            encode_baseline(BaselineRecordRef::from_record(&temporal_record)).unwrap(),
        )
        .unwrap();

        assert_eq!(number_record.base_projection.nesting_depth(), 64);
        assert!(!number_text.contains("\"group\""));
        assert_eq!(
            decode_baseline(&number_record.state_key, &number_text).unwrap(),
            number_record
        );
        assert_eq!(
            decode_baseline(&temporal_record.state_key, &temporal_text).unwrap(),
            temporal_record
        );
    }

    #[test]
    fn round_trips_optional_group_and_rejects_v1_baselines() {
        let record = BaselineRecord {
            rel_path: RelPath::parse("launcher.json").unwrap(),
            state_key: StateKey::parse("launcher").unwrap(),
            group: Some(GroupName::parse("launcher").unwrap()),
            format: ConfigFormat::Json,
            domain: TargetDomain::new(vec![GuardedPath::root()], vec![], vec![], AliasMode::None)
                .unwrap(),
            base_projection: Val::Map(BTreeMap::new()),
        };

        let text =
            String::from_utf8(encode_baseline(BaselineRecordRef::from_record(&record)).unwrap())
                .unwrap();
        let decoded = decode_baseline(&record.state_key, &text).unwrap();
        let v1_result = decode_baseline(
            &record.state_key,
            &text.replace("\"version\": 2", "\"version\": 1"),
        );

        assert!(text.contains("\"version\": 2"));
        assert!(text.contains("\"group\": \"launcher\""));
        assert_eq!(decoded, record);
        assert!(v1_result.is_err());
    }

    #[test]
    fn rejects_mismatched_state_key_in_baseline() {
        let record = BaselineRecord {
            rel_path: RelPath::parse("a.json").unwrap(),
            state_key: StateKey::parse("key-a").unwrap(),
            group: None,
            format: ConfigFormat::Json,
            domain: TargetDomain::new(vec![GuardedPath::root()], vec![], vec![], AliasMode::None)
                .unwrap(),
            base_projection: Val::Map(BTreeMap::new()),
        };
        let text =
            String::from_utf8(encode_baseline(BaselineRecordRef::from_record(&record)).unwrap())
                .unwrap();
        let wrong_key = StateKey::parse("key-b").unwrap();

        assert!(decode_baseline(&wrong_key, &text).is_err());
    }

    #[test]
    fn round_trips_protojson_alias_mode_and_wildcard_runtime_paths() {
        let record = BaselineRecord {
            rel_path: RelPath::parse("karabiner.json").unwrap(),
            state_key: StateKey::parse("karabiner").unwrap(),
            group: None,
            format: ConfigFormat::Json,
            domain: TargetDomain::new(
                vec![GuardedPath::root()],
                vec![RuntimePath::parse("/profiles/*/selected").unwrap()],
                vec![SetPath::parse("/allow").unwrap()],
                AliasMode::Protojson,
            )
            .unwrap(),
            base_projection: Val::Map(BTreeMap::new()),
        };

        let text =
            String::from_utf8(encode_baseline(BaselineRecordRef::from_record(&record)).unwrap())
                .unwrap();
        assert_eq!(decode_baseline(&record.state_key, &text).unwrap(), record);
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
            group: None,
            format: ConfigFormat::Toml,
            domain: TargetDomain::new(vec![GuardedPath::root()], vec![], vec![], AliasMode::None)
                .unwrap(),
            base_projection,
        };

        let bytes = encode_baseline(BaselineRecordRef::from_record(&record)).unwrap();
        let decoded =
            decode_baseline(&record.state_key, std::str::from_utf8(&bytes).unwrap()).unwrap();
        assert_eq!(decoded, record);
    }
    #[test]
    fn rejects_baseline_projection_exceeding_decoded_depth_or_node_limits() {
        let key = StateKey::parse("budget").unwrap();
        let depth_65_base = format!("{}1{}", "[".repeat(64), "]".repeat(64));
        let depth_65_json = format!(
            r#"{{"version":2,"rel_path":"a.json","state_key":"budget","format":"json","domain":{{"alias_mode":"none","guarded_paths":[""],"runtime_paths":[],"set_paths":[]}},"base":{depth_65_base}}}"#
        );
        let many_ones = std::iter::repeat_n("1", DECODED_BASE_MAX_NODES)
            .collect::<Vec<_>>()
            .join(",");
        let over_nodes_json = format!(
            r#"{{"version":2,"rel_path":"a.json","state_key":"budget","format":"json","domain":{{"alias_mode":"none","guarded_paths":[""],"runtime_paths":[],"set_paths":[]}},"base":[{many_ones}]}}"#
        );

        let depth_error = decode_baseline(&key, &depth_65_json).unwrap_err();
        let nodes_error = decode_baseline(&key, &over_nodes_json).unwrap_err();

        assert!(depth_error.to_string().contains("nesting depth"));
        assert!(nodes_error.to_string().contains("node count"));
    }

    #[test]
    fn rejects_temporal_sentinel_with_mismatched_kind_or_unparseable_raw() {
        let key = StateKey::parse("toml-cfg").unwrap();
        let mismatch = r#"{"version":2,"rel_path":"c.toml","state_key":"toml-cfg","format":"toml","domain":{"guarded_paths":[""],"runtime_paths":[],"set_paths":[],"alias_mode":"none"},"base":{"t":{"$cohabity":"datetime","kind":"local_date","raw":"10:15:00"}}}"#;
        let garbage = r#"{"version":2,"rel_path":"c.toml","state_key":"toml-cfg","format":"toml","domain":{"guarded_paths":[""],"runtime_paths":[],"set_paths":[],"alias_mode":"none"},"base":{"t":{"$cohabity":"datetime","kind":"local_date","raw":"not-a-date"}}}"#;

        assert!(decode_baseline(&key, mismatch).is_err());
        assert!(decode_baseline(&key, garbage).is_err());
    }

    #[test]
    fn prefixes_domain_pointer_errors_with_baseline_key() {
        let key = StateKey::parse("bad-dom").unwrap();
        let raw = r#"{"version":2,"rel_path":"c.json","state_key":"bad-dom","format":"json","domain":{"guarded_paths":["relative"],"runtime_paths":[],"set_paths":[],"alias_mode":"none"},"base":{}}"#;
        let error = decode_baseline(&key, raw).unwrap_err().to_string();

        assert!(error.starts_with("baseline `bad-dom`: "));
    }

    #[test]
    fn always_serializes_and_requires_domain_set_paths() {
        let record = BaselineRecord {
            rel_path: RelPath::parse("c.json").unwrap(),
            state_key: StateKey::parse("cfg").unwrap(),
            group: None,
            format: ConfigFormat::Json,
            domain: TargetDomain::new(vec![GuardedPath::root()], vec![], vec![], AliasMode::None)
                .unwrap(),
            base_projection: Val::Map(BTreeMap::new()),
        };
        let encoded =
            String::from_utf8(encode_baseline(BaselineRecordRef::from_record(&record)).unwrap())
                .unwrap();
        let missing = r#"{"version":2,"rel_path":"c.json","state_key":"cfg","format":"json","domain":{"alias_mode":"none","guarded_paths":[""],"runtime_paths":[]},"base":{}}"#;

        assert!(encoded.contains("\"set_paths\": []"));
        assert!(decode_baseline(&record.state_key, missing).is_err());
    }
}
