//! Private persisted baseline (`<stateKey>.json`) zero-copy encoder and bounded decoder.

use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashSet};
use std::fmt;

use serde::Serialize;
use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde::ser::{SerializeMap as _, SerializeSeq as _, Serializer};

use crate::domain::{
    AliasMode, BaselineRecord, ConfigFormat, DriftIgnore, DriftIgnoreKind, FiniteF64, GroupName,
    GuardedPath, IntVal, MAX_FILE_BYTES, RelPath, RuntimePath, SetPath, StateKey, TargetDomain,
    TemporalKind, Val, ValidationError, cmp_rfc6901_pointers, rfc6901_pointers_overlap,
};

use super::json::{self, CappedSerializeError};
use super::seed::{ZeroLeakStringSeed, serialize_int};
use super::{CodecError, toml};

const BASELINE_VERSION_U64: u64 = 2;
const BASELINE_VERSION: i128 = BASELINE_VERSION_U64 as i128;
const DECODED_BASE_MAX_DEPTH: usize = super::MAX_NESTING_DEPTH;
const DECODED_BASE_MAX_NODES: usize = super::MAX_VALUE_NODES;
/// Maximum total pointers across `domain.{guarded_paths,runtime_paths,set_paths}` (matches the
/// manifest parser's node cap so no valid manifest can produce a rejected baseline domain).
const DECODED_DOMAIN_MAX_PATHS: usize = DECODED_BASE_MAX_NODES;
/// Wrapper JSON nodes added per encoded `Val::Datetime` (`{"$cohabity","kind","raw"}`).
const TEMPORAL_SENTINEL_NODES: usize = 4;
/// Fixed lexical headroom for outer baseline scalar metadata fields.
const BASELINE_ENVELOPE_MAX_NODES: usize = 4_096;
/// Lexical depth ceiling: outer object (`+1`), `ignores` array (`+1`), ignore entry object (`+1`),
/// plus leaf temporal sentinel object (`+1`).
const BASELINE_LEXICAL_MAX_DEPTH: usize = DECODED_BASE_MAX_DEPTH + 4;
/// Maximum decoded nodes across all pinned `ignores` entries (`desired` + `live` projections).
const DECODED_IGNORES_MAX_NODES: usize = DECODED_BASE_MAX_NODES * 2;
/// Wrapper JSON nodes added per ignore entry (`{}` object plus `kind` and `pointer` values).
const IGNORE_ENTRY_WRAPPER_NODES: usize = 3;
/// `O(1)`-memory lexical pre-scan ceiling ahead of streaming per-field deserialization.
const BASELINE_LEXICAL_MAX_NODES: usize = (DECODED_BASE_MAX_NODES + DECODED_IGNORES_MAX_NODES)
    * TEMPORAL_SENTINEL_NODES
    + DECODED_IGNORES_MAX_NODES * IGNORE_ENTRY_WRAPPER_NODES
    + DECODED_DOMAIN_MAX_PATHS
    + BASELINE_ENVELOPE_MAX_NODES;
const KEY_VERSION: &str = "version";
const KEY_REL_PATH: &str = "rel_path";
const KEY_STATE_KEY: &str = "state_key";
const KEY_GROUP: &str = "group";
const KEY_FORMAT: &str = "format";
const KEY_DOMAIN: &str = "domain";
const KEY_BASE: &str = "base";
const KEY_IGNORES: &str = "ignores";
const KEY_ALIAS_MODE: &str = "alias_mode";
const KEY_GUARDED_PATHS: &str = "guarded_paths";
const KEY_RUNTIME_PATHS: &str = "runtime_paths";
const KEY_SET_PATHS: &str = "set_paths";
const IGNORE_KEY_KIND: &str = "kind";
const IGNORE_KEY_POINTER: &str = "pointer";
const IGNORE_KEY_VALUE: &str = "value";
const IGNORE_KEY_DESIRED: &str = "desired";
const IGNORE_KEY_LIVE: &str = "live";
const IGNORE_KIND_SET_ADD: &str = "set_add";
const IGNORE_KIND_SET_REMOVE: &str = "set_remove";
const IGNORE_KIND_VALUE: &str = "value";
const SENTINEL_MARKER_KEY: &str = "$cohabity";
const SENTINEL_DATETIME_TAG: &str = "datetime";
const SENTINEL_KIND_KEY: &str = "kind";
const SENTINEL_RAW_KEY: &str = "raw";
const SENTINEL_FIELD_COUNT: usize = 3;
const EXPECT_POINTER_STRING: &str = "an RFC 6901 pointer string";
const INVALID_BASELINE_REASON: &str = "invalid baseline structure";
const DUPLICATE_KEY_REASON: &str = "duplicate mapping key";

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
    /// Host-local pinned drift ignores.
    pub ignores: &'record [DriftIgnore],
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
            ignores: record.ignores.as_slice(),
        }
    }
}

/// Serializes a baseline record zero-copy as pretty canonical JSON for `<stateKey>.json`,
/// verifying domain and ignore path/entry limits, pointer depth, disjoint `value` ignore pointers,
/// and unique set ignores while streaming against [`MAX_FILE_BYTES`].
pub fn encode_baseline(record: BaselineRecordRef<'_>) -> Result<Vec<u8>, CodecError> {
    let context = format!("baseline `{}`", record.state_key.as_str());
    validate_domain(record.domain, &context)?;
    validate_ignores(record.ignores, &context)?;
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
        ignores: WireIgnores(record.ignores),
        rel_path: record.rel_path.as_str(),
        state_key: record.state_key.as_str(),
        version: BASELINE_VERSION_U64,
    };
    json::emit_serializable_capped(&envelope, MAX_FILE_BYTES).map_err(|error| match error {
        CappedSerializeError::TooLarge => CodecError::Baseline(format!(
            "encoded baseline `{}` exceeds maximum {MAX_FILE_BYTES}-byte limit",
            record.state_key.as_str()
        )),
        CappedSerializeError::Serialize(codec_error) => codec_error,
    })
}

/// Decodes `<expected_key>.json` by streaming directly into per-field depth and node budgets after
/// an `O(1)`-memory lexical pre-scan, collapsing temporal sentinels on the fly.
pub fn decode_baseline(expected_key: &StateKey, raw: &str) -> Result<BaselineRecord, CodecError> {
    let context = format!("baseline `{}`", expected_key.as_str());
    let seed_reason = Cell::new(None);
    let detail = RefCell::new(None);
    let sink = ErrorSink {
        context: &context,
        seed_reason: &seed_reason,
        detail: &detail,
    };
    let parsed = json::parse_seed_with_limits(
        raw,
        BASELINE_LEXICAL_MAX_DEPTH,
        BASELINE_LEXICAL_MAX_NODES,
        &seed_reason,
        EnvelopeSeed { expected_key, sink },
    );
    parsed.map_err(|error| {
        detail.into_inner().map_or_else(
            || {
                CodecError::Baseline(format!(
                    "corrupted baseline `{}`: {error}",
                    expected_key.as_str()
                ))
            },
            CodecError::Baseline,
        )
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
    ignores: WireIgnores<'record>,
    rel_path: &'record str,
    state_key: &'record str,
    version: u64,
}

struct WireIgnores<'record>(&'record [DriftIgnore]);

impl Serialize for WireIgnores<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
        for ignore in self.0 {
            seq.serialize_element(&WireIgnore::from_ignore(ignore))?;
        }
        seq.end()
    }
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum WireIgnore<'record> {
    SetAdd {
        pointer: &'record str,
        value: BaselineVal<'record>,
    },
    SetRemove {
        pointer: &'record str,
        value: BaselineVal<'record>,
    },
    Value {
        #[serde(skip_serializing_if = "Option::is_none")]
        desired: Option<BaselineVal<'record>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        live: Option<BaselineVal<'record>>,
        pointer: &'record str,
    },
}

impl<'record> WireIgnore<'record> {
    fn from_ignore(ignore: &'record DriftIgnore) -> Self {
        let pointer = ignore.pointer();
        match ignore.kind() {
            DriftIgnoreKind::SetAdd(value) => Self::SetAdd {
                pointer,
                value: BaselineVal(value),
            },
            DriftIgnoreKind::SetRemove(value) => Self::SetRemove {
                pointer,
                value: BaselineVal(value),
            },
            DriftIgnoreKind::Value { desired, live } => Self::Value {
                desired: desired.as_ref().map(BaselineVal),
                live: live.as_ref().map(BaselineVal),
                pointer,
            },
        }
    }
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

struct EnvelopeSeed<'a> {
    expected_key: &'a StateKey,
    sink: ErrorSink<'a>,
}

impl<'de> DeserializeSeed<'de> for EnvelopeSeed<'_> {
    type Value = BaselineRecord;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for EnvelopeSeed<'_> {
    type Value = BaselineRecord;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a baseline JSON object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut fields = EnvelopeFields::default();
        while let Some(key) = map.next_key_seed(self.sink.key_seed())? {
            self.read_field(&mut map, &key, &mut fields)?;
        }
        self.finish(fields)
    }
}

impl EnvelopeSeed<'_> {
    fn read_field<'de, A: MapAccess<'de>>(
        &self,
        map: &mut A,
        key: &str,
        fields: &mut EnvelopeFields,
    ) -> Result<(), A::Error> {
        let sink = self.sink;
        match key {
            KEY_VERSION => read_unique(map, &mut fields.version, VersionSeed, sink),
            KEY_REL_PATH => read_unique(map, &mut fields.rel_path, PlainStringSeed, sink),
            KEY_STATE_KEY => read_unique(map, &mut fields.state_key, PlainStringSeed, sink),
            KEY_GROUP => read_unique(map, &mut fields.group, PlainStringSeed, sink),
            KEY_FORMAT => read_unique(map, &mut fields.format, PlainStringSeed, sink),
            KEY_DOMAIN => read_unique(map, &mut fields.domain, DomainSeed { sink }, sink),
            KEY_BASE => {
                let node_count = Cell::new(0usize);
                let seed = BaselineValSeed::new(
                    DECODED_BASE_MAX_DEPTH,
                    DECODED_BASE_MAX_NODES,
                    &node_count,
                    ValueScope::Base,
                    sink,
                );
                read_unique(map, &mut fields.base, seed, sink)
            }
            KEY_IGNORES => read_unique(map, &mut fields.ignores, IgnoresSeed { sink }, sink),
            other => Err(sink.fail(format!("unknown field `{other}` in {}", sink.context))),
        }
    }

    fn finish<E: de::Error>(&self, fields: EnvelopeFields) -> Result<BaselineRecord, E> {
        let context = self.sink.context;
        let version = fields.version.ok_or_else(|| {
            self.sink.fail(format!(
                "{context} missing integer version `{BASELINE_VERSION_U64}`"
            ))
        })?;
        if version != BASELINE_VERSION {
            return Err(self.sink.fail(format!(
                "unsupported baseline version `{version}` for `{}` (expected `{BASELINE_VERSION_U64}`)",
                self.expected_key.as_str()
            )));
        }
        let rel_path_text = require_field(fields.rel_path, "string", KEY_REL_PATH, self.sink)?;
        let rel_path = RelPath::parse(&rel_path_text)
            .map_err(|error| self.sink.fail(format!("{context}: {error}")))?;
        let state_key_text = require_field(fields.state_key, "string", KEY_STATE_KEY, self.sink)?;
        let state_key = StateKey::parse(&state_key_text)
            .map_err(|error| self.sink.fail(format!("{context}: {error}")))?;
        if state_key != *self.expected_key {
            return Err(self.sink.fail(format!(
                "{context} contains mismatched state_key `{}`",
                state_key.as_str()
            )));
        }
        let group = fields
            .group
            .as_deref()
            .map(GroupName::parse)
            .transpose()
            .map_err(|error| self.sink.fail(format!("{context}: {error}")))?;
        let format_text = require_field(fields.format, "string", KEY_FORMAT, self.sink)?;
        let format = ConfigFormat::parse(&format_text)
            .map_err(|error| self.sink.fail(format!("{context}: {error}")))?;
        let domain = require_field(fields.domain, "object", KEY_DOMAIN, self.sink)?;
        let base_projection = fields
            .base
            .ok_or_else(|| self.sink.fail(format!("{context} missing `{KEY_BASE}`")))?;
        let ignores = require_field(fields.ignores, "array", KEY_IGNORES, self.sink)?;
        Ok(BaselineRecord {
            rel_path,
            state_key,
            group,
            format,
            domain,
            base_projection,
            ignores,
        })
    }
}

#[derive(Default)]
struct EnvelopeFields {
    version: Option<i128>,
    rel_path: Option<String>,
    state_key: Option<String>,
    group: Option<String>,
    format: Option<String>,
    domain: Option<TargetDomain>,
    base: Option<Val>,
    ignores: Option<Vec<DriftIgnore>>,
}

struct DomainSeed<'a> {
    sink: ErrorSink<'a>,
}

impl<'de> DeserializeSeed<'de> for DomainSeed<'_> {
    type Value = TargetDomain;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for DomainSeed<'_> {
    type Value = TargetDomain;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a baseline domain object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let sink = self.sink;
        let remaining_paths = Cell::new(DECODED_DOMAIN_MAX_PATHS);
        let mut alias_mode = None;
        let mut guarded_paths = None;
        let mut runtime_paths = None;
        let mut set_paths = None;
        while let Some(key) = map.next_key_seed(sink.key_seed())? {
            match key.as_str() {
                KEY_ALIAS_MODE => {
                    read_unique(&mut map, &mut alias_mode, PlainStringSeed, sink)?;
                }
                KEY_GUARDED_PATHS => read_unique(
                    &mut map,
                    &mut guarded_paths,
                    PathArraySeed::new(
                        KEY_GUARDED_PATHS,
                        &remaining_paths,
                        GuardedPath::parse,
                        sink,
                    ),
                    sink,
                )?,
                KEY_RUNTIME_PATHS => read_unique(
                    &mut map,
                    &mut runtime_paths,
                    PathArraySeed::new(
                        KEY_RUNTIME_PATHS,
                        &remaining_paths,
                        RuntimePath::parse,
                        sink,
                    ),
                    sink,
                )?,
                KEY_SET_PATHS => read_unique(
                    &mut map,
                    &mut set_paths,
                    PathArraySeed::new(KEY_SET_PATHS, &remaining_paths, SetPath::parse, sink),
                    sink,
                )?,
                other => {
                    return Err(sink.fail(format!(
                        "unknown field `{other}` in {}.{KEY_DOMAIN}",
                        sink.context
                    )));
                }
            }
        }
        let alias_mode_text = require_field(alias_mode, "string", KEY_ALIAS_MODE, sink)?;
        let parsed_alias = AliasMode::parse(&alias_mode_text)
            .map_err(|error| sink.fail(format!("{}: {error}", sink.context)))?;
        let guarded = require_field(guarded_paths, "array", KEY_GUARDED_PATHS, sink)?;
        let runtime = require_field(runtime_paths, "array", KEY_RUNTIME_PATHS, sink)?;
        let sets = require_field(set_paths, "array", KEY_SET_PATHS, sink)?;
        TargetDomain::new(guarded, runtime, sets, parsed_alias)
            .map_err(|error| sink.fail(format!("{}: {error}", sink.context)))
    }
}

struct PathArraySeed<'a, T> {
    field: &'static str,
    remaining_paths: &'a Cell<usize>,
    parse: fn(&str) -> Result<T, ValidationError>,
    sink: ErrorSink<'a>,
}

impl<'a, T> PathArraySeed<'a, T> {
    const fn new(
        field: &'static str,
        remaining_paths: &'a Cell<usize>,
        parse: fn(&str) -> Result<T, ValidationError>,
        sink: ErrorSink<'a>,
    ) -> Self {
        Self {
            field,
            remaining_paths,
            parse,
            sink,
        }
    }
}

impl<'de, T> DeserializeSeed<'de> for PathArraySeed<'_, T> {
    type Value = Vec<T>;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_seq(self)
    }
}

impl<'de, T> Visitor<'de> for PathArraySeed<'_, T> {
    type Value = Vec<T>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("an array of RFC 6901 pointers")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut items = Vec::new();
        while let Some(parsed) = seq.next_element_seed(DomainPathSeed {
            field: self.field,
            remaining_paths: self.remaining_paths,
            parse: self.parse,
            sink: self.sink,
        })? {
            items.push(parsed);
        }
        Ok(items)
    }
}

struct DomainPathSeed<'a, T> {
    field: &'static str,
    remaining_paths: &'a Cell<usize>,
    parse: fn(&str) -> Result<T, ValidationError>,
    sink: ErrorSink<'a>,
}

impl<'de, T> DeserializeSeed<'de> for DomainPathSeed<'_, T> {
    type Value = T;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        let remaining = self.remaining_paths.get();
        if remaining == 0 {
            return Err(self.sink.fail(format!(
                "{}.{KEY_DOMAIN} exceeds maximum {DECODED_DOMAIN_MAX_PATHS} path entries",
                self.sink.context
            )));
        }
        self.remaining_paths.set(remaining - 1);
        deserializer.deserialize_str(self)
    }
}

impl<T> Visitor<'_> for DomainPathSeed<'_, T> {
    type Value = T;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(EXPECT_POINTER_STRING)
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
        if pointer_exceeds_depth(value) {
            return Err(self.sink.fail(format!(
                "{}.{KEY_DOMAIN}.{}: pointer exceeds maximum {DECODED_BASE_MAX_DEPTH} segments",
                self.sink.context, self.field
            )));
        }
        (self.parse)(value)
            .map_err(|error| self.sink.fail(format!("{}: {error}", self.sink.context)))
    }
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

struct IgnoresSeed<'a> {
    sink: ErrorSink<'a>,
}

impl<'de> DeserializeSeed<'de> for IgnoresSeed<'_> {
    type Value = Vec<DriftIgnore>;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for IgnoresSeed<'_> {
    type Value = Vec<DriftIgnore>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("an array of drift ignore objects")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let node_count = Cell::new(0usize);
        let mut decoded = Vec::new();
        while let Some(ignore) = seq.next_element_seed(SingleIgnoreSeed {
            index: decoded.len(),
            node_count: &node_count,
            sink: self.sink,
        })? {
            decoded.push(ignore);
        }
        validate_ignores(&decoded, self.sink.context)
            .map_err(|error| self.sink.fail(error.to_string()))?;
        Ok(decoded)
    }
}

struct SingleIgnoreSeed<'a> {
    index: usize,
    node_count: &'a Cell<usize>,
    sink: ErrorSink<'a>,
}

impl<'de> DeserializeSeed<'de> for SingleIgnoreSeed<'_> {
    type Value = DriftIgnore;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        if self.index >= DECODED_IGNORES_MAX_NODES {
            return Err(self.sink.fail(format!(
                "{}.{KEY_IGNORES} exceeds maximum {DECODED_IGNORES_MAX_NODES} entries",
                self.sink.context
            )));
        }
        deserializer.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for SingleIgnoreSeed<'_> {
    type Value = DriftIgnore;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a drift ignore JSON object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let sink = self.sink;
        let scope = ValueScope::Ignore(self.index);
        let val_seed = BaselineValSeed::new(
            DECODED_BASE_MAX_DEPTH,
            DECODED_IGNORES_MAX_NODES,
            self.node_count,
            scope,
            sink,
        );
        let mut fields = IgnoreFields::default();
        while let Some(key) = map.next_key_seed(sink.key_seed())? {
            match key.as_str() {
                IGNORE_KEY_KIND => read_unique(&mut map, &mut fields.kind, PlainStringSeed, sink)?,
                IGNORE_KEY_POINTER => read_unique(
                    &mut map,
                    &mut fields.pointer,
                    IgnorePointerSeed { scope, sink },
                    sink,
                )?,
                IGNORE_KEY_VALUE => read_unique(&mut map, &mut fields.value, val_seed, sink)?,
                IGNORE_KEY_DESIRED => read_unique(&mut map, &mut fields.desired, val_seed, sink)?,
                IGNORE_KEY_LIVE => read_unique(&mut map, &mut fields.live, val_seed, sink)?,
                other => {
                    return Err(sink.fail(format!(
                        "unknown field `{other}` in {}",
                        scope.format(sink.context)
                    )));
                }
            }
        }
        fields.finish(scope, sink)
    }
}

#[derive(Default)]
struct IgnoreFields {
    kind: Option<String>,
    pointer: Option<String>,
    value: Option<Val>,
    desired: Option<Val>,
    live: Option<Val>,
}

impl IgnoreFields {
    fn finish<E: de::Error>(
        self,
        scope: ValueScope,
        sink: ErrorSink<'_>,
    ) -> Result<DriftIgnore, E> {
        let entry_context = || scope.format(sink.context);
        let kind_text = self.kind.ok_or_else(|| {
            sink.fail(format!(
                "{} missing string `{IGNORE_KEY_KIND}`",
                entry_context()
            ))
        })?;
        let pointer = self.pointer.ok_or_else(|| {
            sink.fail(format!(
                "{} missing string `{IGNORE_KEY_POINTER}`",
                entry_context()
            ))
        })?;
        let kind = match kind_text.as_str() {
            IGNORE_KIND_SET_ADD | IGNORE_KIND_SET_REMOVE => {
                if self.desired.is_some() {
                    return Err(sink.fail(format!(
                        "unknown field `{IGNORE_KEY_DESIRED}` in {}",
                        entry_context()
                    )));
                }
                if self.live.is_some() {
                    return Err(sink.fail(format!(
                        "unknown field `{IGNORE_KEY_LIVE}` in {}",
                        entry_context()
                    )));
                }
                let scalar = self.value.ok_or_else(|| {
                    sink.fail(format!("{} missing `{IGNORE_KEY_VALUE}`", entry_context()))
                })?;
                if kind_text == IGNORE_KIND_SET_ADD {
                    DriftIgnoreKind::SetAdd(scalar)
                } else {
                    DriftIgnoreKind::SetRemove(scalar)
                }
            }
            IGNORE_KIND_VALUE => {
                if self.value.is_some() {
                    return Err(sink.fail(format!(
                        "unknown field `{IGNORE_KEY_VALUE}` in {}",
                        entry_context()
                    )));
                }
                DriftIgnoreKind::Value {
                    desired: self.desired,
                    live: self.live,
                }
            }
            other => {
                return Err(sink.fail(format!(
                    "{}: unsupported ignore kind `{other}`",
                    entry_context()
                )));
            }
        };
        DriftIgnore::new(pointer, kind)
            .map_err(|error| sink.fail(format!("{}: {error}", entry_context())))
    }
}

#[derive(Clone, Copy)]
struct BaselineValSeed<'a> {
    remaining_depth: usize,
    max_nodes: usize,
    allow_grace: bool,
    node_count: &'a Cell<usize>,
    scope: ValueScope,
    sink: ErrorSink<'a>,
}

impl<'a> BaselineValSeed<'a> {
    const fn new(
        remaining_depth: usize,
        max_nodes: usize,
        node_count: &'a Cell<usize>,
        scope: ValueScope,
        sink: ErrorSink<'a>,
    ) -> Self {
        Self {
            remaining_depth,
            max_nodes,
            allow_grace: false,
            node_count,
            scope,
            sink,
        }
    }

    const fn descend(self, allow_grace: bool) -> Self {
        Self {
            remaining_depth: self.remaining_depth.saturating_sub(1),
            allow_grace,
            ..self
        }
    }

    const fn node_limit(self) -> usize {
        if self.allow_grace {
            self.max_nodes.saturating_add(SENTINEL_FIELD_COUNT)
        } else {
            self.max_nodes
        }
    }

    fn node_limit_error<E: de::Error>(self) -> E {
        self.sink.fail(format!(
            "{}: {} value node count exceeds maximum allowed limit ({})",
            self.scope.format(self.sink.context),
            self.scope.label(),
            self.max_nodes
        ))
    }
}

impl<'de> DeserializeSeed<'de> for BaselineValSeed<'_> {
    type Value = Val;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        if self.remaining_depth == 0 {
            return Err(depth_limit_error(self.scope, self.sink));
        }
        let next = self.node_count.get().saturating_add(1);
        if next > self.node_limit() {
            return Err(self.node_limit_error());
        }
        self.node_count.set(next);
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for BaselineValSeed<'_> {
    type Value = Val;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a structured baseline JSON value")
    }

    fn visit_bool<E: de::Error>(self, value: bool) -> Result<Self::Value, E> {
        Ok(Val::Bool(value))
    }

    fn visit_i64<E: de::Error>(self, value: i64) -> Result<Self::Value, E> {
        Ok(Val::Int(IntVal::from_i64(value)))
    }

    fn visit_u64<E: de::Error>(self, value: u64) -> Result<Self::Value, E> {
        Ok(Val::Int(IntVal::from_u64(value)))
    }

    fn visit_f64<E: de::Error>(self, value: f64) -> Result<Self::Value, E> {
        FiniteF64::new(value).map(Val::Float).ok_or_else(|| {
            self.sink.fail(format!(
                "{}: non-finite floats are invalid",
                self.scope.format(self.sink.context)
            ))
        })
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
        Ok(Val::String(value.to_owned()))
    }

    fn visit_string<E: de::Error>(self, value: String) -> Result<Self::Value, E> {
        Ok(Val::String(value))
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(Val::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut items = Vec::new();
        let child = self.descend(false);
        while let Some(element) = seq.next_element_seed(child)? {
            items.push(element);
        }
        Ok(Val::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        if self.remaining_depth == 1 {
            return read_depth_boundary_sentinel(map, self.scope, self.sink);
        }
        let saved_nodes = self.node_count.get();
        let mut raw_entries = BTreeMap::new();
        let mut saw_sentinel = false;
        let mut has_dollar_key = false;
        while let Some(key) = map.next_key_seed(self.sink.key_seed())? {
            if raw_entries.contains_key(&key) {
                return Err(self.sink.duplicate_key());
            }
            if key == SENTINEL_MARKER_KEY {
                saw_sentinel = true;
            }
            if key.starts_with('$') {
                has_dollar_key = true;
            }
            if saw_sentinel && raw_entries.len() >= SENTINEL_FIELD_COUNT {
                return Err(self.sink.fail(format!(
                    "{} contains malformed temporal marker",
                    self.scope.format(self.sink.context)
                )));
            }
            let child_grace = raw_entries.len() < SENTINEL_FIELD_COUNT && is_sentinel_field(&key);
            let value = map.next_value_seed(self.descend(child_grace))?;
            raw_entries.insert(key, value);
        }
        if saw_sentinel {
            self.node_count.set(saved_nodes);
            let label = self.scope.format(self.sink.context);
            return decode_sentinel_temporal(&raw_entries, &label)
                .map_err(|error| self.sink.fail(error.to_string()));
        }
        if self.node_count.get() > self.max_nodes {
            return Err(self.node_limit_error());
        }
        if !has_dollar_key {
            return Ok(Val::Map(raw_entries));
        }
        let decoded = raw_entries
            .into_iter()
            .map(|(raw_key, value)| (unescape_sentinel_key(raw_key), value))
            .collect();
        Ok(Val::Map(decoded))
    }
}

struct VersionSeed;

impl<'de> DeserializeSeed<'de> for VersionSeed {
    type Value = i128;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl Visitor<'_> for VersionSeed {
    type Value = i128;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("an integer baseline version")
    }

    fn visit_i64<E: de::Error>(self, value: i64) -> Result<Self::Value, E> {
        Ok(i128::from(value))
    }

    fn visit_u64<E: de::Error>(self, value: u64) -> Result<Self::Value, E> {
        Ok(i128::from(value))
    }
}

struct IgnorePointerSeed<'a> {
    scope: ValueScope,
    sink: ErrorSink<'a>,
}

impl<'de> DeserializeSeed<'de> for IgnorePointerSeed<'_> {
    type Value = String;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_str(self)
    }
}

impl Visitor<'_> for IgnorePointerSeed<'_> {
    type Value = String;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(EXPECT_POINTER_STRING)
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
        if pointer_exceeds_depth(value) {
            return Err(self.sink.fail(format!(
                "{}: pointer exceeds maximum {DECODED_BASE_MAX_DEPTH} segments",
                self.scope.format(self.sink.context)
            )));
        }
        Ok(value.to_owned())
    }

    fn visit_string<E: de::Error>(self, value: String) -> Result<Self::Value, E> {
        if pointer_exceeds_depth(&value) {
            return Err(self.sink.fail(format!(
                "{}: pointer exceeds maximum {DECODED_BASE_MAX_DEPTH} segments",
                self.scope.format(self.sink.context)
            )));
        }
        Ok(value)
    }
}

#[derive(Clone, Copy)]
struct ErrorSink<'a> {
    context: &'a str,
    seed_reason: &'a Cell<Option<&'static str>>,
    detail: &'a RefCell<Option<String>>,
}

impl<'a> ErrorSink<'a> {
    fn fail<E: de::Error>(self, message: String) -> E {
        if self.detail.borrow().is_none() {
            *self.detail.borrow_mut() = Some(message);
            self.seed_reason.set(Some(INVALID_BASELINE_REASON));
        }
        de::Error::custom(INVALID_BASELINE_REASON)
    }

    fn duplicate_key<E: de::Error>(self) -> E {
        if self.seed_reason.get().is_none() {
            self.seed_reason.set(Some(DUPLICATE_KEY_REASON));
        }
        de::Error::custom(DUPLICATE_KEY_REASON)
    }

    const fn key_seed(self) -> ZeroLeakStringSeed<'a> {
        ZeroLeakStringSeed::new(self.seed_reason)
    }
}

#[derive(Clone, Copy)]
enum ValueScope {
    Base,
    Ignore(usize),
}

impl ValueScope {
    fn format(self, context: &str) -> Cow<'_, str> {
        match self {
            Self::Base => Cow::Borrowed(context),
            Self::Ignore(index) => Cow::Owned(format!("{context}.{KEY_IGNORES}[{index}]")),
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Base => "baseline projection",
            Self::Ignore(_) => "baseline ignores",
        }
    }
}

fn read_unique<'de, A, S>(
    map: &mut A,
    slot: &mut Option<S::Value>,
    seed: S,
    sink: ErrorSink<'_>,
) -> Result<(), A::Error>
where
    A: MapAccess<'de>,
    S: DeserializeSeed<'de>,
{
    if slot.is_some() {
        return Err(sink.duplicate_key());
    }
    *slot = Some(map.next_value_seed(seed)?);
    Ok(())
}

fn require_field<T, E: de::Error>(
    slot: Option<T>,
    kind: &str,
    field: &str,
    sink: ErrorSink<'_>,
) -> Result<T, E> {
    slot.ok_or_else(|| sink.fail(format!("{} missing {kind} `{field}`", sink.context)))
}

fn read_depth_boundary_sentinel<'de, A: MapAccess<'de>>(
    mut map: A,
    scope: ValueScope,
    sink: ErrorSink<'_>,
) -> Result<Val, A::Error> {
    let mut entries = BTreeMap::new();
    while let Some(key) = map.next_key_seed(sink.key_seed())? {
        if entries.contains_key(&key) {
            return Err(sink.duplicate_key());
        }
        if !is_sentinel_field(&key) {
            return if entries.contains_key(SENTINEL_MARKER_KEY) {
                Err(sink.fail(format!(
                    "{} contains malformed temporal marker",
                    scope.format(sink.context)
                )))
            } else {
                Err(depth_limit_error(scope, sink))
            };
        }
        let text = map.next_value_seed(PlainStringSeed)?;
        entries.insert(key, Val::String(text));
    }
    if entries.is_empty() {
        return Ok(Val::Map(entries));
    }
    if !entries.contains_key(SENTINEL_MARKER_KEY) {
        return Err(depth_limit_error(scope, sink));
    }
    let label = scope.format(sink.context);
    decode_sentinel_temporal(&entries, &label).map_err(|error| sink.fail(error.to_string()))
}

struct PlainStringSeed;

impl<'de> DeserializeSeed<'de> for PlainStringSeed {
    type Value = String;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_str(self)
    }
}

impl Visitor<'_> for PlainStringSeed {
    type Value = String;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a UTF-8 string")
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
        Ok(value.to_owned())
    }

    fn visit_string<E: de::Error>(self, value: String) -> Result<Self::Value, E> {
        Ok(value)
    }
}

fn depth_limit_error<E: de::Error>(scope: ValueScope, sink: ErrorSink<'_>) -> E {
    sink.fail(format!(
        "{}: {} nesting depth exceeds maximum allowed limit ({DECODED_BASE_MAX_DEPTH})",
        scope.format(sink.context),
        scope.label()
    ))
}

fn is_sentinel_field(key: &str) -> bool {
    matches!(
        key,
        SENTINEL_MARKER_KEY | SENTINEL_KIND_KEY | SENTINEL_RAW_KEY
    )
}

fn validate_domain(domain: &TargetDomain, context: &str) -> Result<(), CodecError> {
    let total = domain
        .guarded_paths()
        .len()
        .saturating_add(domain.runtime_paths().len())
        .saturating_add(domain.set_paths().len());
    if total > DECODED_DOMAIN_MAX_PATHS {
        return Err(CodecError::Baseline(format!(
            "{context}.{KEY_DOMAIN} exceeds maximum {DECODED_DOMAIN_MAX_PATHS} path entries"
        )));
    }
    let check = |field: &str, count: usize| {
        if count > DECODED_BASE_MAX_DEPTH {
            Err(CodecError::Baseline(format!(
                "{context}.{KEY_DOMAIN}.{field}: pointer exceeds maximum {DECODED_BASE_MAX_DEPTH} segments"
            )))
        } else {
            Ok(())
        }
    };
    for path in domain.guarded_paths() {
        check(KEY_GUARDED_PATHS, path.segments().len())?;
    }
    for path in domain.runtime_paths() {
        check(KEY_RUNTIME_PATHS, path.segments().len())?;
    }
    for path in domain.set_paths() {
        check(KEY_SET_PATHS, path.segments().len())?;
    }
    Ok(())
}

fn validate_ignores(ignores: &[DriftIgnore], context: &str) -> Result<(), CodecError> {
    if ignores.len() > DECODED_IGNORES_MAX_NODES {
        return Err(CodecError::Baseline(format!(
            "{context}.{KEY_IGNORES} exceeds maximum {DECODED_IGNORES_MAX_NODES} entries"
        )));
    }
    let mut value_pointers: Vec<(usize, &str)> = Vec::new();
    let mut seen_sets: HashSet<&DriftIgnore> = HashSet::new();
    for (index, ignore) in ignores.iter().enumerate() {
        if pointer_exceeds_depth(ignore.pointer()) {
            return Err(CodecError::Baseline(format!(
                "{context}.{KEY_IGNORES}[{index}]: pointer exceeds maximum {DECODED_BASE_MAX_DEPTH} segments"
            )));
        }
        if matches!(ignore.kind(), DriftIgnoreKind::Value { .. }) {
            value_pointers.push((index, ignore.pointer()));
        } else if !seen_sets.insert(ignore) {
            return Err(CodecError::Baseline(format!(
                "{context}.{KEY_IGNORES}[{index}]: duplicate drift ignore entry"
            )));
        }
    }
    value_pointers.sort_unstable_by(
        |&(left_index, left_pointer), &(right_index, right_pointer)| {
            cmp_rfc6901_pointers(left_pointer, right_pointer)
                .then_with(|| left_index.cmp(&right_index))
        },
    );
    for pair in value_pointers.windows(2) {
        if let &[(left_index, left_pointer), (right_index, right_pointer)] = pair
            && rfc6901_pointers_overlap(left_pointer, right_pointer)
        {
            let index = left_index.max(right_index);
            return Err(CodecError::Baseline(format!(
                "{context}.{KEY_IGNORES}[{index}]: overlapping value drift ignore pointers"
            )));
        }
    }
    Ok(())
}

fn pointer_exceeds_depth(pointer: &str) -> bool {
    pointer
        .bytes()
        .filter(|&byte| byte == b'/')
        .nth(DECODED_BASE_MAX_DEPTH)
        .is_some()
}

fn decode_sentinel_temporal(
    entries: &BTreeMap<String, Val>,
    context: &str,
) -> Result<Val, CodecError> {
    let malformed =
        || CodecError::Baseline(format!("{context} contains malformed temporal marker"));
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
    use crate::domain::{FiniteF64, IntVal, Temporal};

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
            ignores: Vec::new(),
        };
        let temporal_record = BaselineRecord {
            rel_path: RelPath::parse("settings.toml").unwrap(),
            state_key: StateKey::parse("settings-toml").unwrap(),
            group: None,
            format: ConfigFormat::Toml,
            domain,
            base_projection: deep_temporal,
            ignores: Vec::new(),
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
            ignores: Vec::new(),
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
            ignores: Vec::new(),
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
            ignores: Vec::new(),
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
            ignores: Vec::new(),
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
            r#"{{"version":2,"rel_path":"a.json","state_key":"budget","format":"json","domain":{{"alias_mode":"none","guarded_paths":[""],"runtime_paths":[],"set_paths":[]}},"base":{depth_65_base},"ignores":[]}}"#
        );
        let many_ones = std::iter::repeat_n("1", DECODED_BASE_MAX_NODES)
            .collect::<Vec<_>>()
            .join(",");
        let over_nodes_json = format!(
            r#"{{"version":2,"rel_path":"a.json","state_key":"budget","format":"json","domain":{{"alias_mode":"none","guarded_paths":[""],"runtime_paths":[],"set_paths":[]}},"base":[{many_ones}],"ignores":[]}}"#
        );

        let depth_error = decode_baseline(&key, &depth_65_json).unwrap_err();
        let nodes_error = decode_baseline(&key, &over_nodes_json).unwrap_err();

        assert!(depth_error.to_string().contains("nesting depth"));
        assert!(nodes_error.to_string().contains("node count"));
    }

    #[test]
    fn rejects_temporal_sentinel_with_mismatched_kind_or_unparseable_raw() {
        let key = StateKey::parse("toml-cfg").unwrap();
        let mismatch = r#"{"version":2,"rel_path":"c.toml","state_key":"toml-cfg","format":"toml","domain":{"guarded_paths":[""],"runtime_paths":[],"set_paths":[],"alias_mode":"none"},"base":{"t":{"$cohabity":"datetime","kind":"local_date","raw":"10:15:00"}},"ignores":[]}"#;
        let garbage = r#"{"version":2,"rel_path":"c.toml","state_key":"toml-cfg","format":"toml","domain":{"guarded_paths":[""],"runtime_paths":[],"set_paths":[],"alias_mode":"none"},"base":{"t":{"$cohabity":"datetime","kind":"local_date","raw":"not-a-date"}},"ignores":[]}"#;

        assert!(decode_baseline(&key, mismatch).is_err());
        assert!(decode_baseline(&key, garbage).is_err());
    }

    #[test]
    fn prefixes_domain_pointer_errors_with_baseline_key() {
        let key = StateKey::parse("bad-dom").unwrap();
        let raw = r#"{"version":2,"rel_path":"c.json","state_key":"bad-dom","format":"json","domain":{"guarded_paths":["relative"],"runtime_paths":[],"set_paths":[],"alias_mode":"none"},"base":{},"ignores":[]}"#;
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
            ignores: Vec::new(),
        };
        let encoded =
            String::from_utf8(encode_baseline(BaselineRecordRef::from_record(&record)).unwrap())
                .unwrap();
        let missing = r#"{"version":2,"rel_path":"c.json","state_key":"cfg","format":"json","domain":{"alias_mode":"none","guarded_paths":[""],"runtime_paths":[]},"base":{},"ignores":[]}"#;

        assert!(encoded.contains("\"set_paths\": []"));
        assert!(encoded.contains("\"ignores\": []"));
        assert!(decode_baseline(&record.state_key, missing).is_err());
    }

    #[test]
    fn round_trips_ignores_with_temporals_and_rejects_missing_or_duplicate_ignores() {
        let key = StateKey::parse("cfg").unwrap();
        let temporal = Val::Datetime(Temporal::new(
            TemporalKind::LocalDate,
            "2026-12-18".to_owned(),
        ));
        let record = BaselineRecord {
            rel_path: RelPath::parse("c.toml").unwrap(),
            state_key: key.clone(),
            group: None,
            format: ConfigFormat::Toml,
            domain: TargetDomain::new(
                vec![GuardedPath::root()],
                vec![],
                vec![SetPath::parse("/dates").unwrap()],
                AliasMode::None,
            )
            .unwrap(),
            base_projection: Val::Map(BTreeMap::new()),
            ignores: vec![
                DriftIgnore::new("/dates".to_owned(), DriftIgnoreKind::SetAdd(temporal)).unwrap(),
                DriftIgnore::new(
                    "/theme".to_owned(),
                    DriftIgnoreKind::Value {
                        desired: Some(Val::Null),
                        live: None,
                    },
                )
                .unwrap(),
            ],
        };
        let encoded =
            String::from_utf8(encode_baseline(BaselineRecordRef::from_record(&record)).unwrap())
                .unwrap();
        let missing = r#"{"version":2,"rel_path":"c.toml","state_key":"cfg","format":"toml","domain":{"alias_mode":"none","guarded_paths":[""],"runtime_paths":[],"set_paths":[]},"base":{}}"#;
        let duplicate = r#"{"version":2,"rel_path":"c.toml","state_key":"cfg","format":"toml","domain":{"alias_mode":"none","guarded_paths":[""],"runtime_paths":[],"set_paths":[]},"base":{},"ignores":[{"kind":"set_add","pointer":"/a","value":5},{"kind":"set_add","pointer":"/a","value":5.0}]}"#;
        let overlap = r#"{"version":2,"rel_path":"c.toml","state_key":"cfg","format":"toml","domain":{"alias_mode":"none","guarded_paths":[""],"runtime_paths":[],"set_paths":[]},"base":{},"ignores":[{"kind":"value","pointer":"/a","live":1},{"kind":"value","pointer":"/a/b","live":2}]}"#;

        assert_eq!(decode_baseline(&key, &encoded).unwrap(), record);
        assert!(decode_baseline(&key, missing).is_err());
        assert!(decode_baseline(&key, duplicate).is_err());
        assert!(decode_baseline(&key, overlap).is_err());
    }

    #[test]
    fn decode_baseline_accepts_depth_64_temporal_ignore_and_rejects_malformed_entries() {
        let key = StateKey::parse("cfg").unwrap();
        let leaf = Val::Datetime(Temporal::new(
            TemporalKind::LocalDate,
            "2026-12-18".to_owned(),
        ));
        let nested = (1..DECODED_BASE_MAX_DEPTH).fold(leaf, |inner, _| Val::Array(vec![inner]));
        let deep_record = BaselineRecord {
            rel_path: RelPath::parse("c.toml").unwrap(),
            state_key: key.clone(),
            group: None,
            format: ConfigFormat::Toml,
            domain: TargetDomain::new(vec![GuardedPath::root()], vec![], vec![], AliasMode::None)
                .unwrap(),
            base_projection: Val::Map(BTreeMap::new()),
            ignores: vec![
                DriftIgnore::new(
                    "/deep".to_owned(),
                    DriftIgnoreKind::Value {
                        desired: Some(nested),
                        live: None,
                    },
                )
                .unwrap(),
            ],
        };
        let encoded_deep = String::from_utf8(
            encode_baseline(BaselineRecordRef::from_record(&deep_record)).unwrap(),
        )
        .unwrap();
        let unknown_field = r#"{"version":2,"rel_path":"c.toml","state_key":"cfg","format":"toml","domain":{"alias_mode":"none","guarded_paths":[""],"runtime_paths":[],"set_paths":[]},"base":{},"ignores":[{"kind":"value","pointer":"/a","live":1,"extra":true}]}"#;
        let bad_kind = r#"{"version":2,"rel_path":"c.toml","state_key":"cfg","format":"toml","domain":{"alias_mode":"none","guarded_paths":[""],"runtime_paths":[],"set_paths":[]},"base":{},"ignores":[{"kind":"other","pointer":"/a","live":1}]}"#;
        let equal_value = r#"{"version":2,"rel_path":"c.toml","state_key":"cfg","format":"toml","domain":{"alias_mode":"none","guarded_paths":[""],"runtime_paths":[],"set_paths":[]},"base":{},"ignores":[{"kind":"value","pointer":"/a","desired":5,"live":5.0}]}"#;

        let unknown_message = decode_baseline(&key, unknown_field)
            .unwrap_err()
            .to_string();
        assert_eq!(decode_baseline(&key, &encoded_deep).unwrap(), deep_record);
        assert!(unknown_message.contains(".ignores[0]"));
        assert!(decode_baseline(&key, bad_kind).is_err());
        assert!(decode_baseline(&key, equal_value).is_err());
    }

    #[test]
    fn encode_baseline_rejects_overlapping_value_ignores_and_oversized_payloads() {
        let key = StateKey::parse("cfg").unwrap();
        let overlapping = BaselineRecord {
            rel_path: RelPath::parse("c.json").unwrap(),
            state_key: key.clone(),
            group: None,
            format: ConfigFormat::Json,
            domain: TargetDomain::new(vec![GuardedPath::root()], vec![], vec![], AliasMode::None)
                .unwrap(),
            base_projection: Val::Map(BTreeMap::new()),
            ignores: vec![
                DriftIgnore::new(
                    "/a".to_owned(),
                    DriftIgnoreKind::Value {
                        desired: None,
                        live: Some(Val::Bool(true)),
                    },
                )
                .unwrap(),
                DriftIgnore::new(
                    "/a/b".to_owned(),
                    DriftIgnoreKind::Value {
                        desired: None,
                        live: Some(Val::Bool(false)),
                    },
                )
                .unwrap(),
            ],
        };
        let huge = Val::String("x".repeat(MAX_FILE_BYTES / 3 + 1024));
        let oversized = BaselineRecord {
            ignores: vec![
                DriftIgnore::new(
                    "/blob".to_owned(),
                    DriftIgnoreKind::Value {
                        desired: Some(huge.clone()),
                        live: Some(Val::String("y".repeat(MAX_FILE_BYTES / 3 + 1024))),
                    },
                )
                .unwrap(),
            ],
            base_projection: huge,
            ..overlapping.clone()
        };
        let hyphen_overlap = r#"{"version":2,"rel_path":"c.json","state_key":"cfg","format":"json","domain":{"alias_mode":"none","guarded_paths":[""],"runtime_paths":[],"set_paths":[]},"base":{},"ignores":[{"kind":"value","pointer":"/a","live":1},{"kind":"value","pointer":"/a-b","live":2},{"kind":"value","pointer":"/a/b","live":3}]}"#;
        let overflow_nodes = format!(
            "{{\"version\":2,\"rel_path\":\"c.json\",\"state_key\":\"cfg\",\"format\":\"json\",\"domain\":{{\"alias_mode\":\"none\",\"guarded_paths\":[\"\"],\"runtime_paths\":[],\"set_paths\":[]}},\"base\":{{}},\"ignores\":[{{\"kind\":\"value\",\"pointer\":\"/x\",\"live\":[{}],\"desired\":[{}]}}]}}",
            "1,".repeat(DECODED_BASE_MAX_NODES + 2)
                .trim_end_matches(','),
            "2,".repeat(DECODED_BASE_MAX_NODES + 2)
                .trim_end_matches(','),
        );

        assert!(encode_baseline(BaselineRecordRef::from_record(&overlapping)).is_err());
        assert!(encode_baseline(BaselineRecordRef::from_record(&oversized)).is_err());
        assert!(decode_baseline(&key, hyphen_overlap).is_err());
        assert!(decode_baseline(&key, &overflow_nodes).is_err());
    }

    #[test]
    fn encode_rejects_duplicate_sets_and_decode_reports_ignore_temporal_and_entry_cap() {
        let key = StateKey::parse("cfg").unwrap();
        let base_record = BaselineRecord {
            rel_path: RelPath::parse("c.json").unwrap(),
            state_key: key.clone(),
            group: None,
            format: ConfigFormat::Json,
            domain: TargetDomain::new(vec![GuardedPath::root()], vec![], vec![], AliasMode::None)
                .unwrap(),
            base_projection: Val::Map(BTreeMap::new()),
            ignores: Vec::new(),
        };
        let duplicate_add = BaselineRecord {
            ignores: vec![
                DriftIgnore::new(
                    "/nums".to_owned(),
                    DriftIgnoreKind::SetAdd(Val::Int(IntVal::from_i64(5))),
                )
                .unwrap(),
                DriftIgnore::new(
                    "/nums".to_owned(),
                    DriftIgnoreKind::SetAdd(Val::Float(FiniteF64::new(5.0).unwrap())),
                )
                .unwrap(),
            ],
            ..base_record.clone()
        };
        let duplicate_remove = BaselineRecord {
            ignores: vec![
                DriftIgnore::new(
                    "/tags".to_owned(),
                    DriftIgnoreKind::SetRemove(Val::String("a".to_owned())),
                )
                .unwrap(),
                DriftIgnore::new(
                    "/tags".to_owned(),
                    DriftIgnoreKind::SetRemove(Val::String("a".to_owned())),
                )
                .unwrap(),
            ],
            ..base_record
        };
        let bad_temporal = r#"{"version":2,"rel_path":"c.toml","state_key":"cfg","format":"toml","domain":{"alias_mode":"none","guarded_paths":[""],"runtime_paths":[],"set_paths":[]},"base":{},"ignores":[{"kind":"value","pointer":"/when","live":{"$cohabity":"datetime","kind":"local_date","raw":"not-a-date"}}]}"#;
        let too_many_entries = format!(
            "{{\"version\":2,\"rel_path\":\"c.json\",\"state_key\":\"cfg\",\"format\":\"json\",\"domain\":{{\"alias_mode\":\"none\",\"guarded_paths\":[\"\"],\"runtime_paths\":[],\"set_paths\":[]}},\"base\":{{}},\"ignores\":[{}1]}}",
            r#"{"kind":"set_add","pointer":"/a","value":1},"#.repeat(DECODED_IGNORES_MAX_NODES)
        );

        assert!(
            encode_baseline(BaselineRecordRef::from_record(&duplicate_add))
                .unwrap_err()
                .to_string()
                .contains("duplicate")
        );
        assert!(
            encode_baseline(BaselineRecordRef::from_record(&duplicate_remove))
                .unwrap_err()
                .to_string()
                .contains("duplicate")
        );
        assert!(
            decode_baseline(&key, bad_temporal)
                .unwrap_err()
                .to_string()
                .contains(".ignores[0] contains malformed temporal marker")
        );
        assert!(
            decode_baseline(&key, &too_many_entries)
                .unwrap_err()
                .to_string()
                .contains("exceeds maximum")
        );
    }

    #[test]
    fn baseline_enforces_ignore_pointer_segment_depth_cap_on_encode_and_decode() {
        let key = StateKey::parse("cfg").unwrap();
        let exact_depth = "/a".repeat(DECODED_BASE_MAX_DEPTH);
        let over_depth = "/a".repeat(DECODED_BASE_MAX_DEPTH + 1);
        let make_record = |pointer: String| BaselineRecord {
            rel_path: RelPath::parse("c.json").unwrap(),
            state_key: key.clone(),
            group: None,
            format: ConfigFormat::Json,
            domain: TargetDomain::new(vec![GuardedPath::root()], vec![], vec![], AliasMode::None)
                .unwrap(),
            base_projection: Val::Map(BTreeMap::new()),
            ignores: vec![
                DriftIgnore::new(
                    pointer,
                    DriftIgnoreKind::Value {
                        desired: None,
                        live: Some(Val::Bool(true)),
                    },
                )
                .unwrap(),
            ],
        };
        let valid_encoded = String::from_utf8(
            encode_baseline(BaselineRecordRef::from_record(&make_record(exact_depth))).unwrap(),
        )
        .unwrap();
        let over_raw = format!(
            "{{\"version\":2,\"rel_path\":\"c.json\",\"state_key\":\"cfg\",\"format\":\"json\",\"domain\":{{\"alias_mode\":\"none\",\"guarded_paths\":[\"\"],\"runtime_paths\":[],\"set_paths\":[]}},\"base\":{{}},\"ignores\":[{{\"kind\":\"value\",\"pointer\":\"{over_depth}\",\"live\":1}}]}}"
        );
        let slashes_raw = format!(
            "{{\"version\":2,\"rel_path\":\"c.json\",\"state_key\":\"cfg\",\"format\":\"json\",\"domain\":{{\"alias_mode\":\"none\",\"guarded_paths\":[\"\"],\"runtime_paths\":[],\"set_paths\":[]}},\"base\":{{}},\"ignores\":[{{\"kind\":\"value\",\"pointer\":\"{}\",\"live\":1}}]}}",
            "/".repeat(4_096)
        );

        assert!(decode_baseline(&key, &valid_encoded).is_ok());
        assert!(
            encode_baseline(BaselineRecordRef::from_record(&make_record(over_depth)))
                .unwrap_err()
                .to_string()
                .contains(".ignores[0]: pointer exceeds maximum")
        );
        assert!(
            decode_baseline(&key, &over_raw)
                .unwrap_err()
                .to_string()
                .contains(".ignores[0]: pointer exceeds maximum")
        );
        assert!(
            decode_baseline(&key, &slashes_raw)
                .unwrap_err()
                .to_string()
                .contains("pointer exceeds maximum")
        );
    }

    #[test]
    fn baseline_caps_domain_pointer_depth_and_streams_reordered_ignore_and_sentinel_at_limit() {
        let key = StateKey::parse("cfg").unwrap();
        let over_depth = "/a".repeat(DECODED_BASE_MAX_DEPTH + 1);
        let over_domain_raw = format!(
            "{{\"version\":2,\"rel_path\":\"c.json\",\"state_key\":\"cfg\",\"format\":\"json\",\"domain\":{{\"alias_mode\":\"none\",\"guarded_paths\":[\"\"],\"runtime_paths\":[],\"set_paths\":[\"{over_depth}\"]}},\"base\":{{}},\"ignores\":[]}}"
        );
        let over_domain_record = BaselineRecord {
            rel_path: RelPath::parse("c.json").unwrap(),
            state_key: key.clone(),
            group: None,
            format: ConfigFormat::Json,
            domain: TargetDomain::new(
                vec![GuardedPath::root()],
                vec![],
                vec![SetPath::parse(&over_depth).unwrap()],
                AliasMode::None,
            )
            .unwrap(),
            base_projection: Val::Map(BTreeMap::new()),
            ignores: Vec::new(),
        };
        let reordered_ignore = r#"{"version":2,"rel_path":"c.json","state_key":"cfg","format":"json","domain":{"alias_mode":"none","guarded_paths":[""],"runtime_paths":[],"set_paths":[]},"base":{},"ignores":[{"value":"x","pointer":"/allow","kind":"set_add"}]}"#;
        let sentinel_at_limit = format!(
            "{{\"version\":2,\"rel_path\":\"c.toml\",\"state_key\":\"cfg\",\"format\":\"toml\",\"domain\":{{\"alias_mode\":\"none\",\"guarded_paths\":[\"\"],\"runtime_paths\":[],\"set_paths\":[]}},\"base\":[{},{{\"kind\":\"local_date\",\"raw\":\"2026-12-18\",\"$cohabity\":\"datetime\"}}],\"ignores\":[]}}",
            "1,".repeat(DECODED_BASE_MAX_NODES - 2)
                .trim_end_matches(',')
        );

        assert!(
            decode_baseline(&key, &over_domain_raw)
                .unwrap_err()
                .to_string()
                .contains(".domain.set_paths: pointer exceeds maximum")
        );
        assert!(
            encode_baseline(BaselineRecordRef::from_record(&over_domain_record))
                .unwrap_err()
                .to_string()
                .contains(".domain.set_paths: pointer exceeds maximum")
        );
        assert_eq!(
            decode_baseline(&key, reordered_ignore).unwrap().ignores[0],
            DriftIgnore::new(
                "/allow".to_owned(),
                DriftIgnoreKind::SetAdd(Val::String("x".to_owned()))
            )
            .unwrap()
        );
        assert!(decode_baseline(&key, &sentinel_at_limit).is_ok());
    }

    #[test]
    fn baseline_rejects_domain_path_cap_and_non_sentinel_over_node_or_depth_limit() {
        let key = StateKey::parse("cfg").unwrap();
        let over_domain_paths = format!(
            "{{\"version\":2,\"rel_path\":\"c.json\",\"state_key\":\"cfg\",\"format\":\"json\",\"domain\":{{\"alias_mode\":\"none\",\"guarded_paths\":[{}],\"runtime_paths\":[],\"set_paths\":[]}},\"base\":{{}},\"ignores\":[]}}",
            "\"/a\","
                .repeat(DECODED_DOMAIN_MAX_PATHS + 1)
                .trim_end_matches(',')
        );
        let non_sentinel_at_limit = format!(
            "{{\"version\":2,\"rel_path\":\"c.toml\",\"state_key\":\"cfg\",\"format\":\"toml\",\"domain\":{{\"alias_mode\":\"none\",\"guarded_paths\":[\"\"],\"runtime_paths\":[],\"set_paths\":[]}},\"base\":[{},{{\"kind\":\"local_date\"}}],\"ignores\":[]}}",
            "1,".repeat(DECODED_BASE_MAX_NODES - 2)
                .trim_end_matches(',')
        );
        let depth_65_non_sentinel = format!(
            "{{\"version\":2,\"rel_path\":\"c.toml\",\"state_key\":\"cfg\",\"format\":\"toml\",\"domain\":{{\"alias_mode\":\"none\",\"guarded_paths\":[\"\"],\"runtime_paths\":[],\"set_paths\":[]}},\"base\":{}{{\"kind\":\"x\"}}{},\"ignores\":[]}}",
            "[".repeat(63),
            "]".repeat(63)
        );
        let duplicate_env_key = r#"{"version":2,"version":2,"rel_path":"c.json","state_key":"cfg","format":"json","domain":{"alias_mode":"none","guarded_paths":[""],"runtime_paths":[],"set_paths":[]},"base":{},"ignores":[]}"#;

        assert!(
            decode_baseline(&key, &over_domain_paths)
                .unwrap_err()
                .to_string()
                .contains(".domain exceeds maximum")
        );
        assert!(
            decode_baseline(&key, &non_sentinel_at_limit)
                .unwrap_err()
                .to_string()
                .contains("node count")
        );
        assert!(
            decode_baseline(&key, &depth_65_non_sentinel)
                .unwrap_err()
                .to_string()
                .contains("nesting depth")
        );
        assert!(
            decode_baseline(&key, duplicate_env_key)
                .unwrap_err()
                .to_string()
                .contains("duplicate mapping key")
        );
    }
}
