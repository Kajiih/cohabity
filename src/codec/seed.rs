//! Bounded `serde` `DeserializeSeed` adapters and zero-copy `Val` serialization.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::fmt;

use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde::ser::{self, Serialize, SerializeMap as _, SerializeSeq as _, Serializer};
use serde_json::{Map as JsonMap, Number as JsonNumber, Value as JsonValue};

use crate::domain::{FiniteF64, IntRepr, IntVal, Val};

const MAX_DEPTH_ERROR_REASON: &str = "nesting depth exceeds maximum allowed depth";
const TEMPORAL_UNSUPPORTED_ERROR: &str = "temporal values are not supported in";

/// Deserializes untrusted `serde` streams directly into [`Val`] under depth/node budgets without
/// echoing source slices or scalar values on failure.
#[derive(Clone, Copy)]
pub struct ValSeed<'budget> {
    remaining_depth: usize,
    max_nodes: usize,
    node_count: &'budget Cell<usize>,
    seed_reason: &'budget Cell<Option<&'static str>>,
}

impl<'budget> ValSeed<'budget> {
    /// Creates a bounded seed tracker with shared node and zero-leakage error cells.
    #[must_use]
    pub const fn new(
        remaining_depth: usize,
        max_nodes: usize,
        node_count: &'budget Cell<usize>,
        seed_reason: &'budget Cell<Option<&'static str>>,
    ) -> Self {
        Self {
            remaining_depth,
            max_nodes,
            node_count,
            seed_reason,
        }
    }

    fn bump_node<E: de::Error>(&self) -> Result<(), E> {
        let next = self.node_count.get().saturating_add(1);
        if next > self.max_nodes {
            return Err(self.record_reason("value node count exceeds maximum allowed limit"));
        }
        self.node_count.set(next);
        Ok(())
    }

    const fn descend(&self) -> Self {
        Self::new(
            self.remaining_depth.saturating_sub(1),
            self.max_nodes,
            self.node_count,
            self.seed_reason,
        )
    }

    fn record_reason<E: de::Error>(&self, reason: &'static str) -> E {
        if self.seed_reason.get().is_none() {
            self.seed_reason.set(Some(reason));
        }
        de::Error::custom(reason)
    }
}

impl<'de> DeserializeSeed<'de> for ValSeed<'_> {
    type Value = Val;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        if self.remaining_depth == 0 {
            return Err(self.record_reason(MAX_DEPTH_ERROR_REASON));
        }
        self.bump_node()?;
        deserializer.deserialize_any(ValVisitor { seed: self })
    }
}

struct ValVisitor<'budget> {
    seed: ValSeed<'budget>,
}

impl<'de> Visitor<'de> for ValVisitor<'_> {
    type Value = Val;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a structured configuration value")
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
        let finite = FiniteF64::new(value)
            .ok_or_else(|| self.seed.record_reason("non-finite floats are invalid"))?;
        Ok(Val::Float(finite))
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

    fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(Val::Null)
    }

    fn visit_some<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_any(self)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut items = Vec::new();
        let child_seed = self.seed.descend();
        while let Some(element) = seq.next_element_seed(child_seed)? {
            items.push(element);
        }
        Ok(Val::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut entries_access: A) -> Result<Self::Value, A::Error> {
        let mut entries = BTreeMap::new();
        let child_seed = self.seed.descend();
        let key_seed = ZeroLeakStringSeed {
            seed_reason: self.seed.seed_reason,
        };
        while let Some(key) = entries_access.next_key_seed(key_seed)? {
            if entries.contains_key(&key) {
                return Err(self.seed.record_reason("duplicate mapping key"));
            }
            let value = entries_access.next_value_seed(child_seed)?;
            entries.insert(key, value);
        }
        Ok(Val::Map(entries))
    }
}

#[derive(Clone, Copy)]
struct ZeroLeakStringSeed<'budget> {
    seed_reason: &'budget Cell<Option<&'static str>>,
}

impl<'de> DeserializeSeed<'de> for ZeroLeakStringSeed<'_> {
    type Value = String;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(ZeroLeakStringVisitor {
            seed_reason: self.seed_reason,
        })
    }
}

struct ZeroLeakStringVisitor<'budget> {
    seed_reason: &'budget Cell<Option<&'static str>>,
}

impl<'de> Visitor<'de> for ZeroLeakStringVisitor<'_> {
    type Value = String;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a string mapping key")
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
        Ok(value.to_owned())
    }

    fn visit_string<E: de::Error>(self, value: String) -> Result<Self::Value, E> {
        Ok(value)
    }

    fn visit_bool<E: de::Error>(self, _value: bool) -> Result<Self::Value, E> {
        self.reject_non_string()
    }

    fn visit_char<E: de::Error>(self, _value: char) -> Result<Self::Value, E> {
        self.reject_non_string()
    }

    fn visit_i64<E: de::Error>(self, _value: i64) -> Result<Self::Value, E> {
        self.reject_non_string()
    }

    fn visit_i128<E: de::Error>(self, _value: i128) -> Result<Self::Value, E> {
        self.reject_non_string()
    }

    fn visit_u64<E: de::Error>(self, _value: u64) -> Result<Self::Value, E> {
        self.reject_non_string()
    }

    fn visit_u128<E: de::Error>(self, _value: u128) -> Result<Self::Value, E> {
        self.reject_non_string()
    }

    fn visit_f64<E: de::Error>(self, _value: f64) -> Result<Self::Value, E> {
        self.reject_non_string()
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        self.reject_non_string()
    }

    fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
        self.reject_non_string()
    }

    fn visit_some<D: serde::Deserializer<'de>>(
        self,
        _deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        self.reject_non_string()
    }

    fn visit_bytes<E: de::Error>(self, _value: &[u8]) -> Result<Self::Value, E> {
        self.reject_non_string()
    }

    fn visit_seq<A: SeqAccess<'de>>(self, _seq: A) -> Result<Self::Value, A::Error> {
        self.reject_non_string()
    }

    fn visit_map<A: MapAccess<'de>>(self, _map: A) -> Result<Self::Value, A::Error> {
        self.reject_non_string()
    }
}

impl ZeroLeakStringVisitor<'_> {
    fn reject_non_string<E: de::Error>(&self) -> Result<String, E> {
        const REASON: &str = "mapping key must be a UTF-8 string";
        if self.seed_reason.get().is_none() {
            self.seed_reason.set(Some(REASON));
        }
        Err(de::Error::custom(REASON))
    }
}

/// Zero-copy `serde::Serialize` adapter encoding a [`Val`] tree while rejecting TOML temporals.
pub struct ValEncodable<'val> {
    value: &'val Val,
    format_label: &'static str,
}

impl<'val> ValEncodable<'val> {
    /// Wraps `value` with the target `format_label` reported if a [`Val::Datetime`] is encountered.
    #[must_use]
    pub const fn new(value: &'val Val, format_label: &'static str) -> Self {
        Self {
            value,
            format_label,
        }
    }
}

impl Serialize for ValEncodable<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.value {
            Val::Null => serializer.serialize_unit(),
            Val::Bool(boolean) => serializer.serialize_bool(*boolean),
            Val::Int(int_val) => serialize_int(*int_val, serializer),
            Val::Float(float_val) => serializer.serialize_f64(float_val.get()),
            Val::String(text) => serializer.serialize_str(text),
            Val::Datetime(_) => Err(ser::Error::custom(format!(
                "{TEMPORAL_UNSUPPORTED_ERROR} {}",
                self.format_label
            ))),
            Val::Array(items) => {
                let mut seq = serializer.serialize_seq(Some(items.len()))?;
                for item in items {
                    seq.serialize_element(&Self::new(item, self.format_label))?;
                }
                seq.end()
            }
            Val::Map(entries) => {
                let mut map = serializer.serialize_map(Some(entries.len()))?;
                for (key, item) in entries {
                    map.serialize_entry(key, &Self::new(item, self.format_label))?;
                }
                map.end()
            }
        }
    }
}

/// Serializes an [`IntVal`] totally via its signed/unsigned 64-bit representation.
pub(super) fn serialize_int<S: Serializer>(
    value: IntVal,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match value.to_repr() {
        IntRepr::Negative(signed) => serializer.serialize_i64(signed),
        IntRepr::NonNegative(unsigned) => serializer.serialize_u64(unsigned),
    }
}

/// Converts a domain [`Val`] into a `serde_json::Value` for JSON reports and diffs.
#[must_use]
pub fn to_json_value(value: &Val) -> JsonValue {
    match value {
        Val::Null => JsonValue::Null,
        Val::Bool(boolean) => JsonValue::Bool(*boolean),
        Val::Int(int_val) => match int_val.to_repr() {
            IntRepr::Negative(signed) => JsonValue::Number(JsonNumber::from(signed)),
            IntRepr::NonNegative(unsigned) => JsonValue::Number(JsonNumber::from(unsigned)),
        },
        Val::Float(float_val) => {
            JsonNumber::from_f64(float_val.get()).map_or(JsonValue::Null, JsonValue::Number)
        }
        Val::String(text) => JsonValue::String(text.clone()),
        Val::Datetime(temporal) => JsonValue::String(temporal.as_str().to_owned()),
        Val::Array(items) => JsonValue::Array(items.iter().map(to_json_value).collect()),
        Val::Map(entries) => {
            let mut object = JsonMap::with_capacity(entries.len());
            for (key, item) in entries {
                object.insert(key.clone(), to_json_value(item));
            }
            JsonValue::Object(object)
        }
    }
}
