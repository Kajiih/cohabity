//! Strict RFC 8259 JSON parser and canonical 2-space pretty emitter.

use std::cell::Cell;

use serde::Serialize;
use serde::de::DeserializeSeed as _;
use serde_json::Deserializer;

use crate::domain::Val;

use super::seed::{ValEncodable, ValSeed};
use super::{CodecError, MAX_NESTING_DEPTH, MAX_VALUE_NODES, UTF8_BOM, check_brace_lexical_budget};

const FORMAT_LABEL: &str = "JSON";

/// Parses strict RFC 8259 JSON with optional leading UTF-8 BOM under default depth/node caps.
pub fn parse(raw: &str) -> Result<Val, CodecError> {
    parse_with_limits(raw, MAX_NESTING_DEPTH, MAX_VALUE_NODES)
}

/// Parses strict JSON under custom `max_depth` and `max_nodes` bounds without leaking snippets.
pub fn parse_with_limits(raw: &str, max_depth: usize, max_nodes: usize) -> Result<Val, CodecError> {
    let stripped = raw.strip_prefix(UTF8_BOM).unwrap_or(raw);
    check_brace_lexical_budget(stripped, max_depth, max_nodes, false, FORMAT_LABEL)?;

    let node_count = Cell::new(0usize);
    let seed_reason = Cell::new(None);
    let mut deserializer = Deserializer::from_str(stripped);
    let seed = ValSeed::new(max_depth, max_nodes, &node_count, &seed_reason);

    let parsed = seed
        .deserialize(&mut deserializer)
        .map_err(|error| format_json_error(&error, seed_reason.get()))?;
    deserializer
        .end()
        .map_err(|error| format_json_error(&error, seed_reason.get()))?;

    Ok(parsed)
}

/// Serializes `value` as 2-space pretty RFC 8259 JSON terminated by a newline zero-copy.
pub fn emit(value: &Val) -> Result<String, CodecError> {
    emit_serializable(&ValEncodable::new(value, FORMAT_LABEL))
}

/// Serializes any `serde::Serialize` value as 2-space pretty JSON terminated by `\n`.
pub(super) fn emit_serializable<T: Serialize + ?Sized>(value: &T) -> Result<String, CodecError> {
    let mut rendered = serde_json::to_string_pretty(value)
        .map_err(|error| CodecError::Serialize(format!("JSON serialization failed: {error}")))?;
    rendered.push('\n');
    Ok(rendered)
}

fn format_json_error(error: &serde_json::Error, seed_reason: Option<&'static str>) -> CodecError {
    if let Some(reason) = seed_reason {
        return CodecError::Parse(format!(
            "invalid JSON value ({reason}) at line {} column {}",
            error.line(),
            error.column()
        ));
    }
    CodecError::Parse(format!(
        "invalid JSON syntax ({:?}) at line {} column {}",
        error.classify(),
        error.line(),
        error.column()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::IntVal;

    #[test]
    fn accepts_utf8_bom_and_emits_newline_terminated_pretty_json() {
        let parsed = parse("\u{FEFF}{\"b\":1,\"a\":[true,null]}").unwrap();
        let emitted = emit(&parsed).unwrap();

        let expected = concat!(
            "{\n",
            "  \"a\": [\n",
            "    true,\n",
            "    null\n",
            "  ],\n",
            "  \"b\": 1\n",
            "}\n"
        );
        assert_eq!(emitted, expected);
    }

    #[test]
    fn rejects_comments_duplicate_keys_and_trailing_tokens() {
        assert!(parse("{\"a\":1, \"a\":2}").is_err());
        assert!(parse("{\"a\":1,} ").is_err());
        assert!(parse("{\"a\":1} // comment").is_err());
        assert!(parse("{\"a\":1} {\"b\":2}").is_err());
    }

    #[test]
    fn enforces_max_nesting_depth_without_stack_overflow() {
        let deep = format!("{}{}", "[".repeat(5_000), "]".repeat(5_000));
        let exact_limit = format!("{}1{}", "[".repeat(63), "]".repeat(63));

        assert!(parse(&deep).is_err());
        assert!(matches!(parse(&exact_limit), Ok(Val::Array(_))));
    }

    #[test]
    fn allows_empty_container_at_exact_depth_64_and_rejects_depth_65() {
        let depth_64_empty = format!("{}{{}}{}", "[".repeat(63), "]".repeat(63));
        let depth_65_empty = format!("{}{{}}{}", "[".repeat(64), "]".repeat(64));

        assert!(matches!(parse(&depth_64_empty), Ok(Val::Array(_))));
        assert!(parse(&depth_65_empty).is_err());
    }

    #[test]
    fn preserves_64bit_int_boundaries() {
        let parsed = parse("{\"min\":-9223372036854775808,\"max\":18446744073709551615}").unwrap();
        let Val::Map(entries) = parsed else {
            panic!("expected map");
        };
        assert_eq!(
            entries.get("min"),
            Some(&Val::Int(IntVal::from_i64(i64::MIN)))
        );
        assert_eq!(
            entries.get("max"),
            Some(&Val::Int(IntVal::from_u64(u64::MAX)))
        );
    }
}
