//! `TOML v1.0.0` bounded parser and canonical table emitter preserving native temporal values.

use std::collections::BTreeMap;

use crate::domain::{FiniteF64, IntVal, Temporal, TemporalKind, Val};

use super::{CodecError, MAX_NESTING_DEPTH, MAX_VALUE_NODES, line_column_at};

const MULTILINE_DELIMITER_LEN: usize = 3;
const ROOT_MUST_BE_MAPPING_ERROR: &str = "TOML document root must be a mapping";

/// Parses strict `TOML v1.0.0` under iterative depth bounds and zero-snippet error reporting.
pub fn parse(raw: &str) -> Result<Val, CodecError> {
    check_toml_lexical_depth(raw, MAX_NESTING_DEPTH)?;
    let table: toml::Table = toml::from_str(raw).map_err(|error| format_toml_error(&error, raw))?;
    let mut node_count = 0usize;
    toml_value_to_val(
        toml::Value::Table(table),
        MAX_NESTING_DEPTH,
        &mut node_count,
    )
}

/// Emits a `Val::Map` as pretty `TOML` terminated by `\n`, rejecting `null` and non-`i64` ints.
pub fn emit(value: &Val) -> Result<String, CodecError> {
    let Val::Map(_) = value else {
        return Err(CodecError::Serialize(ROOT_MUST_BE_MAPPING_ERROR.to_owned()));
    };
    let toml_value = val_to_toml_value(value)?;
    let toml::Value::Table(table) = toml_value else {
        return Err(CodecError::Serialize(ROOT_MUST_BE_MAPPING_ERROR.to_owned()));
    };
    let mut rendered = toml::to_string_pretty(&table)
        .map_err(|error| CodecError::Serialize(format!("TOML serialization failed: {error}")))?;
    if !rendered.ends_with('\n') {
        rendered.push('\n');
    }
    Ok(rendered)
}

fn toml_value_to_val(
    value: toml::Value,
    remaining_depth: usize,
    node_count: &mut usize,
) -> Result<Val, CodecError> {
    if remaining_depth == 0 {
        return Err(CodecError::Parse(format!(
            "TOML nesting depth exceeds maximum allowed limit ({MAX_NESTING_DEPTH})"
        )));
    }
    *node_count = node_count.saturating_add(1);
    if *node_count > MAX_VALUE_NODES {
        return Err(CodecError::Parse(format!(
            "TOML value node count exceeds maximum allowed limit ({MAX_VALUE_NODES})"
        )));
    }

    let child_depth = remaining_depth.saturating_sub(1);
    match value {
        toml::Value::String(text) => Ok(Val::String(text)),
        toml::Value::Integer(signed) => Ok(Val::Int(IntVal::from_i64(signed))),
        toml::Value::Float(float_value) => FiniteF64::new(float_value)
            .map(Val::Float)
            .ok_or_else(|| CodecError::Parse("non-finite TOML float is not allowed".to_owned())),
        toml::Value::Boolean(boolean) => Ok(Val::Bool(boolean)),
        toml::Value::Datetime(datetime) => Ok(Val::Datetime(toml_datetime_to_domain(datetime)?)),
        toml::Value::Array(items) => {
            let mut converted = Vec::with_capacity(items.len());
            for item in items {
                converted.push(toml_value_to_val(item, child_depth, node_count)?);
            }
            Ok(Val::Array(converted))
        }
        toml::Value::Table(table) => {
            let mut entries = BTreeMap::new();
            for (key, entry_value) in table {
                entries.insert(
                    key,
                    toml_value_to_val(entry_value, child_depth, node_count)?,
                );
            }
            Ok(Val::Map(entries))
        }
    }
}

fn toml_datetime_to_domain(datetime: toml_datetime::Datetime) -> Result<Temporal, CodecError> {
    let kind = match (
        datetime.date.is_some(),
        datetime.time.is_some(),
        datetime.offset.is_some(),
    ) {
        (true, true, true) => TemporalKind::OffsetDateTime,
        (true, true, false) => TemporalKind::LocalDateTime,
        (true, false, _) => TemporalKind::LocalDate,
        (false, true, _) => TemporalKind::LocalTime,
        (false, false, _) => {
            return Err(CodecError::Parse("invalid TOML temporal value".to_owned()));
        }
    };
    Ok(Temporal::new(kind, datetime.to_string()))
}

fn val_to_toml_value(value: &Val) -> Result<toml::Value, CodecError> {
    match value {
        Val::Null => Err(CodecError::Serialize(
            "TOML does not support `null` values".to_owned(),
        )),
        Val::Bool(boolean) => Ok(toml::Value::Boolean(*boolean)),
        Val::Int(int_val) => {
            let signed = i64::try_from(int_val.as_i128()).map_err(|_| {
                CodecError::Serialize("integer exceeds TOML signed 64-bit range".to_owned())
            })?;
            Ok(toml::Value::Integer(signed))
        }
        Val::Float(float_value) => Ok(toml::Value::Float(float_value.get())),
        Val::Datetime(temporal) => {
            let parsed = temporal
                .as_str()
                .parse::<toml_datetime::Datetime>()
                .map_err(|_| CodecError::Serialize("invalid TOML temporal literal".to_owned()))?;
            Ok(toml::Value::Datetime(parsed))
        }
        Val::String(text) => Ok(toml::Value::String(text.clone())),
        Val::Array(items) => {
            let mut converted = Vec::with_capacity(items.len());
            for item in items {
                converted.push(val_to_toml_value(item)?);
            }
            Ok(toml::Value::Array(converted))
        }
        Val::Map(entries) => {
            let mut table = toml::Table::new();
            for (key, entry_value) in entries {
                table.insert(key.clone(), val_to_toml_value(entry_value)?);
            }
            Ok(toml::Value::Table(table))
        }
    }
}

fn format_toml_error(error: &toml::de::Error, source: &str) -> CodecError {
    if let Some(span) = error.span() {
        let loc = line_column_at(source, span.start);
        return CodecError::Parse(format!(
            "invalid TOML syntax at line {} column {}",
            loc.line, loc.column
        ));
    }
    CodecError::Parse("invalid TOML syntax".to_owned())
}

const ROOT_BRACKET_FRAME: BracketFrame = BracketFrame {
    bracket: 0,
    context: TomlScanContext::InlineKey,
    key_segments: 0,
    base_depth: 1,
};

fn check_toml_lexical_depth(raw: &str, max_depth: usize) -> Result<(), CodecError> {
    let bytes = raw.as_bytes();
    let mut index = 0usize;
    let mut frames = vec![ROOT_BRACKET_FRAME];
    let mut line_start = true;

    while index < bytes.len() {
        let byte = bytes[index];
        if byte == b'\n' {
            if frames.len() == 1 {
                frames[0].key_segments = 0;
                frames[0].context = TomlScanContext::InlineKey;
            }
            line_start = true;
            index += 1;
            continue;
        }
        if byte == b' ' || byte == b'\t' || byte == b'\r' {
            index += 1;
            continue;
        }
        if byte == b'#' {
            index = skip_until_newline(bytes, index);
            continue;
        }
        if byte == b'"' || byte == b'\'' {
            ensure_inline_key_started(frames.last_mut(), max_depth)?;
            index = skip_toml_string(bytes, index);
            line_start = false;
            continue;
        }
        if line_start && byte == b'[' && frames.len() == 1 {
            let header = parse_table_header_depth(bytes, index, max_depth)?;
            frames[0].base_depth = 1usize.saturating_add(header.segments);
            frames[0].key_segments = 0;
            frames[0].context = TomlScanContext::Header;
            line_start = false;
            index = header.next_index;
            continue;
        }
        line_start = false;
        step_toml_delimiter_or_key(&mut frames, byte, max_depth)?;
        index += 1;
    }

    Ok(())
}

#[derive(Clone, Copy)]
struct BracketFrame {
    bracket: u8,
    context: TomlScanContext,
    key_segments: usize,
    base_depth: usize,
}

impl BracketFrame {
    const fn active_depth(self) -> usize {
        self.base_depth.saturating_add(self.key_segments)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TomlScanContext {
    Header,
    InlineKey,
    InlineValue,
    Value,
}

fn step_toml_delimiter_or_key(
    frames: &mut Vec<BracketFrame>,
    byte: u8,
    max_depth: usize,
) -> Result<(), CodecError> {
    match byte {
        b'{' | b'[' => {
            let parent = *frames.last().unwrap_or(&ROOT_BRACKET_FRAME);
            let new_base = parent
                .base_depth
                .saturating_add(parent.key_segments.saturating_sub(1))
                .saturating_add(1);
            if new_base > max_depth {
                return Err(depth_limit_error(max_depth));
            }
            let inner_context = if byte == b'{' {
                TomlScanContext::InlineKey
            } else {
                TomlScanContext::InlineValue
            };
            frames.push(BracketFrame {
                bracket: byte,
                context: inner_context,
                key_segments: 0,
                base_depth: new_base,
            });
        }
        b'}' | b']' => {
            if frames.len() > 1 {
                frames.pop();
            }
            if let Some(frame) = frames.last_mut() {
                frame.context = if frame.bracket == b'{' {
                    TomlScanContext::InlineValue
                } else {
                    TomlScanContext::Value
                };
            }
        }
        b',' => {
            if let Some(frame) = frames.last_mut()
                && frame.bracket == b'{'
            {
                frame.key_segments = 0;
                frame.context = TomlScanContext::InlineKey;
            }
        }
        b'=' => {
            if let Some(frame) = frames.last_mut() {
                frame.context = TomlScanContext::Value;
            }
        }
        b'.' => {
            if let Some(frame) = frames.last_mut()
                && frame.context == TomlScanContext::InlineKey
            {
                frame.key_segments = frame.key_segments.max(1).saturating_add(1);
                if frame.active_depth() > max_depth {
                    return Err(depth_limit_error(max_depth));
                }
            }
        }
        _ => ensure_inline_key_started(frames.last_mut(), max_depth)?,
    }
    Ok(())
}

fn ensure_inline_key_started(
    frame: Option<&mut BracketFrame>,
    max_depth: usize,
) -> Result<(), CodecError> {
    if let Some(frame) = frame
        && frame.context == TomlScanContext::InlineKey
        && frame.key_segments == 0
    {
        frame.key_segments = 1;
        if frame.active_depth() > max_depth {
            return Err(depth_limit_error(max_depth));
        }
    }
    Ok(())
}

struct HeaderDepth {
    segments: usize,
    next_index: usize,
}

fn parse_table_header_depth(
    bytes: &[u8],
    start: usize,
    max_depth: usize,
) -> Result<HeaderDepth, CodecError> {
    let mut cursor = start + 1;
    let expected_closes = if bytes.get(cursor) == Some(&b'[') {
        cursor += 1;
        2usize
    } else {
        1usize
    };
    let mut segments = 1usize;
    if 1usize.saturating_add(segments) > max_depth {
        return Err(depth_limit_error(max_depth));
    }
    while cursor < bytes.len() {
        let byte = bytes[cursor];
        if byte == b'\n' || byte == b'\r' {
            break;
        }
        if byte == b'"' || byte == b'\'' {
            cursor = skip_toml_string(bytes, cursor);
            continue;
        }
        if byte == b'.' {
            segments = segments.saturating_add(1);
            if 1usize.saturating_add(segments) > max_depth {
                return Err(depth_limit_error(max_depth));
            }
            cursor += 1;
            continue;
        }
        if byte == b']' {
            cursor += expected_closes.min(bytes.len() - cursor);
            return Ok(HeaderDepth {
                segments,
                next_index: cursor,
            });
        }
        if byte == b'[' {
            return Err(CodecError::Parse(
                "invalid nested bracket in TOML table header".to_owned(),
            ));
        }
        cursor += 1;
    }
    Ok(HeaderDepth {
        segments,
        next_index: cursor,
    })
}

const fn skip_until_newline(bytes: &[u8], start: usize) -> usize {
    let mut cursor = start;
    while cursor < bytes.len() && bytes[cursor] != b'\n' {
        cursor += 1;
    }
    cursor
}

fn skip_toml_string(bytes: &[u8], start: usize) -> usize {
    let quote = bytes[start];
    let is_multiline = bytes.get(start + 1) == Some(&quote) && bytes.get(start + 2) == Some(&quote);
    let mut cursor = start
        + if is_multiline {
            MULTILINE_DELIMITER_LEN
        } else {
            1
        };
    let basic = quote == b'"';

    while cursor < bytes.len() {
        let byte = bytes[cursor];
        if basic && byte == b'\\' {
            cursor = (cursor + 2).min(bytes.len());
            continue;
        }
        if byte == quote {
            if !is_multiline {
                return cursor + 1;
            }
            if bytes.get(cursor + 1) == Some(&quote) && bytes.get(cursor + 2) == Some(&quote) {
                cursor += MULTILINE_DELIMITER_LEN;
                while cursor < bytes.len() && bytes[cursor] == quote {
                    cursor += 1;
                }
                return cursor;
            }
        }
        cursor += 1;
    }
    cursor
}

fn depth_limit_error(max_depth: usize) -> CodecError {
    CodecError::Parse(format!(
        "TOML nesting depth exceeds maximum allowed limit ({max_depth})"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinguishes_all_four_native_temporal_variants_from_plain_strings() {
        let parsed = parse(concat!(
            "odt = 2026-11-30T10:15:00Z\n",
            "ldt = 2026-11-30T10:15:00\n",
            "ld = 2026-11-30\n",
            "lt = 10:15:00\n",
            "str = \"2026-11-30\"\n",
        ))
        .unwrap();
        let Val::Map(entries) = &parsed else {
            panic!("expected map");
        };
        assert_ne!(entries.get("ld"), entries.get("str"));
        assert!(matches!(
            entries.get("odt"),
            Some(Val::Datetime(temporal)) if temporal.kind() == TemporalKind::OffsetDateTime
        ));
        assert!(matches!(
            entries.get("lt"),
            Some(Val::Datetime(temporal)) if temporal.kind() == TemporalKind::LocalTime
        ));
        assert_eq!(parse(&emit(&parsed).unwrap()).unwrap(), parsed);
    }

    #[test]
    fn parses_zero_byte_toml_and_rejects_null_on_emit() {
        let with_null = Val::Map(BTreeMap::from([("k".to_owned(), Val::Null)]));
        let empty = parse("").unwrap();

        assert_eq!(empty, Val::Map(BTreeMap::new()));
        assert!(emit(&with_null).is_err());
    }

    #[test]
    fn rejects_deep_nesting_dotted_chains_and_hides_secret_tokens_in_errors() {
        let deep_inline = format!("v = {}{}", "[".repeat(5_000), "]".repeat(5_000));
        let dotted_65 = format!(
            "{} = 1\n",
            (0..65)
                .map(|index| format!("k{index}"))
                .collect::<Vec<_>>()
                .join(".")
        );
        let error_text = parse("k = secretValueWithoutQuotes")
            .unwrap_err()
            .to_string();

        assert!(parse(&deep_inline).is_err());
        assert!(parse(&dotted_65).is_err());
        assert!(!error_text.contains("secretValueWithoutQuotes"));
    }

    #[test]
    fn bracket_frame_isolates_sibling_inline_depths_and_rejects_nested_combined_depth() {
        let sibling_dotted = format!(
            "tbl = {{ {} = 1, {} = 2 }}\n",
            (0..35)
                .map(|index| format!("a{index}"))
                .collect::<Vec<_>>()
                .join("."),
            (0..35)
                .map(|index| format!("b{index}"))
                .collect::<Vec<_>>()
                .join("."),
        );
        let nested_overflow = format!(
            "tbl = {{ {} = {{ {} = 1 }} }}\n",
            (0..35)
                .map(|index| format!("a{index}"))
                .collect::<Vec<_>>()
                .join("."),
            (0..35)
                .map(|index| format!("b{index}"))
                .collect::<Vec<_>>()
                .join("."),
        );

        assert!(parse(&sibling_dotted).is_ok());
        assert!(parse(&nested_overflow).is_err());
    }
}
