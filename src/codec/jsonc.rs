//! Strict `JSONC` parser (comments and trailing commas allowed) with canonical JSON output.

use std::collections::BTreeMap;

use jsonc_parser::ast::{ObjectPropName, Value as AstValue};
use jsonc_parser::common::Range;
use jsonc_parser::{CollectOptions, ParseOptions, parse_to_ast};

use crate::domain::{FiniteF64, IntVal, Val};

use super::json;
use super::{CodecError, MAX_NESTING_DEPTH, MAX_VALUE_NODES, UTF8_BOM, line_column_at};

const RAW_CONTROL_LIMIT: u8 = 0x20;

/// Parses `JSONC` text allowing comments and trailing commas under bounded depth and node limits.
pub fn parse(raw: &str) -> Result<Val, CodecError> {
    let stripped = raw.strip_prefix(UTF8_BOM).unwrap_or(raw);
    check_jsonc_lexical_depth(stripped, MAX_NESTING_DEPTH)?;

    let options = ParseOptions {
        allow_comments: true,
        allow_trailing_commas: true,
        allow_loose_object_property_names: false,
        allow_missing_commas: false,
        allow_single_quoted_strings: false,
        allow_hexadecimal_numbers: false,
        allow_unary_plus_numbers: false,
        allow_bare_decimal_point_numbers: false,
        allow_non_finite_numbers: false,
        allow_extended_string_escapes: false,
    };
    let parsed = parse_to_ast(stripped, &CollectOptions::default(), &options).map_err(|error| {
        let loc = line_column_at(stripped, error.range().start);
        CodecError::Parse(format!(
            "invalid JSONC syntax at line {} column {}",
            loc.line, loc.column
        ))
    })?;
    let Some(root_value) = parsed.value else {
        return Err(CodecError::Parse(
            "JSONC document contains no value".to_owned(),
        ));
    };

    let mut node_count = 0usize;
    ast_to_val(&root_value, stripped, MAX_NESTING_DEPTH, &mut node_count)
}

/// Emits `value` in deterministic canonical 2-space pretty JSON terminated by `\n`.
pub fn emit(value: &Val) -> Result<String, CodecError> {
    json::emit(value)
}

fn ast_to_val(
    value: &AstValue<'_>,
    source: &str,
    remaining_depth: usize,
    node_count: &mut usize,
) -> Result<Val, CodecError> {
    if remaining_depth == 0 {
        return Err(CodecError::Parse(format!(
            "JSONC nesting depth exceeds maximum allowed limit ({MAX_NESTING_DEPTH})"
        )));
    }
    *node_count = node_count.saturating_add(1);
    if *node_count > MAX_VALUE_NODES {
        return Err(CodecError::Parse(format!(
            "JSONC value node count exceeds maximum allowed limit ({MAX_VALUE_NODES})"
        )));
    }

    let child_depth = remaining_depth.saturating_sub(1);
    match value {
        AstValue::NullKeyword(_) => Ok(Val::Null),
        AstValue::BooleanLit(boolean) => Ok(Val::Bool(boolean.value)),
        AstValue::StringLit(string_lit) => {
            reject_raw_control_chars(source, string_lit.range)?;
            Ok(Val::String(string_lit.value.as_ref().to_owned()))
        }
        AstValue::NumberLit(number_lit) => parse_strict_jsonc_number(number_lit.value),
        AstValue::Array(array) => {
            let mut items = Vec::with_capacity(array.elements.len());
            for element in &array.elements {
                items.push(ast_to_val(element, source, child_depth, node_count)?);
            }
            Ok(Val::Array(items))
        }
        AstValue::Object(object) => {
            let mut entries = BTreeMap::new();
            for prop in &object.properties {
                let key = match &prop.name {
                    ObjectPropName::String(string_lit) => {
                        reject_raw_control_chars(source, string_lit.range)?;
                        string_lit.value.as_ref().to_owned()
                    }
                    ObjectPropName::Word(_) => {
                        return Err(CodecError::Parse(
                            "unquoted JSONC object property name is not allowed".to_owned(),
                        ));
                    }
                };
                if entries.contains_key(&key) {
                    return Err(CodecError::Parse("duplicate JSONC object key".to_owned()));
                }
                let child = ast_to_val(&prop.value, source, child_depth, node_count)?;
                entries.insert(key, child);
            }
            Ok(Val::Map(entries))
        }
    }
}

fn reject_raw_control_chars(source: &str, range: Range) -> Result<(), CodecError> {
    let raw_slice = source
        .get(range.start..range.end)
        .ok_or_else(|| CodecError::Parse("invalid JSONC string byte range".to_owned()))?;
    if raw_slice.bytes().any(|byte| byte < RAW_CONTROL_LIMIT) {
        return Err(CodecError::Parse(
            "unescaped control character inside JSONC string literal".to_owned(),
        ));
    }
    Ok(())
}

fn parse_strict_jsonc_number(raw: &str) -> Result<Val, CodecError> {
    let parsed: serde_json::Number = serde_json::from_str(raw)
        .map_err(|_| CodecError::Parse("invalid JSONC numeric literal".to_owned()))?;
    if let Some(signed) = parsed.as_i64() {
        return Ok(Val::Int(IntVal::from_i64(signed)));
    }
    if let Some(unsigned) = parsed.as_u64() {
        return Ok(Val::Int(IntVal::from_u64(unsigned)));
    }
    let Some(float_value) = parsed.as_f64().and_then(FiniteF64::new) else {
        return Err(CodecError::Parse(
            "non-finite JSONC numeric literal is not allowed".to_owned(),
        ));
    };
    Ok(Val::Float(float_value))
}

fn check_jsonc_lexical_depth(input: &str, max_depth: usize) -> Result<(), CodecError> {
    let bytes = input.as_bytes();
    let mut index = 0usize;
    let mut depth = 0usize;
    let mut state = LexicalState::Normal;

    while index < bytes.len() {
        let byte = bytes[index];
        match state {
            LexicalState::InString { escaped: true } => {
                state = LexicalState::InString { escaped: false };
                index += 1;
            }
            LexicalState::InString { escaped: false } => {
                if byte == b'\\' {
                    state = LexicalState::InString { escaped: true };
                } else if byte == b'"' {
                    state = LexicalState::Normal;
                }
                index += 1;
            }
            LexicalState::LineComment => {
                if byte == b'\n' || byte == b'\r' {
                    state = LexicalState::Normal;
                }
                index += 1;
            }
            LexicalState::BlockComment => {
                if byte == b'*' && bytes.get(index + 1) == Some(&b'/') {
                    state = LexicalState::Normal;
                    index += 2;
                } else {
                    index += 1;
                }
            }
            LexicalState::Normal => match byte {
                b'"' => {
                    state = LexicalState::InString { escaped: false };
                    index += 1;
                }
                b'/' if bytes.get(index + 1) == Some(&b'/') => {
                    state = LexicalState::LineComment;
                    index += 2;
                }
                b'/' if bytes.get(index + 1) == Some(&b'*') => {
                    state = LexicalState::BlockComment;
                    index += 2;
                }
                b'{' | b'[' => {
                    depth = depth.saturating_add(1);
                    if depth > max_depth {
                        return Err(CodecError::Parse(format!(
                            "JSONC nesting depth exceeds maximum allowed limit ({max_depth})"
                        )));
                    }
                    index += 1;
                }
                b'}' | b']' => {
                    depth = depth.saturating_sub(1);
                    index += 1;
                }
                _ => index += 1,
            },
        }
    }

    if state == LexicalState::BlockComment {
        return Err(CodecError::Parse("unclosed JSONC block comment".to_owned()));
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LexicalState {
    Normal,
    InString { escaped: bool },
    LineComment,
    BlockComment,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_bom_comments_trailing_commas_and_emits_canonical_json() {
        let raw = concat!(
            "\u{FEFF}{\n",
            "  // line\n",
            "  \"a\": [1, 2,],\n",
            "  /* block */\n",
            "  \"b\": true,\n",
            "}\n",
        );
        let val = parse(raw).unwrap();
        let emitted = emit(&val).unwrap();
        assert_eq!(
            emitted,
            concat!(
                "{\n",
                "  \"a\": [\n",
                "    1,\n",
                "    2\n",
                "  ],\n",
                "  \"b\": true\n",
                "}\n",
            )
        );
    }

    #[test]
    fn rejects_unclosed_comment_unquoted_key_and_duplicate_without_secret_echo() {
        let unquoted_error = parse("{unquotedSecret: 1}").unwrap_err().to_string();
        let duplicate_error = parse("{\"dupSecret\": 1, \"dupSecret\": 2}")
            .unwrap_err()
            .to_string();

        assert!(parse("{\"k\": \"topsecret\"} /* unclosed").is_err());
        assert!(unquoted_error.contains("invalid JSONC syntax"));
        assert!(!unquoted_error.contains("unquotedSecret"));
        assert!(!duplicate_error.contains("dupSecret"));
    }

    #[test]
    fn rejects_control_chars_empty_array_slots_and_deep_nesting() {
        let deep = format!("{}{}", "[".repeat(5_000), "]".repeat(5_000));
        let exact_empty = format!("{}{{}}{}", "[".repeat(63), "]".repeat(63));
        assert!(parse("{\"k\": \"bad\x01char\"}").is_err());
        assert!(parse("{\"arr\": [,]}").is_err());
        assert!(parse(&deep).is_err());
        assert!(parse(&exact_empty).is_ok());
    }

    #[test]
    fn exits_line_comment_on_cr_and_crlf_before_counting_brackets() {
        let deep_after_cr = format!("// cr-comment\r{}{}", "[".repeat(5_000), "]".repeat(5_000));
        let valid_cr = "// cr-comment\r{\r  \"k\": 1,\r}";
        assert!(parse(&deep_after_cr).is_err());
        assert_eq!(parse(valid_cr).unwrap().node_count(), 2);
    }
}
