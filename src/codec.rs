//! Format syntax adapters, schema validators, and canonical structured encoders.

omnicoach_arch::architecture_component!(Codec);

mod baseline;
mod json;
mod jsonc;
mod manifest;
mod seed;
mod toml;
mod yaml;

pub use self::baseline::{BaselineRecordRef, decode_baseline, encode_baseline};
pub use self::manifest::{
    FIELD_DESIRED_SOURCE_PATH, FIELD_REL_PATH, FIELD_STATE_KEY, IndexedFile,
    manifest_entry_pointer, parse_manifest_draft,
};

use std::collections::BTreeMap;

use thiserror::Error;

use crate::domain::{ConfigFormat, Val};

/// Maximum nesting depth permitted in external target configs and manifests.
const MAX_NESTING_DEPTH: usize = 64;

/// Maximum AST/value node count permitted across target configs and manifests.
const MAX_VALUE_NODES: usize = 100_000;

/// Leading UTF-8 byte-order mark stripped transparently by JSON and JSONC decoders.
const UTF8_BOM: char = '\u{FEFF}';

/// Errors emitted while parsing documents, reading baselines, or encoding canonical syntax.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CodecError {
    /// Target document syntax, budget, or scalar constraint failure.
    #[error("{0}")]
    Parse(String),
    /// Private persisted baseline decoding or verification failure.
    #[error("{0}")]
    Baseline(String),
    /// Canonical document serialization failure.
    #[error("{0}")]
    Serialize(String),
}

/// Parses raw configuration text in `format` into a validated domain [`Val`].
pub fn parse(format: ConfigFormat, input: &str) -> Result<Val, CodecError> {
    match format {
        ConfigFormat::Json => json::parse(input),
        ConfigFormat::Jsonc => jsonc::parse(input),
        ConfigFormat::Toml => toml::parse(input),
        ConfigFormat::Yaml => yaml::parse(input),
    }
}

/// Serializes `value` into deterministic canonical syntax for `format`.
pub fn emit(format: ConfigFormat, value: &Val) -> Result<String, CodecError> {
    match format {
        ConfigFormat::Json => json::emit(value),
        ConfigFormat::Jsonc => jsonc::emit(value),
        ConfigFormat::Toml => toml::emit(value),
        ConfigFormat::Yaml => yaml::emit(value),
    }
}

struct ParseBudget {
    format_label: &'static str,
    max_depth: usize,
    max_nodes: usize,
    node_count: usize,
}

impl ParseBudget {
    const fn new(format_label: &'static str, max_depth: usize, max_nodes: usize) -> Self {
        Self {
            format_label,
            max_depth,
            max_nodes,
            node_count: 0,
        }
    }

    const fn max_depth(&self) -> usize {
        self.max_depth
    }

    fn enter(&mut self, remaining_depth: usize) -> Result<usize, CodecError> {
        if remaining_depth == 0 {
            return Err(CodecError::Parse(format!(
                "{} nesting depth exceeds maximum allowed limit ({})",
                self.format_label, self.max_depth
            )));
        }
        self.node_count = self.node_count.saturating_add(1);
        if self.node_count > self.max_nodes {
            return Err(CodecError::Parse(format!(
                "{} value node count exceeds maximum allowed limit ({})",
                self.format_label, self.max_nodes
            )));
        }
        Ok(remaining_depth - 1)
    }
}

struct LineColumn {
    line: usize,
    column: usize,
}

fn line_column_at(source: &str, byte_offset: usize) -> LineColumn {
    let clamped = byte_offset.min(source.len());
    let mut line = 1usize;
    let mut column = 1usize;
    for (index, character) in source.char_indices() {
        if index >= clamped {
            break;
        }
        if character == '\n' {
            line += 1;
            column = 1;
        } else {
            column += 1;
        }
    }
    LineColumn { line, column }
}

fn check_brace_lexical_budget(
    input: &str,
    max_depth: usize,
    max_nodes: usize,
    allow_comments: bool,
    format_label: &'static str,
) -> Result<(), CodecError> {
    let mut scanner = BraceBudgetScanner {
        max_depth,
        max_nodes,
        allow_comments,
        format_label,
        index: 0,
        nodes: 0,
        frames: Vec::new(),
        in_object_key: false,
        state: BraceScanState::Normal,
    };
    scanner.scan(input)
}

struct BraceBudgetScanner {
    max_depth: usize,
    max_nodes: usize,
    allow_comments: bool,
    format_label: &'static str,
    index: usize,
    nodes: usize,
    frames: Vec<BraceFrame>,
    in_object_key: bool,
    state: BraceScanState,
}

impl BraceBudgetScanner {
    fn scan(&mut self, input: &str) -> Result<(), CodecError> {
        let bytes = input.as_bytes();
        while self.index < bytes.len() {
            let byte = bytes[self.index];
            match self.state {
                BraceScanState::InString { escaped: true } => {
                    self.state = BraceScanState::InString { escaped: false };
                    self.index += 1;
                }
                BraceScanState::InString { escaped: false } => {
                    if byte == b'\\' {
                        self.state = BraceScanState::InString { escaped: true };
                    } else if byte == b'"' {
                        self.state = BraceScanState::Normal;
                    }
                    self.index += 1;
                }
                BraceScanState::LineComment => {
                    if byte == b'\n' || byte == b'\r' {
                        self.state = BraceScanState::Normal;
                    }
                    self.index += 1;
                }
                BraceScanState::BlockComment => {
                    if byte == b'*' && bytes.get(self.index + 1) == Some(&b'/') {
                        self.state = BraceScanState::Normal;
                        self.index += 2;
                    } else {
                        self.index += 1;
                    }
                }
                BraceScanState::InPrimitive => self.step_primitive(input, bytes, byte),
                BraceScanState::Normal => self.step_normal(input, bytes, byte)?,
            }
        }
        if self.state == BraceScanState::BlockComment {
            return Err(CodecError::Parse(format!(
                "unclosed {} block comment",
                self.format_label
            )));
        }
        Ok(())
    }

    fn step_primitive(&mut self, input: &str, bytes: &[u8], byte: u8) {
        let starts_comment = self.allow_comments
            && byte == b'/'
            && matches!(bytes.get(self.index + 1), Some(b'/' | b'*'));
        if starts_comment
            || self.jsonc_whitespace_len(input, byte) > 0
            || matches!(
                byte,
                b' ' | b'\t' | b'\n' | b'\r' | b'{' | b'}' | b'[' | b']' | b':' | b',' | b'"'
            )
        {
            self.state = BraceScanState::Normal;
        } else {
            self.index += 1;
        }
    }

    fn step_normal(&mut self, input: &str, bytes: &[u8], byte: u8) -> Result<(), CodecError> {
        let extended_whitespace = self.jsonc_whitespace_len(input, byte);
        if extended_whitespace > 0 {
            self.index += extended_whitespace;
            return Ok(());
        }
        match byte {
            b' ' | b'\t' | b'\n' | b'\r' => self.index += 1,
            b'"' => {
                if !self.in_object_key {
                    self.bump_node()?;
                }
                self.state = BraceScanState::InString { escaped: false };
                self.index += 1;
            }
            b'/' if self.allow_comments && bytes.get(self.index + 1) == Some(&b'/') => {
                self.state = BraceScanState::LineComment;
                self.index += 2;
            }
            b'/' if self.allow_comments && bytes.get(self.index + 1) == Some(&b'*') => {
                self.state = BraceScanState::BlockComment;
                self.index += 2;
            }
            b'{' => {
                self.enter_frame(BraceFrame::Object)?;
                self.in_object_key = true;
                self.index += 1;
            }
            b'[' => {
                self.enter_frame(BraceFrame::Array)?;
                self.in_object_key = false;
                self.index += 1;
            }
            b'}' | b']' => {
                let _ = self.frames.pop();
                self.in_object_key = false;
                self.index += 1;
            }
            b':' => {
                self.in_object_key = false;
                self.index += 1;
            }
            b',' => {
                self.in_object_key = matches!(self.frames.last(), Some(BraceFrame::Object));
                self.index += 1;
            }
            _ => {
                if !self.in_object_key {
                    self.bump_node()?;
                }
                self.state = BraceScanState::InPrimitive;
                self.index += 1;
            }
        }
        Ok(())
    }

    fn jsonc_whitespace_len(&self, input: &str, byte: u8) -> usize {
        if !self.allow_comments {
            return 0;
        }
        if matches!(byte, 0x0B | 0x0C) {
            return 1;
        }
        if byte >= 0x80
            && input.is_char_boundary(self.index)
            && let Some(character) = input[self.index..].chars().next()
            && character.is_whitespace()
        {
            return character.len_utf8();
        }
        0
    }

    fn enter_frame(&mut self, frame: BraceFrame) -> Result<(), CodecError> {
        self.bump_node()?;
        self.frames.push(frame);
        if self.frames.len() > self.max_depth {
            return Err(CodecError::Parse(format!(
                "{} nesting depth exceeds maximum allowed limit ({})",
                self.format_label, self.max_depth
            )));
        }
        Ok(())
    }

    fn bump_node(&mut self) -> Result<(), CodecError> {
        self.nodes = self.nodes.saturating_add(1);
        if self.nodes > self.max_nodes {
            return Err(CodecError::Parse(format!(
                "{} value node count exceeds maximum allowed limit ({})",
                self.format_label, self.max_nodes
            )));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BraceFrame {
    Object,
    Array,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BraceScanState {
    Normal,
    InString { escaped: bool },
    InPrimitive,
    LineComment,
    BlockComment,
}

fn map_required_string<'a>(
    entries: &'a BTreeMap<String, Val>,
    field: &str,
    context: &str,
) -> Result<&'a str, String> {
    map_optional_string(entries, field, context)?
        .ok_or_else(|| format!("{context} missing required string `{field}`"))
}

fn map_optional_string<'a>(
    entries: &'a BTreeMap<String, Val>,
    field: &str,
    context: &str,
) -> Result<Option<&'a str>, String> {
    let Some(value) = entries.get(field) else {
        return Ok(None);
    };
    let Val::String(text) = value else {
        return Err(format!(
            "{context}.{field} must be a string (null is forbidden)"
        ));
    };
    Ok(Some(text.as_str()))
}

fn map_require_string_array<'a>(value: &'a Val, field: &str) -> Result<Vec<&'a str>, String> {
    let Val::Array(items) = value else {
        return Err(format!("{field} must be an array"));
    };
    items
        .iter()
        .enumerate()
        .map(|(index, item)| match item {
            Val::String(text) => Ok(text.as_str()),
            _ => Err(format!("{field}[{index}] must be a string")),
        })
        .collect()
}
