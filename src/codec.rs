//! Format syntax adapters, schema validators, and canonical structured encoders.

architecture_component!(Codec);

mod baseline;
mod json;
mod jsonc;
mod manifest;
mod seed;
mod toml;
mod yaml;

pub use self::baseline::{decode_baseline, encode_baseline};
pub use self::manifest::parse_manifest;
pub use self::seed::to_json_value;

use std::error::Error;
use std::fmt;

use crate::domain::{ConfigFormat, Val};

/// Maximum nesting depth permitted in external target configs and manifests.
const MAX_NESTING_DEPTH: usize = 64;

/// Maximum AST/value node count permitted across target configs and manifests.
const MAX_VALUE_NODES: usize = 100_000;

/// Leading UTF-8 byte-order mark stripped transparently by JSON and JSONC decoders.
const UTF8_BOM: char = '\u{FEFF}';

/// Errors emitted while parsing documents, validating manifests, or reading baselines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CodecError {
    /// Target document syntax, budget, or scalar constraint failure.
    Parse(String),
    /// Manifest schema validation failure.
    Manifest(String),
    /// Private persisted baseline decoding or verification failure.
    Baseline(String),
    /// Canonical document serialization failure.
    Serialize(String),
}

impl fmt::Display for CodecError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Parse(message)
            | Self::Manifest(message)
            | Self::Baseline(message)
            | Self::Serialize(message) => formatter.write_str(message),
        }
    }
}

impl Error for CodecError {}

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

struct LineColumn {
    line: usize,
    column: usize,
}

fn line_column_at(source: &str, byte_offset: usize) -> LineColumn {
    let clamped = byte_offset.min(source.len());
    let mut line = 1usize;
    let mut column = 1usize;
    for (idx, character) in source.char_indices() {
        if idx >= clamped {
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
