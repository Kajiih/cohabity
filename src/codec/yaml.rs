//! Hardened `YAML 1.2` Core Schema parser and canonical 2-space block emitter.

use std::cell::Cell;

use serde::de::DeserializeSeed as _;
use serde_saphyr::{DuplicateKeyPolicy, MergeKeyPolicy, NonFiniteFloatPolicy};

use crate::domain::Val;

use super::seed::{ValEncodable, ValSeed, ensure_no_temporal};
use super::{CodecError, MAX_NESTING_DEPTH, MAX_VALUE_NODES};

const MAX_YAML_SEED_DEPTH: usize = 48;
const MAX_YAML_SCALAR_BYTES: usize = 16 * 1024 * 1024;
const FORMAT_LABEL: &str = "YAML";

/// Parses `YAML 1.2` Core Schema strictly (rejecting YAML 1.1 `yes`/`on`, tags, merges, and alias bombs).
pub fn parse(raw: &str) -> Result<Val, CodecError> {
    if raw.trim().is_empty() {
        return Err(CodecError::Parse("empty YAML document".to_owned()));
    }

    let options = serde_saphyr::options! {
        budget: serde_saphyr::budget! {
            max_documents: 1,
            max_depth: MAX_NESTING_DEPTH,
            max_nodes: MAX_VALUE_NODES,
            max_total_scalar_bytes: MAX_YAML_SCALAR_BYTES,
        },
        alias_limits: serde_saphyr::alias_limits! {
            max_total_replayed_events: MAX_VALUE_NODES,
            max_replay_stack_depth: MAX_NESTING_DEPTH,
        },
        duplicate_keys: DuplicateKeyPolicy::Error,
        merge_keys: MergeKeyPolicy::AsOrdinary,
        strict_booleans: true,
        underscored_numbers_as_strings: true,
        reject_unsupported_tags: true,
        reject_tagged_field_names: true,
        non_finite_float_policy: NonFiniteFloatPolicy::Reject,
        with_snippet: false,
    };

    let node_count = Cell::new(0usize);
    let seed_reason = Cell::new(None);
    serde_saphyr::with_deserializer_from_str_with_options(raw, options, |deserializer| {
        ValSeed::new(
            MAX_YAML_SEED_DEPTH,
            MAX_VALUE_NODES,
            &node_count,
            &seed_reason,
        )
        .deserialize(deserializer)
    })
    .map_err(|error| format_yaml_error(&error, seed_reason.get()))
}

/// Emits `value` in canonical 2-space block `YAML 1.2` terminated by `\n`.
pub fn emit(value: &Val) -> Result<String, CodecError> {
    ensure_no_temporal(value, FORMAT_LABEL)?;
    let options = serde_saphyr::ser_options! {
        indent_step: 2,
        yaml_12: true,
        no_lang_directive: true,
    };
    let mut rendered = serde_saphyr::to_string_with_options(&ValEncodable(value), options)
        .map_err(|error| CodecError::Serialize(format!("YAML serialization failed: {error}")))?;
    if !rendered.ends_with('\n') {
        rendered.push('\n');
    }
    Ok(rendered)
}

fn format_yaml_error(error: &serde_saphyr::Error, seed_reason: Option<&'static str>) -> CodecError {
    if let Some(reason) = seed_reason {
        return CodecError::Parse(format!("invalid YAML value ({reason})"));
    }
    if let Some(location) = error.location() {
        return CodecError::Parse(format!(
            "invalid YAML syntax or constraint at line {} column {}",
            location.line(),
            location.column()
        ));
    }
    CodecError::Parse("invalid YAML syntax or constraint".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_yaml_12_core_schema_and_round_trips_canonical_yaml() {
        let parsed = parse(concat!(
            "flag: true\n",
            "legacy_yes: yes\n",
            "legacy_on: on\n",
            "count: 42\n",
        ))
        .unwrap();
        let Val::Map(entries) = &parsed else {
            panic!("expected map");
        };
        assert_eq!(entries.get("flag"), Some(&Val::Bool(true)));
        assert_eq!(
            entries.get("legacy_yes"),
            Some(&Val::String("yes".to_owned()))
        );
        assert_eq!(
            entries.get("legacy_on"),
            Some(&Val::String("on".to_owned()))
        );
        assert_eq!(parse(&emit(&parsed).unwrap()).unwrap(), parsed);
    }

    #[test]
    fn rejects_non_string_keys_multi_doc_tags_duplicates_and_bombs_without_secret_echo() {
        let bomb = concat!(
            "a: &a [secret, secret, secret, secret, secret]\n",
            "b: &b [*a, *a, *a, *a, *a]\n",
            "c: &c [*b, *b, *b, *b, *b]\n",
            "d: &d [*c, *c, *c, *c, *c]\n",
            "e: &e [*d, *d, *d, *d, *d]\n",
            "f: &f [*e, *e, *e, *e, *e]\n",
            "g: &g [*f, *f, *f, *f, *f]\n",
            "h: [*g, *g, *g, *g, *g]\n",
        );
        let numeric_key_error = parse("1: secret").unwrap_err().to_string();
        let boolean_key_error = parse("true: secret").unwrap_err().to_string();
        let duplicate_error = parse("secret: 1\nsecret: 2\n").unwrap_err().to_string();

        assert!(!numeric_key_error.contains("secret"));
        assert!(!boolean_key_error.contains("secret"));
        assert!(!duplicate_error.contains("secret"));
        assert!(parse(bomb).is_err());
    }

    #[test]
    fn rejects_custom_tags_and_multi_document_streams_without_secret_echo() {
        let tag_error = parse("k: !custom secret").unwrap_err().to_string();
        let multi_doc = parse(concat!("---\n", "k: secret\n", "---\n", "k: 2\n"))
            .unwrap_err()
            .to_string();

        assert!(!tag_error.contains("secret"));
        assert!(!multi_doc.contains("secret"));
    }

    #[test]
    fn preserves_yaml_12_underscored_numbers_as_strings() {
        let parsed = parse("port: 1_000\n").unwrap();
        let Val::Map(entries) = parsed else {
            panic!("expected map");
        };
        assert_eq!(entries.get("port"), Some(&Val::String("1_000".to_owned())));
    }

    #[test]
    fn rejects_tagged_keys_without_secret_echo() {
        let tagged_key_error = parse("!secret_tag secretKey: secretValue")
            .unwrap_err()
            .to_string();
        assert!(!tagged_key_error.contains("secretKey"));
        assert!(!tagged_key_error.contains("secretValue"));
    }
}
