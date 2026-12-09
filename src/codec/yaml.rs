//! Hardened `YAML 1.2` Core Schema parser and canonical 2-space block emitter.

use std::cell::Cell;

use serde::de::DeserializeSeed as _;
use serde_saphyr::{DuplicateKeyPolicy, MergeKeyPolicy, NonFiniteFloatPolicy};

use crate::domain::Val;

use super::seed::{ValEncodable, ValSeed};
use super::{CodecError, MAX_NESTING_DEPTH, MAX_VALUE_NODES};

/// Post-alias-expansion scalar byte budget (independent of the raw file read limit).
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
            // serde-saphyr counts mapping keys as nodes, while ValSeed enforces exact MAX_VALUE_NODES.
            max_nodes: MAX_VALUE_NODES * 2,
            max_total_scalar_bytes: MAX_YAML_SCALAR_BYTES,
        },
        alias_limits: serde_saphyr::alias_limits! {
            // Replayed container nodes emit up to 3 events (key scalar + start + end).
            max_total_replayed_events: MAX_VALUE_NODES * 3,
            max_replay_stack_depth: MAX_NESTING_DEPTH,
        },
        duplicate_keys: DuplicateKeyPolicy::Error,
        merge_keys: MergeKeyPolicy::AsOrdinary,
        strict_booleans: true,
        leading_zero_numbers_as_strings: true,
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
            MAX_NESTING_DEPTH,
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
    let options = serde_saphyr::ser_options! {
        indent_step: 2,
        yaml_12: true,
        no_lang_directive: true,
    };
    let mut rendered =
        serde_saphyr::to_string_with_options(&ValEncodable::new(value, FORMAT_LABEL), options)
            .map_err(|error| {
                CodecError::Serialize(format!("YAML serialization failed: {error}"))
            })?;
    if !rendered.ends_with('\n') {
        rendered.push('\n');
    }
    Ok(rendered)
}

fn format_yaml_error(error: &serde_saphyr::Error, seed_reason: Option<&'static str>) -> CodecError {
    let location_suffix = error.location().map_or_else(String::new, |location| {
        format!(" at line {} column {}", location.line(), location.column())
    });
    if let Some(reason) = seed_reason {
        return CodecError::Parse(format!("invalid YAML value ({reason}){location_suffix}"));
    }
    CodecError::Parse(format!(
        "invalid YAML syntax or constraint{location_suffix}"
    ))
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

    #[test]
    fn accepts_depth_64_and_rejects_depth_65_in_debug_builds() {
        let depth_64 = format!("{}1{}", "[".repeat(63), "]".repeat(63));
        let depth_65 = format!("{}1{}", "[".repeat(64), "]".repeat(64));

        assert!(parse(&depth_64).is_ok());
        assert!(parse(&depth_65).is_err());
    }

    #[test]
    fn preserves_leading_zero_decimals_as_strings_and_allows_50k_entry_mapping() {
        use std::fmt::Write as _;

        let parsed = parse("mode: 0755\nid: -007\n").unwrap();
        let Val::Map(entries) = parsed else {
            panic!("expected map");
        };
        let wide = (0..50_000).fold(String::new(), |mut out, index| {
            let _ = writeln!(out, "k{index}: 1");
            out
        });

        assert_eq!(entries.get("mode"), Some(&Val::String("0755".to_owned())));
        assert_eq!(entries.get("id"), Some(&Val::String("-007".to_owned())));
        assert_eq!(parse(&wide).unwrap().node_count(), 50_001);
    }
}
