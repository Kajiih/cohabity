//! Validated RFC 6901 pointers, target ownership domains, and canonical pointer encoding.

use std::fmt;

use thiserror::Error;

const ESCAPE_TILDE: char = '~';
const ALIAS_NONE_LABEL: &str = "none";
const ALIAS_PROTOJSON_LABEL: &str = "protojson";
const WILDCARD_TOKEN: &str = "*";

/// Conflicting `camelCase` and `snake_case` spellings found together under `aliasMode = "protojson"`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AmbiguousAlias {
    /// RFC 6901 pointer to the mapping containing the conflict (`""` at root).
    pub pointer: String,
    /// Canonical `lowerCamelCase` spelling preserved as primary.
    pub canonical: String,
    /// Conflicting `snake_case` alternate spelling present in the same mapping.
    pub alias: String,
}

impl fmt::Display for AmbiguousAlias {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "ambiguous protojson alias at `{}`: both `{}` and `{}` present",
            self.pointer, self.canonical, self.alias
        )
    }
}

impl std::error::Error for AmbiguousAlias {}

/// Converts strict `lowerCamelCase` keys (leading lowercase, ASCII uppercase present, no `_`) to `snake_case`.
#[must_use]
pub fn protojson_camel_to_snake(key: &str) -> Option<String> {
    let mut chars = key.chars();
    let first = chars.next()?;
    if !first.is_ascii_lowercase() || key.contains('_') {
        return None;
    }
    if !key.bytes().any(|byte| byte.is_ascii_uppercase()) {
        return None;
    }

    let mut snake = String::with_capacity(key.len() + 4);
    snake.push(first);
    for character in chars {
        if character.is_ascii_uppercase() {
            snake.push('_');
            snake.push(character.to_ascii_lowercase());
        } else {
            snake.push(character);
        }
    }
    Some(snake)
}

/// Field-casing canonicalization mode inside guarded scopes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AliasMode {
    /// Exact field name matching without alias canonicalization.
    #[default]
    None,
    /// Protojson `snake_case` <-> `lowerCamelCase` equivalence inside guarded scopes.
    Protojson,
}

impl AliasMode {
    /// Parses a manifest or baseline `aliasMode` wire label.
    pub fn parse(raw: &str) -> Result<Self, PointerError> {
        match raw {
            ALIAS_NONE_LABEL => Ok(Self::None),
            ALIAS_PROTOJSON_LABEL => Ok(Self::Protojson),
            other => Err(PointerError::Validation(format!(
                "unsupported aliasMode `{other}`; expected `{ALIAS_NONE_LABEL}` or `{ALIAS_PROTOJSON_LABEL}`"
            ))),
        }
    }

    /// Returns the wire string representation for serialized baseline records.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => ALIAS_NONE_LABEL,
            Self::Protojson => ALIAS_PROTOJSON_LABEL,
        }
    }
}

/// Errors produced when parsing RFC 6901 pointers or constructing a [`TargetDomain`].
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PointerError {
    /// Syntactic or invariant violation (`I1`) in pointer specifications.
    #[error("{0}")]
    Validation(String),
}

/// Validated RFC 6901 pointer in `guardedPaths` (`""` root or `/a/b` literal object segments).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardedPath {
    segments: Vec<String>,
}

impl GuardedPath {
    /// Parses a guarded RFC 6901 pointer, rejecting bare `"/"`, malformed escapes, and `*` wildcards.
    pub fn parse(raw: &str) -> Result<Self, PointerError> {
        let segments = decode_rfc6901_segments(raw)?;
        if segments.iter().any(|segment| segment == WILDCARD_TOKEN) {
            return Err(PointerError::Validation(format!(
                "guardedPaths pointer `{raw}` cannot contain `*` wildcards"
            )));
        }
        Ok(Self { segments })
    }

    /// Returns decoded object-key segments (`[]` for document root `""`).
    #[must_use]
    pub fn segments(&self) -> &[String] {
        &self.segments
    }

    /// Encodes this pointer back into canonical RFC 6901 wire string form.
    #[must_use]
    pub fn as_wire_string(&self) -> String {
        encode_rfc6901_segments(&self.segments)
    }
}

/// Segment inside a validated `runtimePaths` hole pointer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuntimeSegment {
    /// Literal JSON/YAML/TOML object property name.
    Key(String),
    /// Wildcard (`*`) matching array elements only (never mapping keys or literal `"*"` keys).
    Wildcard,
}

impl RuntimeSegment {
    const fn as_wire_token(&self) -> &str {
        match self {
            Self::Key(key) => key.as_str(),
            Self::Wildcard => WILDCARD_TOKEN,
        }
    }

    fn overlaps(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Wildcard, _) | (_, Self::Wildcard) => true,
            (Self::Key(left), Self::Key(right)) => left == right,
        }
    }
}

/// Validated `runtimePaths` hole pointer strictly nested beneath a [`GuardedPath`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimePath {
    segments: Vec<RuntimeSegment>,
}

impl RuntimePath {
    /// Parses a non-root runtime pointer supporting array `*` wildcards and ending in a literal key.
    pub fn parse(raw: &str) -> Result<Self, PointerError> {
        let raw_segments = decode_rfc6901_segments(raw)?;
        if raw_segments.is_empty() {
            return Err(PointerError::Validation(
                "runtimePaths cannot address the document root `\"\"`".to_owned(),
            ));
        }
        let segments: Vec<RuntimeSegment> = raw_segments
            .into_iter()
            .map(|token| {
                if token == WILDCARD_TOKEN {
                    RuntimeSegment::Wildcard
                } else {
                    RuntimeSegment::Key(token)
                }
            })
            .collect();
        if matches!(segments.last(), Some(RuntimeSegment::Wildcard)) {
            return Err(PointerError::Validation(format!(
                "runtimePaths pointer `{raw}` must end in a literal key segment, not `*` (Invariant I1)"
            )));
        }
        Ok(Self { segments })
    }

    /// Returns decoded segments (literal keys and wildcards) in traversal order.
    #[must_use]
    pub fn segments(&self) -> &[RuntimeSegment] {
        &self.segments
    }

    /// Encodes this pointer back into canonical RFC 6901 wire string form.
    #[must_use]
    pub fn as_wire_string(&self) -> String {
        encode_runtime_segments(&self.segments)
    }
}

/// Validated ownership specification (`guardedPaths`, `runtimePaths`, and `aliasMode`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetDomain {
    guarded_paths: Vec<GuardedPath>,
    runtime_paths: Vec<RuntimePath>,
    alias_mode: AliasMode,
}

impl TargetDomain {
    /// Constructs a validated ownership domain enforcing `I1` and pairwise prefix disjointness.
    pub fn new(
        guarded_paths: Vec<GuardedPath>,
        runtime_paths: Vec<RuntimePath>,
        alias_mode: AliasMode,
    ) -> Result<Self, PointerError> {
        if guarded_paths.is_empty() {
            return Err(PointerError::Validation(
                "guardedPaths must contain at least one RFC 6901 pointer".to_owned(),
            ));
        }
        validate_disjoint_prefixes(
            &guarded_paths
                .iter()
                .map(GuardedPath::segments)
                .collect::<Vec<_>>(),
            "guardedPaths",
            |left, right| left == right,
        )?;
        let runtime_overlap: fn(&RuntimeSegment, &RuntimeSegment) -> bool = match alias_mode {
            AliasMode::None => RuntimeSegment::overlaps,
            AliasMode::Protojson => segments_protojson_equivalent,
        };
        validate_disjoint_prefixes(
            &runtime_paths
                .iter()
                .map(RuntimePath::segments)
                .collect::<Vec<_>>(),
            "runtimePaths",
            runtime_overlap,
        )?;
        validate_runtime_container_consistency(&runtime_paths, alias_mode)?;
        for runtime in &runtime_paths {
            let matches_guarded = guarded_paths
                .iter()
                .any(|guarded| is_strictly_nested_under(guarded.segments(), runtime.segments()));
            if !matches_guarded {
                return Err(PointerError::Validation(format!(
                    "runtimePaths entry `{}` must be strictly nested beneath a guardedPath",
                    runtime.as_wire_string()
                )));
            }
        }
        Ok(Self {
            guarded_paths,
            runtime_paths,
            alias_mode,
        })
    }

    /// Returns validated guarded path prefixes.
    #[must_use]
    pub fn guarded_paths(&self) -> &[GuardedPath] {
        &self.guarded_paths
    }

    /// Returns validated runtime hole paths.
    #[must_use]
    pub fn runtime_paths(&self) -> &[RuntimePath] {
        &self.runtime_paths
    }

    /// Returns the ownership alias canonicalization mode (`AliasMode`).
    #[must_use]
    pub const fn alias_mode(&self) -> AliasMode {
        self.alias_mode
    }

    /// Returns `true` when ownership covers only document root `""` with zero runtime holes.
    #[must_use]
    pub fn is_whole_file(&self) -> bool {
        self.runtime_paths.is_empty()
            && self.guarded_paths.len() == 1
            && self.guarded_paths[0].segments().is_empty()
    }
}

/// Incremental RFC 6901 pointer builder avoiding ad-hoc string escaping across modules.
#[derive(Debug, Clone, Default)]
pub struct PointerBuilder {
    encoded: String,
}

impl PointerBuilder {
    /// Creates a root pointer (`""`).
    #[must_use]
    pub const fn root() -> Self {
        Self {
            encoded: String::new(),
        }
    }

    /// Returns a child pointer with `segment` escaped via RFC 6901 `~0`/`~1` rules.
    #[must_use]
    pub fn child(&self, segment: &str) -> Self {
        let mut next = String::with_capacity(self.encoded.len() + segment.len() + 1);
        next.push_str(&self.encoded);
        next.push('/');
        append_escaped_segment(&mut next, segment);
        Self { encoded: next }
    }

    /// Consumes the builder into an owned RFC 6901 pointer string.
    #[must_use]
    pub fn into_string(self) -> String {
        self.encoded
    }
}

/// Unescapes a single RFC 6901 reference token (`~1` → `/`, `~0` → `~`) in one pass.
pub fn unescape_rfc6901_segment(raw: &str) -> Result<String, PointerError> {
    let mut out = String::with_capacity(raw.len());
    let mut characters = raw.chars();
    while let Some(character) = characters.next() {
        if character != ESCAPE_TILDE {
            out.push(character);
            continue;
        }
        match characters.next() {
            Some('0') => out.push('~'),
            Some('1') => out.push('/'),
            Some(other) => {
                return Err(PointerError::Validation(format!(
                    "invalid RFC 6901 escape `~{other}` in pointer token"
                )));
            }
            None => {
                return Err(PointerError::Validation(
                    "dangling `~` escape at end of RFC 6901 pointer token".to_owned(),
                ));
            }
        }
    }
    Ok(out)
}

fn decode_rfc6901_segments(raw: &str) -> Result<Vec<String>, PointerError> {
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    if raw == "/" {
        return Err(PointerError::Validation(
            "bare `\"/\"` pointer is rejected as ambiguous; use `\"\"` for document root"
                .to_owned(),
        ));
    }
    let Some(rest) = raw.strip_prefix('/') else {
        return Err(PointerError::Validation(format!(
            "RFC 6901 pointer `{raw}` must be empty or start with `/`"
        )));
    };
    rest.split('/').map(unescape_rfc6901_segment).collect()
}

fn encode_rfc6901_segments(segments: &[String]) -> String {
    encode_tokens(segments.iter().map(String::as_str))
}

fn encode_runtime_segments(segments: &[RuntimeSegment]) -> String {
    encode_tokens(segments.iter().map(RuntimeSegment::as_wire_token))
}

fn encode_tokens<'a>(tokens: impl IntoIterator<Item = &'a str>) -> String {
    let mut out = String::new();
    for token in tokens {
        out.push('/');
        append_escaped_segment(&mut out, token);
    }
    out
}

fn append_escaped_segment(out: &mut String, segment: &str) {
    for character in segment.chars() {
        match character {
            '~' => out.push_str("~0"),
            '/' => out.push_str("~1"),
            other => out.push(other),
        }
    }
}

fn is_strictly_nested_under(guarded: &[String], runtime: &[RuntimeSegment]) -> bool {
    guarded.len() < runtime.len()
        && guarded
            .iter()
            .zip(runtime.iter())
            .all(|(expected, segment)| matches!(segment, RuntimeSegment::Key(actual) if actual == expected))
}

fn validate_disjoint_prefixes<T, F>(
    paths: &[&[T]],
    label: &str,
    segments_overlap: F,
) -> Result<(), PointerError>
where
    F: Fn(&T, &T) -> bool,
{
    for (left_index, left) in paths.iter().enumerate() {
        for right in paths.iter().skip(left_index + 1) {
            if left
                .iter()
                .zip(right.iter())
                .all(|(left_seg, right_seg)| segments_overlap(left_seg, right_seg))
            {
                return Err(PointerError::Validation(format!(
                    "overlapping or duplicate entries inside `{label}` are forbidden"
                )));
            }
        }
    }
    Ok(())
}

fn validate_runtime_container_consistency(
    runtime_paths: &[RuntimePath],
    alias_mode: AliasMode,
) -> Result<(), PointerError> {
    for (left_index, left) in runtime_paths.iter().enumerate() {
        for right in runtime_paths.iter().skip(left_index + 1) {
            for (left_seg, right_seg) in left.segments().iter().zip(right.segments().iter()) {
                match (left_seg, right_seg) {
                    (RuntimeSegment::Wildcard, RuntimeSegment::Key(_))
                    | (RuntimeSegment::Key(_), RuntimeSegment::Wildcard) => {
                        return Err(PointerError::Validation(format!(
                            "runtimePaths `{}` and `{}` cannot mix wildcard `*` and literal key at the same container",
                            left.as_wire_string(),
                            right.as_wire_string()
                        )));
                    }
                    (RuntimeSegment::Key(_), RuntimeSegment::Key(_)) => {
                        let same_container = match alias_mode {
                            AliasMode::None => left_seg == right_seg,
                            AliasMode::Protojson => {
                                segments_protojson_equivalent(left_seg, right_seg)
                            }
                        };
                        if !same_container {
                            break;
                        }
                    }
                    (RuntimeSegment::Wildcard, RuntimeSegment::Wildcard) => {}
                }
            }
        }
    }
    Ok(())
}

fn segments_protojson_equivalent(left: &RuntimeSegment, right: &RuntimeSegment) -> bool {
    match (left, right) {
        (RuntimeSegment::Wildcard, _) | (_, RuntimeSegment::Wildcard) => true,
        (RuntimeSegment::Key(left_key), RuntimeSegment::Key(right_key)) => {
            left_key == right_key
                || protojson_camel_to_snake(left_key).as_deref() == Some(right_key.as_str())
                || protojson_camel_to_snake(right_key).as_deref() == Some(left_key.as_str())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6901_unescapes_slashes_and_tildes_in_single_pass() {
        assert_eq!(unescape_rfc6901_segment("a~1b~0c~01").unwrap(), "a/b~c~1");
        assert!(unescape_rfc6901_segment("bad~2").is_err());
    }

    #[test]
    fn pointer_builder_encodes_tildes_and_slashes_and_rejects_bare_slash() {
        let encoded = PointerBuilder::root()
            .child("a/b")
            .child("x~y")
            .child("0")
            .into_string();

        assert_eq!(encoded, "/a~1b/x~0y/0");
        assert!(GuardedPath::parse("/").is_err());
        assert!(GuardedPath::parse("relative").is_err());
    }

    #[test]
    fn target_domain_accepts_nested_runtime_path() {
        let root = GuardedPath::parse("").unwrap();
        let nested_runtime = RuntimePath::parse("/state/lastSeen").unwrap();
        assert!(TargetDomain::new(vec![root], vec![nested_runtime], AliasMode::None).is_ok());
    }

    #[test]
    fn target_domain_rejects_outside_and_equal_runtime_paths() {
        let guarded_sub = GuardedPath::parse("/settings").unwrap();
        let outside_runtime = RuntimePath::parse("/auth/token").unwrap();
        let equal_runtime = RuntimePath::parse("/settings").unwrap();

        assert!(
            TargetDomain::new(
                vec![guarded_sub.clone()],
                vec![outside_runtime],
                AliasMode::None
            )
            .is_err()
        );
        assert!(
            TargetDomain::new(vec![guarded_sub], vec![equal_runtime], AliasMode::None).is_err()
        );
    }

    #[test]
    fn runtime_path_supports_wildcards_and_enforces_i1_and_container_consistency() {
        let guarded = GuardedPath::parse("/profiles").unwrap();
        let selected = RuntimePath::parse("/profiles/*/selected").unwrap();
        let devices = RuntimePath::parse("/profiles/*/devices").unwrap();
        let mixed_key = RuntimePath::parse("/profiles/foo/devices").unwrap();
        let escaping = RuntimePath::parse("/*/selected").unwrap();

        assert!(
            TargetDomain::new(
                vec![guarded.clone()],
                vec![selected.clone(), devices],
                AliasMode::None
            )
            .is_ok()
        );
        assert!(RuntimePath::parse("/profiles/*").is_err());
        assert!(
            TargetDomain::new(
                vec![guarded.clone()],
                vec![selected, mixed_key],
                AliasMode::None
            )
            .is_err()
        );
        assert!(TargetDomain::new(vec![guarded], vec![escaping], AliasMode::None).is_err());
    }

    #[test]
    fn protojson_camel_to_snake_only_converts_strict_lower_camel_case() {
        assert_eq!(
            protojson_camel_to_snake("autoCompact").as_deref(),
            Some("auto_compact")
        );
        assert_eq!(
            protojson_camel_to_snake("v2Beta").as_deref(),
            Some("v2_beta")
        );
        assert_eq!(protojson_camel_to_snake("PATH"), None);
        assert_eq!(protojson_camel_to_snake("_privateKey"), None);
    }

    #[test]
    fn protojson_camel_to_snake_ignores_all_caps_underscore_and_wildcard_keys() {
        assert_eq!(protojson_camel_to_snake("MY_VAR"), None);
        assert_eq!(protojson_camel_to_snake("foo_bar"), None);
        assert_eq!(protojson_camel_to_snake("*"), None);
        assert_eq!(protojson_camel_to_snake("lowercase"), None);
    }

    #[test]
    fn protojson_mode_rejects_alias_equivalent_runtime_paths() {
        let guarded = GuardedPath::parse("/userSettings").unwrap();
        let camel = RuntimePath::parse("/userSettings/localHostname").unwrap();
        let snake = RuntimePath::parse("/userSettings/local_hostname").unwrap();

        assert!(
            TargetDomain::new(
                vec![guarded.clone()],
                vec![camel.clone(), snake.clone()],
                AliasMode::None
            )
            .is_ok()
        );
        assert!(
            TargetDomain::new(vec![guarded], vec![camel, snake], AliasMode::Protojson).is_err()
        );
    }

    #[test]
    fn protojson_mode_checks_container_consistency_across_alias_equivalent_parents() {
        let guarded = GuardedPath::parse("").unwrap();
        let wildcard = RuntimePath::parse("/myGroup/*/a").unwrap();
        let concrete = RuntimePath::parse("/my_group/foo/b").unwrap();

        assert!(
            TargetDomain::new(
                vec![guarded.clone()],
                vec![wildcard.clone(), concrete.clone()],
                AliasMode::None
            )
            .is_ok()
        );
        assert!(
            TargetDomain::new(
                vec![guarded],
                vec![wildcard, concrete],
                AliasMode::Protojson
            )
            .is_err()
        );
    }
}
