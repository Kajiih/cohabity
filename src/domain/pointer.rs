//! Validated RFC 6901 pointers, target ownership domains, and canonical pointer encoding.

use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::BTreeSet;

use thiserror::Error;

use super::ValidationError;

const ESCAPE_TILDE: char = '~';
const ALIAS_NONE_LABEL: &str = "none";
const ALIAS_PROTOJSON_LABEL: &str = "protojson";
const WILDCARD_TOKEN: &str = "*";

/// Conflicting `camelCase` and `snake_case` spellings found together under `aliasMode = "protojson"`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error(
    "ambiguous protojson alias at `{}`: both `{canonical}` and `{alias}` present",
    self.location()
)]
pub struct AmbiguousAlias {
    /// RFC 6901 pointer to the mapping containing the conflict (`""` at root).
    pub pointer: String,
    /// Canonical `lowerCamelCase` spelling preserved as primary.
    pub canonical: String,
    /// Conflicting `snake_case` alternate spelling present in the same mapping.
    pub alias: String,
}

impl AmbiguousAlias {
    const fn location(&self) -> &str {
        if self.pointer.is_empty() {
            "<root>"
        } else {
            self.pointer.as_str()
        }
    }
}

/// Converts strict `lowerCamelCase` ASCII identifiers (leading lowercase, ASCII alphanumeric,
/// at least one ASCII uppercase) to `snake_case`.
#[must_use]
pub fn protojson_camel_to_snake(key: &str) -> Option<String> {
    let mut chars = key.chars();
    let first = chars.next()?;
    if !first.is_ascii_lowercase()
        || !key.bytes().all(|byte| byte.is_ascii_alphanumeric())
        || !key.bytes().any(|byte| byte.is_ascii_uppercase())
    {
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

/// Returns the canonical `lowerCamelCase` protojson equivalence key for `key`.
///
/// Valid round-tripping `snake_case` keys map to their unique `lowerCamelCase` form;
/// all other keys (including existing `lowerCamelCase` keys and non-round-tripping names)
/// map to themselves.
#[must_use]
pub fn protojson_canonical_key(key: &str) -> Cow<'_, str> {
    protojson_snake_to_camel(key).map_or(Cow::Borrowed(key), Cow::Owned)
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
    pub fn parse(raw: &str) -> Result<Self, ValidationError> {
        match raw {
            ALIAS_NONE_LABEL => Ok(Self::None),
            ALIAS_PROTOJSON_LABEL => Ok(Self::Protojson),
            other => Err(ValidationError::new(format!(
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

    /// Returns the canonical lookup/storage key for `raw_key` under this aliasing mode.
    #[must_use]
    pub fn storage_key(self, raw_key: &str) -> Cow<'_, str> {
        match self {
            Self::None => Cow::Borrowed(raw_key),
            Self::Protojson => protojson_canonical_key(raw_key),
        }
    }
}

/// Validated RFC 6901 pointer in `guardedPaths` (`""` root or `/a/b` literal object segments).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct GuardedPath {
    segments: Vec<String>,
}

impl GuardedPath {
    /// Returns the document-root guarded pointer (`""`).
    #[must_use]
    pub const fn root() -> Self {
        Self {
            segments: Vec::new(),
        }
    }

    /// Parses a guarded RFC 6901 pointer, rejecting bare `"/"`, malformed escapes, and `*` wildcards.
    pub fn parse(raw: &str) -> Result<Self, ValidationError> {
        parse_literal_segments(raw, "guardedPaths").map(|segments| Self { segments })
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

/// Validated RFC 6901 pointer in `setPaths` (`""` root or `/a/b` literal object segments).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct SetPath(GuardedPath);

impl SetPath {
    /// Parses a set RFC 6901 pointer, rejecting bare `"/"`, malformed escapes, and `*` wildcards.
    pub fn parse(raw: &str) -> Result<Self, ValidationError> {
        parse_literal_segments(raw, "setPaths").map(|segments| Self(GuardedPath { segments }))
    }

    /// Returns decoded object-key segments (`[]` for document root `""`).
    #[must_use]
    pub fn segments(&self) -> &[String] {
        self.0.segments()
    }

    /// Encodes this pointer back into canonical RFC 6901 wire string form.
    #[must_use]
    pub fn as_wire_string(&self) -> String {
        self.0.as_wire_string()
    }

    /// Encodes this pointer with each segment canonicalized under `alias_mode`.
    #[must_use]
    pub fn canonical_wire_string(&self, alias_mode: AliasMode) -> String {
        let capacity = self
            .segments()
            .iter()
            .fold(0usize, |acc, segment| acc.saturating_add(segment.len() + 1));
        let mut out = String::with_capacity(capacity);
        for segment in self.segments() {
            out.push('/');
            append_escaped_segment(&mut out, alias_mode.storage_key(segment).as_ref());
        }
        out
    }
}

/// Segment inside a validated `runtimePaths` hole pointer.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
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
}

/// Validated `runtimePaths` hole pointer strictly nested beneath a [`GuardedPath`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct RuntimePath {
    segments: Vec<RuntimeSegment>,
}

impl RuntimePath {
    /// Parses a non-root runtime pointer supporting array `*` wildcards and ending in a literal key.
    pub fn parse(raw: &str) -> Result<Self, ValidationError> {
        let raw_segments = decode_rfc6901_segments(raw)?;
        if raw_segments.is_empty() {
            return Err(ValidationError::new(
                "runtimePaths cannot address the document root `\"\"`",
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
            return Err(ValidationError::new(format!(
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

/// Validated ownership specification (`guardedPaths`, `runtimePaths`, `setPaths`, and `aliasMode`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetDomain {
    guarded_paths: Vec<GuardedPath>,
    runtime_paths: Vec<RuntimePath>,
    set_paths: Vec<SetPath>,
    alias_mode: AliasMode,
}

impl TargetDomain {
    /// Constructs a canonically ordered ownership domain enforcing `I1`, set-path coverage, and
    /// pairwise prefix disjointness.
    pub fn new(
        mut guarded_paths: Vec<GuardedPath>,
        mut runtime_paths: Vec<RuntimePath>,
        mut set_paths: Vec<SetPath>,
        alias_mode: AliasMode,
    ) -> Result<Self, ValidationError> {
        if guarded_paths.is_empty() {
            return Err(ValidationError::new(
                "guardedPaths must contain at least one RFC 6901 pointer",
            ));
        }
        let sorted_guarded = validate_disjoint_key_paths(
            &guarded_paths,
            "guardedPaths",
            alias_mode,
            GuardedPath::segments,
            GuardedPath::as_wire_string,
        )?;
        let sorted_runtime = validate_runtime_paths(&runtime_paths, alias_mode)?;
        let _sorted_sets = validate_disjoint_key_paths(
            &set_paths,
            "setPaths",
            alias_mode,
            SetPath::segments,
            SetPath::as_wire_string,
        )?;
        validate_set_paths(&sorted_guarded, &sorted_runtime, &set_paths, alias_mode)?;
        for runtime in &sorted_runtime {
            if !is_covered_by_guarded(
                &sorted_guarded,
                runtime.segments().iter().map(SegmentRef::from_runtime),
                alias_mode,
                true,
            ) {
                return Err(ValidationError::new(format!(
                    "runtimePaths entry `{}` must be strictly nested beneath a guardedPath",
                    runtime.as_wire_string()
                )));
            }
        }
        guarded_paths.sort();
        runtime_paths.sort();
        set_paths.sort();
        Ok(Self {
            guarded_paths,
            runtime_paths,
            set_paths,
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

    /// Returns validated unordered scalar-set paths.
    #[must_use]
    pub fn set_paths(&self) -> &[SetPath] {
        &self.set_paths
    }

    /// Returns canonical RFC 6901 pointer strings for [`Self::set_paths`] under [`Self::alias_mode`].
    #[must_use]
    pub fn canonical_set_pointers(&self) -> BTreeSet<String> {
        self.set_paths
            .iter()
            .map(|path| path.canonical_wire_string(self.alias_mode))
            .collect()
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

    /// Returns a child pointer for array element `index`.
    #[must_use]
    pub fn child_index(&self, index: usize) -> Self {
        Self {
            encoded: format!("{}/{index}", self.encoded),
        }
    }

    /// Borrows the encoded RFC 6901 pointer string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.encoded
    }

    /// Consumes the builder into an owned RFC 6901 pointer string.
    #[must_use]
    pub fn into_string(self) -> String {
        self.encoded
    }
}

/// Formats a canonical RFC 6901 pointer for diagnostic messages, rendering `""` as `""`.
#[must_use]
pub const fn format_pointer_label(wire: &str) -> &str {
    if wire.is_empty() { "\"\"" } else { wire }
}

/// Validates an RFC 6901 pointer without allocating, rejecting bare `"/"`, missing leading
/// slashes, and malformed `~` escapes.
pub fn validate_rfc6901_pointer(raw: &str) -> Result<(), ValidationError> {
    let Some(rest) = strip_rfc6901_leading_slash(raw)? else {
        return Ok(());
    };
    for token in rest.split('/') {
        let mut characters = token.chars();
        while let Some(character) = characters.next() {
            if character != ESCAPE_TILDE {
                continue;
            }
            match characters.next() {
                Some('0' | '1') => {}
                Some(other) => return Err(invalid_escape_error(other)),
                None => return Err(dangling_escape_error()),
            }
        }
    }
    Ok(())
}

/// Compares two validated RFC 6901 pointers lexicographically by raw encoded reference token
/// without allocating, placing each prefix immediately before the contiguous range of its
/// descendants (for example `"/a" < "/a/b" < "/a/c" < "/a-b"`), so any overlapping pair yields an
/// adjacent overlapping pair in sorted order.
#[must_use]
pub fn cmp_rfc6901_pointers(left: &str, right: &str) -> Ordering {
    let left_segments = left
        .strip_prefix('/')
        .into_iter()
        .flat_map(|rest| rest.split('/'));
    let right_segments = right
        .strip_prefix('/')
        .into_iter()
        .flat_map(|rest| rest.split('/'));
    left_segments.cmp(right_segments)
}

/// Returns `true` when `candidate` equals, prefixes, or is prefixed by any entry in
/// `sorted_disjoint` (which must be pairwise prefix-disjoint and ordered by
/// [`cmp_rfc6901_pointers`]), in `O(log N)` segment-sequence comparisons with zero allocations.
#[must_use]
pub fn sorted_pointers_overlap(sorted_disjoint: &[&str], candidate: &str) -> bool {
    match sorted_disjoint.binary_search_by(|entry| cmp_rfc6901_pointers(entry, candidate)) {
        Ok(_) => true,
        Err(index) => {
            index
                .checked_sub(1)
                .is_some_and(|prev| rfc6901_pointers_overlap(sorted_disjoint[prev], candidate))
                || sorted_disjoint
                    .get(index)
                    .is_some_and(|next| rfc6901_pointers_overlap(candidate, next))
        }
    }
}

/// Parses an RFC 6901 pointer into decoded reference tokens, rejecting bare `"/"`, missing
/// leading slashes, and malformed `~` escapes.
pub fn decode_rfc6901_segments(raw: &str) -> Result<Vec<String>, ValidationError> {
    let Some(rest) = strip_rfc6901_leading_slash(raw)? else {
        return Ok(Vec::new());
    };
    rest.split('/').map(unescape_rfc6901_segment).collect()
}

/// Canonicalizes each token of a validated RFC 6901 pointer under `alias_mode` in a single pass,
/// borrowing `raw` directly whenever no `_` is present or `alias_mode` is [`AliasMode::None`].
/// Any `~0`/`~1`-escaped token contains non-identifier characters once decoded, so
/// [`protojson_canonical_key`] leaves it unchanged.
#[must_use]
pub fn canonicalize_raw_rfc6901_pointer(raw: &str, alias_mode: AliasMode) -> Cow<'_, str> {
    if alias_mode == AliasMode::None || raw.is_empty() || !raw.contains('_') {
        return Cow::Borrowed(raw);
    }
    let Some(rest) = raw.strip_prefix('/') else {
        return Cow::Borrowed(raw);
    };
    let mut out = String::with_capacity(raw.len());
    for token in rest.split('/') {
        out.push('/');
        out.push_str(protojson_canonical_key(token).as_ref());
    }
    Cow::Owned(out)
}

/// Parses an RFC 6901 array index token (`"0"` or `[1-9][0-9]*`, rejecting leading zeros and signs).
#[must_use]
pub fn parse_rfc6901_array_index(token: &str) -> Option<usize> {
    if token.is_empty()
        || (token.len() > 1 && token.starts_with('0'))
        || !token.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    token.parse::<usize>().ok()
}

/// Returns `true` when canonical RFC 6901 pointers `left` and `right` are equal or one is a
/// strict segment-boundary prefix of the other.
#[must_use]
pub fn rfc6901_pointers_overlap(left: &str, right: &str) -> bool {
    is_rfc6901_prefix(left, right) || is_rfc6901_prefix(right, left)
}

fn is_rfc6901_prefix(prefix: &str, target: &str) -> bool {
    prefix.is_empty()
        || prefix == target
        || (target.len() > prefix.len()
            && target.starts_with(prefix)
            && target.as_bytes()[prefix.len()] == b'/')
}

fn parse_literal_segments(raw: &str, label: &str) -> Result<Vec<String>, ValidationError> {
    let segments = decode_rfc6901_segments(raw)?;
    if segments.iter().any(|segment| segment == WILDCARD_TOKEN) {
        return Err(ValidationError::new(format!(
            "{label} pointer `{raw}` cannot contain `*` wildcards"
        )));
    }
    Ok(segments)
}

fn strip_rfc6901_leading_slash(raw: &str) -> Result<Option<&str>, ValidationError> {
    if raw.is_empty() {
        return Ok(None);
    }
    if raw == "/" {
        return Err(ValidationError::new(
            "bare `\"/\"` pointer is rejected as ambiguous; use `\"\"` for document root",
        ));
    }
    raw.strip_prefix('/').map(Some).ok_or_else(|| {
        ValidationError::new(format!(
            "RFC 6901 pointer `{raw}` must be empty or start with `/`"
        ))
    })
}

/// Unescapes a single RFC 6901 reference token (`~1` → `/`, `~0` → `~`) in one pass.
fn unescape_rfc6901_segment(raw: &str) -> Result<String, ValidationError> {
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
            Some(other) => return Err(invalid_escape_error(other)),
            None => return Err(dangling_escape_error()),
        }
    }
    Ok(out)
}

fn invalid_escape_error(other: char) -> ValidationError {
    ValidationError::new(format!(
        "invalid RFC 6901 escape `~{other}` in pointer token"
    ))
}

fn dangling_escape_error() -> ValidationError {
    ValidationError::new("dangling `~` escape at end of RFC 6901 pointer token")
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

fn validate_disjoint_key_paths<'a, P>(
    paths: &'a [P],
    label: &str,
    alias_mode: AliasMode,
    segments_of: fn(&P) -> &[String],
    wire_of: fn(&P) -> String,
) -> Result<Vec<&'a P>, ValidationError> {
    let mut sorted: Vec<&'a P> = paths.iter().collect();
    sorted.sort_unstable_by(|left, right| {
        cmp_canonical_segments(
            segments_of(left)
                .iter()
                .map(String::as_str)
                .map(SegmentRef::Key),
            segments_of(right)
                .iter()
                .map(String::as_str)
                .map(SegmentRef::Key),
            alias_mode,
        )
    });
    for pair in sorted.windows(2) {
        if let &[left, right] = pair
            && compare_segment_paths(
                segments_of(left)
                    .iter()
                    .map(String::as_str)
                    .map(SegmentRef::Key),
                segments_of(right)
                    .iter()
                    .map(String::as_str)
                    .map(SegmentRef::Key),
                alias_mode,
            ) == ContainerRelation::PrefixOverlap
        {
            return Err(overlap_error(&wire_of(left), &wire_of(right), label));
        }
    }
    Ok(sorted)
}

fn validate_runtime_paths(
    runtime_paths: &[RuntimePath],
    alias_mode: AliasMode,
) -> Result<Vec<&RuntimePath>, ValidationError> {
    let mut sorted: Vec<&RuntimePath> = runtime_paths.iter().collect();
    sorted.sort_unstable_by(|left, right| {
        cmp_canonical_segments(
            left.segments().iter().map(SegmentRef::from_runtime),
            right.segments().iter().map(SegmentRef::from_runtime),
            alias_mode,
        )
    });
    for pair in sorted.windows(2) {
        let &[left, right] = pair else {
            continue;
        };
        match compare_segment_paths(
            left.segments().iter().map(SegmentRef::from_runtime),
            right.segments().iter().map(SegmentRef::from_runtime),
            alias_mode,
        ) {
            ContainerRelation::Diverged => {}
            ContainerRelation::PrefixOverlap => {
                return Err(overlap_error(
                    &left.as_wire_string(),
                    &right.as_wire_string(),
                    "runtimePaths",
                ));
            }
            ContainerRelation::MixedWildcard => {
                return Err(ValidationError::new(format!(
                    "runtimePaths `{}` and `{}` cannot mix wildcard `*` and literal key at the same container",
                    left.as_wire_string(),
                    right.as_wire_string()
                )));
            }
        }
    }
    Ok(sorted)
}

fn validate_set_paths(
    sorted_guarded: &[&GuardedPath],
    sorted_runtime: &[&RuntimePath],
    set_paths: &[SetPath],
    alias_mode: AliasMode,
) -> Result<(), ValidationError> {
    for set_path in set_paths {
        let set_segments = set_path
            .segments()
            .iter()
            .map(String::as_str)
            .map(SegmentRef::Key);
        if !is_covered_by_guarded(sorted_guarded, set_segments.clone(), alias_mode, false) {
            let wire = set_path.as_wire_string();
            return Err(ValidationError::new(format!(
                "setPaths entry `{}` must be covered by a guardedPath",
                format_pointer_label(&wire)
            )));
        }
        if let Some(conflict) = find_conflicting_runtime(sorted_runtime, &set_segments, alias_mode)
        {
            let set_wire = set_path.as_wire_string();
            let set_label = format_pointer_label(&set_wire);
            return Err(match conflict.relation {
                ContainerRelation::MixedWildcard => ValidationError::new(format!(
                    "setPaths `{set_label}` and runtimePaths `{}` cannot mix wildcard `*` and literal key at the same container",
                    conflict.runtime.as_wire_string()
                )),
                ContainerRelation::PrefixOverlap | ContainerRelation::Diverged => {
                    ValidationError::new(format!(
                        "setPaths entry `{set_label}` cannot overlap runtimePaths entry `{}`",
                        conflict.runtime.as_wire_string()
                    ))
                }
            });
        }
    }
    Ok(())
}

fn overlap_error(left_wire: &str, right_wire: &str, label: &str) -> ValidationError {
    let left_label = format_pointer_label(left_wire);
    let right_label = format_pointer_label(right_wire);
    ValidationError::new(format!(
        "overlapping or duplicate entries `{left_label}` and `{right_label}` inside `{label}` are forbidden"
    ))
}

#[derive(Clone, Copy)]
enum SegmentRef<'a> {
    Key(&'a str),
    Wildcard,
}

impl<'a> SegmentRef<'a> {
    const fn from_runtime(segment: &'a RuntimeSegment) -> Self {
        match segment {
            RuntimeSegment::Key(key) => Self::Key(key.as_str()),
            RuntimeSegment::Wildcard => Self::Wildcard,
        }
    }
}

fn is_covered_by_guarded<'a, I>(
    sorted_guarded: &[&GuardedPath],
    target: I,
    alias_mode: AliasMode,
    strict: bool,
) -> bool
where
    I: IntoIterator<Item = SegmentRef<'a>> + Clone,
    I::IntoIter: ExactSizeIterator,
{
    let target_len = target.clone().into_iter().len();
    match sorted_guarded.binary_search_by(|guarded| {
        cmp_canonical_segments(
            guarded
                .segments()
                .iter()
                .map(String::as_str)
                .map(SegmentRef::Key),
            target.clone(),
            alias_mode,
        )
    }) {
        Ok(_) => !strict,
        Err(index) => index.checked_sub(1).is_some_and(|prev| {
            let guarded = sorted_guarded[prev].segments();
            let depth_ok = if strict {
                guarded.len() < target_len
            } else {
                guarded.len() <= target_len
            };
            depth_ok
                && compare_segment_paths(
                    guarded.iter().map(String::as_str).map(SegmentRef::Key),
                    target,
                    alias_mode,
                ) == ContainerRelation::PrefixOverlap
        }),
    }
}

struct RuntimeConflict<'a> {
    runtime: &'a RuntimePath,
    relation: ContainerRelation,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ContainerRelation {
    Diverged,
    MixedWildcard,
    PrefixOverlap,
}

fn find_conflicting_runtime<'a, 'b, I>(
    sorted_runtime: &[&'a RuntimePath],
    set_segments: &I,
    alias_mode: AliasMode,
) -> Option<RuntimeConflict<'a>>
where
    I: IntoIterator<Item = SegmentRef<'b>> + Clone,
{
    let position = sorted_runtime.binary_search_by(|runtime| {
        cmp_canonical_segments(
            runtime.segments().iter().map(SegmentRef::from_runtime),
            set_segments.clone(),
            alias_mode,
        )
    });
    match position {
        Ok(index) => Some(RuntimeConflict {
            runtime: sorted_runtime[index],
            relation: ContainerRelation::PrefixOverlap,
        }),
        Err(index) => {
            let candidates = [index.checked_sub(1), Some(index)];
            candidates
                .into_iter()
                .flatten()
                .find_map(|candidate_index| {
                    let runtime = *sorted_runtime.get(candidate_index)?;
                    let relation = compare_segment_paths(
                        set_segments.clone(),
                        runtime.segments().iter().map(SegmentRef::from_runtime),
                        alias_mode,
                    );
                    (relation != ContainerRelation::Diverged)
                        .then_some(RuntimeConflict { runtime, relation })
                })
        }
    }
}

fn cmp_canonical_segments<'a, 'b>(
    left: impl IntoIterator<Item = SegmentRef<'a>>,
    right: impl IntoIterator<Item = SegmentRef<'b>>,
    alias_mode: AliasMode,
) -> Ordering {
    let mut left_iter = left.into_iter();
    let mut right_iter = right.into_iter();
    loop {
        match (left_iter.next(), right_iter.next()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) | (Some(SegmentRef::Wildcard), Some(SegmentRef::Key(_))) => {
                return Ordering::Less;
            }
            (Some(_), None) | (Some(SegmentRef::Key(_)), Some(SegmentRef::Wildcard)) => {
                return Ordering::Greater;
            }
            (Some(SegmentRef::Wildcard), Some(SegmentRef::Wildcard)) => {}
            (Some(SegmentRef::Key(left_key)), Some(SegmentRef::Key(right_key))) => {
                let ordering = alias_mode
                    .storage_key(left_key)
                    .as_ref()
                    .cmp(alias_mode.storage_key(right_key).as_ref());
                if ordering != Ordering::Equal {
                    return ordering;
                }
            }
        }
    }
}

fn compare_segment_paths<'a, 'b>(
    left: impl IntoIterator<Item = SegmentRef<'a>>,
    right: impl IntoIterator<Item = SegmentRef<'b>>,
    alias_mode: AliasMode,
) -> ContainerRelation {
    for (left_segment, right_segment) in left.into_iter().zip(right) {
        match (left_segment, right_segment) {
            (SegmentRef::Wildcard, SegmentRef::Key(_))
            | (SegmentRef::Key(_), SegmentRef::Wildcard) => {
                return ContainerRelation::MixedWildcard;
            }
            (SegmentRef::Key(left_key), SegmentRef::Key(right_key)) => {
                if !keys_match(left_key, right_key, alias_mode) {
                    return ContainerRelation::Diverged;
                }
            }
            (SegmentRef::Wildcard, SegmentRef::Wildcard) => {}
        }
    }
    ContainerRelation::PrefixOverlap
}

fn keys_match(left: &str, right: &str, alias_mode: AliasMode) -> bool {
    match alias_mode {
        AliasMode::None => left == right,
        AliasMode::Protojson => protojson_canonical_key(left) == protojson_canonical_key(right),
    }
}

/// Exact inverse of [`protojson_camel_to_snake`], verified by round-trip to prevent false matches.
fn protojson_snake_to_camel(snake: &str) -> Option<String> {
    if !snake.contains('_') {
        return None;
    }
    let mut camel = String::with_capacity(snake.len());
    let mut characters = snake.chars();
    while let Some(character) = characters.next() {
        if character == '_' {
            let next = characters.next()?;
            if !next.is_ascii_lowercase() {
                return None;
            }
            camel.push(next.to_ascii_uppercase());
        } else {
            camel.push(character);
        }
    }
    (protojson_camel_to_snake(&camel).as_deref() == Some(snake)).then_some(camel)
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
        assert!(
            TargetDomain::new(
                vec![root],
                vec![nested_runtime],
                Vec::new(),
                AliasMode::None
            )
            .is_ok()
        );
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
                Vec::new(),
                AliasMode::None
            )
            .is_err()
        );
        assert!(
            TargetDomain::new(
                vec![guarded_sub],
                vec![equal_runtime],
                Vec::new(),
                AliasMode::None
            )
            .is_err()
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
                Vec::new(),
                AliasMode::None
            )
            .is_ok()
        );
        assert!(RuntimePath::parse("/profiles/*").is_err());
        assert!(
            TargetDomain::new(
                vec![guarded.clone()],
                vec![selected, mixed_key],
                Vec::new(),
                AliasMode::None
            )
            .is_err()
        );
        assert!(
            TargetDomain::new(vec![guarded], vec![escaping], Vec::new(), AliasMode::None).is_err()
        );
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
                Vec::new(),
                AliasMode::None
            )
            .is_ok()
        );
        assert!(
            TargetDomain::new(
                vec![guarded],
                vec![camel, snake],
                Vec::new(),
                AliasMode::Protojson
            )
            .is_err()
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
                Vec::new(),
                AliasMode::None
            )
            .is_ok()
        );
        assert!(
            TargetDomain::new(
                vec![guarded],
                vec![wildcard, concrete],
                Vec::new(),
                AliasMode::Protojson
            )
            .is_err()
        );
    }

    #[test]
    fn target_domain_canonicalizes_entry_order_and_names_conflicting_pointers() {
        let first = TargetDomain::new(
            vec![
                GuardedPath::parse("/z").unwrap(),
                GuardedPath::parse("/a").unwrap(),
            ],
            vec![
                RuntimePath::parse("/z/two").unwrap(),
                RuntimePath::parse("/a/one").unwrap(),
            ],
            Vec::new(),
            AliasMode::None,
        )
        .unwrap();
        let reordered = TargetDomain::new(
            vec![
                GuardedPath::parse("/a").unwrap(),
                GuardedPath::parse("/z").unwrap(),
            ],
            vec![
                RuntimePath::parse("/a/one").unwrap(),
                RuntimePath::parse("/z/two").unwrap(),
            ],
            Vec::new(),
            AliasMode::None,
        )
        .unwrap();
        let overlap = TargetDomain::new(
            vec![
                GuardedPath::parse("/settings").unwrap(),
                GuardedPath::parse("/settings/theme").unwrap(),
            ],
            Vec::new(),
            Vec::new(),
            AliasMode::None,
        )
        .unwrap_err()
        .to_string();

        assert_eq!(first, reordered);
        assert!(overlap.contains("`/settings`"));
        assert!(overlap.contains("`/settings/theme`"));
    }

    #[test]
    fn protojson_canonical_key_leaves_non_identifier_keys_unchanged() {
        assert_eq!(
            protojson_canonical_key("editor.font_size"),
            "editor.font_size"
        );
        assert_eq!(protojson_canonical_key("bin/my_tool"), "bin/my_tool");
        assert_eq!(protojson_canonical_key("my-plugin_v2"), "my-plugin_v2");
        assert_eq!(protojson_camel_to_snake("a*B"), None);
    }

    #[test]
    fn root_pointer_errors_render_readable_labels() {
        let alias = AmbiguousAlias {
            pointer: String::new(),
            canonical: "fooBar".to_owned(),
            alias: "foo_bar".to_owned(),
        };
        let overlap = TargetDomain::new(
            vec![
                GuardedPath::parse("").unwrap(),
                GuardedPath::parse("/settings").unwrap(),
            ],
            Vec::new(),
            Vec::new(),
            AliasMode::None,
        )
        .unwrap_err()
        .to_string();

        assert!(alias.to_string().contains("`<root>`"));
        assert!(overlap.contains("`\"\"`"));
    }

    #[test]
    fn set_paths_enforces_coverage_disjointness_wildcards_and_whole_file_flag() {
        let root_domain = TargetDomain::new(
            vec![GuardedPath::root()],
            Vec::new(),
            vec![SetPath::parse("").unwrap()],
            AliasMode::None,
        )
        .unwrap();
        let outside = TargetDomain::new(
            vec![GuardedPath::parse("/settings").unwrap()],
            Vec::new(),
            vec![SetPath::parse("/other").unwrap()],
            AliasMode::None,
        );
        let overlap = TargetDomain::new(
            vec![GuardedPath::root()],
            Vec::new(),
            vec![
                SetPath::parse("/allowList").unwrap(),
                SetPath::parse("/allow_list").unwrap(),
            ],
            AliasMode::Protojson,
        );

        assert!(root_domain.is_whole_file());
        assert!(SetPath::parse("/items/*/tags").is_err());
        assert!(outside.is_err());
        assert!(overlap.is_err());
    }

    #[test]
    fn set_paths_rejects_runtime_overlap_and_mixed_wildcard_containers() {
        let guarded = vec![GuardedPath::root()];
        let equal_runtime = TargetDomain::new(
            guarded.clone(),
            vec![RuntimePath::parse("/userSettings/allow").unwrap()],
            vec![SetPath::parse("/userSettings/allow").unwrap()],
            AliasMode::None,
        );
        let nested_in_runtime = TargetDomain::new(
            guarded.clone(),
            vec![RuntimePath::parse("/userSettings").unwrap()],
            vec![SetPath::parse("/user_settings/allow").unwrap()],
            AliasMode::Protojson,
        );
        let mixed_wildcard = TargetDomain::new(
            guarded,
            vec![RuntimePath::parse("/profiles/*/selected").unwrap()],
            vec![SetPath::parse("/profiles/tags").unwrap()],
            AliasMode::None,
        );

        assert!(equal_runtime.is_err());
        assert!(nested_in_runtime.is_err());
        assert!(mixed_wildcard.is_err());
    }

    #[test]
    fn set_paths_allows_equal_guarded_and_rejects_prefix_overlaps() {
        let exact = TargetDomain::new(
            vec![GuardedPath::parse("/allow").unwrap()],
            Vec::new(),
            vec![SetPath::parse("/allow").unwrap()],
            AliasMode::None,
        );
        let nested_sets = TargetDomain::new(
            vec![GuardedPath::root()],
            Vec::new(),
            vec![
                SetPath::parse("/a").unwrap(),
                SetPath::parse("/a/b").unwrap(),
            ],
            AliasMode::None,
        );
        let set_prefixes_runtime = TargetDomain::new(
            vec![GuardedPath::root()],
            vec![RuntimePath::parse("/userSettings/local").unwrap()],
            vec![SetPath::parse("/userSettings").unwrap()],
            AliasMode::None,
        );
        let root_set_with_runtime = TargetDomain::new(
            vec![GuardedPath::root()],
            vec![RuntimePath::parse("/local").unwrap()],
            vec![SetPath::parse("").unwrap()],
            AliasMode::None,
        );

        assert!(exact.is_ok());
        assert!(nested_sets.is_err());
        assert!(set_prefixes_runtime.is_err());
        assert!(root_set_with_runtime.is_err());
    }
    #[test]
    fn sorted_domain_validation_catches_non_adjacent_wildcards_and_keeps_canonical_order() {
        let interleaved_runtime = TargetDomain::new(
            vec![GuardedPath::root()],
            vec![
                RuntimePath::parse("/a/b/x").unwrap(),
                RuntimePath::parse("/a/*/y").unwrap(),
                RuntimePath::parse("/a/z/w").unwrap(),
            ],
            Vec::new(),
            AliasMode::None,
        );
        let set_hits_wildcard_container = TargetDomain::new(
            vec![GuardedPath::root()],
            vec![
                RuntimePath::parse("/a/*/x").unwrap(),
                RuntimePath::parse("/a/*/z").unwrap(),
            ],
            vec![SetPath::parse("/a/c").unwrap()],
            AliasMode::None,
        );
        let runtime_under_wildcard_like_key = TargetDomain::new(
            vec![
                GuardedPath::parse("/a").unwrap(),
                GuardedPath::parse("/b").unwrap(),
            ],
            vec![RuntimePath::parse("/a/*/x").unwrap()],
            vec![SetPath::parse("/b/items").unwrap()],
            AliasMode::None,
        );
        let set_canonical = SetPath::parse("/user_settings/a~1b/allow_list")
            .unwrap()
            .canonical_wire_string(AliasMode::Protojson);

        assert!(interleaved_runtime.is_err());
        assert!(set_hits_wildcard_container.is_err());
        assert!(runtime_under_wildcard_like_key.is_ok());
        assert_eq!(set_canonical, "/userSettings/a~1b/allowList");
    }

    #[test]
    fn cmp_and_sorted_pointers_overlap_handle_hyphen_neighbors_and_root() {
        let mut pointers = ["/a-b", "/a/b", "/a", ""];
        pointers.sort_unstable_by(|left, right| cmp_rfc6901_pointers(left, right));
        let disjoint = ["/a", "/a-b"];

        assert_eq!(pointers, ["", "/a", "/a/b", "/a-b"]);
        assert!(sorted_pointers_overlap(&disjoint, "/a/b"));
        assert!(!sorted_pointers_overlap(&disjoint, "/a-c"));
        assert!(sorted_pointers_overlap(&disjoint, ""));
    }

    #[test]
    fn validate_and_canonicalize_raw_pointer_handle_escapes_and_rejections() {
        let canonical =
            canonicalize_raw_rfc6901_pointer("/user_settings/a_b~1c", AliasMode::Protojson);
        let borrowed = canonicalize_raw_rfc6901_pointer("/userSettings/a", AliasMode::Protojson);

        assert_eq!(canonical, "/userSettings/a_b~1c");
        assert!(matches!(borrowed, Cow::Borrowed("/userSettings/a")));
        assert!(validate_rfc6901_pointer("/").is_err());
        assert!(validate_rfc6901_pointer("/bad~2").is_err());
    }
}
