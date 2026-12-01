//! Validated RFC 6901 pointers, target ownership domains, and canonical pointer encoding.

use thiserror::Error;

const ESCAPE_TILDE: char = '~';
const ALIAS_NONE_LABEL: &str = "none";

/// Field-casing canonicalization mode inside guarded scopes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AliasMode {
    /// Exact field name matching without alias canonicalization.
    #[default]
    None,
}

impl AliasMode {
    /// Parses a manifest or baseline `aliasMode` wire label.
    pub fn parse(raw: &str) -> Result<Self, PointerError> {
        match raw {
            ALIAS_NONE_LABEL => Ok(Self::None),
            other => Err(PointerError::Validation(format!(
                "unsupported aliasMode `{other}`; expected `{ALIAS_NONE_LABEL}`"
            ))),
        }
    }

    /// Returns the wire string representation for serialized baseline records.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => ALIAS_NONE_LABEL,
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
        if segments.iter().any(|segment| segment == "*") {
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

/// Validated literal `runtimePaths` hole pointer strictly nested beneath a [`GuardedPath`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimePath {
    segments: Vec<String>,
}

impl RuntimePath {
    /// Parses a non-root runtime pointer; wildcard `*` segments are disallowed in literal mode.
    pub fn parse(raw: &str) -> Result<Self, PointerError> {
        let segments = decode_rfc6901_segments(raw)?;
        if segments.is_empty() {
            return Err(PointerError::Validation(
                "runtimePaths cannot address the document root `\"\"`".to_owned(),
            ));
        }
        if segments.iter().any(|segment| segment == "*") {
            return Err(PointerError::Validation(format!(
                "runtimePaths pointer `{raw}` wildcard `*` segments require wildcard optic support"
            )));
        }
        Ok(Self { segments })
    }

    /// Returns decoded key segments in traversal order.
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
        )?;
        validate_disjoint_prefixes(
            &runtime_paths
                .iter()
                .map(RuntimePath::segments)
                .collect::<Vec<_>>(),
            "runtimePaths",
        )?;
        for runtime in &runtime_paths {
            let matches_guarded = guarded_paths.iter().any(|guarded| {
                guarded.segments().len() < runtime.segments().len()
                    && runtime.segments().starts_with(guarded.segments())
            });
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
    let mut out = String::new();
    for segment in segments {
        out.push('/');
        append_escaped_segment(&mut out, segment);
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

fn validate_disjoint_prefixes(paths: &[&[String]], label: &str) -> Result<(), PointerError> {
    for (left_index, left) in paths.iter().enumerate() {
        for right in paths.iter().skip(left_index + 1) {
            let shared_len = left.len().min(right.len());
            if left[..shared_len] == right[..shared_len] {
                return Err(PointerError::Validation(format!(
                    "overlapping or duplicate entries inside `{label}` are forbidden"
                )));
            }
        }
    }
    Ok(())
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
}
