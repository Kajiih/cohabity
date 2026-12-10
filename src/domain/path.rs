//! Validated POSIX path components, file modes, state keys, and target selectors.

use std::path::{Component, Path, PathBuf};

use thiserror::Error;

use super::ValidationError;

const DEFAULT_BACKUP_SUFFIX: &str = ".cohabity-old";
const OWNER_RW_MASK: u32 = 0o600;
const OBSERVED_MODE_MASK: u32 = 0o7777;
const FORMAT_JSON_LABEL: &str = "json";
const FORMAT_JSONC_LABEL: &str = "jsonc";
const FORMAT_TOML_LABEL: &str = "toml";
const FORMAT_YAML_LABEL: &str = "yaml";

/// Errors produced when validating relative paths, modes, keys, or target selectors.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DomainPathError {
    /// Invalid path, key, suffix, prefix, mode, or selector syntax.
    #[error("{0}")]
    Validation(String),
}

/// Named parent/leaf decomposition returned by [`RelPath::split_parent_and_leaf`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParentLeaf<'path> {
    /// Optional relative parent directory segments inside `--home`.
    pub parent: Option<&'path str>,
    /// Final non-empty leaf filename.
    pub leaf: &'path str,
}

/// Validated relative POSIX target path beneath `--home`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RelPath(String);

impl RelPath {
    /// Parses a non-empty relative path without leading/trailing `/`, `//`, `\\`, `\0`, `.`, or `..`.
    pub fn parse(raw: &str) -> Result<Self, DomainPathError> {
        if raw.is_empty() {
            return Err(DomainPathError::Validation(
                "relPath must not be empty".to_owned(),
            ));
        }
        if raw.contains('\0') || raw.contains('\\') {
            return Err(DomainPathError::Validation(format!(
                "relPath `{raw}` contains forbidden NUL or backslash characters"
            )));
        }
        if raw.starts_with('/') || raw.ends_with('/') {
            return Err(DomainPathError::Validation(format!(
                "relPath `{raw}` must be relative without leading or trailing `/`"
            )));
        }
        for segment in raw.split('/') {
            if segment.is_empty() || segment == "." || segment == ".." {
                return Err(DomainPathError::Validation(format!(
                    "relPath `{raw}` contains forbidden empty, `.`, or `..` segment"
                )));
            }
        }
        Ok(Self(raw.to_owned()))
    }

    /// Returns the normalized relative POSIX path string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Splits into named parent relative directory and leaf filename components.
    #[must_use]
    pub fn split_parent_and_leaf(&self) -> ParentLeaf<'_> {
        self.0.rsplit_once('/').map_or(
            ParentLeaf {
                parent: None,
                leaf: self.0.as_str(),
            },
            |(parent, leaf)| ParentLeaf {
                parent: Some(parent),
                leaf,
            },
        )
    }

    /// Returns `true` when both paths name the same target or one is an ancestor of the other.
    #[must_use]
    pub fn overlaps(&self, other: &Self) -> bool {
        self == other
            || is_strict_path_prefix(self.as_str(), other.as_str())
            || is_strict_path_prefix(other.as_str(), self.as_str())
    }
}

fn is_strict_path_prefix(ancestor: &str, candidate: &str) -> bool {
    candidate
        .strip_prefix(ancestor)
        .is_some_and(|rest| rest.starts_with('/'))
}

/// Validated baseline state key matching `\A[A-Za-z0-9][A-Za-z0-9._-]*\Z`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StateKey(String);

impl StateKey {
    /// Parses a strictly safe filesystem stem for `<stateDir>/baselines/<stateKey>.json`.
    pub fn parse(raw: &str) -> Result<Self, DomainPathError> {
        let mut bytes = raw.bytes();
        let Some(first) = bytes.next() else {
            return Err(DomainPathError::Validation(
                "stateKey must not be empty".to_owned(),
            ));
        };
        if !first.is_ascii_alphanumeric() {
            return Err(DomainPathError::Validation(format!(
                "stateKey `{raw}` must start with an ASCII letter or digit"
            )));
        }
        if !bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')) {
            return Err(DomainPathError::Validation(format!(
                "stateKey `{raw}` contains invalid characters (allowed: [A-Za-z0-9._-])"
            )));
        }
        Ok(Self(raw.to_owned()))
    }

    /// Returns the validated key string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns the ASCII-lowercased key for case-insensitive uniqueness validation.
    #[must_use]
    pub fn lowercase_key(&self) -> String {
        self.0.to_ascii_lowercase()
    }
}

/// Validated non-empty filename suffix appended during `reset` drift backups.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupSuffix(String);

impl BackupSuffix {
    /// Parses a non-empty suffix containing neither `/`, `\`, nor `\0`.
    pub fn parse(raw: &str) -> Result<Self, DomainPathError> {
        if raw.is_empty() || raw.contains('/') || raw.contains('\\') || raw.contains('\0') {
            return Err(DomainPathError::Validation(format!(
                "backupSuffix `{raw}` must be non-empty without `/`, `\\`, or NUL bytes"
            )));
        }
        Ok(Self(raw.to_owned()))
    }

    /// Builds `<leaf><backupSuffix>` for sibling backup placement.
    #[must_use]
    pub fn backup_leaf(&self, target_leaf: &str) -> String {
        let mut name = String::with_capacity(target_leaf.len() + self.0.len());
        name.push_str(target_leaf);
        name.push_str(&self.0);
        name
    }

    /// Returns the validated sibling backup path `<target><suffix>`.
    #[must_use]
    pub fn backup_of(&self, target: &RelPath) -> RelPath {
        RelPath(self.backup_leaf(target.as_str()))
    }

    /// Joins `suffix` to a validated [`RelPath`] string for collision checks.
    #[must_use]
    pub fn appended_to_rel_path(&self, rel_path: &RelPath) -> String {
        let mut combined = String::with_capacity(rel_path.as_str().len() + self.0.len());
        combined.push_str(rel_path.as_str());
        combined.push_str(&self.0);
        combined
    }
}

impl Default for BackupSuffix {
    fn default() -> Self {
        Self(DEFAULT_BACKUP_SUFFIX.to_owned())
    }
}

/// Validated store-symlink retirement prefix (e.g. `"/nix/store/"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetireSymlinkPrefix(String);

impl RetireSymlinkPrefix {
    /// Validates non-root prefix starting and ending with `/`, forbidding `//`, `..`, and `\0`.
    pub fn parse(raw: &str) -> Result<Self, DomainPathError> {
        if raw == "/"
            || !raw.starts_with('/')
            || !raw.ends_with('/')
            || raw.contains("//")
            || raw.contains('\0')
        {
            return Err(DomainPathError::Validation(format!(
                "retireSymlinkPrefixes entry `{raw}` must start and end with `/` without bare `/`, `//`, or NUL"
            )));
        }
        if raw
            .split('/')
            .any(|segment| segment == ".." || segment == ".")
        {
            return Err(DomainPathError::Validation(format!(
                "retireSymlinkPrefixes entry `{raw}` must not contain `.` or `..` segments"
            )));
        }
        Ok(Self(raw.to_owned()))
    }

    /// Returns `true` when `link_target` cleanly starts with this store prefix without `..` segments.
    #[must_use]
    pub fn matches_target(&self, link_target: &str) -> bool {
        !link_target.contains('\0')
            && !link_target.split('/').any(|segment| segment == "..")
            && link_target.starts_with(&self.0)
    }
}

/// Validated non-empty path to an immutable declarative desired config file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesiredSourcePath(PathBuf);

impl DesiredSourcePath {
    /// Parses a non-empty `desiredSourcePath` without NUL bytes.
    pub fn parse(raw: &str) -> Result<Self, DomainPathError> {
        if raw.is_empty() || raw.contains('\0') {
            return Err(DomainPathError::Validation(
                "desiredSourcePath must be non-empty without NUL bytes".to_owned(),
            ));
        }
        Ok(Self(PathBuf::from(raw)))
    }

    /// Returns the immutable source file path.
    #[must_use]
    pub fn as_path(&self) -> &Path {
        &self.0
    }
}

/// Validated manifest or CLI `stateDir` override path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateDirPath(PathBuf);

impl StateDirPath {
    /// Parses a non-empty `stateDir` without NUL bytes; relative paths reject empty/`.`/`..` segments.
    pub fn parse(raw: &str) -> Result<Self, DomainPathError> {
        if raw.is_empty() || raw.contains('\0') {
            return Err(DomainPathError::Validation(
                "stateDir must be non-empty without NUL bytes".to_owned(),
            ));
        }
        if !raw.starts_with('/') {
            let trimmed = raw.strip_suffix('/').unwrap_or(raw);
            if trimmed.is_empty()
                || trimmed
                    .split('/')
                    .any(|segment| segment.is_empty() || segment == "." || segment == "..")
            {
                return Err(DomainPathError::Validation(format!(
                    "relative stateDir `{raw}` must not contain empty, `.`, or `..` segments"
                )));
            }
        }
        Ok(Self(PathBuf::from(raw)))
    }

    /// Returns the validated state directory path.
    #[must_use]
    pub fn as_path(&self) -> &Path {
        &self.0
    }
}

/// Absolute, lexically normalized (no `.` or `..`), NUL-free directory path other than `/`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AbsDir(PathBuf);

impl AbsDir {
    /// Parses an absolute directory path, normalizing `.` and `..` lexically and rejecting `/`.
    pub fn parse(raw: &Path) -> Result<Self, ValidationError> {
        if raw.as_os_str().as_encoded_bytes().contains(&0) {
            return Err(ValidationError::new(format!(
                "directory `{}` must not contain NUL bytes",
                raw.display()
            )));
        }
        let normalized = normalize_lexical_absolute(raw).ok_or_else(|| {
            ValidationError::new(format!(
                "directory `{}` must be an absolute path that does not escape `/`",
                raw.display()
            ))
        })?;
        if normalized.parent().is_none() {
            return Err(ValidationError::new(format!(
                "directory `{}` cannot be `/`",
                raw.display()
            )));
        }
        Ok(Self(normalized))
    }

    /// Returns the normalized absolute path.
    #[must_use]
    pub fn as_path(&self) -> &Path {
        &self.0
    }
}

/// Backing POSIX filesystem device and inode identifier pair (`st_dev`, `st_ino`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DevIno {
    /// Backing device ID (`st_dev`).
    pub dev: u64,
    /// Backing inode number (`st_ino`).
    pub ino: u64,
}

/// Canonical on-disk slot identity `(anchor, tail)` detecting symlinked target aliases.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PhysicalTargetKey {
    /// Backing device and inode of the deepest existing ancestor directory.
    pub anchor: DevIno,
    /// Remaining relative path segments beneath the anchor directory.
    pub tail: RelPath,
}

impl PhysicalTargetKey {
    /// Returns the physical slot key for this target's sibling backup (`<tail><backupSuffix>`).
    #[must_use]
    pub fn with_backup_suffix(&self, suffix: &BackupSuffix) -> Self {
        Self {
            anchor: self.anchor,
            tail: suffix.backup_of(&self.tail),
        }
    }
}

/// Both physical slot identity and symlink-resolved home-relative path of an inspected target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedTargetLocation {
    /// Physical anchor directory + remaining tail segments.
    pub physical: PhysicalTargetKey,
    /// Relative path beneath the home directory after resolving any intra-home ancestor symlinks.
    pub resolved_rel: RelPath,
}

/// Observed POSIX file mode bits (`st_mode & 0o7777`) read from an existing target on disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObservedMode(u32);

impl ObservedMode {
    /// Masks raw `st_mode` bits down to the 12 POSIX permission/special bits (`0o7777`).
    #[must_use]
    pub const fn from_raw(raw_mode: u32) -> Self {
        Self(raw_mode & OBSERVED_MODE_MASK)
    }

    /// Returns raw permission/special bits (`0o0000..=0o7777`).
    #[cfg(test)]
    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Returns `true` when observed permission bits match desired [`FileMode`] exactly.
    #[must_use]
    pub const fn matches(self, desired: FileMode) -> bool {
        self.0 == desired.bits()
    }
}

/// Validated POSIX target permission bits (`0o001..=0o777` with `(bits & 0o600) == 0o600`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileMode(u32);

impl FileMode {
    /// Validates integer POSIX mode bits.
    pub fn from_u32(bits: u32) -> Result<Self, DomainPathError> {
        if !(0o001..=0o777).contains(&bits) {
            return Err(DomainPathError::Validation(format!(
                "file mode `0o{bits:04o}` is outside allowed range `0o001..=0o777`"
            )));
        }
        if (bits & OWNER_RW_MASK) != OWNER_RW_MASK {
            return Err(DomainPathError::Validation(format!(
                "file mode `0o{bits:04o}` must grant owner read+write permissions (`(mode & 0o{OWNER_RW_MASK:04o}) == 0o{OWNER_RW_MASK:04o}`)"
            )));
        }
        Ok(Self(bits))
    }

    /// Parses strict 3- or 4-digit octal mode strings (e.g., `"0600"`, `"644"`).
    pub fn from_octal_str(raw: &str) -> Result<Self, DomainPathError> {
        if !(3..=4).contains(&raw.len()) || !raw.bytes().all(|byte| (b'0'..=b'7').contains(&byte)) {
            return Err(DomainPathError::Validation(format!(
                "file mode `{raw}` must be a 3- or 4-digit octal string"
            )));
        }
        let bits = u32::from_str_radix(raw, 8)
            .map_err(|_| DomainPathError::Validation(format!("invalid octal file mode `{raw}`")))?;
        Self::from_u32(bits)
    }

    /// Returns raw POSIX permission bits in `0o001..=0o777`.
    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Returns missing parent directory permissions (`0o700` when private, else `0o755`).
    #[must_use]
    pub const fn parent_dir_mode(self) -> u32 {
        if self.0.trailing_zeros() >= 6 {
            0o700
        } else {
            0o755
        }
    }

    /// Formats permissions as 4-digit zero-padded octal (e.g., `"0600"`).
    #[must_use]
    pub fn format_octal(self) -> String {
        format!("{:04o}", self.0)
    }
}

impl Default for FileMode {
    fn default() -> Self {
        Self(OWNER_RW_MASK)
    }
}

/// Supported target configuration serialization format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigFormat {
    /// Strict RFC 8259 JSON.
    Json,
    /// JSON with comments (`//`, `/* ... */`) and trailing commas (`JSONC`).
    Jsonc,
    /// `TOML v1.0.0` preserving native temporal types.
    Toml,
    /// `YAML 1.2` Core Schema.
    Yaml,
}

impl ConfigFormat {
    /// Parses a manifest or baseline `format` wire label.
    pub fn parse(raw: &str) -> Result<Self, DomainPathError> {
        match raw {
            FORMAT_JSON_LABEL => Ok(Self::Json),
            FORMAT_JSONC_LABEL => Ok(Self::Jsonc),
            FORMAT_TOML_LABEL => Ok(Self::Toml),
            FORMAT_YAML_LABEL => Ok(Self::Yaml),
            other => Err(DomainPathError::Validation(format!(
                "unsupported format `{other}`; expected `{FORMAT_JSON_LABEL}`, `{FORMAT_JSONC_LABEL}`, `{FORMAT_TOML_LABEL}`, or `{FORMAT_YAML_LABEL}`"
            ))),
        }
    }

    /// Returns the wire string representation for serialized baseline records.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Json => FORMAT_JSON_LABEL,
            Self::Jsonc => FORMAT_JSONC_LABEL,
            Self::Toml => FORMAT_TOML_LABEL,
            Self::Yaml => FORMAT_YAML_LABEL,
        }
    }
}

/// Resolves a CLI positional `<target>` selector into a normalized [`RelPath`] anchored to `--home`.
pub fn normalize_target_selector(
    raw_home: &Path,
    canonical_home: &Path,
    raw: &str,
) -> Result<RelPath, DomainPathError> {
    if raw.is_empty() || raw.contains('\0') || raw.contains('\\') {
        return Err(DomainPathError::Validation(format!(
            "target selector `{raw}` must be non-empty without NUL or backslash"
        )));
    }
    let candidate = if let Some(rest) = raw.strip_prefix("~/") {
        normalize_relative_text(rest)?
    } else if raw.starts_with('/') {
        let normalized_raw_home = normalize_lexical_absolute(raw_home).ok_or_else(|| {
            DomainPathError::Validation(format!(
                "home directory `{}` must be an absolute path",
                raw_home.display()
            ))
        })?;
        let normalized_canonical_home = normalize_lexical_absolute(canonical_home)
            .unwrap_or_else(|| canonical_home.to_path_buf());
        let normalized_target = normalize_lexical_absolute(Path::new(raw)).ok_or_else(|| {
            DomainPathError::Validation(format!("invalid absolute target selector `{raw}`"))
        })?;
        let rel = normalized_target
            .strip_prefix(&normalized_raw_home)
            .or_else(|_| normalized_target.strip_prefix(&normalized_canonical_home))
            .map_err(|_| {
                DomainPathError::Validation(format!(
                    "target selector `{raw}` escapes `--home` ({})",
                    raw_home.display()
                ))
            })?;
        let rel_text = rel.to_str().ok_or_else(|| {
            DomainPathError::Validation("target selector path must be valid UTF-8".to_owned())
        })?;
        RelPath::parse(rel_text)?
    } else {
        normalize_relative_text(raw)?
    };
    Ok(candidate)
}

fn normalize_relative_text(raw: &str) -> Result<RelPath, DomainPathError> {
    let mut parts: Vec<&str> = Vec::new();
    for segment in raw.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                if parts.pop().is_none() {
                    return Err(DomainPathError::Validation(format!(
                        "target selector `{raw}` escapes `--home` via `..`"
                    )));
                }
            }
            valid => parts.push(valid),
        }
    }
    RelPath::parse(&parts.join("/"))
}

/// Normalizes `.` segments in a relative path lexically without filesystem I/O.
pub fn normalize_lexical_relative_dir(path: &Path) -> Result<RelPath, DomainPathError> {
    if path.as_os_str().is_empty() {
        return Err(DomainPathError::Validation(
            "relative directory path must not be empty".to_owned(),
        ));
    }
    let mut segments = Vec::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(segment) => {
                let text = segment.to_str().ok_or_else(|| {
                    DomainPathError::Validation("relative path must be valid UTF-8".to_owned())
                })?;
                segments.push(text);
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(DomainPathError::Validation(format!(
                    "relative path `{}` contains forbidden parent or root component",
                    path.display()
                )));
            }
        }
    }
    if segments.is_empty() {
        return Err(DomainPathError::Validation(format!(
            "relative path `{}` must contain at least one directory segment",
            path.display()
        )));
    }
    RelPath::parse(&segments.join("/"))
}

/// Normalizes `.` and `..` segments in an absolute path lexically without filesystem I/O.
#[must_use]
pub fn normalize_lexical_absolute(path: &Path) -> Option<PathBuf> {
    if !path.is_absolute() {
        return None;
    }
    let mut normalized = PathBuf::from("/");
    for component in path.components() {
        match component {
            Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
            Component::ParentDir => {
                if !normalized.pop() {
                    return None;
                }
            }
            Component::Normal(segment) => normalized.push(segment),
        }
    }
    Some(normalized)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_mode_derives_parent_permissions_and_rejects_read_only() {
        assert_eq!(
            FileMode::from_octal_str("0600").unwrap().parent_dir_mode(),
            0o700
        );
        assert_eq!(
            FileMode::from_octal_str("0700").unwrap().parent_dir_mode(),
            0o700
        );
        assert_eq!(
            FileMode::from_octal_str("0644").unwrap().parent_dir_mode(),
            0o755
        );
        assert!(FileMode::from_u32(0o400).is_err());
    }

    #[test]
    fn retire_symlink_prefix_validates_syntax_and_rejects_dotdot() {
        let nix = RetireSymlinkPrefix::parse("/nix/store/").unwrap();
        assert!(RetireSymlinkPrefix::parse("/").is_err());
        assert!(RetireSymlinkPrefix::parse("/nix//store/").is_err());
        assert!(nix.matches_target("/nix/store/abc/file"));
        assert!(!nix.matches_target("/nix/store/abc/../etc/passwd"));
    }

    #[test]
    fn target_selector_anchors_tilde_and_canonical_home_aliases() {
        let raw_home = Path::new("/tmp/alice");
        let canonical_home = Path::new("/private/tmp/alice");
        assert_eq!(
            normalize_target_selector(raw_home, canonical_home, "~/.config/a.json")
                .unwrap()
                .as_str(),
            ".config/a.json"
        );
        assert_eq!(
            normalize_target_selector(raw_home, canonical_home, "/tmp/alice/sub/../a.json")
                .unwrap()
                .as_str(),
            "a.json"
        );
        assert_eq!(
            normalize_target_selector(raw_home, canonical_home, "/private/tmp/alice/b.json")
                .unwrap()
                .as_str(),
            "b.json"
        );
        assert_eq!(
            normalize_target_selector(Path::new("/"), Path::new("/"), "/a.json")
                .unwrap()
                .as_str(),
            "a.json"
        );
    }

    #[test]
    fn target_selector_rejects_escapes_outside_home() {
        let raw_home = Path::new("/tmp/alice");
        let canonical_home = Path::new("/private/tmp/alice");
        assert!(normalize_target_selector(raw_home, canonical_home, "../outside.json").is_err());
        assert!(
            normalize_target_selector(raw_home, canonical_home, "/private/var/outside.json")
                .is_err()
        );
    }
    #[test]
    fn relative_dir_normalizer_strips_curdir_and_rejects_escapes() {
        assert_eq!(
            normalize_lexical_relative_dir(Path::new("./.local/./state/cohabity"))
                .unwrap()
                .as_str(),
            ".local/state/cohabity"
        );
        assert!(normalize_lexical_relative_dir(Path::new("")).is_err());
        assert!(normalize_lexical_relative_dir(Path::new("./.")).is_err());
        assert!(normalize_lexical_relative_dir(Path::new("../state")).is_err());
    }

    #[test]
    fn rel_path_overlaps_matches_ancestors_without_partial_segment_false_positives() {
        let dir = RelPath::parse("a").unwrap();
        let nested = RelPath::parse("a/b.json").unwrap();
        let sibling_prefix = RelPath::parse("ab/b.json").unwrap();

        assert!(dir.overlaps(&dir));
        assert!(dir.overlaps(&nested));
        assert!(nested.overlaps(&dir));
        assert!(!dir.overlaps(&sibling_prefix));
    }
}
