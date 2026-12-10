//! Validated POSIX path components, file modes, state keys, and target selectors.

use std::path::{Component, Path, PathBuf};

use super::ValidationError;

const DEFAULT_BACKUP_SUFFIX: &str = ".cohabity-old";
const MAX_GROUP_NAME_LEN: usize = 64;
const OWNER_RW_MASK: u32 = 0o600;
const GROUP_OTHER_MASK: u32 = 0o077;
const OBSERVED_MODE_MASK: u32 = 0o7777;
const FORMAT_JSON_LABEL: &str = "json";
const FORMAT_JSONC_LABEL: &str = "jsonc";
const FORMAT_TOML_LABEL: &str = "toml";
const FORMAT_YAML_LABEL: &str = "yaml";

/// Named parent/leaf decomposition returned by [`RelPath::split_parent_and_leaf`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParentLeaf<'path> {
    /// Optional relative parent directory segments inside the home directory.
    pub parent: Option<&'path str>,
    /// Final non-empty leaf filename.
    pub leaf: &'path str,
}

/// Validated relative POSIX target path beneath the home directory.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RelPath(String);

impl RelPath {
    /// Parses a non-empty relative path without leading/trailing `/`, `//`, `\\`, `\0`, `.`, or `..`.
    pub fn parse(raw: &str) -> Result<Self, ValidationError> {
        validate_rel_path(raw, "relPath")?;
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

    /// Returns `true` when `self` is strictly nested beneath directory prefix `ancestor/`.
    #[must_use]
    pub fn is_strict_descendant_of(&self, ancestor: &Self) -> bool {
        is_strict_path_prefix(ancestor.as_str(), self.as_str())
    }
}

pub(super) fn is_strict_path_prefix(ancestor: &str, candidate: &str) -> bool {
    candidate
        .strip_prefix(ancestor)
        .is_some_and(|rest| rest.starts_with('/'))
}

/// Validated baseline state key matching `\A[A-Za-z0-9][A-Za-z0-9._-]*\Z`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StateKey(String);

impl StateKey {
    /// Parses a strictly safe filesystem stem for `<stateDir>/baselines/<stateKey>.json`.
    pub fn parse(raw: &str) -> Result<Self, ValidationError> {
        let mut bytes = raw.bytes();
        let Some(first) = bytes.next() else {
            return Err(ValidationError::new("stateKey must not be empty"));
        };
        if !first.is_ascii_alphanumeric() {
            return Err(ValidationError::new(format!(
                "stateKey `{raw}` must start with an ASCII letter or digit"
            )));
        }
        if !bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')) {
            return Err(ValidationError::new(format!(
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

/// Validated disjoint group identifier matching `\A[a-z0-9][a-z0-9._-]{0,63}\Z`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GroupName(String);

impl GroupName {
    /// Parses a lowercase ASCII group identifier (1..=64 bytes, starting with `[a-z0-9]`).
    pub fn parse(raw: &str) -> Result<Self, ValidationError> {
        if raw.len() > MAX_GROUP_NAME_LEN {
            return Err(ValidationError::new(format!(
                "group `{raw}` exceeds maximum length of {MAX_GROUP_NAME_LEN} characters"
            )));
        }
        let mut bytes = raw.bytes();
        let Some(first) = bytes.next() else {
            return Err(ValidationError::new("group must not be empty"));
        };
        if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
            return Err(ValidationError::new(format!(
                "group `{raw}` must start with a lowercase ASCII letter or digit"
            )));
        }
        if !bytes.all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'-')
        }) {
            return Err(ValidationError::new(format!(
                "group `{raw}` contains invalid characters (allowed: [a-z0-9._-])"
            )));
        }
        Ok(Self(raw.to_owned()))
    }

    /// Returns the validated group token.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Validated non-empty filename suffix appended during forced drift backups.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupSuffix(String);

impl BackupSuffix {
    /// Parses a non-empty suffix containing neither `/`, `\\`, nor `\0`.
    pub fn parse(raw: &str) -> Result<Self, ValidationError> {
        if raw.is_empty() || raw.contains(['/', '\\', '\0']) {
            return Err(ValidationError::new(format!(
                "backupSuffix `{raw}` must be non-empty without `/`, backslash, or NUL bytes"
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

    /// Returns the sibling backup path `<relPath><backupSuffix>` of `target`.
    ///
    /// Infallible: the suffix holds no separator, backslash, or NUL, so appending it to the
    /// non-empty leaf of a valid [`RelPath`] always yields another valid leaf.
    #[must_use]
    pub fn backup_of(&self, target: &RelPath) -> RelPath {
        RelPath(self.backup_leaf(target.as_str()))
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
    pub fn parse(raw: &str) -> Result<Self, ValidationError> {
        if raw == "/"
            || !raw.starts_with('/')
            || !raw.ends_with('/')
            || raw.contains("//")
            || raw.contains('\0')
        {
            return Err(ValidationError::new(format!(
                "retireSymlinkPrefixes entry `{raw}` must start and end with `/` without bare `/`, `//`, or NUL"
            )));
        }
        if raw
            .split('/')
            .any(|segment| segment == ".." || segment == ".")
        {
            return Err(ValidationError::new(format!(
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
    pub fn parse(raw: &str) -> Result<Self, ValidationError> {
        if raw.is_empty() || raw.contains('\0') {
            return Err(ValidationError::new(
                "desiredSourcePath must be non-empty without NUL bytes",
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

    /// Returns `self/<relative>`, which stays absolute, normalized, and distinct from `/`.
    #[must_use]
    pub fn join(&self, relative: &RelPath) -> Self {
        Self(self.0.join(relative.as_str()))
    }

    /// Returns `self/<literal>` for a compile-time literal made only of `/`-separated
    /// normal segments (no empty, `.`, or `..` segments), which preserves every invariant.
    #[must_use]
    pub fn join_literal(&self, literal: &'static str) -> Self {
        debug_assert!(
            literal
                .split('/')
                .all(|segment| !matches!(segment, "" | "." | "..")),
            "literal `{literal}` must contain only normal segments"
        );
        Self(self.0.join(literal))
    }
}

/// Validated `stateDir` setting from a manifest or host override, parsed by one grammar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StateDirSpec {
    /// Absolute directory used as-is.
    Absolute(AbsDir),
    /// Directory relative to the resolved home directory.
    HomeRelative(RelPath),
}

impl StateDirSpec {
    /// Parses an absolute path, or a relative path with `.` segments dropped and `..` rejected.
    pub fn parse(raw: &Path) -> Result<Self, ValidationError> {
        if raw.is_absolute() {
            return AbsDir::parse(raw).map(Self::Absolute);
        }
        let mut segments = Vec::new();
        for component in raw.components() {
            match component {
                Component::CurDir => {}
                Component::Normal(segment) => segments.push(segment.to_str().ok_or_else(|| {
                    ValidationError::new(format!(
                        "relative stateDir `{}` must be valid UTF-8",
                        raw.display()
                    ))
                })?),
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(ValidationError::new(format!(
                        "relative stateDir `{}` must not contain `..` segments",
                        raw.display()
                    )));
                }
            }
        }
        let joined = segments.join("/");
        validate_rel_path(&joined, "stateDir")?;
        Ok(Self::HomeRelative(RelPath(joined)))
    }

    /// Resolves this setting against the resolved home directory.
    #[must_use]
    pub fn resolve(&self, home: &AbsDir) -> AbsDir {
        match self {
            Self::Absolute(path) => path.clone(),
            Self::HomeRelative(relative) => home.join(relative),
        }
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

    /// Returns `true` when both keys share an anchor directory and have equal or nested tails.
    #[must_use]
    pub fn overlaps(&self, other: &Self) -> bool {
        self.anchor == other.anchor && self.tail.overlaps(&other.tail)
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

    /// Formats observed mode bits as 4-digit zero-padded octal (e.g., `"0644"`).
    #[must_use]
    pub fn format_octal(self) -> String {
        format!("{:04o}", self.0)
    }
}

/// Validated POSIX target permission bits (`0o001..=0o777` with `(bits & 0o600) == 0o600`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileMode(u32);

impl FileMode {
    /// Validates integer POSIX mode bits.
    pub fn from_u32(bits: u32) -> Result<Self, ValidationError> {
        if !(0o001..=0o777).contains(&bits) {
            return Err(ValidationError::new(format!(
                "file mode `0o{bits:04o}` is outside allowed range `0o001..=0o777`"
            )));
        }
        if (bits & OWNER_RW_MASK) != OWNER_RW_MASK {
            return Err(ValidationError::new(format!(
                "file mode `0o{bits:04o}` must grant owner read+write permissions (`(mode & 0o{OWNER_RW_MASK:04o}) == 0o{OWNER_RW_MASK:04o}`)"
            )));
        }
        Ok(Self(bits))
    }

    /// Parses strict 3- or 4-digit octal mode strings (e.g., `"0600"`, `"644"`).
    pub fn from_octal_str(raw: &str) -> Result<Self, ValidationError> {
        if !(3..=4).contains(&raw.len()) || !raw.bytes().all(|byte| (b'0'..=b'7').contains(&byte)) {
            return Err(ValidationError::new(format!(
                "file mode `{raw}` must be a 3- or 4-digit octal string"
            )));
        }
        let bits = u32::from_str_radix(raw, 8)
            .map_err(|_| ValidationError::new(format!("invalid octal file mode `{raw}`")))?;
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
        if (self.0 & GROUP_OTHER_MASK) == 0 {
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
    pub fn parse(raw: &str) -> Result<Self, ValidationError> {
        match raw {
            FORMAT_JSON_LABEL => Ok(Self::Json),
            FORMAT_JSONC_LABEL => Ok(Self::Jsonc),
            FORMAT_TOML_LABEL => Ok(Self::Toml),
            FORMAT_YAML_LABEL => Ok(Self::Yaml),
            other => Err(ValidationError::new(format!(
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

/// Whether a path selector matches an exact target or strict descendants under a directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathMatchMode {
    /// Match only the exact `relPath` (`path` without trailing `/`).
    Exact,
    /// Match strict descendants beneath `<path>/` (`path/` with trailing `/`).
    Descendants,
}

/// Validated target selector over manifest entries and retired baselines.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TargetSelector {
    /// Path without trailing `/`: matches exactly one `relPath`.
    Exact(RelPath),
    /// Path with trailing `/`: matches strict descendants under `<path>/`.
    Under(RelPath),
    /// Manifest or baseline `stateKey`.
    Key(StateKey),
    /// Manifest or baseline disjoint `group`.
    Group(GroupName),
}

impl TargetSelector {
    /// Lexically normalizes an absolute path (`.`, `..`), rejecting embedded NUL bytes and `/` escapes.
    pub fn normalize_absolute(path: &Path) -> Result<PathBuf, ValidationError> {
        let label = path.display();
        if !path.is_absolute() {
            return Err(ValidationError::new(format!(
                "target selector `{label}` must be an absolute path"
            )));
        }
        if path.as_os_str().as_encoded_bytes().contains(&0) {
            return Err(ValidationError::new(format!(
                "target selector `{label}` must not contain NUL bytes"
            )));
        }
        normalize_lexical_absolute(path)
            .ok_or_else(|| ValidationError::new(format!("target selector `{label}` escapes `/`")))
    }

    /// Builds a path selector from an absolute path that must lie strictly inside one of
    /// `home_roots` (the lexical and canonical spellings of the home directory).
    ///
    /// `..` and `.` segments are resolved lexically; `match_mode` chooses [`Self::Exact`] or
    /// [`Self::Under`].
    pub fn from_absolute_path(
        path: &Path,
        match_mode: PathMatchMode,
        home_roots: &[&Path],
    ) -> Result<Self, ValidationError> {
        let label = path.display();
        let normalized = Self::normalize_absolute(path)?;
        if home_roots.iter().any(|root| normalized == *root) {
            return Err(ValidationError::new(format!(
                "target selector `{label}` is the home directory itself; select targets inside the home directory instead"
            )));
        }
        let relative = home_roots
            .iter()
            .find_map(|root| normalized.strip_prefix(root).ok())
            .ok_or_else(|| {
                ValidationError::new(format!(
                    "target selector `{label}` is outside the home directory"
                ))
            })?;
        let text = relative.to_str().ok_or_else(|| {
            ValidationError::new(format!("target selector `{label}` must be valid UTF-8"))
        })?;
        let rel_path = RelPath::parse(text)?;
        Ok(match match_mode {
            PathMatchMode::Exact => Self::Exact(rel_path),
            PathMatchMode::Descendants => Self::Under(rel_path),
        })
    }

    /// Returns `true` when this selector matches an entry identified by `(rel_path, state_key, group)`.
    #[must_use]
    pub fn matches_target(
        &self,
        rel_path: &RelPath,
        state_key: &StateKey,
        group: Option<&GroupName>,
    ) -> bool {
        match self {
            Self::Exact(path) => rel_path == path,
            Self::Under(prefix) => rel_path.is_strict_descendant_of(prefix),
            Self::Key(key) => state_key == key,
            Self::Group(target_group) => group == Some(target_group),
        }
    }

    /// Formats this selector concisely for human diagnostic messages.
    #[must_use]
    pub fn display_label(&self) -> String {
        match self {
            Self::Exact(rel) => format!("path `{}`", rel.as_str()),
            Self::Under(rel) => format!("directory `{}/`", rel.as_str()),
            Self::Key(key) => format!("key `{}`", key.as_str()),
            Self::Group(group) => format!("group `{}`", group.as_str()),
        }
    }
}

/// Non-empty deduplicated list of validated [`TargetSelector`]s in preservation order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NonEmptySelectors(Vec<TargetSelector>);

impl NonEmptySelectors {
    /// Wraps at least one selector, deduplicating while preserving first-seen order.
    pub fn from_vec(selectors: Vec<TargetSelector>) -> Result<Self, ValidationError> {
        let mut deduped = Vec::with_capacity(selectors.len());
        for selector in selectors {
            if !deduped.contains(&selector) {
                deduped.push(selector);
            }
        }
        if deduped.is_empty() {
            return Err(ValidationError::new(
                "target selector list must contain at least one selector",
            ));
        }
        Ok(Self(deduped))
    }

    /// Returns all validated selectors in preservation order.
    #[must_use]
    pub fn as_slice(&self) -> &[TargetSelector] {
        &self.0
    }

    /// Returns `true` when any selector matches `(rel_path, state_key, group)`.
    #[must_use]
    pub fn matches_target(
        &self,
        rel_path: &RelPath,
        state_key: &StateKey,
        group: Option<&GroupName>,
    ) -> bool {
        self.0
            .iter()
            .any(|selector| selector.matches_target(rel_path, state_key, group))
    }
}

/// Requested target selection scope for reconciliation verbs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scope {
    /// Every manifest entry and retired baseline.
    All,
    /// Entries matching at least one validated selector.
    Selected(NonEmptySelectors),
}

fn validate_rel_path(raw: &str, label: &str) -> Result<(), ValidationError> {
    if raw.is_empty() {
        return Err(ValidationError::new(format!("{label} must not be empty")));
    }
    if raw.contains('\0') || raw.contains('\\') {
        return Err(ValidationError::new(format!(
            "{label} `{raw}` contains forbidden NUL or backslash characters"
        )));
    }
    if raw.starts_with('/') || raw.ends_with('/') {
        return Err(ValidationError::new(format!(
            "{label} `{raw}` must be relative without leading or trailing `/`"
        )));
    }
    for segment in raw.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(ValidationError::new(format!(
                "{label} `{raw}` contains forbidden empty, `.`, or `..` segment"
            )));
        }
    }
    Ok(())
}

/// Normalizes `.` and `..` segments in an absolute path lexically without filesystem I/O.
fn normalize_lexical_absolute(path: &Path) -> Option<PathBuf> {
    if !path.is_absolute() || path.as_os_str().as_encoded_bytes().contains(&0) {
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

    const HOME: &str = "/tmp/alice";
    const CANONICAL_HOME: &str = "/private/tmp/alice";

    fn select(raw: &str, match_mode: PathMatchMode) -> Result<TargetSelector, ValidationError> {
        TargetSelector::from_absolute_path(
            Path::new(raw),
            match_mode,
            &[Path::new(HOME), Path::new(CANONICAL_HOME)],
        )
    }

    #[test]
    fn path_selector_strips_either_home_spelling_and_resolves_dotdot_lexically() {
        assert_eq!(
            select("/tmp/alice/sub/../a.json", PathMatchMode::Exact).unwrap(),
            TargetSelector::Exact(RelPath::parse("a.json").unwrap())
        );
        assert_eq!(
            select("/private/tmp/alice/b", PathMatchMode::Descendants).unwrap(),
            TargetSelector::Under(RelPath::parse("b").unwrap())
        );
    }

    #[test]
    fn path_selector_rejects_home_root_and_paths_outside_home() {
        let results = [
            "/tmp/alice",
            "/tmp/alice/sub/..",
            "/tmp/alice2/a.json",
            "/private/var/outside.json",
        ]
        .map(|raw| select(raw, PathMatchMode::Exact).is_err());
        assert_eq!(results, [true; 4]);
    }

    #[test]
    fn exact_selector_matches_one_path_and_under_selector_matches_strict_descendants() {
        let exact = TargetSelector::Exact(RelPath::parse(".config/app").unwrap());
        let under = TargetSelector::Under(RelPath::parse(".config/app").unwrap());
        let key = StateKey::parse("app").unwrap();
        let directory = RelPath::parse(".config/app").unwrap();
        let child = RelPath::parse(".config/app/settings.json").unwrap();

        assert!(exact.matches_target(&directory, &key, None));
        assert!(!exact.matches_target(&child, &key, None));
        assert!(!under.matches_target(&directory, &key, None));
        assert!(under.matches_target(&child, &key, None));
    }

    #[test]
    fn backup_of_appends_suffix_to_leaf_and_suffix_rejects_backslash() {
        let target = RelPath::parse(".config/app.json").unwrap();
        assert_eq!(
            BackupSuffix::default().backup_of(&target).as_str(),
            ".config/app.json.cohabity-old"
        );
        assert!(BackupSuffix::parse("a\\b").is_err());
    }

    #[test]
    fn group_name_accepts_valid_lowercase_tokens_up_to_64_chars() {
        let max_len = "a".repeat(64);
        assert_eq!(GroupName::parse("launcher").unwrap().as_str(), "launcher");
        assert_eq!(
            GroupName::parse("0app.v2_main-1").unwrap().as_str(),
            "0app.v2_main-1"
        );
        assert_eq!(GroupName::parse(&max_len).unwrap().as_str(), max_len);
    }

    #[test]
    fn group_name_rejects_empty_uppercase_overlong_and_punctuated_tokens() {
        let overlong = "a".repeat(65);
        let results = ["", "Launcher", "-launcher", "app/sub", overlong.as_str()]
            .map(|raw| GroupName::parse(raw).is_err());
        assert_eq!(results, [true; 5]);
    }

    #[test]
    fn state_dir_spec_rejects_root_escapes_and_invalid_relative_segments() {
        let results = [
            "",
            "/",
            "///",
            "/.",
            "/../escape",
            "state\\dir",
            "../state",
            ".",
        ]
        .map(|raw| StateDirSpec::parse(Path::new(raw)).is_err());
        assert_eq!(results, [true; 8]);
    }

    #[test]
    fn state_dir_spec_resolves_absolute_as_is_and_relative_under_home() {
        let home = AbsDir::parse(Path::new("/tmp/x/../alice/")).unwrap();
        let relative = StateDirSpec::parse(Path::new("./.local/./state")).unwrap();
        let absolute = StateDirSpec::parse(Path::new("/var/lib/./cohabity")).unwrap();

        assert_eq!(
            relative.resolve(&home).as_path(),
            Path::new("/tmp/alice/.local/state")
        );
        assert_eq!(
            absolute.resolve(&home).as_path(),
            Path::new("/var/lib/cohabity")
        );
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
