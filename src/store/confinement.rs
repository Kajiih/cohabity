//! Descriptor-confined path traversal under the home directory and `<stateDir>`.

use std::collections::VecDeque;
use std::fs;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Component, Path, PathBuf};
use std::rc::Rc;

use rustix::fd::{AsFd, BorrowedFd, OwnedFd};
use rustix::fs::{Mode, OFlags, Stat, fstat, mkdirat, open, openat};

use crate::domain::{
    AbsDir, DevIno, ObservedMode, PathMatchMode, PhysicalTargetKey, RelPath,
    ResolvedTargetLocation, RetireSymlinkPrefix, TargetSelector, ValidationError,
};

use super::io::{
    ReadCappedError, dup_cloexec, fchmod_fd, fsync_fd, is_dir_stat, is_regular_stat,
    is_symlink_stat, observed_mode, raw_mode_bits, read_capped_regular_fd_with_stat,
    readlink_target_string, rustix_mode, sha256_bytes, stat_dev_ino, statat_optional,
    verify_uid_when_root,
};
use super::txn::{FileToken, InspectedTarget, IoFault, OrphanLiveTarget};

const MAX_ANCESTOR_SYMLINK_HOPS: usize = 16;
const MAX_MKDIR_EEXIST_RETRIES: usize = 8;
pub(super) const PRIVATE_DIR_MODE: u32 = 0o700;
const HOME_LABEL: &str = "home";
const MACOS_VAR_PREFIX: &str = "/var";
const MACOS_TMP_PREFIX: &str = "/tmp";
const MACOS_PRIVATE_VAR_PREFIX: &str = "/private/var";
const MACOS_PRIVATE_TMP_PREFIX: &str = "/private/tmp";
#[cfg(target_os = "macos")]
const MACOS_VAR_SEGMENT: &str = "var";
#[cfg(target_os = "macos")]
const MACOS_TMP_SEGMENT: &str = "tmp";
const STATE_CONTAINS_HOME_ERROR: &str = "`<stateDir>` cannot be or contain the home root directory";
const STATE_RESOLVES_TO_HOME_ERROR: &str = "resolves to the home root directory itself";
const STATE_COMPONENT_LABEL: &str = "`<stateDir>` component";
const STATE_DIR_LABEL: &str = "<stateDir>";

/// Verified home root file descriptor, lexical path, and canonical path for confinement checks.
#[derive(Debug)]
pub struct ConfinedHome {
    dir_fd: OwnedFd,
    raw_home: AbsDir,
    canonical_home: AbsDir,
    home_dev_ino: DevIno,
    macos_prefixes: VerifiedMacosRootPrefixes,
}

impl ConfinedHome {
    /// Verifies the home directory exists and enforces dual `lstat`/`fstat` `UID 0` safety.
    pub fn open(home: &AbsDir) -> Result<Self, IoFault> {
        let home_dir = home.as_path();
        let link_metadata = fs::symlink_metadata(home_dir).map_err(|error| {
            IoFault::new(format!(
                "cannot inspect home directory `{}`: {error}",
                home_dir.display()
            ))
        })?;
        verify_uid_when_root(link_metadata.uid(), "home directory link")?;

        let dir_fd = open(
            home_dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|error| {
            IoFault::new(format!(
                "cannot open home directory `{}`: {error}",
                home_dir.display()
            ))
        })?;
        let stat = fstat(&dir_fd).map_err(|error| {
            IoFault::new(format!(
                "cannot stat home directory `{}`: {error}",
                home_dir.display()
            ))
        })?;
        if !is_dir_stat(&stat) {
            return Err(IoFault::new(format!(
                "home path `{}` is not a directory",
                home_dir.display()
            )));
        }
        verify_uid_when_root(stat.st_uid, "home directory")?;

        let canonical_raw = fs::canonicalize(home_dir).map_err(|error| {
            IoFault::new(format!(
                "cannot canonicalize home directory `{}`: {error}",
                home_dir.display()
            ))
        })?;
        let canonical_home = AbsDir::parse(&canonical_raw).map_err(|error| {
            IoFault::new(format!(
                "invalid canonical home directory `{}`: {error}",
                canonical_raw.display()
            ))
        })?;
        let macos_prefixes = detect_verified_macos_root_prefixes()?;

        Ok(Self {
            dir_fd,
            raw_home: home.clone(),
            canonical_home,
            home_dev_ino: stat_dev_ino(&stat),
            macos_prefixes,
        })
    }

    /// Returns the normalized lexical home path.
    #[must_use]
    pub fn raw_home(&self) -> &Path {
        self.raw_home.as_path()
    }

    /// Returns the canonicalized home path.
    #[must_use]
    pub fn canonical_home(&self) -> &Path {
        self.canonical_home.as_path()
    }

    /// Resolves a lexically normalized absolute path into a home-confined [`TargetSelector`],
    /// accounting for verified macOS `/var`/`/tmp` root aliases cached at [`Self::open`].
    pub fn resolve_path_selector(
        &self,
        normalized: &Path,
        match_mode: PathMatchMode,
    ) -> Result<TargetSelector, ValidationError> {
        let raw_home_alias = self.normalize_macos_alias(self.raw_home());
        let home_roots = self.home_roots_with(raw_home_alias.as_deref());
        match TargetSelector::from_absolute_path(normalized, match_mode, &home_roots) {
            Ok(selector) => Ok(selector),
            Err(primary_error) => match self.normalize_macos_alias(normalized) {
                Some(alias_path) => {
                    match TargetSelector::from_absolute_path(&alias_path, match_mode, &home_roots) {
                        Ok(selector) => Ok(selector),
                        Err(alias_error) => {
                            if home_roots
                                .iter()
                                .any(|root| alias_path.strip_prefix(root).is_ok())
                            {
                                Err(alias_error)
                            } else {
                                Err(primary_error)
                            }
                        }
                    }
                }
                None => Err(primary_error),
            },
        }
    }

    /// Classifies `<stateDir>` lexically without dereferencing symlinks and forbids `<stateDir>`
    /// equal to or containing the home directory.
    pub fn classify_state_dir(&self, state_dir: &AbsDir) -> Result<StateDirLocation, IoFault> {
        let lexical_state = state_dir.as_path();
        let macos_normalized = self.normalize_macos_alias(lexical_state);
        let raw_home_alias = self.normalize_macos_alias(self.raw_home());
        let home_roots = self.home_roots_with(raw_home_alias.as_deref());

        if state_dir_contains_home(lexical_state, &home_roots)
            || macos_normalized
                .as_deref()
                .is_some_and(|path| state_dir_contains_home(path, &home_roots))
        {
            return Err(IoFault::new(STATE_CONTAINS_HOME_ERROR));
        }

        let stripped = strip_home_prefix(lexical_state, &home_roots).or_else(|| {
            macos_normalized
                .as_deref()
                .and_then(|path| strip_home_prefix(path, &home_roots))
        });
        if let Some(rel_tail) = stripped {
            if rel_tail.as_os_str().is_empty() {
                return Err(IoFault::new(STATE_CONTAINS_HOME_ERROR));
            }
            let rel_text = rel_tail
                .to_str()
                .ok_or_else(|| IoFault::new("`<stateDir>` relative path must be valid UTF-8"))?;
            let rel_path = RelPath::parse(rel_text)
                .map_err(|error| IoFault::new(format!("invalid `<stateDir>`: {error}")))?;
            return Ok(StateDirLocation(StateDirLocationInner::UnderHome(rel_path)));
        }

        Ok(StateDirLocation(StateDirLocationInner::External(
            state_dir.clone(),
        )))
    }

    /// Probes `<stateDir>` in strictly `O(1)` (`lstat`/`openat` only; zero `mkdir`, `flock`, or `readdir`).
    #[must_use]
    pub fn probe_state_dir(&self, location: &StateDirLocation) -> StateDirProbe {
        match open_existing_state_dir_read_only(self, location) {
            Ok(None) => StateDirProbe::Missing,
            Ok(Some(_opened)) => StateDirProbe::Present,
            Err(fault) => StateDirProbe::Unsafe(fault),
        }
    }

    /// Inspects a live active target beneath `self` using `O_NOFOLLOW` ancestor/leaf confinement.
    pub fn inspect_target(
        &self,
        rel_path: &RelPath,
        retire_prefixes: &[RetireSymlinkPrefix],
    ) -> Result<InspectedEntry<InspectedTarget>, IoFault> {
        let label = rel_path.as_str();
        inspect_leaf_in_home(
            self,
            rel_path,
            InspectedTarget::Missing,
            |dir_fd, leaf_name, stat| {
                verify_uid_when_root(stat.st_uid, label)?;
                if is_symlink_stat(stat) {
                    let link_target = readlink_target_string(dir_fd, leaf_name, label)?;
                    let matches = retire_prefixes
                        .iter()
                        .any(|prefix| prefix.matches_target(&link_target));
                    if !matches {
                        return Err(IoFault::new(format!(
                            "refusing disallowed leaf symlink at `{label}`"
                        )));
                    }
                    return Ok(InspectedTarget::RetireSymlink { link_target });
                }
                if !is_regular_stat(stat) {
                    return Err(non_regular_target_error(label));
                }
                let read = read_regular_in_dir(dir_fd, leaf_name, label)?;
                Ok(InspectedTarget::Regular {
                    bytes: read.bytes,
                    mode: read.mode,
                    token: read.token,
                })
            },
        )
    }

    /// Inspects a retired whole-file orphan beneath `self`, accepting absent paths and any leaf symlink.
    pub fn inspect_orphan(
        &self,
        rel_path: &RelPath,
    ) -> Result<InspectedEntry<OrphanLiveTarget>, IoFault> {
        let label = rel_path.as_str();
        inspect_leaf_in_home(
            self,
            rel_path,
            OrphanLiveTarget::AbsentOrSymlink,
            |dir_fd, leaf_name, stat| {
                verify_uid_when_root(stat.st_uid, label)?;
                if is_symlink_stat(stat) {
                    return Ok(OrphanLiveTarget::AbsentOrSymlink);
                }
                if !is_regular_stat(stat) {
                    return Err(non_regular_target_error(label));
                }
                let read = read_regular_in_dir(dir_fd, leaf_name, label)?;
                Ok(OrphanLiveTarget::Regular {
                    bytes: read.bytes,
                    token: read.token,
                })
            },
        )
    }

    /// Resolves only the physical and symlink-resolved target location beneath `self` without opening the leaf.
    pub fn resolve_target_location(
        &self,
        rel_path: &RelPath,
    ) -> Result<ResolvedTargetLocation, IoFault> {
        match traverse_read_only_target(self, rel_path)? {
            ReadOnlyParent::MissingParent(location) | ReadOnlyParent::Found { location, .. } => {
                Ok(location)
            }
        }
    }

    #[must_use]
    pub(super) fn dir_fd(&self) -> BorrowedFd<'_> {
        self.dir_fd.as_fd()
    }

    #[must_use]
    pub(super) const fn dev_ino(&self) -> DevIno {
        self.home_dev_ino
    }

    fn normalize_macos_alias(&self, path: &Path) -> Option<PathBuf> {
        normalize_macos_root_prefix(path, self.macos_prefixes)
    }

    fn home_roots_with<'home>(
        &'home self,
        raw_home_alias: Option<&'home Path>,
    ) -> Vec<&'home Path> {
        let mut roots = vec![self.raw_home(), self.canonical_home()];
        if let Some(alias) = raw_home_alias {
            roots.push(alias);
        }
        roots
    }
}

/// Verified classification of `<stateDir>` relative to a [`ConfinedHome`].
///
/// Opaque outside `store` so callers cannot construct unverified locations bypassing
/// [`ConfinedHome::classify_state_dir`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateDirLocation(StateDirLocationInner);

impl StateDirLocation {
    /// Returns the relative path beneath the home directory when `<stateDir>` resides under home.
    #[must_use]
    pub const fn under_home(&self) -> Option<&RelPath> {
        match &self.0 {
            StateDirLocationInner::UnderHome(rel_path) => Some(rel_path),
            StateDirLocationInner::External(_) => None,
        }
    }
}

/// Strictly `O(1)` probe outcome for `<stateDir>` (zero `mkdir`, zero `flock`, zero `readdir`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StateDirProbe {
    /// `<stateDir>` (or an ancestor) does not yet exist on disk.
    Missing,
    /// `<stateDir>` exists as a confined, non-symlink, `UID 0`-safe directory.
    Present,
    /// `<stateDir>` violates symlink, directory-type, or `UID 0` safety invariants.
    Unsafe(IoFault),
}

/// Complete live inspection result paired with its resolved physical slot beneath the home directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InspectedEntry<T> {
    /// Inspected filesystem state for the target or retired orphan.
    pub target: T,
    /// Physical anchor identity and symlink-resolved home-relative path.
    pub location: ResolvedTargetLocation,
}

/// Opened shared target parent directory descriptor plus final leaf filename.
#[derive(Debug)]
pub(super) struct TargetParentHandle {
    pub(super) dir_fd: Rc<OwnedFd>,
    pub(super) leaf_name: String,
}

/// Verified `<stateDir>` descriptor paired with its `(st_dev, st_ino)` identity.
pub(super) struct OpenedStateDir {
    pub(super) dir_fd: OwnedFd,
    pub(super) dev_ino: DevIno,
}

/// Traverses existing parent directories in read-only mode (`None` when any ancestor is absent).
pub(super) fn traverse_existing_target_parent(
    home: &ConfinedHome,
    rel_path: &RelPath,
) -> Result<Option<TargetParentHandle>, IoFault> {
    let split = rel_path.split_parent_and_leaf();
    let Some(parent_rel) = split.parent else {
        let dir_fd = dup_cloexec(home.dir_fd(), HOME_LABEL)?;
        return Ok(Some(TargetParentHandle {
            dir_fd: Rc::new(dir_fd),
            leaf_name: split.leaf.to_owned(),
        }));
    };

    match walk_home_relative_dirs(home, parent_rel, None)? {
        WalkedParent::Found { dir_fd, .. } => Ok(Some(TargetParentHandle {
            dir_fd: Rc::new(dir_fd),
            leaf_name: split.leaf.to_owned(),
        })),
        WalkedParent::Missing { .. } => Ok(None),
    }
}

/// Opens or creates target parent directories beneath the home directory, chmodding only new ones.
pub(super) fn ensure_target_parent(
    home: &ConfinedHome,
    rel_path: &RelPath,
    new_dir_mode: u32,
) -> Result<TargetParentHandle, IoFault> {
    let split = rel_path.split_parent_and_leaf();
    let Some(parent_rel) = split.parent else {
        let dir_fd = dup_cloexec(home.dir_fd(), HOME_LABEL)?;
        return Ok(TargetParentHandle {
            dir_fd: Rc::new(dir_fd),
            leaf_name: split.leaf.to_owned(),
        });
    };

    match walk_home_relative_dirs(home, parent_rel, Some(new_dir_mode))? {
        WalkedParent::Found { dir_fd, .. } => Ok(TargetParentHandle {
            dir_fd: Rc::new(dir_fd),
            leaf_name: split.leaf.to_owned(),
        }),
        WalkedParent::Missing { .. } => Err(IoFault::new(format!(
            "missing parent for `{}`",
            rel_path.as_str()
        ))),
    }
}

/// Opens an existing `<stateDir>` read-only (`None` on `ENOENT`, failing on `ELOOP`/non-dir/UID/home-alias).
pub(super) fn open_existing_state_dir_read_only(
    home: &ConfinedHome,
    location: &StateDirLocation,
) -> Result<Option<OpenedStateDir>, IoFault> {
    let maybe_fd = match &location.0 {
        StateDirLocationInner::UnderHome(rel_state) => {
            let segments: Vec<&str> = rel_state.as_str().split('/').collect();
            walk_strict_nofollow_segments(home.dir_fd(), &segments, None)?
        }
        StateDirLocationInner::External(abs_state) => walk_external_state_dir(abs_state, None)?,
    };
    maybe_fd
        .map(|dir_fd| verify_state_dir_not_home(dir_fd, home.dev_ino()))
        .transpose()
}

/// Opens or creates `<stateDir>` with strict `O_NOFOLLOW` confinement and `0700` permissions.
///
/// Rejects home-directory aliases before enforcing `0700` so `$HOME` permissions are never altered.
pub(super) fn ensure_confined_state_dir(
    home: &ConfinedHome,
    location: &StateDirLocation,
) -> Result<OpenedStateDir, IoFault> {
    let dir_fd = match &location.0 {
        StateDirLocationInner::UnderHome(rel_state) => {
            let segments: Vec<&str> = rel_state.as_str().split('/').collect();
            walk_strict_nofollow_segments(home.dir_fd(), &segments, Some(PRIVATE_DIR_MODE))?
                .ok_or_else(|| IoFault::new("failed to create `<stateDir>`"))?
        }
        StateDirLocationInner::External(abs_state) => {
            walk_external_state_dir(abs_state, Some(PRIVATE_DIR_MODE))?
                .ok_or_else(|| IoFault::new("failed to create external `<stateDir>`"))?
        }
    };
    let state = verify_state_dir_not_home(dir_fd, home.dev_ino())?;
    enforce_private_dir_mode(state.dir_fd.as_fd(), STATE_DIR_LABEL)?;
    Ok(state)
}

/// Rejects any state-directory descriptor that resolves to the home directory itself.
pub(super) fn verify_dir_not_home(
    dir_fd: BorrowedFd<'_>,
    home_dev_ino: DevIno,
    label: &str,
) -> Result<DevIno, IoFault> {
    let stat =
        fstat(dir_fd).map_err(|error| IoFault::new(format!("cannot fstat {label}: {error}")))?;
    let dev_ino = stat_dev_ino(&stat);
    if dev_ino == home_dev_ino {
        return Err(IoFault::new(format!(
            "{label} {STATE_RESOLVES_TO_HOME_ERROR}"
        )));
    }
    Ok(dev_ino)
}

/// Enforces `0700` permissions on an already-verified private state directory descriptor.
pub(super) fn enforce_private_dir_mode(
    dir_fd: BorrowedFd<'_>,
    label: &str,
) -> Result<DevIno, IoFault> {
    let stat =
        fstat(dir_fd).map_err(|error| IoFault::new(format!("cannot fstat {label}: {error}")))?;
    if raw_mode_bits(&stat) != PRIVATE_DIR_MODE {
        fchmod_fd(dir_fd, PRIVATE_DIR_MODE, label)?;
    }
    Ok(stat_dev_ino(&stat))
}

/// Walks literal non-symlink directory `segments` under `start_fd`, optionally creating missing ones.
pub(super) fn walk_strict_nofollow_segments(
    start_fd: BorrowedFd<'_>,
    segments: &[&str],
    create_dir_mode: Option<u32>,
) -> Result<Option<OwnedFd>, IoFault> {
    if segments.is_empty() {
        return Err(IoFault::new(
            "`<stateDir>` path must contain at least one directory segment",
        ));
    }

    let mut current_fd = dup_cloexec(start_fd, STATE_DIR_LABEL)?;
    let mut index = 0usize;
    let mut mkdir_retries = 0usize;

    while index < segments.len() {
        let segment = segments[index];
        let next_fd = match statat_optional(&current_fd, segment, segment)? {
            None => {
                let Some(dir_mode) = create_dir_mode else {
                    return Ok(None);
                };
                match mkdir_confined_dir(
                    current_fd.as_fd(),
                    segment,
                    dir_mode,
                    "state parent directory",
                )? {
                    MkdirOutcome::Created(created_fd) => created_fd,
                    MkdirOutcome::AlreadyExists if mkdir_retries < MAX_MKDIR_EEXIST_RETRIES => {
                        mkdir_retries += 1;
                        continue;
                    }
                    MkdirOutcome::AlreadyExists => {
                        return Err(IoFault::new(format!(
                            "concurrent creation prevented opening directory `{segment}`"
                        )));
                    }
                }
            }
            Some(stat) => open_existing_state_segment(
                current_fd.as_fd(),
                segment,
                &stat,
                STATE_COMPONENT_LABEL,
            )?,
        };
        current_fd = next_fd;
        mkdir_retries = 0;
        index += 1;
    }

    Ok(Some(current_fd))
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum StateDirLocationInner {
    UnderHome(RelPath),
    External(AbsDir),
}

fn inspect_leaf_in_home<T>(
    home: &ConfinedHome,
    rel_path: &RelPath,
    when_missing: T,
    inspect_present: impl FnOnce(BorrowedFd<'_>, &str, &Stat) -> Result<T, IoFault>,
) -> Result<InspectedEntry<T>, IoFault> {
    let label = rel_path.as_str();
    let (dir_fd, leaf_name, location) = match traverse_read_only_target(home, rel_path)? {
        ReadOnlyParent::MissingParent(location) => {
            return Ok(InspectedEntry {
                target: when_missing,
                location,
            });
        }
        ReadOnlyParent::Found {
            dir_fd,
            leaf_name,
            location,
        } => (dir_fd, leaf_name, location),
    };
    let Some(stat) = statat_optional(dir_fd.as_fd(), &leaf_name, label)? else {
        return Ok(InspectedEntry {
            target: when_missing,
            location,
        });
    };
    let target = inspect_present(dir_fd.as_fd(), &leaf_name, &stat)?;
    Ok(InspectedEntry { target, location })
}

enum ReadOnlyParent {
    Found {
        dir_fd: OwnedFd,
        leaf_name: String,
        location: ResolvedTargetLocation,
    },
    MissingParent(ResolvedTargetLocation),
}

fn traverse_read_only_target(
    home: &ConfinedHome,
    rel_path: &RelPath,
) -> Result<ReadOnlyParent, IoFault> {
    let split = rel_path.split_parent_and_leaf();
    let Some(parent_rel) = split.parent else {
        let dir_fd = dup_cloexec(home.dir_fd(), HOME_LABEL)?;
        let anchor = home.dev_ino();
        return Ok(ReadOnlyParent::Found {
            dir_fd,
            leaf_name: split.leaf.to_owned(),
            location: ResolvedTargetLocation {
                physical: PhysicalTargetKey {
                    anchor,
                    tail: rel_path.clone(),
                },
                resolved_rel: rel_path.clone(),
            },
        });
    };

    match walk_home_relative_dirs(home, parent_rel, None)? {
        WalkedParent::Found {
            dir_fd,
            mut resolved_parent,
        } => {
            let parent_stat = fstat(&dir_fd).map_err(|error| {
                IoFault::new(format!(
                    "cannot fstat parent directory of `{}`: {error}",
                    rel_path.as_str()
                ))
            })?;
            let anchor = stat_dev_ino(&parent_stat);
            resolved_parent.push(split.leaf.to_owned());
            let location =
                build_resolved_location(anchor, split.leaf, &resolved_parent, rel_path.as_str())?;
            Ok(ReadOnlyParent::Found {
                dir_fd,
                leaf_name: split.leaf.to_owned(),
                location,
            })
        }
        WalkedParent::Missing {
            anchor,
            mut resolved_parent,
            mut unwalked_segments,
        } => {
            unwalked_segments.push(split.leaf.to_owned());
            let tail = unwalked_segments.join("/");
            resolved_parent.extend(unwalked_segments);
            let location =
                build_resolved_location(anchor, &tail, &resolved_parent, rel_path.as_str())?;
            Ok(ReadOnlyParent::MissingParent(location))
        }
    }
}

fn build_resolved_location(
    anchor: DevIno,
    tail: &str,
    resolved_segments: &[String],
    label: &str,
) -> Result<ResolvedTargetLocation, IoFault> {
    let tail_path = RelPath::parse(tail)
        .map_err(|error| IoFault::new(format!("invalid target tail for `{label}`: {error}")))?;
    let resolved_rel = RelPath::parse(&resolved_segments.join("/"))
        .map_err(|error| IoFault::new(format!("invalid resolved path for `{label}`: {error}")))?;
    Ok(ResolvedTargetLocation {
        physical: PhysicalTargetKey {
            anchor,
            tail: tail_path,
        },
        resolved_rel,
    })
}

enum WalkedParent {
    Found {
        dir_fd: OwnedFd,
        resolved_parent: Vec<String>,
    },
    Missing {
        anchor: DevIno,
        resolved_parent: Vec<String>,
        unwalked_segments: Vec<String>,
    },
}

struct RegularFileRead {
    bytes: Vec<u8>,
    mode: ObservedMode,
    token: FileToken,
}

fn read_regular_in_dir(
    dir_fd: BorrowedFd<'_>,
    leaf_name: &str,
    label: &str,
) -> Result<RegularFileRead, IoFault> {
    let file_fd = openat(
        dir_fd,
        leaf_name,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|error| IoFault::new(format!("cannot open `{label}`: {error}")))?;
    let open_stat = fstat(&file_fd)
        .map_err(|error| IoFault::new(format!("cannot fstat `{label}`: {error}")))?;
    if !is_regular_stat(&open_stat) {
        return Err(non_regular_target_error(label));
    }
    verify_uid_when_root(open_stat.st_uid, label)?;
    let mode = observed_mode(&open_stat);
    let dev_ino = stat_dev_ino(&open_stat);
    let bytes = read_capped_regular_fd_with_stat(file_fd, &open_stat, label)
        .map_err(ReadCappedError::into_io_fault)?;
    let sha256 = sha256_bytes(&bytes);
    Ok(RegularFileRead {
        bytes,
        mode,
        token: FileToken { dev_ino, sha256 },
    })
}

fn non_regular_target_error(label: &str) -> IoFault {
    IoFault::new(format!("refusing non-regular file at `{label}`"))
}

fn walk_home_relative_dirs(
    home: &ConfinedHome,
    parent_rel: &str,
    create_dir_mode: Option<u32>,
) -> Result<WalkedParent, IoFault> {
    let mut current_fd = dup_cloexec(home.dir_fd(), HOME_LABEL)?;
    let mut pending: VecDeque<String> = parent_rel.split('/').map(str::to_owned).collect();
    let mut resolved_parent = Vec::new();
    let mut hop_count = 0usize;
    let mut mkdir_retries = 0usize;

    while let Some(segment) = pending.pop_front() {
        let Some(stat) = statat_optional(&current_fd, &segment, &segment)? else {
            let Some(new_mode) = create_dir_mode else {
                let anchor_stat = fstat(current_fd).map_err(|error| {
                    IoFault::new(format!(
                        "cannot fstat anchor directory before missing segment `{segment}`: {error}"
                    ))
                })?;
                let mut unwalked_segments = Vec::with_capacity(1 + pending.len() + 1);
                unwalked_segments.push(segment);
                unwalked_segments.extend(pending);
                return Ok(WalkedParent::Missing {
                    anchor: stat_dev_ino(&anchor_stat),
                    resolved_parent,
                    unwalked_segments,
                });
            };
            match mkdir_confined_dir(current_fd.as_fd(), &segment, new_mode, "parent directory")? {
                MkdirOutcome::Created(child_fd) => {
                    mkdir_retries = 0;
                    resolved_parent.push(segment);
                    current_fd = child_fd;
                    continue;
                }
                MkdirOutcome::AlreadyExists if mkdir_retries < MAX_MKDIR_EEXIST_RETRIES => {
                    mkdir_retries += 1;
                    pending.push_front(segment);
                    continue;
                }
                MkdirOutcome::AlreadyExists => {
                    return Err(IoFault::new(format!(
                        "concurrent creation prevented opening parent directory `{segment}`"
                    )));
                }
            }
        };
        mkdir_retries = 0;

        if is_symlink_stat(&stat) {
            hop_count = hop_count.saturating_add(1);
            if hop_count > MAX_ANCESTOR_SYMLINK_HOPS {
                return Err(IoFault::new(format!(
                    "ancestor symlink depth exceeds maximum {MAX_ANCESTOR_SYMLINK_HOPS} hops"
                )));
            }
            verify_uid_when_root(stat.st_uid, &format!("ancestor symlink `{segment}`"))?;
            let target = readlink_target_string(current_fd.as_fd(), &segment, &segment)?;
            if target.starts_with('/') || target.is_empty() {
                return Err(IoFault::new(format!(
                    "ancestor symlink `{segment}` points to disallowed path"
                )));
            }
            let mut replacement = Vec::new();
            for part in target.split('/') {
                if part.is_empty() || part == "." {
                    continue;
                }
                if part == ".." {
                    return Err(IoFault::new(format!(
                        "ancestor symlink `{segment}` contains forbidden `..` segment"
                    )));
                }
                replacement.push(part.to_owned());
            }
            for item in replacement.into_iter().rev() {
                pending.push_front(item);
            }
            continue;
        }

        if !is_dir_stat(&stat) {
            return Err(IoFault::new(format!(
                "path component `{segment}` is not a directory"
            )));
        }
        verify_uid_when_root(stat.st_uid, &format!("directory `{segment}`"))?;
        let child_fd = openat_confined_dir(current_fd.as_fd(), &segment)?;
        let opened_stat = fstat(&child_fd)
            .map_err(|error| IoFault::new(format!("cannot fstat `{segment}`: {error}")))?;
        verify_uid_when_root(opened_stat.st_uid, &format!("directory `{segment}`"))?;
        resolved_parent.push(segment);
        current_fd = child_fd;
    }

    Ok(WalkedParent::Found {
        dir_fd: current_fd,
        resolved_parent,
    })
}

fn walk_external_state_dir(
    abs_state: &AbsDir,
    create_dir_mode: Option<u32>,
) -> Result<Option<OwnedFd>, IoFault> {
    let root_fd = open(
        Path::new("/"),
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|error| IoFault::new(format!("cannot open `/` for `<stateDir>`: {error}")))?;

    let mut segments = Vec::new();
    for component in abs_state.as_path().components() {
        if let Component::Normal(component_name) = component {
            let text = component_name
                .to_str()
                .ok_or_else(|| IoFault::new("`<stateDir>` contains non-UTF-8 path component"))?;
            segments.push(text);
        }
    }

    let step = maybe_step_macos_root_symlink(&root_fd, &segments)?;
    let remaining = if step.skipped_first {
        &segments[1..]
    } else {
        &segments[..]
    };
    if remaining.is_empty() {
        return Err(IoFault::new(
            "`<stateDir>` cannot point directly to a system root directory",
        ));
    }

    walk_strict_nofollow_segments(step.dir_fd.as_fd(), remaining, create_dir_mode)
}

fn verify_state_dir_not_home(
    dir_fd: OwnedFd,
    home_dev_ino: DevIno,
) -> Result<OpenedStateDir, IoFault> {
    let dev_ino = verify_dir_not_home(dir_fd.as_fd(), home_dev_ino, "`<stateDir>`")?;
    Ok(OpenedStateDir { dir_fd, dev_ino })
}

enum MkdirOutcome {
    Created(OwnedFd),
    AlreadyExists,
}

fn mkdir_confined_dir(
    parent_fd: BorrowedFd<'_>,
    segment: &str,
    mode: u32,
    parent_label: &str,
) -> Result<MkdirOutcome, IoFault> {
    match mkdirat(parent_fd, segment, rustix_mode(mode)) {
        Ok(()) => {
            let child_fd = openat_confined_dir(parent_fd, segment)?;
            let stat = fstat(&child_fd)
                .map_err(|error| IoFault::new(format!("cannot fstat `{segment}`: {error}")))?;
            if !is_dir_stat(&stat) {
                return Err(IoFault::new(format!(
                    "created path `{segment}` is not a directory"
                )));
            }
            verify_uid_when_root(stat.st_uid, &format!("directory `{segment}`"))?;
            fchmod_fd(child_fd.as_fd(), mode, segment)?;
            fsync_fd(parent_fd, parent_label)?;
            Ok(MkdirOutcome::Created(child_fd))
        }
        Err(rustix::io::Errno::EXIST) => Ok(MkdirOutcome::AlreadyExists),
        Err(error) => Err(IoFault::new(format!(
            "cannot create directory `{segment}`: {error}"
        ))),
    }
}

fn open_existing_state_segment(
    parent_fd: BorrowedFd<'_>,
    segment: &str,
    stat: &Stat,
    label: &str,
) -> Result<OwnedFd, IoFault> {
    if is_symlink_stat(stat) {
        return Err(IoFault::new(format!(
            "refusing symlink along {label} (`{segment}`)"
        )));
    }
    if !is_dir_stat(stat) {
        return Err(IoFault::new(format!(
            "{label} (`{segment}`) is not a directory"
        )));
    }
    verify_uid_when_root(stat.st_uid, label)?;
    let existing_fd = openat_confined_dir(parent_fd, segment)?;
    let opened_stat = fstat(&existing_fd)
        .map_err(|error| IoFault::new(format!("cannot fstat {label}: {error}")))?;
    if !is_dir_stat(&opened_stat) {
        return Err(IoFault::new(format!(
            "{label} (`{segment}`) is not a directory"
        )));
    }
    verify_uid_when_root(opened_stat.st_uid, label)?;
    Ok(existing_fd)
}

struct MacosRootStep {
    dir_fd: OwnedFd,
    skipped_first: bool,
}

fn maybe_step_macos_root_symlink(
    root_fd: &OwnedFd,
    segments: &[&str],
) -> Result<MacosRootStep, IoFault> {
    #[cfg(target_os = "macos")]
    if let Some(&first) = segments.first()
        && is_verified_macos_root_symlink(root_fd.as_fd(), first)?
    {
        let private_fd = openat_confined_dir(root_fd.as_fd(), "private")?;
        let target_fd = openat_confined_dir(private_fd.as_fd(), first)?;
        return Ok(MacosRootStep {
            dir_fd: target_fd,
            skipped_first: true,
        });
    }
    let _ = segments;
    let dir_fd = dup_cloexec(root_fd.as_fd(), "/")?;
    Ok(MacosRootStep {
        dir_fd,
        skipped_first: false,
    })
}

fn openat_confined_dir(parent_fd: BorrowedFd<'_>, segment: &str) -> Result<OwnedFd, IoFault> {
    openat(
        parent_fd,
        segment,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|error| {
        IoFault::new(format!(
            "cannot open directory `{segment}` without following symlinks: {error}"
        ))
    })
}

#[derive(Debug, Clone, Copy, Default)]
struct VerifiedMacosRootPrefixes {
    var_is_private: bool,
    tmp_is_private: bool,
}

#[cfg(target_os = "macos")]
fn detect_verified_macos_root_prefixes() -> Result<VerifiedMacosRootPrefixes, IoFault> {
    let root_fd = open(
        Path::new("/"),
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|error| IoFault::new(format!("cannot open `/`: {error}")))?;
    let var_is_private = is_verified_macos_root_symlink(root_fd.as_fd(), MACOS_VAR_SEGMENT)?;
    let tmp_is_private = is_verified_macos_root_symlink(root_fd.as_fd(), MACOS_TMP_SEGMENT)?;
    Ok(VerifiedMacosRootPrefixes {
        var_is_private,
        tmp_is_private,
    })
}

#[cfg(not(target_os = "macos"))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "macOS implementation probes root aliases fallibly at runtime"
)]
const fn detect_verified_macos_root_prefixes() -> Result<VerifiedMacosRootPrefixes, IoFault> {
    Ok(VerifiedMacosRootPrefixes {
        var_is_private: false,
        tmp_is_private: false,
    })
}

#[cfg(target_os = "macos")]
fn is_verified_macos_root_symlink(root_fd: BorrowedFd<'_>, segment: &str) -> Result<bool, IoFault> {
    if segment != MACOS_VAR_SEGMENT && segment != MACOS_TMP_SEGMENT {
        return Ok(false);
    }
    let Some(stat) = statat_optional(root_fd, segment, segment)? else {
        return Ok(false);
    };
    if !is_symlink_stat(&stat) {
        return Ok(false);
    }
    if stat.st_uid != 0 {
        return Err(IoFault::new(format!(
            "macOS root symlink `/{segment}` is not owned by UID 0"
        )));
    }
    let target = readlink_target_string(root_fd, segment, segment)?;
    let expected = format!("private/{segment}");
    if target != expected {
        return Err(IoFault::new(format!(
            "macOS root symlink `/{segment}` points to unexpected target `{target}`"
        )));
    }
    Ok(true)
}

fn normalize_macos_root_prefix(
    lexical_abs: &Path,
    prefixes: VerifiedMacosRootPrefixes,
) -> Option<PathBuf> {
    for (enabled, alias, canonical) in [
        (
            prefixes.var_is_private,
            MACOS_VAR_PREFIX,
            MACOS_PRIVATE_VAR_PREFIX,
        ),
        (
            prefixes.tmp_is_private,
            MACOS_TMP_PREFIX,
            MACOS_PRIVATE_TMP_PREFIX,
        ),
    ] {
        if enabled && let Ok(rest) = lexical_abs.strip_prefix(alias) {
            return Some(if rest.as_os_str().is_empty() {
                PathBuf::from(canonical)
            } else {
                Path::new(canonical).join(rest)
            });
        }
    }
    None
}

fn state_dir_contains_home(candidate: &Path, home_roots: &[&Path]) -> bool {
    home_roots
        .iter()
        .any(|root| root.strip_prefix(candidate).is_ok())
}

fn strip_home_prefix<'path>(
    lexical_state: &'path Path,
    home_roots: &[&Path],
) -> Option<&'path Path> {
    home_roots
        .iter()
        .find_map(|root| lexical_state.strip_prefix(root).ok())
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    use tempfile::tempdir;

    use super::*;

    struct TestHome {
        root: tempfile::TempDir,
        home_dir: PathBuf,
        confined: ConfinedHome,
    }

    #[test]
    fn macos_root_alias_normalization_maps_verified_var_and_tmp_only() {
        let var_state = Path::new("/var/folders/x/state");
        assert_eq!(
            normalize_macos_root_prefix(
                var_state,
                VerifiedMacosRootPrefixes {
                    var_is_private: true,
                    tmp_is_private: false,
                },
            ),
            Some(PathBuf::from("/private/var/folders/x/state"))
        );
        assert_eq!(
            normalize_macos_root_prefix(
                Path::new("/tmp/home/state"),
                VerifiedMacosRootPrefixes {
                    var_is_private: false,
                    tmp_is_private: true,
                },
            ),
            Some(PathBuf::from("/private/tmp/home/state"))
        );
        assert_eq!(
            normalize_macos_root_prefix(
                var_state,
                VerifiedMacosRootPrefixes {
                    var_is_private: false,
                    tmp_is_private: true,
                },
            ),
            None
        );
        assert_eq!(
            normalize_macos_root_prefix(
                Path::new("/varia/state"),
                VerifiedMacosRootPrefixes {
                    var_is_private: true,
                    tmp_is_private: true,
                },
            ),
            None
        );
    }

    #[test]
    fn external_state_dirs_fail_closed_on_non_utf8_segments() {
        let env = setup_home();
        let bad_segment = OsStr::from_bytes(b"bad-\xff-segment");
        let non_utf8_external = abs_dir(&env.root.path().join(bad_segment));

        assert!(walk_external_state_dir(&non_utf8_external, None).is_err());
    }

    #[test]
    fn classify_state_dir_rejects_trailing_slash_home_symlink_and_state_equals_home() {
        let env = setup_home();
        let home_link = env.root.path().join("home_link");
        symlink(&env.home_dir, &home_link).unwrap();
        let with_trailing_slash = PathBuf::from(format!("{}/", home_link.display()));

        let confined = ConfinedHome::open(&abs_dir(&with_trailing_slash)).unwrap();
        assert_eq!(confined.raw_home(), home_link);
        assert!(
            confined
                .classify_state_dir(&abs_dir(confined.canonical_home()))
                .is_err()
        );
    }

    #[test]
    fn inspect_target_accepts_relative_intra_home_symlinks_up_to_16_hops_only() {
        let env = setup_home();
        let deep_ok_parent = env.home_dir.join("ok");
        let too_deep_parent = env.home_dir.join("deep");
        fs::create_dir(&deep_ok_parent).unwrap();
        fs::create_dir(&too_deep_parent).unwrap();

        let rel_16_sub = create_symlink_hops(&deep_ok_parent, 16);
        let rel_17_sub = create_symlink_hops(&too_deep_parent, 17);
        let rel_16 = RelPath::parse(&format!("ok/{}", rel_16_sub.as_str())).unwrap();
        let rel_17 = RelPath::parse(&format!("deep/{}", rel_17_sub.as_str())).unwrap();

        assert!(matches!(
            env.confined
                .inspect_target(&rel_16, &[])
                .map(|entry| entry.target),
            Ok(InspectedTarget::Regular { .. })
        ));
        assert!(env.confined.inspect_target(&rel_17, &[]).is_err());
    }

    #[test]
    fn inspect_target_rejects_escaping_parent_and_disallowed_or_dotdot_leaf_symlinks() {
        let env = setup_home();
        let outside_dir = env.root.path().join("outside");
        fs::create_dir(env.home_dir.join("ok")).unwrap();
        fs::create_dir(&outside_dir).unwrap();
        fs::write(outside_dir.join("secret.json"), "{}").unwrap();
        symlink(&outside_dir, env.home_dir.join("abs_escape")).unwrap();
        symlink("../outside", env.home_dir.join("dotdot_escape")).unwrap();
        symlink(
            "/nix/store/abc/../secret",
            env.home_dir.join("dotdot_leaf.json"),
        )
        .unwrap();
        symlink(
            "/other/store/file.json",
            env.home_dir.join("other_leaf.json"),
        )
        .unwrap();

        let nix_prefix = [RetireSymlinkPrefix::parse("/nix/store/").unwrap()];

        assert!(
            env.confined
                .inspect_target(
                    &RelPath::parse("abs_escape/secret.json").unwrap(),
                    &nix_prefix,
                )
                .is_err()
        );
        assert!(
            env.confined
                .inspect_target(
                    &RelPath::parse("dotdot_escape/secret.json").unwrap(),
                    &nix_prefix,
                )
                .is_err()
        );
        assert!(
            env.confined
                .inspect_target(&RelPath::parse("dotdot_leaf.json").unwrap(), &nix_prefix)
                .is_err()
        );
        assert!(
            env.confined
                .inspect_target(&RelPath::parse("other_leaf.json").unwrap(), &nix_prefix)
                .is_err()
        );
    }

    #[test]
    fn ensure_target_parent_applies_mode_to_missing_dirs_only_and_retires_nix_leaf() {
        let env = setup_home();
        let pre_existing = env.home_dir.join("existing");
        fs::create_dir_all(&pre_existing).unwrap();
        fs::set_permissions(&pre_existing, fs::Permissions::from_mode(0o751)).unwrap();
        symlink("/nix/store/abc/cfg.json", env.home_dir.join("store.json")).unwrap();

        let nix_prefix = [RetireSymlinkPrefix::parse("/nix/store/").unwrap()];
        let inspected = env
            .confined
            .inspect_target(&RelPath::parse("store.json").unwrap(), &nix_prefix)
            .unwrap();
        ensure_target_parent(
            &env.confined,
            &RelPath::parse("existing/private/a.json").unwrap(),
            0o700,
        )
        .unwrap();
        ensure_target_parent(
            &env.confined,
            &RelPath::parse("shared/b.json").unwrap(),
            0o755,
        )
        .unwrap();

        assert!(matches!(
            inspected.target,
            InspectedTarget::RetireSymlink { .. }
        ));
        assert_eq!(
            fs::metadata(&pre_existing).unwrap().permissions().mode() & 0o777,
            0o751
        );
        assert_eq!(
            fs::metadata(pre_existing.join("private"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(env.home_dir.join("shared"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
    }

    #[test]
    fn classify_state_dir_and_openers_reject_symlinked_or_home_equal_state_dir() {
        let env = setup_home();
        let real_state = env.root.path().join("real_state");
        let external_symlink_state = env.root.path().join("external_state_link");
        let home_symlink_state = env.home_dir.join("home_state_link");
        fs::create_dir(&real_state).unwrap();
        symlink(&real_state, &external_symlink_state).unwrap();
        symlink(&real_state, &home_symlink_state).unwrap();

        let home_location = env
            .confined
            .classify_state_dir(&abs_dir(&home_symlink_state))
            .unwrap();
        let external_location = env
            .confined
            .classify_state_dir(&abs_dir(&external_symlink_state))
            .unwrap();

        assert!(
            env.confined
                .classify_state_dir(&abs_dir(&env.home_dir))
                .is_err()
        );
        assert!(open_existing_state_dir_read_only(&env.confined, &home_location).is_err());
        assert!(ensure_confined_state_dir(&env.confined, &home_location).is_err());
        assert!(ensure_confined_state_dir(&env.confined, &external_location).is_err());
    }

    #[test]
    fn classify_state_dir_rejects_strict_ancestors_of_home() {
        let env = setup_home();
        let baselines_home = env.root.path().join("baselines");
        fs::create_dir(&baselines_home).unwrap();
        let confined_baselines = ConfinedHome::open(&abs_dir(&baselines_home)).unwrap();

        assert!(
            env.confined
                .classify_state_dir(&abs_dir(env.root.path()))
                .is_err()
        );
        assert!(
            confined_baselines
                .classify_state_dir(&abs_dir(env.root.path()))
                .is_err()
        );
    }

    fn abs_dir(path: &Path) -> AbsDir {
        AbsDir::parse(path).unwrap()
    }

    fn setup_home() -> TestHome {
        let root = tempdir().unwrap();
        let home_dir = root.path().join("home");
        fs::create_dir(&home_dir).unwrap();
        let confined = ConfinedHome::open(&abs_dir(&home_dir)).unwrap();
        TestHome {
            root,
            home_dir,
            confined,
        }
    }

    fn create_symlink_hops(base_dir: &Path, count: usize) -> RelPath {
        let mut cursor = base_dir.to_path_buf();
        let mut index = 0usize;
        while index < count {
            let link_name = format!("hop_{index}");
            let next_name = format!("dir_{index}");
            fs::create_dir(cursor.join(&next_name)).unwrap();
            symlink(&next_name, cursor.join(&link_name)).unwrap();
            cursor = cursor.join(next_name);
            index += 1;
        }
        let target_rel = (0..count)
            .map(|hop_index| format!("hop_{hop_index}"))
            .collect::<Vec<_>>()
            .join("/");
        fs::write(cursor.join("cfg.json"), "{}\n").unwrap();
        RelPath::parse(&format!("{target_rel}/cfg.json")).unwrap()
    }
}
