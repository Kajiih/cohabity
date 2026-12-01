//! Descriptor-confined path traversal under `--home` and `<stateDir>`.

use std::collections::VecDeque;
use std::fs;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Component, Path, PathBuf};
use std::rc::Rc;

use rustix::fd::{AsFd, BorrowedFd, OwnedFd};
use rustix::fs::{Mode, OFlags, Stat, fstat, mkdirat, open, openat};

use crate::domain::{
    FileToken, InspectedTarget, OrphanLiveTarget, PhysicalTargetKey, RelPath,
    ResolvedTargetLocation, RetireSymlinkPrefix, normalize_lexical_absolute,
    normalize_lexical_relative_dir,
};

use super::io::{
    DevIno, StoreError, dup_cloexec, fchmod_fd, fsync_fd, is_dir_stat, is_regular_stat,
    is_symlink_stat, raw_mode_bits, read_capped_regular_fd_with_stat, readlink_target_string,
    rustix_mode, sha256_bytes, stat_dev_ino, statat_optional, verify_uid_when_root,
};

const MAX_ANCESTOR_SYMLINK_HOPS: usize = 16;
const MAX_MKDIR_EEXIST_RETRIES: usize = 8;
pub(super) const PRIVATE_DIR_MODE: u32 = 0o700;
const HOME_LABEL: &str = "home";
#[cfg(any(target_os = "macos", test))]
const MACOS_PRIVATE_VAR_PREFIX: &str = "/private/var";
#[cfg(any(target_os = "macos", test))]
const MACOS_PRIVATE_TMP_PREFIX: &str = "/private/tmp";
#[cfg(target_os = "macos")]
const MACOS_VAR_SEGMENT: &str = "var";
#[cfg(target_os = "macos")]
const MACOS_TMP_SEGMENT: &str = "tmp";
const STATE_EQUALS_HOME_ERROR: &str =
    "`--state-dir` cannot point to the `--home` root directory itself";
const STATE_COMPONENT_LABEL: &str = "`<stateDir>` component";

/// Verified `--home` root file descriptor, lexical path, and canonical path for confinement checks.
#[derive(Debug)]
pub struct ConfinedHome {
    dir_fd: OwnedFd,
    raw_home: PathBuf,
    canonical_home: PathBuf,
    home_dev_ino: DevIno,
}

impl ConfinedHome {
    /// Returns the normalized lexical path passed for `--home`.
    #[must_use]
    pub fn raw_home(&self) -> &Path {
        &self.raw_home
    }

    /// Returns the canonicalized path of `--home`.
    #[must_use]
    pub fn canonical_home(&self) -> &Path {
        &self.canonical_home
    }

    #[must_use]
    pub(super) fn dir_fd(&self) -> BorrowedFd<'_> {
        self.dir_fd.as_fd()
    }

    #[must_use]
    pub(super) const fn dev_ino(&self) -> DevIno {
        self.home_dev_ino
    }
}

/// Classification of `<stateDir>` relative to the verified `--home` directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StateDirLocation {
    /// `<stateDir>` resides strictly beneath `--home` as a relative path.
    UnderHome(RelPath),
    /// `<stateDir>` resides outside `--home` at a confined absolute path.
    External(PathBuf),
}

/// Opened shared target parent directory descriptor plus final leaf filename.
#[derive(Debug)]
pub(super) struct TargetParentHandle {
    pub(super) dir_fd: Rc<OwnedFd>,
    pub(super) leaf_name: String,
}

/// Complete live inspection result and resolved physical slot for an active manifest entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InspectedActiveEntry {
    /// Inspected filesystem state (`Missing`, `RetireSymlink`, or `Regular`).
    pub target: InspectedTarget,
    /// Physical anchor identity and symlink-resolved home-relative path.
    pub location: ResolvedTargetLocation,
}

/// Complete live inspection result and resolved physical slot for a retired whole-file orphan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InspectedOrphanEntry {
    /// Inspected orphan target (`AbsentOrSymlink` or `Regular`).
    pub target: OrphanLiveTarget,
    /// Physical anchor identity and symlink-resolved home-relative path.
    pub location: ResolvedTargetLocation,
}

/// Verifies `--home` exists as a valid directory and enforces dual `lstat`/`fstat` `UID 0` safety.
pub fn verify_home_dir(home_dir: &Path) -> Result<ConfinedHome, StoreError> {
    if home_dir.as_os_str().is_empty() || !home_dir.is_absolute() {
        return Err(StoreError::Fatal(format!(
            "`--home` directory `{}` must be a non-empty absolute path",
            home_dir.display()
        )));
    }
    let raw_home = normalize_lexical_absolute(home_dir).ok_or_else(|| {
        StoreError::Fatal(format!(
            "`--home` directory `{}` cannot contain escaping `..` segments",
            home_dir.display()
        ))
    })?;
    let link_metadata = fs::symlink_metadata(&raw_home).map_err(|error| {
        StoreError::Fatal(format!(
            "cannot inspect `--home` directory `{}`: {error}",
            home_dir.display()
        ))
    })?;
    verify_uid_when_root(link_metadata.uid(), "home directory link")?;

    let dir_fd = open(
        &raw_home,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|error| {
        StoreError::Fatal(format!(
            "cannot open `--home` directory `{}`: {error}",
            home_dir.display()
        ))
    })?;
    let stat = fstat(&dir_fd).map_err(|error| {
        StoreError::Fatal(format!(
            "cannot stat `--home` directory `{}`: {error}",
            home_dir.display()
        ))
    })?;
    if !is_dir_stat(&stat) {
        return Err(StoreError::Fatal(format!(
            "`--home` `{}` is not a directory",
            home_dir.display()
        )));
    }
    verify_uid_when_root(stat.st_uid, "home directory")?;

    let canonical_home = fs::canonicalize(&raw_home).map_err(|error| {
        StoreError::Fatal(format!(
            "cannot canonicalize `--home` `{}`: {error}",
            home_dir.display()
        ))
    })?;

    Ok(ConfinedHome {
        dir_fd,
        raw_home,
        canonical_home,
        home_dev_ino: stat_dev_ino(&stat),
    })
}

/// Classifies `<stateDir>` lexically without dereferencing symlinks and forbids `stateDir == --home`.
pub fn classify_state_dir(
    home: &ConfinedHome,
    state_dir: &Path,
) -> Result<StateDirLocation, StoreError> {
    if !state_dir.is_absolute() {
        let rel_path = normalize_lexical_relative_state_dir(state_dir)?;
        return Ok(StateDirLocation::UnderHome(rel_path));
    }

    let lexical_state = normalize_lexical_absolute(state_dir).ok_or_else(|| {
        StoreError::Fatal(format!(
            "`<stateDir>` `{}` is invalid or escapes `/`",
            state_dir.display()
        ))
    })?;
    let macos_normalized = {
        #[cfg(target_os = "macos")]
        {
            let macos_prefixes = detect_verified_macos_root_prefixes()?;
            normalize_macos_root_prefix(&lexical_state, macos_prefixes)
        }
        #[cfg(not(target_os = "macos"))]
        {
            lexical_state.clone()
        }
    };

    if lexical_state == home.raw_home
        || lexical_state == home.canonical_home
        || macos_normalized == home.raw_home
        || macos_normalized == home.canonical_home
    {
        return Err(StoreError::Fatal(STATE_EQUALS_HOME_ERROR.to_owned()));
    }

    if let Some(rel_tail) = strip_home_prefix(&lexical_state, &home.raw_home, &home.canonical_home)
        .or_else(|| strip_home_prefix(&macos_normalized, &home.raw_home, &home.canonical_home))
    {
        if rel_tail.as_os_str().is_empty() {
            return Err(StoreError::Fatal(STATE_EQUALS_HOME_ERROR.to_owned()));
        }
        let rel_text = rel_tail.to_str().ok_or_else(|| {
            StoreError::Fatal("`<stateDir>` relative path must be valid UTF-8".to_owned())
        })?;
        let rel_path = RelPath::parse(rel_text)
            .map_err(|error| StoreError::Fatal(format!("invalid `<stateDir>`: {error}")))?;
        return Ok(StateDirLocation::UnderHome(rel_path));
    }

    Ok(StateDirLocation::External(lexical_state))
}

/// Inspects a live active target beneath `home` using `O_NOFOLLOW` ancestor/leaf confinement.
pub fn inspect_target_in_home(
    home: &ConfinedHome,
    rel_path: &RelPath,
    retire_prefixes: &[RetireSymlinkPrefix],
) -> Result<InspectedActiveEntry, StoreError> {
    let label = rel_path.as_str();
    let (parent, location) = match traverse_read_only_target(home, rel_path)? {
        ReadOnlyParent::MissingParent(location) => {
            return Ok(InspectedActiveEntry {
                target: InspectedTarget::Missing,
                location,
            });
        }
        ReadOnlyParent::Found { parent, location } => (parent, location),
    };
    let Some(stat) = statat_optional(parent.dir_fd.as_ref(), &parent.leaf_name, label)? else {
        return Ok(InspectedActiveEntry {
            target: InspectedTarget::Missing,
            location,
        });
    };
    verify_uid_when_root(stat.st_uid, label)?;

    if is_symlink_stat(&stat) {
        let link_target = readlink_target_string(parent.dir_fd.as_fd(), &parent.leaf_name, label)?;
        let matches = retire_prefixes
            .iter()
            .any(|prefix| prefix.matches_target(&link_target));
        if !matches {
            return Err(StoreError::Fatal(format!(
                "refusing disallowed leaf symlink at `{label}`"
            )));
        }
        return Ok(InspectedActiveEntry {
            target: InspectedTarget::RetireSymlink { link_target },
            location,
        });
    }

    if !is_regular_stat(&stat) {
        return Err(non_regular_target_error(label));
    }

    let read = read_regular_in_dir(parent.dir_fd.as_fd(), &parent.leaf_name, label)?;
    Ok(InspectedActiveEntry {
        target: InspectedTarget::Regular {
            bytes: read.bytes,
            raw_mode: read.raw_mode,
            token: read.token,
        },
        location,
    })
}

/// Inspects a retired whole-file orphan beneath `home`, accepting absent paths and any leaf symlink.
pub fn inspect_orphan_target_in_home(
    home: &ConfinedHome,
    rel_path: &RelPath,
) -> Result<InspectedOrphanEntry, StoreError> {
    let label = rel_path.as_str();
    let (parent, location) = match traverse_read_only_target(home, rel_path)? {
        ReadOnlyParent::MissingParent(location) => {
            return Ok(InspectedOrphanEntry {
                target: OrphanLiveTarget::AbsentOrSymlink,
                location,
            });
        }
        ReadOnlyParent::Found { parent, location } => (parent, location),
    };
    let Some(stat) = statat_optional(parent.dir_fd.as_ref(), &parent.leaf_name, label)? else {
        return Ok(InspectedOrphanEntry {
            target: OrphanLiveTarget::AbsentOrSymlink,
            location,
        });
    };

    if is_symlink_stat(&stat) {
        verify_uid_when_root(stat.st_uid, label)?;
        return Ok(InspectedOrphanEntry {
            target: OrphanLiveTarget::AbsentOrSymlink,
            location,
        });
    }

    if !is_regular_stat(&stat) {
        return Err(non_regular_target_error(label));
    }
    verify_uid_when_root(stat.st_uid, label)?;

    let read = read_regular_in_dir(parent.dir_fd.as_fd(), &parent.leaf_name, label)?;
    Ok(InspectedOrphanEntry {
        target: OrphanLiveTarget::Regular {
            bytes: read.bytes,
            token: read.token,
        },
        location,
    })
}

/// Traverses existing parent directories in read-only mode (`None` when any ancestor is absent).
pub(super) fn traverse_existing_target_parent(
    home: &ConfinedHome,
    rel_path: &RelPath,
) -> Result<Option<TargetParentHandle>, StoreError> {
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

/// Opens or creates target parent directories beneath `--home`, chmodding only newly created ones.
pub(super) fn ensure_target_parent(
    home: &ConfinedHome,
    rel_path: &RelPath,
    new_dir_mode: u32,
) -> Result<TargetParentHandle, StoreError> {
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
        WalkedParent::Missing { .. } => Err(StoreError::Fatal(format!(
            "missing parent for `{}`",
            rel_path.as_str()
        ))),
    }
}

/// Opens an existing `<stateDir>` read-only (`None` on `ENOENT`, failing on `ELOOP`/non-dir/UID).
pub(super) fn open_existing_state_dir_read_only(
    home: &ConfinedHome,
    location: &StateDirLocation,
) -> Result<Option<OwnedFd>, StoreError> {
    match location {
        StateDirLocation::UnderHome(rel_state) => {
            walk_strict_nofollow_segments(home.dir_fd(), rel_state.as_str(), None, false)
        }
        StateDirLocation::External(abs_state) => {
            walk_external_state_dir(abs_state, None, false, home.dev_ino())
        }
    }
}

/// Opens or creates `<stateDir>` with strict `O_NOFOLLOW` confinement and `0700` permissions.
pub(super) fn ensure_confined_state_dir(
    home: &ConfinedHome,
    location: &StateDirLocation,
) -> Result<OwnedFd, StoreError> {
    let dir_fd = match location {
        StateDirLocation::UnderHome(rel_state) => walk_strict_nofollow_segments(
            home.dir_fd(),
            rel_state.as_str(),
            Some(PRIVATE_DIR_MODE),
            true,
        )?
        .ok_or_else(|| StoreError::Fatal("failed to create `<stateDir>`".to_owned()))?,
        StateDirLocation::External(abs_state) => {
            walk_external_state_dir(abs_state, Some(PRIVATE_DIR_MODE), true, home.dev_ino())?
                .ok_or_else(|| {
                    StoreError::Fatal("failed to create external `<stateDir>`".to_owned())
                })?
        }
    };
    let stat = fstat(&dir_fd)
        .map_err(|error| StoreError::Fatal(format!("cannot stat `<stateDir>`: {error}")))?;
    if stat_dev_ino(&stat) == home.dev_ino() {
        return Err(StoreError::Fatal(
            "`<stateDir>` resolves to the `--home` directory itself".to_owned(),
        ));
    }
    Ok(dir_fd)
}

/// Opens a confined directory descriptor without following symlinks.
pub(super) fn openat_confined_dir(
    parent_fd: BorrowedFd<'_>,
    segment: &str,
) -> Result<OwnedFd, StoreError> {
    openat(
        parent_fd,
        segment,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|error| {
        StoreError::Fatal(format!(
            "cannot open directory `{segment}` without following symlinks: {error}"
        ))
    })
}

/// Opens an existing non-symlink directory segment enforcing dual `lstat`/`fstat` `UID 0` safety.
pub(super) fn open_existing_state_segment(
    parent_fd: BorrowedFd<'_>,
    segment: &str,
    stat: &Stat,
    label: &str,
    enforce_mode: bool,
) -> Result<OwnedFd, StoreError> {
    if is_symlink_stat(stat) {
        return Err(StoreError::Fatal(format!(
            "refusing symlink along {label} (`{segment}`)"
        )));
    }
    if !is_dir_stat(stat) {
        return Err(StoreError::Fatal(format!(
            "{label} (`{segment}`) is not a directory"
        )));
    }
    verify_uid_when_root(stat.st_uid, label)?;
    let existing_fd = openat_confined_dir(parent_fd, segment)?;
    let opened_stat = fstat(&existing_fd)
        .map_err(|error| StoreError::Fatal(format!("cannot fstat {label}: {error}")))?;
    if !is_dir_stat(&opened_stat) {
        return Err(StoreError::Fatal(format!(
            "{label} (`{segment}`) is not a directory"
        )));
    }
    verify_uid_when_root(opened_stat.st_uid, label)?;
    if enforce_mode {
        fchmod_fd(existing_fd.as_fd(), PRIVATE_DIR_MODE, segment)?;
    }
    Ok(existing_fd)
}

enum ReadOnlyParent {
    Found {
        parent: TargetParentHandle,
        location: ResolvedTargetLocation,
    },
    MissingParent(ResolvedTargetLocation),
}

fn traverse_read_only_target(
    home: &ConfinedHome,
    rel_path: &RelPath,
) -> Result<ReadOnlyParent, StoreError> {
    let split = rel_path.split_parent_and_leaf();
    let Some(parent_rel) = split.parent else {
        let dir_fd = Rc::new(dup_cloexec(home.dir_fd(), HOME_LABEL)?);
        let anchor = home.dev_ino();
        return Ok(ReadOnlyParent::Found {
            parent: TargetParentHandle {
                dir_fd,
                leaf_name: split.leaf.to_owned(),
            },
            location: ResolvedTargetLocation {
                physical: PhysicalTargetKey {
                    anchor_dev: anchor.dev,
                    anchor_ino: anchor.ino,
                    tail: split.leaf.to_owned(),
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
                StoreError::Fatal(format!(
                    "cannot fstat parent directory of `{}`: {error}",
                    rel_path.as_str()
                ))
            })?;
            let anchor = stat_dev_ino(&parent_stat);
            resolved_parent.push(split.leaf.to_owned());
            let location = build_resolved_location(
                anchor,
                split.leaf.to_owned(),
                &resolved_parent,
                rel_path.as_str(),
            )?;
            Ok(ReadOnlyParent::Found {
                parent: TargetParentHandle {
                    dir_fd: Rc::new(dir_fd),
                    leaf_name: split.leaf.to_owned(),
                },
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
                build_resolved_location(anchor, tail, &resolved_parent, rel_path.as_str())?;
            Ok(ReadOnlyParent::MissingParent(location))
        }
    }
}

fn build_resolved_location(
    anchor: DevIno,
    tail: String,
    resolved_segments: &[String],
    label: &str,
) -> Result<ResolvedTargetLocation, StoreError> {
    let resolved_rel = RelPath::parse(&resolved_segments.join("/")).map_err(|error| {
        StoreError::Fatal(format!("invalid resolved path for `{label}`: {error}"))
    })?;
    Ok(ResolvedTargetLocation {
        physical: PhysicalTargetKey {
            anchor_dev: anchor.dev,
            anchor_ino: anchor.ino,
            tail,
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
    raw_mode: u32,
    token: FileToken,
}

fn read_regular_in_dir(
    dir_fd: BorrowedFd<'_>,
    leaf_name: &str,
    label: &str,
) -> Result<RegularFileRead, StoreError> {
    let file_fd = openat(
        dir_fd,
        leaf_name,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|error| StoreError::Fatal(format!("cannot open `{label}`: {error}")))?;
    let open_stat = fstat(&file_fd)
        .map_err(|error| StoreError::Fatal(format!("cannot fstat `{label}`: {error}")))?;
    if !is_regular_stat(&open_stat) {
        return Err(non_regular_target_error(label));
    }
    verify_uid_when_root(open_stat.st_uid, label)?;
    let raw_mode = raw_mode_bits(&open_stat);
    let DevIno { dev, ino } = stat_dev_ino(&open_stat);
    let bytes = read_capped_regular_fd_with_stat(file_fd, &open_stat, label)?;
    let sha256 = sha256_bytes(&bytes);
    Ok(RegularFileRead {
        bytes,
        raw_mode,
        token: FileToken { dev, ino, sha256 },
    })
}

fn non_regular_target_error(label: &str) -> StoreError {
    StoreError::Fatal(format!("refusing non-regular file at `{label}`"))
}

fn walk_home_relative_dirs(
    home: &ConfinedHome,
    parent_rel: &str,
    create_dir_mode: Option<u32>,
) -> Result<WalkedParent, StoreError> {
    let mut current_fd = dup_cloexec(home.dir_fd(), HOME_LABEL)?;
    let mut pending: VecDeque<String> = parent_rel.split('/').map(str::to_owned).collect();
    let mut resolved_parent = Vec::new();
    let mut hop_count = 0usize;
    let mut mkdir_retries = 0usize;

    while let Some(segment) = pending.pop_front() {
        let Some(stat) = statat_optional(&current_fd, &segment, &segment)? else {
            let Some(new_mode) = create_dir_mode else {
                let anchor_stat = fstat(current_fd).map_err(|error| {
                    StoreError::Fatal(format!(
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
            match mkdirat(&current_fd, &segment, rustix_mode(new_mode)) {
                Ok(()) => {
                    mkdir_retries = 0;
                    let child_fd = openat_confined_dir(current_fd.as_fd(), &segment)?;
                    fchmod_fd(child_fd.as_fd(), new_mode, &segment)?;
                    fsync_fd(current_fd.as_fd(), "parent directory")?;
                    resolved_parent.push(segment);
                    current_fd = child_fd;
                    continue;
                }
                Err(rustix::io::Errno::EXIST) if mkdir_retries < MAX_MKDIR_EEXIST_RETRIES => {
                    mkdir_retries += 1;
                    pending.push_front(segment);
                    continue;
                }
                Err(error) => {
                    return Err(StoreError::Fatal(format!(
                        "cannot create parent directory `{segment}`: {error}"
                    )));
                }
            }
        };
        mkdir_retries = 0;

        if is_symlink_stat(&stat) {
            hop_count = hop_count.saturating_add(1);
            if hop_count > MAX_ANCESTOR_SYMLINK_HOPS {
                return Err(StoreError::Fatal(format!(
                    "ancestor symlink depth exceeds maximum {MAX_ANCESTOR_SYMLINK_HOPS} hops"
                )));
            }
            verify_uid_when_root(stat.st_uid, &format!("ancestor symlink `{segment}`"))?;
            let target = readlink_target_string(current_fd.as_fd(), &segment, &segment)?;
            if target.starts_with('/') || target.is_empty() {
                return Err(StoreError::Fatal(format!(
                    "ancestor symlink `{segment}` points to disallowed path"
                )));
            }
            let mut replacement = Vec::new();
            for part in target.split('/') {
                if part.is_empty() || part == "." {
                    continue;
                }
                if part == ".." {
                    return Err(StoreError::Fatal(format!(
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
            return Err(StoreError::Fatal(format!(
                "path component `{segment}` is not a directory"
            )));
        }
        verify_uid_when_root(stat.st_uid, &format!("directory `{segment}`"))?;
        let child_fd = openat_confined_dir(current_fd.as_fd(), &segment)?;
        let opened_stat = fstat(&child_fd)
            .map_err(|error| StoreError::Fatal(format!("cannot fstat `{segment}`: {error}")))?;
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
    abs_state: &Path,
    create_dir_mode: Option<u32>,
    enforce_final_mode: bool,
    home_dev_ino: DevIno,
) -> Result<Option<OwnedFd>, StoreError> {
    let root_fd = open(
        Path::new("/"),
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|error| StoreError::Fatal(format!("cannot open `/` for `<stateDir>`: {error}")))?;

    let mut segments = Vec::new();
    for component in abs_state.components() {
        match component {
            Component::Normal(component_name) => {
                let text = component_name.to_str().ok_or_else(|| {
                    StoreError::Fatal("`<stateDir>` contains non-UTF-8 path component".to_owned())
                })?;
                segments.push(text);
            }
            Component::RootDir => {}
            Component::CurDir | Component::ParentDir | Component::Prefix(_) => {
                return Err(StoreError::Fatal(format!(
                    "`<stateDir>` `{}` contains forbidden path component",
                    abs_state.display()
                )));
            }
        }
    }

    if segments.is_empty() {
        return Err(StoreError::Fatal(
            "`<stateDir>` cannot point to `/`".to_owned(),
        ));
    }

    let step = maybe_step_macos_root_symlink(&root_fd, &segments)?;
    let remaining = if step.skipped_first {
        &segments[1..]
    } else {
        &segments[..]
    };
    if remaining.is_empty() {
        return Err(StoreError::Fatal(
            "`<stateDir>` cannot point directly to a system root directory".to_owned(),
        ));
    }

    let rel_joined = remaining.join("/");
    let dir_fd = walk_strict_nofollow_segments(
        step.dir_fd.as_fd(),
        &rel_joined,
        create_dir_mode,
        enforce_final_mode,
    )?;
    if let Some(ref opened) = dir_fd {
        let stat = fstat(opened)
            .map_err(|error| StoreError::Fatal(format!("cannot fstat `<stateDir>`: {error}")))?;
        if stat_dev_ino(&stat) == home_dev_ino {
            return Err(StoreError::Fatal(
                "`<stateDir>` resolves to the `--home` directory".to_owned(),
            ));
        }
    }
    Ok(dir_fd)
}

struct MacosRootStep {
    dir_fd: OwnedFd,
    skipped_first: bool,
}

fn maybe_step_macos_root_symlink(
    root_fd: &OwnedFd,
    segments: &[&str],
) -> Result<MacosRootStep, StoreError> {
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

#[cfg(any(target_os = "macos", test))]
#[derive(Clone, Copy)]
struct VerifiedMacosRootPrefixes {
    var_is_private: bool,
    tmp_is_private: bool,
}

#[cfg(target_os = "macos")]
fn detect_verified_macos_root_prefixes() -> Result<VerifiedMacosRootPrefixes, StoreError> {
    let root_fd = open(
        Path::new("/"),
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|error| StoreError::Fatal(format!("cannot open `/`: {error}")))?;
    let var_is_private = is_verified_macos_root_symlink(root_fd.as_fd(), MACOS_VAR_SEGMENT)?;
    let tmp_is_private = is_verified_macos_root_symlink(root_fd.as_fd(), MACOS_TMP_SEGMENT)?;
    Ok(VerifiedMacosRootPrefixes {
        var_is_private,
        tmp_is_private,
    })
}

#[cfg(target_os = "macos")]
fn is_verified_macos_root_symlink(
    root_fd: BorrowedFd<'_>,
    segment: &str,
) -> Result<bool, StoreError> {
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
        return Err(StoreError::Fatal(format!(
            "macOS root symlink `/{segment}` is not owned by UID 0"
        )));
    }
    let target = readlink_target_string(root_fd, segment, segment)?;
    let expected = format!("private/{segment}");
    if target != expected {
        return Err(StoreError::Fatal(format!(
            "macOS root symlink `/{segment}` points to unexpected target `{target}`"
        )));
    }
    Ok(true)
}

#[cfg(any(target_os = "macos", test))]
fn normalize_macos_root_prefix(lexical_abs: &Path, prefixes: VerifiedMacosRootPrefixes) -> PathBuf {
    for (enabled, alias, canonical) in [
        (prefixes.var_is_private, "/var", MACOS_PRIVATE_VAR_PREFIX),
        (prefixes.tmp_is_private, "/tmp", MACOS_PRIVATE_TMP_PREFIX),
    ] {
        if enabled && let Ok(rest) = lexical_abs.strip_prefix(alias) {
            return if rest.as_os_str().is_empty() {
                PathBuf::from(canonical)
            } else {
                Path::new(canonical).join(rest)
            };
        }
    }
    lexical_abs.to_path_buf()
}

fn walk_strict_nofollow_segments(
    start_fd: BorrowedFd<'_>,
    rel_segments: &str,
    create_dir_mode: Option<u32>,
    enforce_final_mode: bool,
) -> Result<Option<OwnedFd>, StoreError> {
    let parts: Vec<&str> = rel_segments
        .split('/')
        .filter(|segment| !segment.is_empty())
        .collect();
    if parts.is_empty() {
        return Err(StoreError::Fatal(
            "`<stateDir>` path must contain at least one directory segment".to_owned(),
        ));
    }

    let mut current_fd = dup_cloexec(start_fd, "<stateDir>")?;
    let mut index = 0usize;
    let mut mkdir_retries = 0usize;

    while index < parts.len() {
        let segment = parts[index];
        let is_last = index + 1 == parts.len();
        let next_fd = match statat_optional(&current_fd, segment, segment)? {
            None => {
                let Some(dir_mode) = create_dir_mode else {
                    return Ok(None);
                };
                match mkdirat(&current_fd, segment, rustix_mode(dir_mode)) {
                    Ok(()) => {
                        let created_fd = openat_confined_dir(current_fd.as_fd(), segment)?;
                        fchmod_fd(created_fd.as_fd(), dir_mode, segment)?;
                        fsync_fd(current_fd.as_fd(), "state parent directory")?;
                        created_fd
                    }
                    Err(rustix::io::Errno::EXIST) if mkdir_retries < MAX_MKDIR_EEXIST_RETRIES => {
                        mkdir_retries += 1;
                        continue;
                    }
                    Err(error) => {
                        return Err(StoreError::Fatal(format!(
                            "cannot create directory `{segment}`: {error}"
                        )));
                    }
                }
            }
            Some(stat) => open_existing_state_segment(
                current_fd.as_fd(),
                segment,
                &stat,
                STATE_COMPONENT_LABEL,
                is_last && enforce_final_mode,
            )?,
        };
        current_fd = next_fd;
        mkdir_retries = 0;
        index += 1;
    }

    Ok(Some(current_fd))
}

fn strip_home_prefix<'path>(
    lexical_state: &'path Path,
    raw_home: &Path,
    canonical_home: &Path,
) -> Option<&'path Path> {
    lexical_state
        .strip_prefix(raw_home)
        .ok()
        .or_else(|| lexical_state.strip_prefix(canonical_home).ok())
}

fn normalize_lexical_relative_state_dir(state_dir: &Path) -> Result<RelPath, StoreError> {
    if state_dir.as_os_str().is_empty() {
        return Err(StoreError::Fatal(
            "`--state-dir` must not be empty".to_owned(),
        ));
    }
    normalize_lexical_relative_dir(state_dir).map_err(|error| {
        if state_dir
            .components()
            .all(|component| matches!(component, Component::CurDir))
        {
            StoreError::Fatal(STATE_EQUALS_HOME_ERROR.to_owned())
        } else {
            StoreError::Fatal(format!("invalid `<stateDir>`: {error}"))
        }
    })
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
            PathBuf::from("/private/var/folders/x/state")
        );
        assert_eq!(
            normalize_macos_root_prefix(
                Path::new("/tmp/home/state"),
                VerifiedMacosRootPrefixes {
                    var_is_private: false,
                    tmp_is_private: true,
                },
            ),
            PathBuf::from("/private/tmp/home/state")
        );
        assert_eq!(
            normalize_macos_root_prefix(
                var_state,
                VerifiedMacosRootPrefixes {
                    var_is_private: false,
                    tmp_is_private: true,
                },
            ),
            var_state
        );
        assert_eq!(
            normalize_macos_root_prefix(
                Path::new("/varia/state"),
                VerifiedMacosRootPrefixes {
                    var_is_private: true,
                    tmp_is_private: true,
                },
            ),
            PathBuf::from("/varia/state")
        );
    }

    #[test]
    fn external_and_relative_state_dirs_fail_closed_on_non_utf8_segments() {
        let env = setup_home();
        let bad_segment = OsStr::from_bytes(b"bad-\xff-segment");
        let non_utf8_external = env.root.path().join(bad_segment);
        let non_utf8_relative = Path::new(bad_segment);

        assert!(
            walk_external_state_dir(&non_utf8_external, None, false, env.confined.dev_ino())
                .is_err()
        );
        assert!(normalize_lexical_relative_state_dir(non_utf8_relative).is_err());
    }

    #[test]
    fn classify_state_dir_rejects_trailing_slash_home_symlink_and_state_equals_home() {
        let env = setup_home();
        let home_link = env.root.path().join("home_link");
        symlink(&env.home_dir, &home_link).unwrap();
        let with_trailing_slash = PathBuf::from(format!("{}/", home_link.display()));

        let confined = verify_home_dir(&with_trailing_slash).unwrap();
        assert_eq!(confined.raw_home(), home_link);
        assert!(classify_state_dir(&confined, &confined.canonical_home().join(".")).is_err());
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
            inspect_target_in_home(&env.confined, &rel_16, &[]).map(|entry| entry.target),
            Ok(InspectedTarget::Regular { .. })
        ));
        assert!(inspect_target_in_home(&env.confined, &rel_17, &[]).is_err());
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
            inspect_target_in_home(
                &env.confined,
                &RelPath::parse("abs_escape/secret.json").unwrap(),
                &nix_prefix,
            )
            .is_err()
        );
        assert!(
            inspect_target_in_home(
                &env.confined,
                &RelPath::parse("dotdot_escape/secret.json").unwrap(),
                &nix_prefix,
            )
            .is_err()
        );
        assert!(
            inspect_target_in_home(
                &env.confined,
                &RelPath::parse("dotdot_leaf.json").unwrap(),
                &nix_prefix,
            )
            .is_err()
        );
        assert!(
            inspect_target_in_home(
                &env.confined,
                &RelPath::parse("other_leaf.json").unwrap(),
                &nix_prefix,
            )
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
        let inspected = inspect_target_in_home(
            &env.confined,
            &RelPath::parse("store.json").unwrap(),
            &nix_prefix,
        )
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

        let home_location = classify_state_dir(&env.confined, &home_symlink_state).unwrap();
        let external_location = classify_state_dir(&env.confined, &external_symlink_state).unwrap();

        assert!(classify_state_dir(&env.confined, &env.home_dir).is_err());
        assert!(open_existing_state_dir_read_only(&env.confined, &home_location).is_err());
        assert!(ensure_confined_state_dir(&env.confined, &home_location).is_err());
        assert!(ensure_confined_state_dir(&env.confined, &external_location).is_err());
    }

    fn setup_home() -> TestHome {
        let root = tempdir().unwrap();
        let home_dir = root.path().join("home");
        fs::create_dir(&home_dir).unwrap();
        let confined = verify_home_dir(&home_dir).unwrap();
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
