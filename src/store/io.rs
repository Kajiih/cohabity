//! Low-level `rustix` regular-file reads, hashing, permissions, `fsync`, and `UID 0` safety guards.

use std::fs::{self, File};
use std::io::Read as _;
use std::path::Path;

use rustix::fd::{AsFd, BorrowedFd, OwnedFd};
use rustix::fs::{AtFlags, FileType, Mode, OFlags, Stat, fchmod, fstat, fsync, open, readlinkat};
use rustix::process::geteuid;
use sha2::{Digest as _, Sha256};
use thiserror::Error;

/// Maximum bytes read from any single configuration, manifest, or baseline file (`16 MiB`).
pub(super) const MAX_FILE_BYTES: usize = 16 * 1024 * 1024;
pub(super) const PRIVATE_FILE_MODE: u32 = 0o600;
const MODE_ALL_BITS_MASK: u32 = 0o7777;

/// Storage and POSIX confinement failures.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum StoreError {
    /// Non-recoverable POSIX I/O, confinement, permission, lock, or CAS failure (`exit 2`).
    #[error("{0}")]
    Fatal(String),
    /// Host interrupt (`SIGINT`) canceled lock wait or pre-commit staging (`exit 130`).
    #[error("interrupted by signal")]
    Interrupted,
}

/// Backing POSIX filesystem device and inode identifier pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct DevIno {
    pub(super) dev: u64,
    pub(super) ino: u64,
}

/// Safely reads an external UTF-8 configuration or manifest file allowing Tier-1 store symlinks.
pub fn read_external_text(path: &Path) -> Result<String, StoreError> {
    let label = path.display().to_string();
    let initial_metadata = fs::metadata(path).map_err(|error| {
        StoreError::Fatal(format!("cannot stat external file `{label}`: {error}"))
    })?;
    if !initial_metadata.is_file() {
        return Err(StoreError::Fatal(format!(
            "external input `{label}` is not a regular file"
        )));
    }
    if initial_metadata.len() > MAX_FILE_BYTES as u64 {
        return Err(StoreError::Fatal(format!(
            "external input `{label}` exceeds maximum {MAX_FILE_BYTES}-byte limit"
        )));
    }

    let owned_fd = open(
        path,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|error| StoreError::Fatal(format!("cannot open `{label}`: {error}")))?;
    let bytes = read_capped_regular_fd(owned_fd, &label)?;
    String::from_utf8(bytes)
        .map_err(|_| StoreError::Fatal(format!("external file `{label}` is not valid UTF-8")))
}

/// Duplicates `fd` atomically with `FD_CLOEXEC` set (`F_DUPFD_CLOEXEC`).
pub(super) fn dup_cloexec(fd: BorrowedFd<'_>, label: &str) -> Result<OwnedFd, StoreError> {
    fd.try_clone_to_owned()
        .map_err(|error| StoreError::Fatal(format!("cannot duplicate fd for `{label}`: {error}")))
}

/// Reads an open descriptor after verifying `S_ISREG` and enforcing the `16 MiB` ceiling.
pub(super) fn read_capped_regular_fd(
    owned_fd: OwnedFd,
    label: &str,
) -> Result<Vec<u8>, StoreError> {
    let stat = fstat(&owned_fd)
        .map_err(|error| StoreError::Fatal(format!("cannot fstat `{label}`: {error}")))?;
    read_capped_regular_fd_with_stat(owned_fd, &stat, label)
}

/// Reads an open descriptor against a previously obtained [`Stat`] without re-issuing `fstat`.
pub(super) fn read_capped_regular_fd_with_stat(
    owned_fd: OwnedFd,
    stat: &Stat,
    label: &str,
) -> Result<Vec<u8>, StoreError> {
    let mut file = File::from(owned_fd);
    read_capped_regular_file(&mut file, stat, label)
}

/// Reads an open [`File`] after verifying `S_ISREG` and enforcing the `16 MiB` ceiling.
pub(super) fn read_capped_regular_file(
    file: &mut File,
    stat: &Stat,
    label: &str,
) -> Result<Vec<u8>, StoreError> {
    if !is_regular_stat(stat) {
        return Err(StoreError::Fatal(format!(
            "`{label}` is not a regular file"
        )));
    }
    let reported_size = u64::try_from(stat.st_size).unwrap_or(0);
    if reported_size > MAX_FILE_BYTES as u64 {
        return Err(StoreError::Fatal(format!(
            "`{label}` exceeds maximum {MAX_FILE_BYTES}-byte limit"
        )));
    }

    let initial_capacity = usize::try_from(reported_size)
        .unwrap_or(0)
        .min(MAX_FILE_BYTES);
    let mut bytes = Vec::with_capacity(initial_capacity);
    let read_limit = (MAX_FILE_BYTES as u64).saturating_add(1);
    file.take(read_limit)
        .read_to_end(&mut bytes)
        .map_err(|error| StoreError::Fatal(format!("cannot read `{label}`: {error}")))?;
    if bytes.len() > MAX_FILE_BYTES {
        return Err(StoreError::Fatal(format!(
            "`{label}` exceeds maximum {MAX_FILE_BYTES}-byte limit"
        )));
    }
    Ok(bytes)
}

/// Computes SHA-256 digest of file contents for CAS verification.
#[must_use]
pub(super) fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher.finalize().into()
}

/// Fails closed when running as effective `UID 0` against a non-root directory owner.
pub(super) fn verify_uid_when_root(owner_uid: u32, label: &str) -> Result<(), StoreError> {
    check_root_ownership_policy(geteuid().is_root(), owner_uid, label)
}

/// Evaluates the `UID 0` ownership policy explicitly for direct unit verification.
pub(super) fn check_root_ownership_policy(
    is_effective_root: bool,
    owner_uid: u32,
    label: &str,
) -> Result<(), StoreError> {
    if is_effective_root && owner_uid != 0 {
        return Err(StoreError::Fatal(format!(
            "refusing to operate as root on non-root-owned {label} (owner UID {owner_uid}); drop privileges first (for example `sudo -u \"$USER\" -H ...`)"
        )));
    }
    Ok(())
}

/// Applies explicit POSIX permission bits via `fchmod` (bypassing process `umask`).
pub(super) fn fchmod_fd(fd: BorrowedFd<'_>, bits: u32, label: &str) -> Result<(), StoreError> {
    let mode = rustix_mode(bits);
    fchmod(fd, mode).map_err(|error| {
        StoreError::Fatal(format!(
            "cannot set permissions `0o{bits:04o}` on `{label}`: {error}"
        ))
    })
}

/// Flushes modified file data or directory entries durably to disk, retrying on `EINTR`.
pub(super) fn fsync_fd(fd: BorrowedFd<'_>, label: &str) -> Result<(), StoreError> {
    loop {
        match fsync(fd) {
            Ok(()) => return Ok(()),
            Err(rustix::io::Errno::INTR) => {}
            Err(error) => {
                return Err(StoreError::Fatal(format!(
                    "fsync failed for `{label}`: {error}"
                )));
            }
        }
    }
}

/// Converts raw POSIX permission bits into a typed `rustix::fs::Mode`.
#[must_use]
pub(super) const fn rustix_mode(bits: u32) -> Mode {
    #[cfg(target_os = "macos")]
    #[expect(clippy::cast_possible_truncation, reason = "macOS mode_t is u16")]
    let raw = (bits & MODE_ALL_BITS_MASK) as u16;
    #[cfg(not(target_os = "macos"))]
    let raw = bits & MODE_ALL_BITS_MASK;
    Mode::from_bits_truncate(raw)
}

/// Extracts `st_mode & 0o7777` permission and special bits portably across Linux and macOS.
#[must_use]
pub(super) fn raw_mode_bits(stat: &Stat) -> u32 {
    u32::try_from(u64::from(stat.st_mode) & u64::from(MODE_ALL_BITS_MASK)).unwrap_or(0)
}

/// Extracts [`DevIno`] (`st_dev`, `st_ino`) portably across Linux and macOS.
#[must_use]
pub(super) const fn stat_dev_ino(stat: &Stat) -> DevIno {
    #[cfg(target_os = "macos")]
    #[expect(
        clippy::cast_sign_loss,
        reason = "macOS dev_t and ino_t are non-negative"
    )]
    let dev = stat.st_dev as u64;
    #[cfg(not(target_os = "macos"))]
    let dev = stat.st_dev;

    #[cfg(target_os = "macos")]
    #[expect(
        clippy::cast_sign_loss,
        reason = "macOS dev_t and ino_t are non-negative"
    )]
    let ino = stat.st_ino as u64;
    #[cfg(not(target_os = "macos"))]
    let ino = stat.st_ino;

    DevIno { dev, ino }
}

/// Reads a symlink target string via `readlinkat` without following links.
pub(super) fn readlink_target_string(
    dir_fd: BorrowedFd<'_>,
    name: &str,
    label: &str,
) -> Result<String, StoreError> {
    let raw_target = readlinkat(dir_fd, name, Vec::new())
        .map_err(|error| StoreError::Fatal(format!("cannot read symlink `{label}`: {error}")))?;
    let target = raw_target.into_string().map_err(|_| {
        StoreError::Fatal(format!("symlink target at `{label}` is not valid UTF-8"))
    })?;
    if target.contains('\0') {
        return Err(StoreError::Fatal(format!(
            "symlink target at `{label}` contains forbidden NUL byte"
        )));
    }
    Ok(target)
}

/// Returns `true` when `stat` describes a regular file (`S_ISREG`).
#[must_use]
pub(super) fn is_regular_stat(stat: &Stat) -> bool {
    FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile
}

/// Returns `true` when `stat` describes a directory (`S_ISDIR`).
#[must_use]
pub(super) fn is_dir_stat(stat: &Stat) -> bool {
    FileType::from_raw_mode(stat.st_mode) == FileType::Directory
}

/// Returns `true` when `stat` describes a symbolic link (`S_ISLNK`).
#[must_use]
pub(super) fn is_symlink_stat(stat: &Stat) -> bool {
    FileType::from_raw_mode(stat.st_mode) == FileType::Symlink
}

/// Maps `statat` lookup results distinguishing `ENOENT` from fatal kernel errors.
pub(super) fn statat_optional(
    dir_fd: impl AsFd,
    name: &str,
    label: &str,
) -> Result<Option<Stat>, StoreError> {
    match rustix::fs::statat(dir_fd, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => Ok(Some(stat)),
        Err(rustix::io::Errno::NOENT) => Ok(None),
        Err(error) => Err(StoreError::Fatal(format!("cannot stat `{label}`: {error}"))),
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;
    use std::process::Command;

    use tempfile::tempdir;

    use super::*;

    #[test]
    fn read_external_text_accepts_store_symlink_and_rejects_oversized_file() {
        let dir = tempdir().unwrap();
        let target = dir.path().join("store-file.json");
        let link = dir.path().join("external-link.json");
        let big = dir.path().join("too-big.json");
        fs::write(&target, "{\"ok\":true}\n").unwrap();
        symlink(&target, &link).unwrap();
        fs::write(&big, vec![b'a'; MAX_FILE_BYTES + 1]).unwrap();

        assert_eq!(read_external_text(&link).unwrap(), "{\"ok\":true}\n");
        assert!(read_external_text(&big).is_err());
    }

    #[test]
    fn read_external_text_rejects_fifo_without_blocking() {
        let dir = tempdir().unwrap();
        let fifo = dir.path().join("pipe.json");
        let status = Command::new("mkfifo").arg(&fifo).status().unwrap();
        assert!(status.success());
        assert!(read_external_text(&fifo).is_err());
    }

    #[test]
    fn root_ownership_policy_refuses_non_root_uid_only_when_effective_root() {
        assert!(check_root_ownership_policy(true, 1000, "home").is_err());
        assert!(check_root_ownership_policy(true, 0, "home").is_ok());
        assert!(check_root_ownership_policy(false, 1000, "home").is_ok());
    }
}
