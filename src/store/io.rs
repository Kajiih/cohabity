//! Low-level `rustix` regular-file reads, hashing, permissions, `fsync`, and `UID 0` safety guards.

use std::fs::{self, File};
use std::io::Read as _;
use std::path::Path;

use rustix::fd::{AsFd, BorrowedFd, OwnedFd};
use rustix::fs::{
    AtFlags, FileType, Mode, OFlags, Stat, fchmod, fstat, fsync, open, openat, readlinkat,
};
use rustix::process::geteuid;
use sha2::{Digest as _, Sha256};

use crate::domain::{DevIno, ObservedMode};

use super::txn::{IoFault, TargetCommitFault};

/// Maximum bytes read from any single configuration, manifest, or baseline file (`16 MiB`).
pub(super) const MAX_FILE_BYTES: usize = 16 * 1024 * 1024;
pub(super) const PRIVATE_FILE_MODE: u32 = 0o600;
const MODE_ALL_BITS_MASK: u32 = 0o7777;
/// Open-then-create rounds before [`open_or_create_at`] gives up on a name that another
/// process keeps creating and removing.
const MAX_OPEN_OR_CREATE_ROUNDS: usize = 8;

/// Capped regular-file read error distinguishing size-cap growth from other I/O faults.
pub(super) enum ReadCappedError {
    /// File exceeded `MAX_FILE_BYTES` (fatal I/O on inspection, retryable `Conflict` during CAS).
    TooLarge(String),
    /// Non-regular file or underlying read error.
    Fault(IoFault),
}

impl ReadCappedError {
    pub(super) fn into_io_fault(self) -> IoFault {
        match self {
            Self::TooLarge(message) => IoFault::new(message),
            Self::Fault(fault) => fault,
        }
    }

    pub(super) fn into_cas_fault(self) -> TargetCommitFault {
        match self {
            Self::TooLarge(message) => TargetCommitFault::conflict(format!(
                "concurrent modification grew file beyond limit: {message}"
            )),
            Self::Fault(fault) => TargetCommitFault::Io(fault),
        }
    }
}

/// Result of probing an external manifest or config input without blocking on special files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExternalFileProbe {
    /// Path (or an ancestor directory) does not exist.
    Missing,
    /// Path is a dangling symbolic link.
    BrokenSymlink,
    /// Path resolves to a directory, FIFO, socket, or other non-regular file.
    NotRegularFile,
    /// Regular UTF-8 file safely read within the `16 MiB` size cap.
    Readable(String),
    /// Path could not be inspected or read (permissions, invalid UTF-8, `> 16 MiB`, loop).
    Unreadable(IoFault),
}

/// Probes and reads an external UTF-8 file (allowing store symlinks) without blocking on FIFOs.
#[must_use]
pub fn probe_external_file(path: &Path) -> ExternalFileProbe {
    let label = path.display().to_string();
    let link_meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return ExternalFileProbe::Missing;
        }
        Err(error) => {
            return ExternalFileProbe::Unreadable(IoFault::new(format!(
                "cannot inspect external file `{label}`: {error}"
            )));
        }
    };

    let target_meta = if link_meta.file_type().is_symlink() {
        match fs::metadata(path) {
            Ok(meta) => meta,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                return ExternalFileProbe::BrokenSymlink;
            }
            Err(error) => {
                return ExternalFileProbe::Unreadable(IoFault::new(format!(
                    "cannot stat external file `{label}`: {error}"
                )));
            }
        }
    } else {
        link_meta
    };

    if !target_meta.is_file() {
        return ExternalFileProbe::NotRegularFile;
    }

    match read_regular_after_stat(path, &target_meta, &label) {
        Ok(text) => ExternalFileProbe::Readable(text),
        Err(fault) => ExternalFileProbe::Unreadable(fault),
    }
}

/// Safely reads an external UTF-8 configuration or manifest file allowing Tier-1 store symlinks.
pub fn read_external_text(path: &Path) -> Result<String, IoFault> {
    let label = path.display().to_string();
    let initial_metadata = fs::metadata(path)
        .map_err(|error| IoFault::new(format!("cannot stat external file `{label}`: {error}")))?;
    if !initial_metadata.is_file() {
        return Err(IoFault::new(format!(
            "external input `{label}` is not a regular file"
        )));
    }
    read_regular_after_stat(path, &initial_metadata, &label)
}

/// Duplicates `fd` atomically with `FD_CLOEXEC` set (`F_DUPFD_CLOEXEC`).
pub(super) fn dup_cloexec(fd: BorrowedFd<'_>, label: &str) -> Result<OwnedFd, IoFault> {
    fd.try_clone_to_owned()
        .map_err(|error| IoFault::new(format!("cannot duplicate fd for `{label}`: {error}")))
}

/// Reads an open descriptor against a previously obtained [`Stat`] without re-issuing `fstat`.
pub(super) fn read_capped_regular_fd_with_stat(
    owned_fd: OwnedFd,
    stat: &Stat,
    label: &str,
) -> Result<Vec<u8>, ReadCappedError> {
    let mut file = File::from(owned_fd);
    read_capped_regular_file(&mut file, stat, label)
}

/// Reads an open [`File`] after verifying `S_ISREG` and enforcing the `16 MiB` ceiling.
pub(super) fn read_capped_regular_file(
    file: &mut File,
    stat: &Stat,
    label: &str,
) -> Result<Vec<u8>, ReadCappedError> {
    if !is_regular_stat(stat) {
        return Err(ReadCappedError::Fault(IoFault::new(format!(
            "`{label}` is not a regular file"
        ))));
    }
    let reported_size = u64::try_from(stat.st_size).unwrap_or(0);
    if reported_size > MAX_FILE_BYTES as u64 {
        return Err(ReadCappedError::TooLarge(format!(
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
        .map_err(|error| {
            ReadCappedError::Fault(IoFault::new(format!("cannot read `{label}`: {error}")))
        })?;
    if bytes.len() > MAX_FILE_BYTES {
        return Err(ReadCappedError::TooLarge(format!(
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
pub(super) fn verify_uid_when_root(owner_uid: u32, label: &str) -> Result<(), IoFault> {
    check_root_ownership_policy(geteuid().is_root(), owner_uid, label)
}

/// Evaluates the `UID 0` ownership policy explicitly for direct unit verification.
pub(super) fn check_root_ownership_policy(
    is_effective_root: bool,
    owner_uid: u32,
    label: &str,
) -> Result<(), IoFault> {
    if is_effective_root && owner_uid != 0 {
        return Err(IoFault::new(format!(
            "refusing to operate as root on non-root-owned {label} (owner UID {owner_uid}); drop privileges first (for example `sudo -u \"$USER\" -H ...`)"
        )));
    }
    Ok(())
}

/// Applies explicit POSIX permission bits via `fchmod` (bypassing process `umask`).
pub(super) fn fchmod_fd(fd: BorrowedFd<'_>, bits: u32, label: &str) -> Result<(), IoFault> {
    let mode = rustix_mode(bits);
    fchmod(fd, mode).map_err(|error| {
        IoFault::new(format!(
            "cannot set permissions `0o{bits:04o}` on `{label}`: {error}"
        ))
    })
}

/// Flushes modified file data or directory entries durably to disk, retrying on `EINTR`.
pub(super) fn fsync_fd(fd: BorrowedFd<'_>, label: &str) -> Result<(), IoFault> {
    loop {
        match fsync(fd) {
            Ok(()) => return Ok(()),
            Err(rustix::io::Errno::INTR) => {}
            Err(error) => {
                return Err(IoFault::new(format!("fsync failed for `{label}`: {error}")));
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

/// Extracts [`ObservedMode`] (`st_mode & 0o7777`) portably across Linux and macOS.
#[must_use]
pub(super) fn observed_mode(stat: &Stat) -> ObservedMode {
    ObservedMode::from_raw(raw_mode_bits(stat))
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
) -> Result<String, IoFault> {
    let raw_target = readlinkat(dir_fd, name, Vec::new())
        .map_err(|error| IoFault::new(format!("cannot read symlink `{label}`: {error}")))?;
    let target = raw_target
        .into_string()
        .map_err(|_| IoFault::new(format!("symlink target at `{label}` is not valid UTF-8")))?;
    if target.contains('\0') {
        return Err(IoFault::new(format!(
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
) -> Result<Option<Stat>, IoFault> {
    match rustix::fs::statat(dir_fd, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => Ok(Some(stat)),
        Err(rustix::io::Errno::NOENT) => Ok(None),
        Err(error) => Err(IoFault::new(format!("cannot stat `{label}`: {error}"))),
    }
}

/// Opens `name` under `dir_fd` with `flags`, creating it with `mode` bits when absent.
///
/// Create-or-open is a plain `openat` followed, only when the name is absent, by an
/// exclusive `openat(O_CREAT | O_EXCL)`, never a single non-exclusive `openat(O_CREAT)`.
/// Darwin answers that combined call with a spurious `ENOENT` when several callers create
/// the same name at once, while it answers both split calls correctly. `flags` (access
/// mode, `O_NOFOLLOW`, `O_NONBLOCK`, `O_CLOEXEC`) apply to both calls, so a symlink at
/// `name` still fails with `ELOOP` under `O_NOFOLLOW`.
///
/// # Upstream bug
///
/// The split works around a Darwin kernel defect, reported to Apple as `FB24592276` and
/// `FB25197270` and tracked in [golang/go#81246] with a C reproducer and runner matrix in
/// [Soph/macos-openat-enoent]. Once every supported macOS release ships a fix, this can
/// return to a single `openat(O_CREAT)`. Before removing the split, confirm that
/// `concurrent_cold_starts_create_state_dir_and_lock_without_spurious_failures` in
/// `store::baselines` passes on macOS CI with a plain `openat(O_CREAT)`.
///
/// [golang/go#81246]: https://github.com/golang/go/issues/81246
/// [Soph/macos-openat-enoent]: https://github.com/Soph/macos-openat-enoent
pub(super) fn open_or_create_at(
    dir_fd: BorrowedFd<'_>,
    name: &str,
    flags: OFlags,
    mode: u32,
) -> rustix::io::Result<OwnedFd> {
    for _ in 0..MAX_OPEN_OR_CREATE_ROUNDS {
        match openat(dir_fd, name, flags, Mode::empty()) {
            Err(rustix::io::Errno::NOENT) => {}
            opened => return opened,
        }
        // `EEXIST` means another caller created `name` after the open above; open it next round.
        match openat(
            dir_fd,
            name,
            flags | OFlags::CREATE | OFlags::EXCL,
            rustix_mode(mode),
        ) {
            Err(rustix::io::Errno::EXIST) => {}
            created => return created,
        }
    }
    Err(rustix::io::Errno::NOENT)
}

fn read_regular_after_stat(
    path: &Path,
    metadata: &fs::Metadata,
    label: &str,
) -> Result<String, IoFault> {
    if metadata.len() > MAX_FILE_BYTES as u64 {
        return Err(IoFault::new(format!(
            "external input `{label}` exceeds maximum {MAX_FILE_BYTES}-byte limit"
        )));
    }
    open_and_read_external_text(path, label)
}

fn open_and_read_external_text(path: &Path, label: &str) -> Result<String, IoFault> {
    let owned_fd = open(
        path,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|error| IoFault::new(format!("cannot open `{label}`: {error}")))?;
    let stat = fstat(&owned_fd)
        .map_err(|error| IoFault::new(format!("cannot fstat `{label}`: {error}")))?;
    let bytes = read_capped_regular_fd_with_stat(owned_fd, &stat, label)
        .map_err(ReadCappedError::into_io_fault)?;
    String::from_utf8(bytes)
        .map_err(|_| IoFault::new(format!("external file `{label}` is not valid UTF-8")))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;
    use std::process::Command;

    use tempfile::tempdir;

    use super::*;

    #[test]
    fn probe_external_file_distinguishes_missing_broken_symlink_directory_and_readable() {
        let dir = tempdir().unwrap();
        let missing = dir.path().join("absent.json");
        let broken_link = dir.path().join("broken.json");
        symlink(dir.path().join("nowhere.json"), &broken_link).unwrap();
        let regular = dir.path().join("ok.json");
        fs::write(&regular, "{}\n").unwrap();

        assert_eq!(probe_external_file(&missing), ExternalFileProbe::Missing);
        assert_eq!(
            probe_external_file(&broken_link),
            ExternalFileProbe::BrokenSymlink
        );
        assert_eq!(
            probe_external_file(dir.path()),
            ExternalFileProbe::NotRegularFile
        );
        assert_eq!(
            probe_external_file(&regular),
            ExternalFileProbe::Readable("{}\n".to_owned())
        );
    }

    #[test]
    fn probe_external_file_handles_valid_symlink_fifo_and_invalid_utf8() {
        let dir = tempdir().unwrap();
        let target = dir.path().join("store.json");
        let valid_link = dir.path().join("store-link.json");
        let fifo = dir.path().join("manifest.fifo");
        let bad_utf8 = dir.path().join("bad-utf8.json");
        fs::write(&target, "{\"ok\":1}\n").unwrap();
        symlink(&target, &valid_link).unwrap();
        let mkfifo_status = Command::new("mkfifo").arg(&fifo).status().unwrap();
        fs::write(&bad_utf8, [0xFF, 0xFE]).unwrap();

        assert!(mkfifo_status.success());
        assert_eq!(
            probe_external_file(&valid_link),
            ExternalFileProbe::Readable("{\"ok\":1}\n".to_owned())
        );
        assert_eq!(
            probe_external_file(&fifo),
            ExternalFileProbe::NotRegularFile
        );
        assert!(matches!(
            probe_external_file(&bad_utf8),
            ExternalFileProbe::Unreadable(_)
        ));
    }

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

    const OPEN_FLAGS: OFlags = OFlags::RDWR.union(OFlags::NOFOLLOW).union(OFlags::CLOEXEC);

    fn open_dir(path: &Path) -> OwnedFd {
        open(
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap()
    }

    #[test]
    fn open_or_create_at_creates_an_absent_regular_file() {
        let dir = tempdir().unwrap();
        let dir_fd = open_dir(dir.path());

        let created = open_or_create_at(dir_fd.as_fd(), "absent", OPEN_FLAGS, PRIVATE_FILE_MODE);

        assert!(is_regular_stat(&fstat(created.unwrap()).unwrap()));
        assert_eq!(
            fs::read(dir.path().join("absent")).unwrap(),
            Vec::<u8>::new()
        );
    }

    #[test]
    fn open_or_create_at_opens_an_existing_file_without_truncating_it() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("existing");
        fs::write(&path, "kept").unwrap();
        let dir_fd = open_dir(dir.path());

        let opened = open_or_create_at(dir_fd.as_fd(), "existing", OPEN_FLAGS, PRIVATE_FILE_MODE);

        assert_eq!(
            stat_dev_ino(&fstat(opened.unwrap()).unwrap()),
            stat_dev_ino(&rustix::fs::stat(&path).unwrap())
        );
        assert_eq!(fs::read_to_string(&path).unwrap(), "kept");
    }

    #[test]
    fn open_or_create_at_refuses_a_symlink_under_nofollow() {
        let dir = tempdir().unwrap();
        let target = dir.path().join("link-target");
        fs::write(&target, "untouched").unwrap();
        symlink(&target, dir.path().join("link")).unwrap();
        let dir_fd = open_dir(dir.path());

        let linked = open_or_create_at(dir_fd.as_fd(), "link", OPEN_FLAGS, PRIVATE_FILE_MODE);

        assert_eq!(linked.err(), Some(rustix::io::Errno::LOOP));
        assert_eq!(fs::read_to_string(&target).unwrap(), "untouched");
    }
}
