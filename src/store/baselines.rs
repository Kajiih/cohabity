//! Read-only baseline loading and `LOCK_NB` `flock`-serialized transactional baseline storage.

use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;
use std::time::Duration;

use rustix::fd::{AsFd, BorrowedFd, OwnedFd};
use rustix::fs::{
    AtFlags, Dir, FlockOperation, Mode, OFlags, flock, fstat, mkdirat, openat, renameat, unlinkat,
};

use crate::domain::{CommitBatch, StateKey};

use super::confinement::{
    ConfinedHome, PRIVATE_DIR_MODE, StateDirLocation, ensure_confined_state_dir,
    open_existing_state_dir_read_only, open_existing_state_segment, openat_confined_dir,
};
use super::io::{
    DevIno, PRIVATE_FILE_MODE, StoreError, dup_cloexec, fchmod_fd, fsync_fd, is_regular_stat,
    is_symlink_stat, open_or_create_at, read_capped_regular_fd_with_stat, rustix_mode,
    stat_dev_ino, statat_optional, verify_uid_when_root,
};
use super::staging::{COHABITY_TMP_PREFIX, stage_and_commit_target_ops, write_staged_temp_file};

const BASELINES_DIR_NAME: &str = "baselines";
const STATE_BASELINES_SUBPATH: &str = "`<stateDir>/baselines`";
const LOCK_FILE_NAME: &str = "lock";
const STATE_LOCK_SUBPATH: &str = "`<stateDir>/lock`";
const JSON_FILE_SUFFIX: &str = ".json";
const INITIAL_LOCK_BACKOFF: Duration = Duration::from_millis(1);
const MAX_LOCK_BACKOFF: Duration = Duration::from_millis(25);
const MAX_BASELINES_MKDIR_RETRIES: usize = 8;

/// Side-effect-free view of existing persisted baselines (creates zero directories or locks).
#[derive(Debug, Default)]
pub struct ReadOnlyStore {
    raw_baselines: BTreeMap<StateKey, String>,
}

impl ReadOnlyStore {
    /// Inspects `<stateDir>/baselines` read-only, tolerating missing state dirs and `.cohabity-tmp-*` files.
    pub fn try_open(home: &ConfinedHome, location: &StateDirLocation) -> Result<Self, StoreError> {
        let Some(state_fd) = open_existing_state_dir_read_only(home, location)? else {
            return Ok(Self::default());
        };
        let Some(baselines_stat) =
            statat_optional(&state_fd, BASELINES_DIR_NAME, BASELINES_DIR_NAME)?
        else {
            return Ok(Self::default());
        };
        let baselines_fd = open_existing_state_segment(
            state_fd.as_fd(),
            BASELINES_DIR_NAME,
            &baselines_stat,
            STATE_BASELINES_SUBPATH,
            false,
        )?;
        let raw_baselines = load_baselines_from_dir(baselines_fd.as_fd(), true)?;
        Ok(Self { raw_baselines })
    }

    /// Returns raw baseline JSON strings keyed by [`StateKey`].
    #[must_use]
    pub const fn raw_baselines(&self) -> &BTreeMap<StateKey, String> {
        &self.raw_baselines
    }
}

/// Exclusive `flock`-serialized store capable of mutating targets and persisting baselines.
#[derive(Debug)]
pub struct LockedTxnStore {
    baselines_dir_fd: Rc<OwnedFd>,
    state_dev_ino: DevIno,
    baselines_dev_ino: DevIno,
    raw_baselines: BTreeMap<StateKey, String>,
    _lock_fd: OwnedFd,
}

impl LockedTxnStore {
    /// Acquires confined `<stateDir>/lock` via `LOCK_NB` backoff polling, prunes crashed temps, and loads baselines.
    pub fn acquire_locked(
        home: &ConfinedHome,
        location: &StateDirLocation,
        should_interrupt: &mut dyn FnMut() -> bool,
    ) -> Result<Self, StoreError> {
        if should_interrupt() {
            return Err(StoreError::Interrupted);
        }
        let state_fd = ensure_confined_state_dir(home, location)?;
        let state_stat = fstat(&state_fd)
            .map_err(|error| StoreError::Fatal(format!("cannot fstat `<stateDir>`: {error}")))?;
        let state_dev_ino = stat_dev_ino(&state_stat);

        let lock_fd = open_confined_lock_file(state_fd.as_fd())?;
        acquire_flock_nonblocking(&lock_fd, should_interrupt)?;

        let baselines_dir_fd = ensure_baselines_dir(state_fd.as_fd())?;
        let baselines_stat = fstat(&baselines_dir_fd).map_err(|error| {
            StoreError::Fatal(format!("cannot fstat `<stateDir>/baselines`: {error}"))
        })?;
        let baselines_dev_ino = stat_dev_ino(&baselines_stat);
        let raw_baselines = load_baselines_from_dir(baselines_dir_fd.as_fd(), false)?;

        Ok(Self {
            baselines_dir_fd: Rc::new(baselines_dir_fd),
            state_dev_ino,
            baselines_dev_ino,
            raw_baselines,
            _lock_fd: lock_fd,
        })
    }

    /// Returns raw baseline JSON strings loaded under the active lock.
    #[must_use]
    pub const fn raw_baselines(&self) -> &BTreeMap<StateKey, String> {
        &self.raw_baselines
    }

    /// Commits target ops atomically, then persists `baseline_upserts` before `(dev, ino)`-guarded `baseline_removals`.
    pub fn commit(
        &self,
        home: &ConfinedHome,
        batch: &CommitBatch,
        should_interrupt: &mut dyn FnMut() -> bool,
    ) -> Result<(), StoreError> {
        if batch.is_empty() {
            return Ok(());
        }
        let forbidden_state_dirs = [self.state_dev_ino, self.baselines_dev_ino];
        stage_and_commit_target_ops(
            home,
            &batch.target_ops,
            &forbidden_state_dirs,
            should_interrupt,
        )?;

        let mut upserted_dev_inos = BTreeSet::new();
        for upsert in &batch.baseline_upserts {
            let final_name = baseline_filename(&upsert.state_key);
            let mut guard = write_staged_temp_file(
                Rc::clone(&self.baselines_dir_fd),
                &upsert.encoded_bytes,
                PRIVATE_FILE_MODE,
                &final_name,
            )?;
            renameat(
                self.baselines_dir_fd.as_ref(),
                guard.temp_name(),
                self.baselines_dir_fd.as_ref(),
                &final_name,
            )
            .map_err(|error| {
                StoreError::Fatal(format!("cannot persist baseline `{final_name}`: {error}"))
            })?;
            guard.disarm();
            if let Some(written_stat) =
                statat_optional(self.baselines_dir_fd.as_ref(), &final_name, &final_name)?
            {
                upserted_dev_inos.insert(stat_dev_ino(&written_stat));
            }
        }
        if !batch.baseline_upserts.is_empty() {
            fsync_fd(self.baselines_dir_fd.as_fd(), BASELINES_DIR_NAME)?;
        }

        let mut removed_any = false;
        for removed_key in &batch.baseline_removals {
            let target_name = baseline_filename(removed_key);
            let Some(existing_stat) =
                statat_optional(self.baselines_dir_fd.as_ref(), &target_name, &target_name)?
            else {
                continue;
            };
            if upserted_dev_inos.contains(&stat_dev_ino(&existing_stat)) {
                continue;
            }
            if is_symlink_stat(&existing_stat) || !is_regular_stat(&existing_stat) {
                return Err(StoreError::Fatal(format!(
                    "refusing to unlink non-regular baseline `{target_name}`"
                )));
            }
            verify_uid_when_root(existing_stat.st_uid, &target_name)?;
            unlinkat(
                self.baselines_dir_fd.as_ref(),
                &target_name,
                AtFlags::empty(),
            )
            .map_err(|error| {
                StoreError::Fatal(format!("cannot remove baseline `{target_name}`: {error}"))
            })?;
            removed_any = true;
        }
        if removed_any {
            fsync_fd(self.baselines_dir_fd.as_fd(), BASELINES_DIR_NAME)?;
        }

        Ok(())
    }
}

fn open_confined_lock_file(state_fd: BorrowedFd<'_>) -> Result<OwnedFd, StoreError> {
    if let Some(existing_stat) = statat_optional(state_fd, LOCK_FILE_NAME, LOCK_FILE_NAME)? {
        if is_symlink_stat(&existing_stat) || !is_regular_stat(&existing_stat) {
            return Err(StoreError::Fatal(format!(
                "{STATE_LOCK_SUBPATH} must be a non-symlink regular file"
            )));
        }
        verify_uid_when_root(existing_stat.st_uid, STATE_LOCK_SUBPATH)?;
    }
    let lock_fd = open_or_create_at(
        state_fd,
        LOCK_FILE_NAME,
        OFlags::RDWR | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        PRIVATE_FILE_MODE,
    )
    .map_err(|error| StoreError::Fatal(format!("cannot open {STATE_LOCK_SUBPATH}: {error}")))?;
    let stat = fstat(&lock_fd).map_err(|error| {
        StoreError::Fatal(format!("cannot fstat {STATE_LOCK_SUBPATH}: {error}"))
    })?;
    if !is_regular_stat(&stat) {
        return Err(StoreError::Fatal(format!(
            "{STATE_LOCK_SUBPATH} must be a regular file"
        )));
    }
    verify_uid_when_root(stat.st_uid, STATE_LOCK_SUBPATH)?;
    fchmod_fd(lock_fd.as_fd(), PRIVATE_FILE_MODE, LOCK_FILE_NAME)?;
    Ok(lock_fd)
}

fn acquire_flock_nonblocking(
    lock_fd: &OwnedFd,
    should_interrupt: &mut dyn FnMut() -> bool,
) -> Result<(), StoreError> {
    let mut backoff = INITIAL_LOCK_BACKOFF;
    let max_backoff = MAX_LOCK_BACKOFF;
    loop {
        if should_interrupt() {
            return Err(StoreError::Interrupted);
        }
        match flock(lock_fd, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => return Ok(()),
            Err(rustix::io::Errno::INTR) => {}
            Err(rustix::io::Errno::WOULDBLOCK) => {
                std::thread::sleep(backoff);
                backoff = (backoff * 2).min(max_backoff);
            }
            Err(error) => {
                return Err(StoreError::Fatal(format!(
                    "cannot lock `<stateDir>/lock`: {error}"
                )));
            }
        }
    }
}

fn baseline_filename(state_key: &StateKey) -> String {
    format!("{}{JSON_FILE_SUFFIX}", state_key.as_str())
}

fn ensure_baselines_dir(state_fd: BorrowedFd<'_>) -> Result<OwnedFd, StoreError> {
    for _ in 0..MAX_BASELINES_MKDIR_RETRIES {
        match statat_optional(state_fd, BASELINES_DIR_NAME, BASELINES_DIR_NAME)? {
            None => match mkdirat(state_fd, BASELINES_DIR_NAME, rustix_mode(PRIVATE_DIR_MODE)) {
                Ok(()) => {
                    let created = openat_confined_dir(state_fd, BASELINES_DIR_NAME)?;
                    fchmod_fd(created.as_fd(), PRIVATE_DIR_MODE, BASELINES_DIR_NAME)?;
                    fsync_fd(state_fd, "<stateDir>")?;
                    return Ok(created);
                }
                Err(rustix::io::Errno::EXIST) => {}
                Err(error) => {
                    return Err(StoreError::Fatal(format!(
                        "cannot create `<stateDir>/baselines`: {error}"
                    )));
                }
            },
            Some(stat) => {
                return open_existing_state_segment(
                    state_fd,
                    BASELINES_DIR_NAME,
                    &stat,
                    STATE_BASELINES_SUBPATH,
                    true,
                );
            }
        }
    }
    Err(StoreError::Fatal(
        "concurrent creation prevented opening `<stateDir>/baselines`".to_owned(),
    ))
}

fn load_baselines_from_dir(
    baselines_fd: BorrowedFd<'_>,
    read_only_mode: bool,
) -> Result<BTreeMap<StateKey, String>, StoreError> {
    let dup_fd = dup_cloexec(baselines_fd, BASELINES_DIR_NAME)?;
    let mut dir = Dir::new(dup_fd)
        .map_err(|error| StoreError::Fatal(format!("cannot enumerate baselines dir: {error}")))?;

    let mut entry_names = Vec::new();
    for entry_result in &mut dir {
        let entry = entry_result
            .map_err(|error| StoreError::Fatal(format!("cannot read baselines entry: {error}")))?;
        let name = entry.file_name().to_str().map_err(|_| {
            StoreError::Fatal("baselines directory contains non-UTF-8 filename".to_owned())
        })?;
        if name == "." || name == ".." {
            continue;
        }
        entry_names.push(name.to_owned());
    }

    let mut loaded = BTreeMap::new();
    for name in entry_names {
        if name.starts_with(COHABITY_TMP_PREFIX) {
            handle_tmp_baseline_entry(baselines_fd, &name, read_only_mode)?;
            continue;
        }
        let Some(stem) = name.strip_suffix(JSON_FILE_SUFFIX) else {
            return Err(StoreError::Fatal(format!(
                "unexpected non-JSON entry `{name}` inside `<stateDir>/baselines`"
            )));
        };
        let state_key = StateKey::parse(stem).map_err(|error| {
            StoreError::Fatal(format!("invalid baseline filename `{name}`: {error}"))
        })?;
        let Some(stat) = statat_optional(baselines_fd, &name, &name)? else {
            if read_only_mode {
                continue;
            }
            return Err(StoreError::Fatal(format!(
                "baseline `{name}` disappeared under lock"
            )));
        };
        if is_symlink_stat(&stat) || !is_regular_stat(&stat) {
            return Err(StoreError::Fatal(format!(
                "refusing non-regular baseline entry `{name}`"
            )));
        }
        verify_uid_when_root(stat.st_uid, &name)?;

        let file_fd = match openat(
            baselines_fd,
            &name,
            OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::NOENT) if read_only_mode => continue,
            Err(error) => {
                return Err(StoreError::Fatal(format!(
                    "cannot open baseline `{name}`: {error}"
                )));
            }
        };
        let open_stat = fstat(&file_fd).map_err(|error| {
            StoreError::Fatal(format!("cannot fstat baseline `{name}`: {error}"))
        })?;
        verify_uid_when_root(open_stat.st_uid, &name)?;
        let bytes = read_capped_regular_fd_with_stat(file_fd, &open_stat, &name)?;
        let content = String::from_utf8(bytes)
            .map_err(|_| StoreError::Fatal(format!("baseline `{name}` is not valid UTF-8")))?;
        loaded.insert(state_key, content);
    }

    Ok(loaded)
}

fn handle_tmp_baseline_entry(
    baselines_fd: BorrowedFd<'_>,
    name: &str,
    read_only_mode: bool,
) -> Result<(), StoreError> {
    let Some(stat) = statat_optional(baselines_fd, name, name)? else {
        return Ok(());
    };
    if is_symlink_stat(&stat) || !is_regular_stat(&stat) {
        return Err(StoreError::Fatal(format!(
            "refusing non-regular temp entry `{name}` inside `<stateDir>/baselines`"
        )));
    }
    verify_uid_when_root(stat.st_uid, name)?;
    if !read_only_mode {
        unlinkat(baselines_fd, name, AtFlags::empty()).map_err(|error| {
            StoreError::Fatal(format!("cannot prune leftover temp `{name}`: {error}"))
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::{PermissionsExt as _, symlink};
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::sync::Barrier;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tempfile::tempdir;

    use super::*;
    use crate::domain::BaselineWrite;
    use crate::store::confinement::{classify_state_dir, verify_home_dir};

    struct TestWorkspace {
        root: tempfile::TempDir,
        home_dir: PathBuf,
        state_dir: PathBuf,
        location: StateDirLocation,
        confined: ConfinedHome,
    }

    #[test]
    fn read_only_store_skips_temps_and_rejects_symlinked_baseline() {
        let workspace = setup_workspace();
        let baselines_dir = workspace.state_dir.join("baselines");
        fs::create_dir_all(&baselines_dir).unwrap();
        fs::write(baselines_dir.join(".cohabity-tmp-1"), "{}").unwrap();
        fs::write(baselines_dir.join("app.json"), "{\"ok\":1}").unwrap();

        let loaded = ReadOnlyStore::try_open(&workspace.confined, &workspace.location).unwrap();
        symlink(
            baselines_dir.join("app.json"),
            baselines_dir.join("bad.json"),
        )
        .unwrap();

        assert_eq!(loaded.raw_baselines().len(), 1);
        assert!(ReadOnlyStore::try_open(&workspace.confined, &workspace.location).is_err());
    }

    #[test]
    fn read_only_store_skips_absent_state_dir_without_creating_directories() {
        let workspace = setup_workspace();
        let state_dir = workspace.home_dir.join(".local/state/cohabity");
        let location = classify_state_dir(&workspace.confined, &state_dir).unwrap();

        let store = ReadOnlyStore::try_open(&workspace.confined, &location).unwrap();
        assert!(store.raw_baselines().is_empty());
        assert!(!workspace.home_dir.join(".local").exists());
    }

    #[test]
    fn stores_reject_symlinked_under_home_and_external_state_dirs() {
        let workspace = setup_workspace();
        let real_state = workspace.root.path().join("real_state");
        let under_home_link = workspace.home_dir.join("linked_state");
        let external_link = workspace.root.path().join("external_linked_state");
        fs::create_dir(&real_state).unwrap();
        symlink(&real_state, &under_home_link).unwrap();
        symlink(&real_state, &external_link).unwrap();
        let under_home_loc = classify_state_dir(&workspace.confined, &under_home_link).unwrap();
        let external_loc = classify_state_dir(&workspace.confined, &external_link).unwrap();

        assert!(ReadOnlyStore::try_open(&workspace.confined, &under_home_loc).is_err());
        assert!(ReadOnlyStore::try_open(&workspace.confined, &external_loc).is_err());
        assert!(
            LockedTxnStore::acquire_locked(&workspace.confined, &under_home_loc, &mut || false)
                .is_err()
        );
        assert!(
            LockedTxnStore::acquire_locked(&workspace.confined, &external_loc, &mut || false)
                .is_err()
        );
    }

    #[test]
    fn locked_txn_store_enforces_modes_prunes_temps_and_guards_upserts_from_removals() {
        let workspace = setup_workspace();
        let baselines_dir = workspace.state_dir.join("baselines");
        fs::create_dir_all(&baselines_dir).unwrap();
        fs::write(baselines_dir.join(".cohabity-tmp-stale"), "{}").unwrap();

        let txn =
            LockedTxnStore::acquire_locked(&workspace.confined, &workspace.location, &mut || false)
                .unwrap();
        let app_key = StateKey::parse("app").unwrap();
        let batch = CommitBatch {
            target_ops: Vec::new(),
            baseline_upserts: vec![BaselineWrite {
                state_key: app_key.clone(),
                encoded_bytes: b"{\"v\":1}\n".to_vec(),
            }],
            baseline_removals: vec![app_key],
        };
        txn.commit(&workspace.confined, &batch, &mut || false)
            .unwrap();

        assert!(!baselines_dir.join(".cohabity-tmp-stale").exists());
        assert_eq!(
            fs::metadata(&baselines_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(baselines_dir.join("app.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            fs::read_to_string(baselines_dir.join("app.json")).unwrap(),
            "{\"v\":1}\n"
        );
    }

    #[test]
    fn contended_nonblocking_lock_cancels_cleanly_on_interrupt() {
        let workspace = setup_workspace();
        fs::create_dir_all(&workspace.state_dir).unwrap();
        let lock_path = workspace.state_dir.join("lock");

        let ready = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));
        let holder_ready = Arc::clone(&ready);
        let holder_release = Arc::clone(&release);
        let holder = std::thread::spawn(move || {
            let file = fs::OpenOptions::new()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .open(&lock_path)
                .unwrap();
            flock(&file, FlockOperation::NonBlockingLockExclusive).unwrap();
            holder_ready.wait();
            holder_release.wait();
        });

        ready.wait();
        let polls = AtomicUsize::new(0);
        let result =
            LockedTxnStore::acquire_locked(&workspace.confined, &workspace.location, &mut || {
                polls.fetch_add(1, Ordering::Relaxed) >= 2
            });
        release.wait();
        holder.join().unwrap();

        assert!(matches!(result, Err(StoreError::Interrupted)));
        assert!(polls.load(Ordering::Relaxed) >= 2);
    }

    #[test]
    fn concurrent_cold_starts_create_state_dir_and_lock_without_spurious_failures() {
        // Each round races first creation of a fresh state directory and its lock file.
        // Darwin's create-or-open race (see `store::io::open_or_create_at`) only shows under
        // real overlap, so many rounds are needed for this to catch a regression reliably.
        const ROUNDS: usize = 32;
        const WORKERS: usize = 8;
        let workspace = setup_workspace();
        let state_dirs: Vec<PathBuf> = (0..ROUNDS)
            .map(|round| workspace.state_dir.join(format!("round-{round}/a/b/state")))
            .collect();

        let failures: Vec<String> = state_dirs
            .iter()
            .flat_map(|state_dir| {
                run_parallel_acquire_locked(&workspace.home_dir, state_dir, WORKERS)
            })
            .collect();
        let modes: Vec<u32> = state_dirs
            .iter()
            .map(|state_dir| fs::metadata(state_dir).unwrap().permissions().mode() & 0o777)
            .collect();

        assert_eq!(failures, Vec::<String>::new());
        assert_eq!(modes, vec![0o700; ROUNDS]);
    }

    fn run_parallel_acquire_locked(
        home_dir: &Path,
        state_dir: &Path,
        workers: usize,
    ) -> Vec<String> {
        let barrier = Arc::new(Barrier::new(workers));
        std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(workers);
            for _ in 0..workers {
                let start = Arc::clone(&barrier);
                handles.push(scope.spawn(move || {
                    let confined = verify_home_dir(home_dir).unwrap();
                    let location = classify_state_dir(&confined, state_dir).unwrap();
                    start.wait();
                    LockedTxnStore::acquire_locked(&confined, &location, &mut || false)
                        .err()
                        .map(|error| error.to_string())
                }));
            }
            handles
                .into_iter()
                .filter_map(|handle| handle.join().unwrap())
                .collect()
        })
    }

    fn setup_workspace() -> TestWorkspace {
        let root = tempdir().unwrap();
        let home_dir = root.path().join("home");
        let state_dir = root.path().join("state");
        fs::create_dir(&home_dir).unwrap();
        let confined = verify_home_dir(&home_dir).unwrap();
        let location = classify_state_dir(&confined, &state_dir).unwrap();
        TestWorkspace {
            root,
            home_dir,
            state_dir,
            location,
            confined,
        }
    }
}
