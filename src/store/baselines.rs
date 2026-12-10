//! Read-only baseline loading and `LOCK_NB` `flock`-serialized transactional baseline storage.

use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;
use std::time::Duration;

use rustix::fd::{AsFd, BorrowedFd, OwnedFd};
use rustix::fs::{
    AtFlags, Dir, FlockOperation, Mode, OFlags, flock, fstat, openat, renameat, unlinkat,
};

use crate::domain::{Cancel, DevIno, StateKey};

use super::confinement::{
    ConfinedHome, PRIVATE_DIR_MODE, StateDirLocation, enforce_private_dir_mode,
    ensure_confined_state_dir, open_existing_state_dir_read_only, verify_dir_not_home,
    walk_strict_nofollow_segments,
};
use super::io::{
    PRIVATE_FILE_MODE, ReadCappedError, dup_cloexec, fchmod_fd, fsync_fd, is_regular_stat,
    open_or_create_at, raw_mode_bits, read_capped_regular_fd_with_stat, stat_dev_ino,
    statat_optional, verify_uid_when_root,
};
use super::staging::{
    COHABITY_TMP_PREFIX, StagedTempFile, stage_and_commit_target_ops, write_staged_temp_file,
};
use super::txn::{
    BaselineMutation, BaselineProgress, BaselineWrite, CommitBatch, CommitFailure, IoFault,
    RemovalOutcome, RemoveFailurePoint, TxnError, UpsertFailurePoint,
};

const BASELINES_DIR_NAME: &str = "baselines";
const STATE_BASELINES_SUBPATH: &str = "`<stateDir>/baselines`";
const LOCK_FILE_NAME: &str = "lock";
const STATE_LOCK_SUBPATH: &str = "`<stateDir>/lock`";
const JSON_FILE_SUFFIX: &str = ".json";
const INITIAL_LOCK_BACKOFF: Duration = Duration::from_millis(1);
const MAX_LOCK_BACKOFF: Duration = Duration::from_millis(25);
const MAX_LOCK_REVERIFY_ROUNDS: usize = 8;

/// Side-effect-free view of existing persisted baselines (creates zero directories or locks).
#[derive(Debug, Default)]
pub struct ReadOnlyStore {
    raw_baselines: BTreeMap<StateKey, String>,
}

impl ReadOnlyStore {
    /// Inspects `<stateDir>/baselines` read-only, tolerating missing state dirs and `.cohabity-tmp-*` files.
    pub fn try_open(home: &ConfinedHome, location: &StateDirLocation) -> Result<Self, IoFault> {
        let Some(state) = open_existing_state_dir_read_only(home, location)? else {
            return Ok(Self::default());
        };
        let Some(baselines_fd) =
            walk_strict_nofollow_segments(state.dir_fd.as_fd(), &[BASELINES_DIR_NAME], None)?
        else {
            return Ok(Self::default());
        };
        let _ = verify_dir_not_home(
            baselines_fd.as_fd(),
            home.dev_ino(),
            STATE_BASELINES_SUBPATH,
        )?;
        let raw_baselines =
            load_baselines_from_dir(baselines_fd.as_fd(), BaselineLoadMode::ReadOnly)?;
        Ok(Self { raw_baselines })
    }

    /// Returns raw baseline JSON strings keyed by [`StateKey`].
    #[must_use]
    pub const fn raw_baselines(&self) -> &BTreeMap<StateKey, String> {
        &self.raw_baselines
    }
}

/// Exclusive `flock`-serialized store bound to one [`ConfinedHome`] for a single atomic commit.
#[derive(Debug)]
pub struct LockedTxnStore<'home> {
    home: &'home ConfinedHome,
    baselines_dir_fd: Rc<OwnedFd>,
    state_dev_ino: DevIno,
    baselines_dev_ino: DevIno,
    raw_baselines: BTreeMap<StateKey, String>,
    _lock_fd: OwnedFd,
}

impl<'home> LockedTxnStore<'home> {
    /// Acquires confined `<stateDir>/lock` via `LOCK_NB` backoff polling, prunes crashed temps, and loads baselines.
    pub fn acquire_locked(
        home: &'home ConfinedHome,
        location: &StateDirLocation,
        cancel: &dyn Cancel,
    ) -> Result<Self, TxnError> {
        cancel.checkpoint()?;
        let state = ensure_confined_state_dir(home, location)?;
        let lock_fd = open_and_lock_file(state.dir_fd.as_fd(), cancel)?;

        let baselines_dir_fd = walk_strict_nofollow_segments(
            state.dir_fd.as_fd(),
            &[BASELINES_DIR_NAME],
            Some(PRIVATE_DIR_MODE),
        )?
        .ok_or_else(|| IoFault::new("failed to create `<stateDir>/baselines`"))?;
        let _ = verify_dir_not_home(
            baselines_dir_fd.as_fd(),
            home.dev_ino(),
            STATE_BASELINES_SUBPATH,
        )?;
        let baselines_dev_ino =
            enforce_private_dir_mode(baselines_dir_fd.as_fd(), STATE_BASELINES_SUBPATH)?;
        let raw_baselines =
            load_baselines_from_dir(baselines_dir_fd.as_fd(), BaselineLoadMode::Locked)?;

        Ok(Self {
            home,
            baselines_dir_fd: Rc::new(baselines_dir_fd),
            state_dev_ino: state.dev_ino,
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

    /// Consumes this locked handle to commit target ops atomically, then stages, orders,
    /// renames, and unlinks baselines under the lock.
    ///
    /// On failure, the returned [`CommitFailure`] records how far the commit progressed.
    pub fn commit(self, batch: &CommitBatch, cancel: &dyn Cancel) -> Result<(), CommitFailure> {
        if batch.is_empty() {
            return Ok(());
        }
        let cancel_policy = if batch.target_ops.is_empty() {
            PhaseACancelPolicy::Cancellable
        } else {
            PhaseACancelPolicy::Uncancellable
        };
        let forbidden_state_dirs = [self.state_dev_ino, self.baselines_dev_ino];
        stage_and_commit_target_ops(self.home, &batch.target_ops, &forbidden_state_dirs, cancel)?;
        self.persist_baselines(&batch.baseline_mutations, cancel_policy, cancel)
    }

    fn persist_baselines(
        &self,
        mutations: &[BaselineMutation],
        cancel_policy: PhaseACancelPolicy,
        cancel: &dyn Cancel,
    ) -> Result<(), CommitFailure> {
        let ordered_plan = order_baseline_mutations(mutations);

        // Phase A: stage and fsync every baseline temp file before renaming the first one so
        // an ENOSPC or I/O error on a later key leaves every existing baseline untouched.
        let mut staged_upserts = Vec::with_capacity(ordered_plan.upserts.len());
        for &upsert in &ordered_plan.upserts {
            if cancel_policy == PhaseACancelPolicy::Cancellable {
                cancel.checkpoint()?;
            }
            let final_name = baseline_filename(&upsert.state_key);
            let staged = write_staged_temp_file(
                Rc::clone(&self.baselines_dir_fd),
                &upsert.encoded_bytes,
                PRIVATE_FILE_MODE,
                &final_name,
            )
            .map_err(|fault| {
                fail_upsert_phase(
                    BTreeSet::new(),
                    UpsertFailurePoint::Key(upsert.state_key.clone()),
                    fault,
                )
            })?;
            staged_upserts.push(StagedBaseline {
                state_key: &upsert.state_key,
                final_name,
                staged,
            });
        }

        if cancel_policy == PhaseACancelPolicy::Cancellable {
            cancel.checkpoint()?;
        }

        // Phase B1: atomically rename staged baselines in reverse-topological safety order so
        // chain renames preserve superseded keys until downstream replacements are in place.
        let committed = self.commit_staged_upserts(staged_upserts)?;

        // Phase B2: remove superseded baseline keys (including pre-existing case-differing keys
        // reclaimed from unselected partial-file orphans on case-sensitive filesystems).
        let all_removals = self.collect_phase_b2_removals(&ordered_plan);
        let mut removals = BTreeMap::new();
        for (index, &removed_key) in all_removals.iter().enumerate() {
            match self.remove_single_baseline(removed_key, &committed.dev_inos) {
                Ok(outcome) => {
                    removals.insert(removed_key.clone(), outcome);
                }
                Err(fault) => {
                    let pending_removals = all_removals[index..]
                        .iter()
                        .map(|key| (*key).clone())
                        .collect();
                    return Err(fail_remove_phase(
                        committed.upserted,
                        removals,
                        pending_removals,
                        RemoveFailurePoint::Key(removed_key.clone()),
                        fault,
                    ));
                }
            }
        }
        let unlinked_any = removals
            .values()
            .any(|outcome| *outcome == RemovalOutcome::Unlinked);
        if unlinked_any
            && let Err(fault) = fsync_fd(self.baselines_dir_fd.as_fd(), BASELINES_DIR_NAME)
        {
            return Err(fail_remove_phase(
                committed.upserted,
                removals,
                BTreeSet::new(),
                RemoveFailurePoint::DirFsync,
                fault,
            ));
        }

        Ok(())
    }

    fn commit_staged_upserts(
        &self,
        staged_upserts: Vec<StagedBaseline<'_>>,
    ) -> Result<CommittedUpserts, CommitFailure> {
        let existing_by_lower = self.existing_case_aliases_by_lower();
        let mut upserted = BTreeSet::new();
        let mut upserted_dev_inos = BTreeSet::new();
        let mut has_unfsynced_upserts = false;
        for mut entry in staged_upserts {
            if let Some(aliases) = existing_by_lower.get(&entry.state_key.lowercase_key()) {
                for &alias_key in aliases {
                    if alias_key == entry.state_key {
                        continue;
                    }
                    let alias_name = baseline_filename(alias_key);
                    match self.clear_case_insensitive_alias(
                        &alias_name,
                        &entry.final_name,
                        &upserted_dev_inos,
                        &mut has_unfsynced_upserts,
                    ) {
                        Ok(()) => {}
                        Err(AliasClearFailure::DirFsync(fault)) => {
                            return Err(fail_upsert_phase(
                                upserted,
                                UpsertFailurePoint::DirFsync,
                                fault,
                            ));
                        }
                        Err(AliasClearFailure::Key(fault)) => {
                            return Err(fail_upsert_phase(
                                upserted,
                                UpsertFailurePoint::Key(entry.state_key.clone()),
                                fault,
                            ));
                        }
                    }
                }
            }
            if let Err(error) = renameat(
                self.baselines_dir_fd.as_ref(),
                entry.staged.guard.temp_name(),
                self.baselines_dir_fd.as_ref(),
                &entry.final_name,
            ) {
                return Err(fail_upsert_phase(
                    upserted,
                    UpsertFailurePoint::Key(entry.state_key.clone()),
                    IoFault::new(format!(
                        "cannot persist baseline `{}`: {error}",
                        entry.final_name
                    )),
                ));
            }
            entry.staged.guard.disarm();
            upserted.insert(entry.state_key.clone());
            upserted_dev_inos.insert(entry.staged.dev_ino);
            has_unfsynced_upserts = true;
        }
        if has_unfsynced_upserts
            && let Err(fault) = fsync_fd(self.baselines_dir_fd.as_fd(), BASELINES_DIR_NAME)
        {
            return Err(fail_upsert_phase(
                upserted,
                UpsertFailurePoint::DirFsync,
                fault,
            ));
        }
        Ok(CommittedUpserts {
            upserted,
            dev_inos: upserted_dev_inos,
        })
    }

    fn existing_case_aliases_by_lower(&self) -> BTreeMap<String, Vec<&StateKey>> {
        let mut by_lower: BTreeMap<String, Vec<&StateKey>> = BTreeMap::new();
        for existing_key in self.raw_baselines.keys() {
            by_lower
                .entry(existing_key.lowercase_key())
                .or_default()
                .push(existing_key);
        }
        by_lower
    }

    /// Unlinks a pre-existing case-differing baseline entry before renaming an upsert when the
    /// underlying filesystem maps both names to the same `(dev, ino)` (such as case-insensitive
    /// APFS), because `renameat` over a case-aliased destination preserves the old directory
    /// entry casing and would leave `<Old>.json` containing `"state_key": "<new>"`.
    ///
    /// On case-sensitive filesystems `final_name` does not alias `alias_name`, so this returns
    /// without mutating disk and Phase B2 removes `alias_name` after `fsync`.
    fn clear_case_insensitive_alias(
        &self,
        alias_name: &str,
        final_name: &str,
        upserted_dev_inos: &BTreeSet<DevIno>,
        has_unfsynced_upserts: &mut bool,
    ) -> Result<(), AliasClearFailure> {
        let dir_fd = self.baselines_dir_fd.as_fd();
        let Some(alias_stat) =
            statat_optional(dir_fd, alias_name, alias_name).map_err(AliasClearFailure::Key)?
        else {
            return Ok(());
        };
        let alias_dev_ino = stat_dev_ino(&alias_stat);
        if upserted_dev_inos.contains(&alias_dev_ino) {
            return Ok(());
        }
        let Some(final_stat) =
            statat_optional(dir_fd, final_name, final_name).map_err(AliasClearFailure::Key)?
        else {
            return Ok(());
        };
        if stat_dev_ino(&final_stat) != alias_dev_ino {
            return Ok(());
        }
        if !is_regular_stat(&alias_stat) {
            return Err(AliasClearFailure::Key(IoFault::new(format!(
                "refusing to unlink non-regular baseline `{alias_name}`"
            ))));
        }
        verify_uid_when_root(alias_stat.st_uid, alias_name).map_err(AliasClearFailure::Key)?;
        // Persist already-renamed downstream upserts (such as chain renames `Shared -> other`)
        // before unlinking the case-aliased predecessor.
        if *has_unfsynced_upserts {
            fsync_fd(dir_fd, BASELINES_DIR_NAME).map_err(AliasClearFailure::DirFsync)?;
            *has_unfsynced_upserts = false;
        }
        unlinkat(dir_fd, alias_name, AtFlags::empty()).map_err(|error| {
            AliasClearFailure::Key(IoFault::new(format!(
                "cannot replace case-differing baseline `{alias_name}`: {error}"
            )))
        })
    }

    fn collect_phase_b2_removals<'a>(
        &'a self,
        ordered_plan: &OrderedBaselines<'a>,
    ) -> Vec<&'a StateKey> {
        let mut all_removals = ordered_plan.removals.clone();
        let mut scheduled: BTreeSet<&StateKey> = all_removals.iter().copied().collect();
        let upsert_lowers: BTreeMap<String, &StateKey> = ordered_plan
            .upserts
            .iter()
            .map(|upsert| (upsert.state_key.lowercase_key(), &upsert.state_key))
            .collect();
        for existing_key in self.raw_baselines.keys() {
            if let Some(&upsert_key) = upsert_lowers.get(&existing_key.lowercase_key())
                && existing_key != upsert_key
                && scheduled.insert(existing_key)
            {
                all_removals.push(existing_key);
            }
        }
        all_removals
    }

    fn remove_single_baseline(
        &self,
        removed_key: &StateKey,
        upserted_dev_inos: &BTreeSet<DevIno>,
    ) -> Result<RemovalOutcome, IoFault> {
        let target_name = baseline_filename(removed_key);
        let Some(existing_stat) =
            statat_optional(self.baselines_dir_fd.as_ref(), &target_name, &target_name)?
        else {
            return Ok(RemovalOutcome::Skipped);
        };
        if upserted_dev_inos.contains(&stat_dev_ino(&existing_stat)) {
            return Ok(RemovalOutcome::Skipped);
        }
        if !is_regular_stat(&existing_stat) {
            return Err(IoFault::new(format!(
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
            IoFault::new(format!("cannot remove baseline `{target_name}`: {error}"))
        })?;
        Ok(RemovalOutcome::Unlinked)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BaselineLoadMode {
    ReadOnly,
    Locked,
}

struct CommittedUpserts {
    upserted: BTreeSet<StateKey>,
    dev_inos: BTreeSet<DevIno>,
}

enum AliasClearFailure {
    DirFsync(IoFault),
    Key(IoFault),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PhaseACancelPolicy {
    Cancellable,
    Uncancellable,
}

struct OrderedBaselines<'batch> {
    upserts: Vec<&'batch BaselineWrite>,
    removals: Vec<&'batch StateKey>,
}

/// Orders baseline upserts reverse-topologically so chain renames (`A: k1 -> k2`, `B: -> k1`)
/// write downstream keys before overwriting superseded keys.
fn order_baseline_mutations(mutations: &[BaselineMutation]) -> OrderedBaselines<'_> {
    let mut raw_upserts = Vec::new();
    let mut removals = Vec::new();
    for mutation in mutations {
        match mutation {
            BaselineMutation::Upsert(write) => raw_upserts.push(PendingUpsert {
                write,
                remove_lower: None,
            }),
            BaselineMutation::Remove(key) => removals.push(key),
            BaselineMutation::Migrate { upsert, remove } => {
                raw_upserts.push(PendingUpsert {
                    write: upsert,
                    remove_lower: Some(remove.lowercase_key()),
                });
                removals.push(remove);
            }
        }
    }

    let mut dependent_by_removed: BTreeMap<&str, usize> = BTreeMap::new();
    for (index, entry) in raw_upserts.iter().enumerate() {
        if let Some(removed) = &entry.remove_lower {
            dependent_by_removed.insert(removed.as_str(), index);
        }
    }
    let new_keys_lower: Vec<String> = raw_upserts
        .iter()
        .map(|entry| entry.write.state_key.lowercase_key())
        .collect();
    let mut state = vec![VisitState::Unvisited; raw_upserts.len()];
    let mut upserts = Vec::with_capacity(raw_upserts.len());
    let mut stack = Vec::new();

    for start in 0..raw_upserts.len() {
        let mut cursor = start;
        while state[cursor] == VisitState::Unvisited {
            state[cursor] = VisitState::Visiting;
            stack.push(cursor);
            match dependent_by_removed.get(new_keys_lower[cursor].as_str()) {
                Some(&downstream) if downstream != cursor => cursor = downstream,
                _ => break,
            }
        }
        while let Some(node) = stack.pop() {
            state[node] = VisitState::Done;
            upserts.push(raw_upserts[node].write);
        }
    }

    OrderedBaselines { upserts, removals }
}

struct PendingUpsert<'batch> {
    write: &'batch BaselineWrite,
    remove_lower: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum VisitState {
    Unvisited,
    Visiting,
    Done,
}

struct StagedBaseline<'batch> {
    state_key: &'batch StateKey,
    final_name: String,
    staged: StagedTempFile,
}

fn fail_upsert_phase(
    upserted: BTreeSet<StateKey>,
    failed_at: UpsertFailurePoint,
    fault: IoFault,
) -> CommitFailure {
    CommitFailure::Baselines {
        progress: Box::new(BaselineProgress::UpsertPhase {
            upserted,
            failed_at,
        }),
        fault,
    }
}

fn fail_remove_phase(
    upserted: BTreeSet<StateKey>,
    removals: BTreeMap<StateKey, RemovalOutcome>,
    pending_removals: BTreeSet<StateKey>,
    failed_at: RemoveFailurePoint,
    fault: IoFault,
) -> CommitFailure {
    CommitFailure::Baselines {
        progress: Box::new(BaselineProgress::RemovePhase {
            upserted,
            removals,
            pending_removals,
            failed_at,
        }),
        fault,
    }
}

fn open_and_lock_file(state_fd: BorrowedFd<'_>, cancel: &dyn Cancel) -> Result<OwnedFd, TxnError> {
    for _ in 0..MAX_LOCK_REVERIFY_ROUNDS {
        let opened = open_confined_lock_file(state_fd)?;
        acquire_flock_nonblocking(&opened.fd, cancel)?;
        if let Some(current_stat) = statat_optional(state_fd, LOCK_FILE_NAME, LOCK_FILE_NAME)?
            && is_regular_stat(&current_stat)
            && stat_dev_ino(&current_stat) == opened.dev_ino
        {
            return Ok(opened.fd);
        }
    }
    Err(IoFault::new(format!(
        "concurrent replacement prevented locking {STATE_LOCK_SUBPATH}"
    ))
    .into())
}

struct OpenedLockFile {
    fd: OwnedFd,
    dev_ino: DevIno,
}

fn open_confined_lock_file(state_fd: BorrowedFd<'_>) -> Result<OpenedLockFile, IoFault> {
    if let Some(existing_stat) = statat_optional(state_fd, LOCK_FILE_NAME, LOCK_FILE_NAME)? {
        if !is_regular_stat(&existing_stat) {
            return Err(IoFault::new(format!(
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
    .map_err(|error| IoFault::new(format!("cannot open {STATE_LOCK_SUBPATH}: {error}")))?;
    let stat = fstat(&lock_fd)
        .map_err(|error| IoFault::new(format!("cannot fstat {STATE_LOCK_SUBPATH}: {error}")))?;
    if !is_regular_stat(&stat) {
        return Err(IoFault::new(format!(
            "{STATE_LOCK_SUBPATH} must be a regular file"
        )));
    }
    verify_uid_when_root(stat.st_uid, STATE_LOCK_SUBPATH)?;
    if raw_mode_bits(&stat) != PRIVATE_FILE_MODE {
        fchmod_fd(lock_fd.as_fd(), PRIVATE_FILE_MODE, LOCK_FILE_NAME)?;
    }
    Ok(OpenedLockFile {
        fd: lock_fd,
        dev_ino: stat_dev_ino(&stat),
    })
}

fn acquire_flock_nonblocking(lock_fd: &OwnedFd, cancel: &dyn Cancel) -> Result<(), TxnError> {
    let mut backoff = INITIAL_LOCK_BACKOFF;
    let max_backoff = MAX_LOCK_BACKOFF;
    loop {
        cancel.checkpoint()?;
        match flock(lock_fd, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => return Ok(()),
            Err(rustix::io::Errno::INTR) => {}
            Err(rustix::io::Errno::WOULDBLOCK) => {
                std::thread::sleep(backoff);
                backoff = (backoff * 2).min(max_backoff);
            }
            Err(error) => {
                return Err(
                    IoFault::new(format!("cannot lock `{STATE_LOCK_SUBPATH}`: {error}")).into(),
                );
            }
        }
    }
}

fn baseline_filename(state_key: &StateKey) -> String {
    format!("{}{JSON_FILE_SUFFIX}", state_key.as_str())
}

fn load_baselines_from_dir(
    baselines_fd: BorrowedFd<'_>,
    mode: BaselineLoadMode,
) -> Result<BTreeMap<StateKey, String>, IoFault> {
    let dup_fd = dup_cloexec(baselines_fd, BASELINES_DIR_NAME)?;
    let mut dir = Dir::new(dup_fd)
        .map_err(|error| IoFault::new(format!("cannot enumerate baselines dir: {error}")))?;

    let mut entry_names = Vec::new();
    for entry_result in &mut dir {
        let entry = entry_result
            .map_err(|error| IoFault::new(format!("cannot read baselines entry: {error}")))?;
        let name = entry
            .file_name()
            .to_str()
            .map_err(|_| IoFault::new("baselines directory contains non-UTF-8 filename"))?;
        if name == "." || name == ".." {
            continue;
        }
        entry_names.push(name.to_owned());
    }
    entry_names.sort();

    let mut loaded = BTreeMap::new();
    for name in entry_names {
        if name.starts_with(COHABITY_TMP_PREFIX) {
            handle_tmp_baseline_entry(baselines_fd, &name, mode)?;
            continue;
        }
        let Some(stem) = name.strip_suffix(JSON_FILE_SUFFIX) else {
            return Err(IoFault::new(format!(
                "unexpected non-JSON entry `{name}` inside `<stateDir>/baselines`"
            )));
        };
        let state_key = StateKey::parse(stem).map_err(|error| {
            IoFault::new(format!("invalid baseline filename `{name}`: {error}"))
        })?;
        let Some(stat) = statat_optional(baselines_fd, &name, &name)? else {
            if mode == BaselineLoadMode::ReadOnly {
                continue;
            }
            return Err(IoFault::new(format!(
                "baseline `{name}` disappeared under lock"
            )));
        };
        if !is_regular_stat(&stat) {
            return Err(IoFault::new(format!(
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
            Err(rustix::io::Errno::NOENT) if mode == BaselineLoadMode::ReadOnly => continue,
            Err(error) => {
                return Err(IoFault::new(format!(
                    "cannot open baseline `{name}`: {error}"
                )));
            }
        };
        let open_stat = fstat(&file_fd)
            .map_err(|error| IoFault::new(format!("cannot fstat baseline `{name}`: {error}")))?;
        verify_uid_when_root(open_stat.st_uid, &name)?;
        let bytes = read_capped_regular_fd_with_stat(file_fd, &open_stat, &name)
            .map_err(ReadCappedError::into_io_fault)?;
        let content = String::from_utf8(bytes)
            .map_err(|_| IoFault::new(format!("baseline `{name}` is not valid UTF-8")))?;
        loaded.insert(state_key, content);
    }

    Ok(loaded)
}

fn handle_tmp_baseline_entry(
    baselines_fd: BorrowedFd<'_>,
    name: &str,
    mode: BaselineLoadMode,
) -> Result<(), IoFault> {
    let Some(stat) = statat_optional(baselines_fd, name, name)? else {
        return Ok(());
    };
    if !is_regular_stat(&stat) {
        return Err(IoFault::new(format!(
            "refusing non-regular temp entry `{name}` inside `<stateDir>/baselines`"
        )));
    }
    verify_uid_when_root(stat.st_uid, name)?;
    if mode == BaselineLoadMode::Locked {
        unlinkat(baselines_fd, name, AtFlags::empty()).map_err(|error| {
            IoFault::new(format!("cannot prune leftover temp `{name}`: {error}"))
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

    use tempfile::tempdir;

    use super::*;
    use crate::domain::{AbsDir, CancelAfterPolls, Interrupted, NeverCancel};

    struct TestWorkspace {
        root: tempfile::TempDir,
        home_dir: PathBuf,
        state_dir: PathBuf,
        location: StateDirLocation,
        confined: ConfinedHome,
    }

    #[test]
    fn order_baseline_mutations_places_chain_rename_downstream_before_reclaimed_key() {
        let mutations = vec![
            BaselineMutation::Upsert(BaselineWrite {
                state_key: StateKey::parse("k1").unwrap(),
                encoded_bytes: b"{}\n".to_vec(),
            }),
            BaselineMutation::Migrate {
                upsert: BaselineWrite {
                    state_key: StateKey::parse("k2").unwrap(),
                    encoded_bytes: b"{}\n".to_vec(),
                },
                remove: StateKey::parse("k1").unwrap(),
            },
        ];
        let ordered = order_baseline_mutations(&mutations);
        let keys: Vec<&str> = ordered
            .upserts
            .iter()
            .map(|write| write.state_key.as_str())
            .collect();

        assert_eq!(keys, vec!["k2", "k1"]);
        assert_eq!(ordered.removals, vec![&StateKey::parse("k1").unwrap()]);
    }

    #[test]
    fn read_only_store_skips_temps_and_rejects_symlinked_baseline() {
        let workspace = setup_workspace();
        let baselines_dir = setup_baselines_dir(&workspace);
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
        let location = workspace
            .confined
            .classify_state_dir(&abs_dir(&state_dir))
            .unwrap();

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
        let under_home_loc = workspace
            .confined
            .classify_state_dir(&abs_dir(&under_home_link))
            .unwrap();
        let external_loc = workspace
            .confined
            .classify_state_dir(&abs_dir(&external_link))
            .unwrap();

        assert!(ReadOnlyStore::try_open(&workspace.confined, &under_home_loc).is_err());
        assert!(ReadOnlyStore::try_open(&workspace.confined, &external_loc).is_err());
        assert!(
            LockedTxnStore::acquire_locked(&workspace.confined, &under_home_loc, &NeverCancel)
                .is_err()
        );
        assert!(
            LockedTxnStore::acquire_locked(&workspace.confined, &external_loc, &NeverCancel)
                .is_err()
        );
    }

    #[test]
    fn locked_txn_store_enforces_modes_prunes_temps_and_guards_upserts_from_removals() {
        let workspace = setup_workspace();
        let baselines_dir = setup_baselines_dir(&workspace);
        fs::write(baselines_dir.join(".cohabity-tmp-stale"), "{}").unwrap();

        let txn =
            LockedTxnStore::acquire_locked(&workspace.confined, &workspace.location, &NeverCancel)
                .unwrap();
        let app_key = StateKey::parse("app").unwrap();
        let upsert = BaselineWrite {
            state_key: app_key.clone(),
            encoded_bytes: b"{\"v\":1}\n".to_vec(),
        };
        let batch = CommitBatch {
            target_ops: Vec::new(),
            baseline_mutations: vec![
                BaselineMutation::Upsert(upsert),
                BaselineMutation::Remove(app_key),
            ],
        };
        txn.commit(&batch, &NeverCancel).unwrap();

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
        let cancel = CancelAfterPolls::new(2);
        let result =
            LockedTxnStore::acquire_locked(&workspace.confined, &workspace.location, &cancel);
        release.wait();
        holder.join().unwrap();

        assert_eq!(result.err(), Some(TxnError::Interrupted(Interrupted)));
        assert!(cancel.polls() >= 2);
    }

    #[test]
    fn housekeeping_only_commit_cancels_before_mutating_baselines_and_cleans_temps() {
        let workspace = setup_workspace();
        let store =
            LockedTxnStore::acquire_locked(&workspace.confined, &workspace.location, &NeverCancel)
                .unwrap();
        let upsert = BaselineWrite {
            state_key: StateKey::parse("housekeeping").unwrap(),
            encoded_bytes: b"{\"version\":2}\n".to_vec(),
        };
        let batch = CommitBatch {
            target_ops: Vec::new(),
            baseline_mutations: vec![BaselineMutation::Upsert(upsert)],
        };
        let cancel = CancelAfterPolls::new(1);

        let result = store.commit(&batch, &cancel);
        let remaining: Vec<String> = fs::read_dir(workspace.state_dir.join("baselines"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();

        assert!(matches!(
            result,
            Err(CommitFailure::InterruptedBeforeCommit(_))
        ));
        assert_eq!(remaining, Vec::<String>::new());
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

    #[test]
    fn commit_removes_preexisting_case_differing_baseline_when_upserting_reclaimed_key() {
        let workspace = setup_workspace();
        let baselines_dir = setup_baselines_dir(&workspace);
        fs::write(baselines_dir.join("Shared.json"), "{\"old\":true}\n").unwrap();

        let txn =
            LockedTxnStore::acquire_locked(&workspace.confined, &workspace.location, &NeverCancel)
                .unwrap();
        let batch = CommitBatch {
            target_ops: Vec::new(),
            baseline_mutations: vec![BaselineMutation::Upsert(BaselineWrite {
                state_key: StateKey::parse("shared").unwrap(),
                encoded_bytes: b"{\"new\":true}\n".to_vec(),
            })],
        };
        txn.commit(&batch, &NeverCancel).unwrap();

        let reopened = ReadOnlyStore::try_open(&workspace.confined, &workspace.location).unwrap();
        let keys: Vec<&str> = reopened
            .raw_baselines()
            .keys()
            .map(StateKey::as_str)
            .collect();
        assert_eq!(keys, vec!["shared"]);
        assert_eq!(
            reopened
                .raw_baselines()
                .get(&StateKey::parse("shared").unwrap())
                .map(String::as_str),
            Some("{\"new\":true}\n")
        );
    }

    #[test]
    fn commit_replaces_case_differing_chain_rename_and_preserves_exact_key_casing() {
        let workspace = setup_workspace();
        let baselines_dir = setup_baselines_dir(&workspace);
        fs::write(baselines_dir.join("Shared.json"), "{\"old\":true}\n").unwrap();

        let txn =
            LockedTxnStore::acquire_locked(&workspace.confined, &workspace.location, &NeverCancel)
                .unwrap();
        let batch = CommitBatch {
            target_ops: Vec::new(),
            baseline_mutations: vec![
                BaselineMutation::Upsert(BaselineWrite {
                    state_key: StateKey::parse("shared").unwrap(),
                    encoded_bytes: b"{\"reclaimed\":true}\n".to_vec(),
                }),
                BaselineMutation::Migrate {
                    upsert: BaselineWrite {
                        state_key: StateKey::parse("moved").unwrap(),
                        encoded_bytes: b"{\"moved\":true}\n".to_vec(),
                    },
                    remove: StateKey::parse("Shared").unwrap(),
                },
            ],
        };
        txn.commit(&batch, &NeverCancel).unwrap();

        let reopened = ReadOnlyStore::try_open(&workspace.confined, &workspace.location).unwrap();
        let keys: Vec<&str> = reopened
            .raw_baselines()
            .keys()
            .map(StateKey::as_str)
            .collect();
        assert_eq!(keys, vec!["moved", "shared"]);
        assert_eq!(
            reopened
                .raw_baselines()
                .get(&StateKey::parse("moved").unwrap())
                .map(String::as_str),
            Some("{\"moved\":true}\n")
        );
        assert_eq!(
            reopened
                .raw_baselines()
                .get(&StateKey::parse("shared").unwrap())
                .map(String::as_str),
            Some("{\"reclaimed\":true}\n")
        );
    }

    #[test]
    fn clear_case_insensitive_alias_unlinks_same_inode_alias_and_flushes_prior_upserts() {
        let workspace = setup_workspace();
        let baselines_dir = setup_baselines_dir(&workspace);
        let alias_path = baselines_dir.join("alias.json");
        let final_path = baselines_dir.join("target.json");
        fs::write(&alias_path, "{\"old\":true}\n").unwrap();
        // Two names sharing `(dev, ino)` model APFS's case-aliased lookup identically on Linux
        // and macOS without platform conditionals.
        fs::hard_link(&alias_path, &final_path).unwrap();

        let txn =
            LockedTxnStore::acquire_locked(&workspace.confined, &workspace.location, &NeverCancel)
                .unwrap();
        let mut has_unfsynced_upserts = true;
        let cleared = txn.clear_case_insensitive_alias(
            "alias.json",
            "target.json",
            &BTreeSet::new(),
            &mut has_unfsynced_upserts,
        );
        let alias_after =
            statat_optional(txn.baselines_dir_fd.as_fd(), "alias.json", "alias.json").unwrap();
        let target_after =
            statat_optional(txn.baselines_dir_fd.as_fd(), "target.json", "target.json").unwrap();

        assert!(cleared.is_ok());
        assert!(!has_unfsynced_upserts);
        assert!(alias_after.is_none());
        assert!(target_after.is_some());
    }

    #[test]
    fn clear_case_insensitive_alias_is_noop_when_inodes_differ_or_final_is_absent() {
        let workspace = setup_workspace();
        let baselines_dir = setup_baselines_dir(&workspace);
        fs::write(baselines_dir.join("first.json"), "{\"a\":1}\n").unwrap();
        fs::write(baselines_dir.join("second.json"), "{\"b\":2}\n").unwrap();

        let txn =
            LockedTxnStore::acquire_locked(&workspace.confined, &workspace.location, &NeverCancel)
                .unwrap();
        let mut has_unfsynced_upserts = true;
        let distinct_result = txn.clear_case_insensitive_alias(
            "first.json",
            "second.json",
            &BTreeSet::new(),
            &mut has_unfsynced_upserts,
        );
        let absent_result = txn.clear_case_insensitive_alias(
            "first.json",
            "missing.json",
            &BTreeSet::new(),
            &mut has_unfsynced_upserts,
        );
        let reopened = ReadOnlyStore::try_open(&workspace.confined, &workspace.location).unwrap();
        let keys: Vec<&str> = reopened
            .raw_baselines()
            .keys()
            .map(StateKey::as_str)
            .collect();

        assert!(distinct_result.is_ok());
        assert!(absent_result.is_ok());
        assert!(has_unfsynced_upserts);
        assert_eq!(keys, vec!["first", "second"]);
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
                    let confined = ConfinedHome::open(&abs_dir(home_dir)).unwrap();
                    let location = confined.classify_state_dir(&abs_dir(state_dir)).unwrap();
                    start.wait();
                    LockedTxnStore::acquire_locked(&confined, &location, &NeverCancel)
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

    fn abs_dir(path: &Path) -> AbsDir {
        AbsDir::parse(path).unwrap()
    }

    fn setup_baselines_dir(workspace: &TestWorkspace) -> PathBuf {
        let baselines_dir = workspace.state_dir.join("baselines");
        fs::create_dir_all(&baselines_dir).unwrap();
        baselines_dir
    }

    fn setup_workspace() -> TestWorkspace {
        let root = tempdir().unwrap();
        let home_dir = root.path().join("home");
        let state_dir = root.path().join("state");
        fs::create_dir(&home_dir).unwrap();
        let confined = ConfinedHome::open(&abs_dir(&home_dir)).unwrap();
        let location = confined.classify_state_dir(&abs_dir(&state_dir)).unwrap();
        TestWorkspace {
            root,
            home_dir,
            state_dir,
            location,
            confined,
        }
    }
}
