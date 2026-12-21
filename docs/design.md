# Architecture & Software Design

`cohabity` implements the [v2 interface contract](spec.md) on POSIX Linux and macOS (`NG8`) as a statically verified **Functional Core / Imperative Shell (FCIS)**. A pure, serialization-free `Domain` IR, pure `Locate` host-location policy, compiled bidirectional `OwnershipOptic` trie, Myers tree differ (`Diff`), shared static `Analysis`, and command-free 3-way planner (`Plan`) sit completely free of OS or filesystem I/O. Side effects stay isolated behind `Codec` syntax/wire adapters, a capability-split POSIX `Store` (`ReadOnlyStore`, `LockedTxnStore`, and `O(1)` discovery probes), `Engine`, EPIPE-preserving `Report` writers, and thin CLI/Python entrypoints (`Cli`, `Bin`, [crates/cohabity-py](../crates/cohabity-py)).

This document captures architectural boundaries, invariants, POSIX threat mitigations, and design trade-offs. For exact symbols, submodule edges, and module docstrings—which evolve directly with the code—consult [src/architecture.rs](../src/architecture.rs), `omnicoach graph`, and `cargo doc --workspace --no-deps --document-private-items`.

---

## 1. Structural Principles

1. **Pure functional core inside explicit I/O boundaries:** `Domain`, `Locate`, `Optic`, `Diff`, `Codec`, `Analysis`, and `Plan` perform zero filesystem, environment, or working-directory syscalls. All external syntax parsers (`serde_json`, `jsonc-parser`, `toml`, `toml_datetime`, `toml_parser`, `serde-saphyr`) live in [src/codec/](../src/codec/); all POSIX syscalls (`rustix`) and transaction mechanics (`store::txn`) live strictly inside [src/store/](../src/store/); `Plan` is deterministic and free of both `Codec` and `Store` (returning typed `Diagnostic` errors only when `PlanPolicy::Ignore` rejects ineligible targets or malformed/unmatched `-p` pointers); and [src/engine.rs](../src/engine.rs) captures process environment variables (`engine::from_env()`), resolves cwd-relative selectors, lowers semantic plans to `store::CommitBatch` only on live mutations, and coordinates `Store` with `Analysis` and `Plan`.
2. **Make illegal states unrepresentable at construction:** Smart constructors and sum types across [src/domain/](../src/domain/), [src/optic/trie.rs](../src/optic/trie.rs), [src/analysis/](../src/analysis/), [src/store/txn.rs](../src/store/txn.rs), [src/plan/model.rs](../src/plan/model.rs), and [src/engine.rs](../src/engine.rs) reject invalid paths, modes, pointers, root/array runtime holes (`GuardedOptic`), `(Valid | Missing, unknown state_dir)` discovery states (`DiscoveryOutcome`), conflicting scopes, unvalidated `Manifest` instances (private fields constructible only via `analyze_manifest`), invalid `(Policy, ExecutionMode)` combinations (`ReconcileMode`), empty or self-colliding `BaselineAction` migrations, non-precondition-bound `TargetOp` writes, out-of-phase `BaselineProgress`, and impossible `(stage, error)` commit failures at the boundary.
3. **Command-free planning & single-source exit/wire projections:** `status`, `diff`, `check`, `apply`, `reset`, and `ignore` all produce the same command-free semantic `Plan` parameterized by `PlanPolicy` (`Converge`, `Force`, or `Ignore { clear, pointers }`). Every process exit-code policy (`ExitCode`, `ExitCode::for_failure`, `Verb::exit_code`, `info` discovery exit codes, and `validate` exit codes), 1-to-1 `ExitCode` → JSON `outcome`, and human/JSON layouts live exclusively in [src/report/](../src/report/).
4. **Compile-time and static DAG enforcement:** `omnicoach_arch::define_architecture!` in [src/architecture.rs](../src/architecture.rs) verifies topological acyclicity at compile time, and `omnicoach arch` checks root declarations, top-level module coverage, actual Rust imports, and `owns_external` crate boundaries against that catalog. [tests/architecture_conformance.rs](../tests/architecture_conformance.rs) verifies the `#[doc(hidden)]`-only [src/lib.rs](../src/lib.rs) public surface (`architecture` and `cli`, with no `#[macro_export]`) and `crates/cohabity-py → cohabity::cli` isolation.

---

## 2. Acyclic Component Hierarchy

Dependencies point strictly downward from thin native/Python entrypoints to pure `Domain` types; `Architecture` ([src/architecture.rs](../src/architecture.rs)) declares the checked catalog macros without participating in runtime data flow.

```mermaid
flowchart TD
    PY["crates/cohabity-py<br/>(cp310-abi3 PyO3 Bridge)"] --> CLI["Cli (src/cli/)"]
    BIN["Bin (src/bin/cohabity.rs)"] --> CLI
    CLI --> ENG["Engine (src/engine.rs)"]
    CLI --> REP["Report (src/report/)"]
    CLI --> LOC["Locate (src/locate.rs)"]
    CLI --> DOM["Domain (src/domain/)"]
    ENG --> STORE["Store (src/store/)"]
    ENG --> PLAN["Plan (src/plan/)"]
    ENG --> ANL["Analysis (src/analysis/)"]
    ENG --> CODEC["Codec (src/codec/)"]
    ENG --> LOC
    ENG --> DOM
    REP --> PLAN
    REP --> ANL
    REP --> DIFF["Diff (src/diff.rs)"]
    REP --> LOC
    REP --> DOM
    PLAN --> ANL
    PLAN --> OPTIC["Optic (src/optic/)"]
    PLAN --> DIFF
    PLAN --> DOM
    ANL --> OPTIC
    ANL --> CODEC
    ANL --> LOC
    ANL --> DOM
    LOC --> DOM
    OPTIC --> DOM
    DIFF --> DOM
    CODEC --> DOM
    STORE --> DOM
```

*Figure 1 — Compile-time acyclic 13-component DAG isolates pure location, analysis, optic, diff, and semantic planning logic from POSIX storage and wire-format I/O.*

### Layer Responsibilities & Boundaries

| Layer | Component | Core Architectural Invariant |
| :---: | :--- | :--- |
| `L0` | [src/domain/](../src/domain/) | Pure, serialization-free core (`thiserror` only for typed error derives). Models numeric equivalence (`IntVal(IntRepr)` + `FiniteF64` without 64-bit float aliasing), `Val::is_set_scalar`, native `Temporal`, validated RFC 6901 pointers (`I1`, `SetPath`, zero-alloc `validate_rfc6901_pointer`, `cmp_rfc6901_pointers`, `sorted_pointers_overlap`, `canonicalize_raw_rfc6901_pointer` (borrows raw when `AliasMode::None` or `_`-free), `format_pointer_label`, `protojson_canonical_key`, `AliasMode::storage_key`, canonical `TargetDomain`), `DriftIgnore` / `DriftIgnoreKind`, `BaselineRecord::matches_codec`, `MAX_FILE_BYTES`, unified `ValidationError`, confined path/mode/`ObservedMode`/group/`Scope`/`PathMatchMode`/selector types, `DevIno`, `PhysicalTargetKey::overlaps`, closed `Diagnostic` (`DiagnosticCode` + `DiagnosticSubject`), and the `Cancel` trait. |
| `L1` | [src/locate.rs](../src/locate.rs) | Strictly pure host-location precedence over `EnvSnapshot` and `HostArgs` (`home`, `manifest`, offline `manifest`, fallible `resolve_explicit_state_dir` vs. infallible `resolve_default_state_dir` with `AbsDir` validation of `$XDG_*` and `$HOME`, and `HostContext`). |
| `L1` | [src/optic/](../src/optic/) | Two-level compiled `OwnershipOptic` trie (`OpticNode::{Routing, Guarded}`, `GuardedOptic::{Opaque, Map, Array}`, `GuardedChild::{RuntimeHole, Subtree}`) drives multi-error `I2` + `protojson` alias validation (`ValidatedDesired`), alias-aware `lookup_path` (reusing `alias::lookup_entry`) and container-aligned `resolve_value_override` queries, intrinsic canonical `protojson` projection (`project`, failing closed with `ProjectError::{AmbiguousAlias, NonMappingAncestor}`), per-pointer baseline coverage projection (`project_base` / `uncovered_base` producing `BaseCoverage::{Uncovered, Covered, PartialMap}` with single-pass pre-sanitization), and pure 2-argument pre-validated single-pass runtime-hole grafting (`ValidatedDesired::put` and `put_for_reset` with `LivePresence`) strictly scoped inside `guardedPaths`, plus separate layered-override helpers (`put_with_overrides` and `project_with_overrides` for active `DriftIgnore` overrides, reusing `alias::lookup_key_name` and pruning absent empty `Routing` ancestors). |
| `L1` | [src/diff.rs](../src/diff.rs) | Pure 2-way structural Myers diffing over `Val`: deterministic key-sorted map diffs, sequential forward `Patch` (`live -> desired` with post-edit array indices verified by `proptest`), and index-aligned array matching (`arrays_index_aligned`). |
| `L1` | [src/codec/](../src/codec/) | Owns all untrusted parsing, shared `ParseBudget` (depth `64` / `100,000`-node caps across all 4 formats, paired with `store::io`'s `16 MiB` file cap), streaming `ValSeed` depth tracking for JSON/YAML, iterative `check_brace_lexical_budget` pre-scan for JSON/`jsonc`, streaming `toml_parser::parser::parse_document` combined depth and per-header/value node lower-bound guard (preventing multiplicative recursion DoS and flat-table/array pre-AST amplification), YAML 1.2 Core Schema + `16 MiB` expanded scalar cap + `ZeroLeakStringSeed`, zero-snippet errors, canonical emission, consuming `ManifestDraft::into_parts` parser (RFC 6901-escaped unknown keys), and zero-copy private baseline v2 encoding and streaming decoding (`BaselineRecordRef<'_>` and `json::parse_seed_with_limits` with per-field `DeserializeSeed`s after an `O(1)`-memory lexical pre-scan at `BASELINE_LEXICAL_MAX_DEPTH = DECODED_BASE_MAX_DEPTH + 4` and `BASELINE_LEXICAL_MAX_NODES` accounting for `TEMPORAL_SENTINEL_NODES = 4` per decoded node, `IGNORE_ENTRY_WRAPPER_NODES = 3` per max entry, `DECODED_DOMAIN_MAX_PATHS = 100_000`, and `BASELINE_ENVELOPE_MAX_NODES = 4_096`, collapsing temporal sentinels on the fly so retained decoded nodes stay bounded to `DECODED_BASE_MAX_NODES` plus `DECODED_IGNORES_MAX_NODES = DECODED_BASE_MAX_NODES * 2` (plus at most `SENTINEL_FIELD_COUNT = 3` transient sentinel-candidate lookahead nodes); always serializing and requiring `domain.set_paths` and `ignores`; rejecting pointers exceeding `DECODED_BASE_MAX_DEPTH` segments across both `domain.*` and `ignores[]`, `domain` objects exceeding `DECODED_DOMAIN_MAX_PATHS` total paths, `ignores` arrays exceeding `DECODED_IGNORES_MAX_NODES` entries on encode and before decoding any entry past the limit, duplicate set ignores, and overlapping `value` pointers via zero-allocation segment-order sorting in `O(N)` extra memory on both encode and decode; streaming encoded baselines through a bounded `MAX_FILE_BYTES` writer (`json::emit_serializable_capped`); and verifying temporal sentinels via `toml::parse_toml_datetime`). |
| `L1` | [src/store/](../src/store/) | Owns all `rustix` POSIX syscalls and transaction mechanics (`store::txn`): split `IoFault` vs. `TargetCommitFault`, `FileToken`, precondition-bound `TargetOp`, `BaselineMutation`, `CommitBatch`, two-phase `BaselineProgress::{UpsertPhase, RemovePhase}`, `CommitFailure`, `ConfinedHome::open` (caching verified macOS `/var`/`/tmp` prefixes and exposing selector normalization, opaque `StateDirLocation` classification, `O(1)` probes, and confined target/orphan inspection), `UID 0` guards, `ReadCappedError::{TooLarge, Fault}`, Phase-A staging, Phase-B `(dev, ino, sha256)` regular & raw-byte symlink CAS commits (`TargetFailureStage`), and `LOCK_NB` `flock` via consuming `LockedTxnStore<'home>::commit(self)` owning reverse-topological `order_baseline_mutations`. |
| `L2` | [src/analysis/](../src/analysis/) | Pure static analysis and `O(1)` host discovery shared by runtime preflight, `info`, and offline `validate`: compiler-enforced collision-free `Manifest` witness (`into_entries_and_diagnostics`), `Discovery` / `DiscoveryOutcome::{Valid, Missing, DefectiveManifest}` making `(Valid \| Missing, unknown state_dir)` unrepresentable, generic `OwnedSlot<'_, K>` lexical & runtime collision checks (`slots`, plus `O(n)` `<stateDir>` pre-check), desired-source validation (`desired`), owned `BaselineIndex` (`from_raw`) & `ResolvedScope` (`scope`), and accumulating offline validation (`validation`). |
| `L3` | [src/plan/](../src/plan/) | Pure, deterministic command-free 3-way reconciliation (`plan_reconciliation -> Result<Plan, Vec<Diagnostic>>`) with zero `Codec` or `Store` dependencies: single-pass `plan::reconcile` (`reconcile_active -> Result<Patch, Conflict>`, `reconcile_orphan -> Result<(), Conflict>`, `BaseObservation`, `ConflictEntry::{Value, Set}`, non-empty `Conflict`) over `Optic::BaseCoverage`, `setPaths`, and `Diff`'s 2-way Myers helpers; layers active `DriftIgnore`s onto an effective desired projection without altering `Base`; emits semantic `PlanItem`s (`TargetId`, `Condition`, `Drift::{Structural, ParseError, AmbiguousAlias, NonMappingAncestor}`, `PlanAction` with `TargetAction` and opaque `BaselineAction`), projects payload-free `ExecutedPlan` (`ExecutedAction`, `TargetOpKind`, `BaselineActionSummary`, derived `PlanSummary`, strictly monotonic `EntryResult`, `active_ignores`, `ignore_eligible`), and transitively expands `unapplied_drift_keys()` across active migration chains alongside `unapplied_ignore_keys()`. |
| `L4` | [src/engine.rs](../src/engine.rs) | Imperative shell owning `ReconcileMode`, `from_env()`, shared `open_confined_home` with progressive `InvocationContext`, single-walk read-only inspection (skipping duplicate preflight walks), race-free scoped selector preflight before locking, `ReadOnlyStore` vs. `LockedTxnStore` dispatch, zero-copy lowering of `Plan` + moved live CAS bytes to `store::CommitBatch` via `Codec` strictly on live mutations, `CommitFailure` → `ExecutedPlan` classification, `O(1)` `discover`, and offline `validate`. |
| `L4` | [src/report/](../src/report/) | Single owner of the `ExitCode` lattice (`{0, 1, 2, 3, 130}`, `ExitCode::for_failure`, `Verb::exit_code`, `info` discovery and `validate` exit policies) and `CommandName::ALL`: unlocked `write_stream` preserving planned `ExitCode` silently on `BrokenPipe`, plain-text formatter with `BoundedPreview`, typed `NextStepAction::{Reset, Ignore}`, and unified `schema_version: 2` JSON envelopes (`JsonEnvelope<'_, Body>`, `JsonNextStep`, zero-copy `JsonVal<'_>`, 1-to-1 `ExitCode` → `outcome`). |
| `L5` | [src/cli/](../src/cli/) | Zero `Analysis`/`Plan` dependencies: decomposed into `args` (flat 8-subcommand `clap` CLI driven from `CommandName::as_str()`, including `ignore` without `--all`), `prescan` (deriving `RootBoolFlags` from built `CliArgs::command()` metadata with `--format` as the sole value-taking root flag), and `remediation` (`-k <stateKey>` `next_steps` argv for `reset` and eligible `ignore` + POSIX `shlex` quoting), with lock-free atomic `LatchedCancel`. |
| `L6` | [src/bin/cohabity.rs](../src/bin/cohabity.rs), [crates/cohabity-py](../crates/cohabity-py) | Thin native binary (installing an async-signal-safe `signal-hook` `SIGINT` flag with conditional-default double-`Ctrl-C` handling) and `cp310-abi3` PyO3 bridge (`py.detach()`, cooperative `check_signals()` polling latched inside Rust's `LatchedCancel` while capturing non-`KeyboardInterrupt` errors, post-`detach` draining of `KeyboardInterrupt` only so Rust's committed exit code stands while non-`KeyboardInterrupt` Python signal exceptions propagate, and `_cli.py` translating exit codes and late `KeyboardInterrupt` to `SystemExit`). |

---

## 3. Compiled Ownership Optic (`src/optic/`)

`OwnershipOptic::from_domain(&TargetDomain)` compiles `(guardedPaths, runtimePaths, aliasMode)` infallibly once into a private trie shared across all four core tree operations—validation, projection, per-pointer baseline coverage projection, and grafting—as well as `resolve_value_override` and absent routing-ancestor pruning (while `OwnershipOptic::lookup_path` reuses `aliasMode` directly via `alias::lookup_entry`), preventing semantic drift between them:

```mermaid
flowchart LR
    DOM["TargetDomain<br/>(validated I1)"] --> TRIE["optic::trie<br/>(OpticNode tree)"]
    TRIE --> VALID["validate<br/>(enforces I2)"]
    TRIE --> PROJ["optic::project<br/>(project → Val | ProjectError)"]
    TRIE --> COV["optic::project_base<br/>(BaseCoverage per pointer)"]
    TRIE --> GRAFT["optic::graft<br/>(put & put_for_reset)"]
    ALIAS["optic::alias<br/>(protojson scoping)"] --> TRIE
    ALIAS --> PROJ
    ALIAS --> COV
    ALIAS --> GRAFT
```

*Figure 2 — One compiled `OwnershipOptic` trie keeps `I2` validation, projection, per-pointer baseline coverage, and grafting semantically consistent.*

Key behavioral invariants enforced by the optic:

- **Wildcard vs. literal `"*"` isolation:** Array wildcard nodes (`GuardedOptic::Array`) never match a literal `"*"` object key, and `GuardedChild` makes root or array-element runtime holes unrepresentable.
- **Reset safety under alias conflicts and non-mapping ancestors:** Normal `apply` runs `OwnershipOptic::project` (failing closed on `AmbiguousAlias` and `NonMappingAncestor` with zero payload leakage) and `ValidatedDesired::put_with_overrides` (delegating to `ValidatedDesired::put` when no active ignores apply); explicit `reset` runs `ValidatedDesired::put_for_reset` with `LivePresence::{Absent, Present, ConflictDropped}`, dropping only colliding or obstructed branches and their nested `runtimePaths` holes while preserving all unguarded siblings and non-conflicting holes (maintaining Invariant `I3`).
- **Property verification:** `proptest` suites inside [src/optic/](../src/optic/), [src/diff.rs](../src/diff.rs), and [src/plan/reconcile.rs](../src/plan/reconcile.rs) verify Invariant `I3` across both `AliasMode::None` and `AliasMode::Protojson` (including `snake_case` and `camelCase` seeds), per-pointer `project_base` narrowing equivalence against direct projection (paired with deterministic unit tests for widening, hole removal, and non-mapping routing ancestors), literal `"*"` object-key safety, sequential `apply_patch(live, diff_patch(live, desired)) == desired`, and reversal/duplication invariance on live `setPaths` arrays.

---

## 4. Capability-Split Execution & Two-Phase CAS Commit

Read-only invocations (`status`, `diff`, `check`, `info`, `validate`, `--dry-run`) never acquire locks or create `<stateDir>`; mutating invocations (`apply`, `reset`, `ignore`) separate read-only preflight and file staging (Phase A) from CAS-verified atomic commits (Phase B) and baseline persistence:

```mermaid
flowchart LR
    CLI["Cli<br/>(ReconcileRequest)"] --> ENG["engine::reconcile"]
    ENG --> MODE{"ReconcileMode?"}
    MODE -- "Inspect / DryRun" --> ROS["ReadOnlyStore::try_open<br/>(no mkdir, no flock)"]
    ROS --> PLAN_RO["Inspect + Plan → ExecutedPlan"]

    MODE -- "Execute (scoped)" --> PRE["ReadOnlyStore<br/>validate selectors"]
    PRE -- "Invalid / unknown" --> FAIL2["EngineFailure (exit 2)"]
    PRE -- "Valid" --> LOCK["LockedTxnStore::acquire_locked<br/>(LOCK_NB flock + poll Cancel)"]
    MODE -- "Execute (Scope::All)" --> LOCK
    LOCK --> PLAN_RW["Re-inspect + Plan under lock"]
    PLAN_RW -- "Blocked or empty batch" --> DONE["Emit Report"]
    PLAN_RW -- "CommitBatch" --> PA["Phase A: Preflight CAS & backups<br/>→ stage missing parents, 0600 backups, & target temps → poll Cancel"]
    PA --> PB["Phase B: Per-op CAS commits<br/>→ renameat / linkat / unlinkat / fchmod"]
    PB --> BASE["Persist baselines<br/>(stage all baseline temps → rename upserts + fsync → guarded removals + fsync)"]
    BASE --> DONE
```

*Figure 3 — Capability-split execution keeps read-only commands side-effect-free while serializing and CAS-guarding every disk mutation.*

**Monotonic commit progress & crash recovery:**

- `LockedTxnStore` stages all baseline upsert temp files before renaming the first baseline, and finishes baseline persistence immediately after Phase B commits rather than discarding `Base` on a late `SIGINT`. If killed by `SIGKILL` or power loss between Phase B target renames and baseline updates, the next `apply` observes `P_L == P_D` (or `AbsentOrSymlink` for a removed orphan) and self-heals `Base` without rewriting target files.
- `CommitFailure` separates `InterruptedBeforeCommit`, `Staging { target_index, rel_path, fault }`, `Target { committed, rel_path, stage: TargetFailureStage, fault }`, and `Baselines { progress: Box<BaselineProgress>, fault }` (where `BaselineProgress` splits `UpsertPhase` vs. `RemovePhase`).
- `write_staged_temp_file` records `(st_dev, st_ino)` via `fstat` before `renameat`, eliminating fallible post-rename lookups on baseline upserts, and `LockedTxnStore::commit` topologically orders case-colliding `stateKey` migrations (e.g., `a -> b`, `b -> c`) internally via `order_baseline_mutations` so no upsert clobbers an unmigrated baseline.
- `EntryResult` progresses strictly monotonically (`NotAttempted` → `Partial` → `Applied`): any post-mutation target failure (such as a concurrent edit after writing a `0600` backup or a failed parent directory `fsync`) reports `Partial { diagnostic: Some(...) }`, and renamed or unlinked baselines stay `Partial { diagnostic: None }` until their batch directory `fsync` succeeds (while skipped no-op removals report `Applied`).

---

## 5. Security Threat Model & POSIX Mitigations

This table maps the black-box guarantees in [spec.md §4](spec.md#4-security-safety-and-reliability-guarantees) to concrete POSIX mechanisms inside [src/store/](../src/store/) and [src/codec/](../src/codec/):

| Trust Boundary | Threat Vector | Architectural Mitigation |
| :--- | :--- | :--- |
| **`--home`, `relPath`, `retireSymlinkPrefixes`** | Symlink escape, `..` traversal, TOCTOU parent swap, cross-target clobber | Traverse from an open home `OwnedFd` via `statat(SYMLINK_NOFOLLOW)` + `openat(O_DIRECTORY \| O_NOFOLLOW \| O_CLOEXEC)` (existing-target ops never recreate parents). Relative intra-home ancestor symlinks cap at `16` hops with no leading `/` or `..` segments. Raw-byte `readlinkat` targets for `retireSymlinkPrefixes` also forbid `..` and participate in symlink CAS. Physical target, backup-vs-target, and `<stateDir>` collisions halt preflight before directory creation. |
| **External `--manifest` & `desiredSourcePath`** | Store symlink rejection (`ELOOP`), FIFO hangs, oversized files | `stat` before `open(O_RDONLY \| O_NONBLOCK \| O_CLOEXEC)` allows immutable store symlinks (`/nix/store/*`) while `fstat` enforces `S_ISREG` and caps reads at `16 MiB`. |
| **`--state-dir` / `manifest.stateDir`** | Symlinked `<stateDir>`, `<stateDir>` equal to or containing `--home`, target overlap, non-UTF-8 truncation, macOS `/var`/`/tmp` bypasses | Lexical classification (`UnderHome` vs. `External`) without symlink dereferencing; normalizes verified `UID 0` macOS `/var`/`/tmp` → `/private/*` prefixes while rejecting bare `/var`/`/tmp` roots and non-UTF-8 segments; rejects `<stateDir>` equal to or containing `--home` and verifies both `<stateDir>` and `<stateDir>/baselines` descriptors are not `--home` before any `fchmod`; checks lexical and symlink-resolved target/backup overlaps before opening or creating `<stateDir>`. Enforces `0700` state dirs and `0600` lock/baseline files. |
| **Root activation (`UID 0`)** | Root creating root-owned files in a user `$HOME` or symlink spoofing | Normalizes home lexically before `lstat` and validates both `lstat` and `fstat` UID ownership across home, traversed/inspected entries, existing `<stateDir>`/`baselines/` components (before any `fchmod`), lock files, and `ChmodRegular` targets (`exit 2`). |
| **Special files & backups** | Blocking on FIFOs/devices/sockets; symlinked backup overwrite | `statat(SYMLINK_NOFOLLOW)` precedes `openat(O_NONBLOCK \| O_NOFOLLOW \| O_CLOEXEC)` + `fstat` `S_ISREG`. Backups reject symlinks, enforce `0600`, and guard every commit with per-op CAS (`ENOENT`/`ELOOP`/`ENXIO`/`EOPNOTSUPP` and oversized growth map to retryable `conflict`; `ChmodRegular` pins and `fsync`s the verified `File`, checking full `0o7777` mode bits). |
| **Config & baseline parsers** | YAML alias bombs, deep recursion stack overflow, duplicate keys, secret echoes in errors, tampered temporal sentinels | `store::io` enforces the `16 MiB` file cap while shared `ParseBudget` enforces nesting depth `≤ 64` and `100,000` nodes across all 4 formats; streaming `ValSeed` depth tracking for JSON/YAML; iterative `O(N)` `check_brace_lexical_budget` pre-scan ahead of JSON/`jsonc-parser`; streaming `toml_parser::parser::parse_document` combined depth and per-header/value node lower-bound guard (preventing multiplicative recursion stack overflows and flat-table/array pre-AST amplification); YAML 1.2 Core Schema + `16 MiB` expanded scalar budget + `with_snippet: false` + `ZeroLeakStringSeed`; `codec::baseline` runs the `O(1)`-memory lexical pre-scan at `BASELINE_LEXICAL_MAX_DEPTH = DECODED_BASE_MAX_DEPTH + 4` (outer envelope, `ignores` array, entry wrapper, and temporal sentinel headroom) and `BASELINE_LEXICAL_MAX_NODES` (adding `IGNORE_ENTRY_WRAPPER_NODES = 3` per max entry alongside `TEMPORAL_SENTINEL_NODES = 4` per decoded node, `DECODED_DOMAIN_MAX_PATHS = 100_000`, and `BASELINE_ENVELOPE_MAX_NODES = 4_096`), then streams directly via `json::parse_seed_with_limits` into per-field budgets (`DECODED_BASE_MAX_NODES` = `100,000` for `base`, `DECODED_IGNORES_MAX_NODES = DECODED_BASE_MAX_NODES * 2` for `ignores`, collapsing temporal sentinels on the fly so retained decoded nodes stay at `300,000`, plus at most `SENTINEL_FIELD_COUNT = 3` transient sentinel-candidate lookahead nodes), rejects pointers exceeding `DECODED_BASE_MAX_DEPTH` segments across both `domain.*` and `ignores[]`, `domain` objects exceeding `DECODED_DOMAIN_MAX_PATHS` total paths, `ignores` arrays exceeding `DECODED_IGNORES_MAX_NODES` entries (on encode and before decoding any entry past the limit), duplicate set ignores, and overlapping `value` ignore pointers via zero-allocation segment-order sorting (`cmp_rfc6901_pointers`, `O(N)` extra memory and `O(1)` drop stack depth, avoiding per-segment trie amplification) on both encode and decode, streams encoded baselines through a bounded `MAX_FILE_BYTES` writer (`json::emit_serializable_capped`) to abort before buffering oversized payloads, and re-parses temporal sentinels via `toml::parse_toml_datetime`. |
| **Concurrency & `SIGINT`** | Racing runs, lock-file replacement, external app clobber, hung `Ctrl-C`, partial `stateKey` rename, temp `EEXIST`, FD leaks | `flock(LOCK_EX \| LOCK_NB)` with `1 ms → 25 ms` `Cancel` polling and post-lock `(dev, ino)` lock-file re-verification; `O_CLOEXEC` / `F_DUPFD_CLOEXEC` everywhere; `32` `EEXIST` temp retries with RAII `TempFileGuard` sharing parent `Rc<OwnedFd>`; per-op CAS before `renameat`/`unlinkat`; Phase-A baseline temp staging + `renameat` upserts + `fsync` before pre-rename `(dev, ino)`-guarded baseline removals (including case-differing reclaimed keys) + `fsync`. |

---

## 6. Architectural Trade-Offs & Revisit Triggers

| Design Decision | Chosen Approach | Alternative & Revisit Trigger |
| :--- | :--- | :--- |
| **Filesystem abstraction** | Concrete capability structs `ReadOnlyStore` + `LockedTxnStore` over `rustix` fds | Trait-based VFS + in-memory fake — revisit only if a remote transport (excluded by `NG7`) is added. |
| **Pointer engine** | One compiled `OwnershipOptic` trie reused across `I2`, projection, per-pointer baseline coverage, and grafting | Separate recursive filters per phase — rejected to prevent semantic divergence between projection, coverage, and grafting. |
| **Temporal representation** | Pure `domain::value::Temporal` converted and validated inside `Codec` | Direct `toml_datetime::Datetime` inside `Domain` — avoided to keep third-party format crates out of `Domain`. |
| **Lock wait cancellation** | Non-blocking `flock(LOCK_EX \| LOCK_NB)` with `1 ms → 25 ms` `Cancel` polling | Blocking `flock` + `EINTR` — rejected due to pre-syscall signal races, `SA_RESTART`, and Python signal routing hangs. |
| **Lock file creation** | `open_or_create_at` in [src/store/io.rs](../src/store/io.rs): plain `openat`, then `openat(O_CREAT \| O_EXCL)` only when absent | Single `openat(O_CREAT)` — rejected because Darwin returns a spurious `ENOENT` to callers racing the first creation of one name ([golang/go#81246](https://github.com/golang/go/issues/81246)). Revisit once every supported macOS release fixes it; the function's docs list the upstream reports and the stress test that must pass before removal. |
| **Baseline storage layout** | `<stateDir>/lock` + per-target `<stateDir>/baselines/<stateKey>.json` written `stage temps → rename upserts + fsync → removals + fsync` | Monolithic `state.json` or `removals → upserts` — rejected to isolate corruption blast radius and prevent `Base` loss on `stateKey` rename failures. If killed by `SIGKILL` strictly between Phase-1 upsert `fsync` and Phase-2 removal `fsync` during a `stateKey` rename, both `<old>.json` and `<new>.json` exist for the same `relPath`, intentionally halting the next run with a `baseline` diagnostic until the obsolete key is removed rather than guessing which record is authoritative. |
| **Signal handling (native vs. wheel)** | Native binary uses `signal-hook` conditional-default `SIGINT` (first `Ctrl-C` cancels cooperatively; second terminates immediately if blocked in the kernel); Python wheel polls `Python::check_signals()` latched inside `LatchedCancel`, draining `KeyboardInterrupt` after Rust flushes output while cancelling cleanly and propagating non-`KeyboardInterrupt` signal exceptions | Sharing one POSIX signal handler in the wheel — rejected because overriding CPython's signal handler violates host-interpreter invariants; revisit only if CPython exposes a safe double-`SIGINT` hook. |
| **Remediation addressing** | Emit `-k <stateKey>` pairs in `next_steps` (omitted when any host override is non-UTF-8) | Path-based remediation hints with `--` and `./~` quoting — rejected because `stateKey` is alphanumeric-initial, cwd-independent, and unambiguous across literal `~` and `-` paths. |
| **Python ABI target** | Single `cp310-abi3` wheel (`requires-python >= 3.10`), verified on Python `3.10` and `3.14` | `cp314-abi3` or free-threaded `abi3t` — `cp310-abi3` covers `3.10`–`3.15+` at zero marginal build cost; revisit `abi3t` when free-threaded runtimes become default. |
| **macOS release symbols** | Omit `strip = "symbols"` in `[profile.release]` | Global release stripping — rejected because post-link stripping invalidates Apple Silicon Mach-O ad-hoc `LC_CODE_SIGNATURE` (`codesign --verify --strict`). |
| **CLI verb structure** | Flat 8 single-word verbs (`status`, `diff`, `check`, `apply`, `reset`, `ignore`, `info`, `validate`), zero aliases, per-subcommand host flags | Nested noun-verb groups or flag-multiplexed modes — rejected to minimize command recall friction and ambiguity for humans, scripts, and agents. |
| **Unordered sets & temporary drift** | Separate `files[].setPaths` (strict unordered scalar sets, zero-write on order-only diff, canonical `Desired` order on real writes) from sticky, value/element-pinned `cohabity ignore` stored in the existing baseline file (no TTL, no `--all`) | Additive-set manifest mode (permanently hides unreviewed extra entries and couples `graft` to `Base`), whole-path `--ignore-path` / env-var skip hatches (mask unrelated changes on the same key), TTL/expiry clocks (introduce wall-clock nondeterminism), or one-shot ignores (break `apply` idempotence and encourage reflexive re-ignoring). Revisit TTL only if audit compliance requires bounded waiver lifetimes; switching to one-shot requires only clearing active ignores after `apply` without altering the baseline schema. |

### Deferred Roadmap

Capabilities intentionally deferred beyond v2 until real consumer demand warrants them:

- Saved-plan binding (`plan_id` / `apply --expect` or `diff --out` / `apply <plan>`) if cross-process TOCTOU binding is needed beyond `apply`'s locked re-verification.
- Field-projection or template flags (`--field` / `--template`) if shell callers outgrow `info` `key: value` output and `diff` exit `3`.
- Hierarchical or boolean group expressions if manifests outgrow flat disjoint `files[].group` labels.
- Short interactive subcommand aliases (for example `st` for `status`) if human terminal usage warrants them.

---

## 7. Verification Suites

- **Unit & property tests (`src/`):** Domain invariants, location precedence, static analysis, `proptest` optic `I3` / per-pointer coverage laws, `proptest` sequential forward `apply_patch` reconstruction, unified 3-way reconciliation (`plan::reconcile`), codec bounds and temporal validation, POSIX confinement, CAS races, monotonic commit progress, and CLI prescan/quoting parity.
- **Architecture conformance ([tests/architecture_conformance.rs](../tests/architecture_conformance.rs)):** `#[doc(hidden)]`-only `src/lib.rs` surface and `crates/cohabity-py` boundary isolation (paired with `omnicoach arch` for component/submodule DAG and `owns_external` enforcement).
- **Black-box contract suite ([tests/spec_conformance.rs](../tests/spec_conformance.rs)):** End-to-end `CUJ-1`–`CUJ-8`, all 4 formats, `setPaths` permutation/duplication/conflict rules, pinned `ignore` lifecycle, cwd-relative uniform selectors, `diff` exit lattice, `BrokenPipe` exit preservation, `O(1)` `info` with preserved diagnostics, offline `validate`, JSON v2 usage errors, and adversarial security/concurrency vectors against the compiled binary.
- **Wheel parity & `SIGINT` suite ([tests/wheel/test_wheel.py](../tests/wheel/test_wheel.py)):** Native-vs-wheel CLI parity, non-zero `BrokenPipe` preservation, contended-`flock` `SIGINT` → `130` verification (plain and JSON v2), and non-`KeyboardInterrupt` Python signal exception propagation across Python `3.10` and `3.14`.

See [AGENTS.md](../AGENTS.md#verification-scope) for the full verification gate commands.

---

## 8. References

- [On the Criteria To Be Used in Decomposing Systems into Modules (Parnas, CACM 1972)](https://doi.org/10.1145/361598.361623) — Information-hiding module boundaries isolating external parsers and OS syscalls.
- [Designing Software for Ease of Extension and Contraction (Parnas, IEEE TSE 1979)](https://doi.org/10.1109/TSE.1979.234169) — Strictly acyclic `uses` hierarchy enforced via `omnicoach_arch::define_architecture!` and `omnicoach arch`.
- [Effective ML Revisited (Minsky, ACM Queue 2011)](https://queue.acm.org/detail.cfm?id=2038036) — Making illegal states unrepresentable with algebraic types (`Condition`, `PlanAction`, `BaselineAction`, `DiscoveryOutcome`, `TargetOp`, `BaselineProgress`, `CommitFailure`).
- [Parse, don't validate (King, 2019)](https://lexi-lambda.github.io/blog/2019/11/05/parse-dont-validate/) — Boundary validation of manifests, baselines, paths, and RFC 6901 pointers into invariant-preserving domain types.
- [An O(ND) Difference Algorithm and Its Variations (Myers, Algorithmica 1986)](https://doi.org/10.1007/BF01840446) — Minimal array element alignment in `Diff`.
- [Functional Core, Imperative Shell (Bernhardt, 2012)](https://www.destroyallsoftware.com/screencasts/catalog/functional-core-imperative-shell) — Separating deterministic `Locate`, `Analysis`, and `Plan` evaluation from `ReadOnlyStore` / `LockedTxnStore` side effects.
- [POSIX `openat(2)` & `flock(2)`](https://pubs.opengroup.org/onlinepubs/9999919799/functions/openat.html) — Directory-descriptor confinement (`O_NOFOLLOW`, `AT_SYMLINK_NOFOLLOW`), non-blocking special-file checks, and exclusive file locking.
- [golang/go#81246: `Root.OpenFile` returns ENOENT when goroutines concurrently create the same path on macOS](https://github.com/golang/go/issues/81246) — Darwin kernel defect in non-exclusive `openat(O_CREAT)` behind the lock file creation trade-off, with measurements, an xnu source analysis, and the Apple reports; check it for an upstream fix before simplifying `open_or_create_at`.
