# Architecture & Software Design

`cohabity` implements the [v1.0 interface contract](spec.md) on POSIX Linux and macOS (`NG8`) as a statically verified **Functional Core / Imperative Shell (FCIS)**. A pure, serialization-free `Domain` IR and a compiled bidirectional `OwnershipOptic` trie drive a Myers tree differ (`Diff`) and an in-memory 3-way planner (`Plan`). Side effects stay isolated behind `Codec` syntax/wire adapters, a capability-split POSIX `Store` (`ReadOnlyStore` vs. `LockedTxnStore`), EPIPE-safe `Report` writers, and thin CLI/Python entrypoints (`Cli`, `Bin`, [crates/cohabity-py](../crates/cohabity-py)).

This document captures architectural boundaries, invariants, POSIX threat mitigations, and design trade-offs. For exact symbols, submodule edges, and module docstrings—which evolve directly with the code—consult [src/architecture.rs](../src/architecture.rs), `omnicoach graph`, and `cargo doc --workspace --no-deps --document-private-items`.

---

## 1. Structural Principles

1. **Pure functional core inside explicit I/O boundaries:** External syntax parsers (`serde_json`, `jsonc-parser`, `toml`, `serde-saphyr`) and canonical emitters live in [src/codec/](../src/codec/); all POSIX syscalls (`rustix`) live strictly inside [src/store/](../src/store/). [src/engine.rs](../src/engine.rs) loads validated bytes through `Store` and hands them to the pure in-memory planner ([src/plan/](../src/plan/)), which performs zero filesystem or OS I/O.
2. **Make illegal states unrepresentable at construction:** Smart constructors and sum types in [src/domain/](../src/domain/) and [src/plan/model.rs](../src/plan/model.rs) reject invalid paths, modes, pointers, conflicting CLI scopes, and non-precondition-bound writes at the boundary so core logic never re-validates raw strings.
3. **Compile-time and static DAG enforcement:** `define_architecture!` and `define_submodules!` in [src/architecture.rs](../src/architecture.rs) verify topological acyclicity at compile time. [tests/architecture_conformance.rs](../tests/architecture_conformance.rs) verifies `architecture_component!` parity, the narrowed [src/lib.rs](../src/lib.rs) public surface (`architecture`, `cli`, `architecture_component!`), and `crates/cohabity-py → cohabity::cli` isolation. `omnicoach code` checks actual Rust imports and `owns_external` crate boundaries against that catalog.

---

## 2. Acyclic Component Hierarchy

Dependencies point strictly downward from thin native/Python entrypoints to pure `Domain` types; `Architecture` ([src/architecture.rs](../src/architecture.rs)) declares the checked catalog macros without participating in runtime data flow.

```mermaid
flowchart TD
    PY["crates/cohabity-py<br/>(cp310-abi3 PyO3 Bridge)"] --> CLI["Cli (src/cli.rs)"]
    BIN["Bin (src/bin/cohabity.rs)"] --> CLI
    CLI --> ENG["Engine (src/engine.rs)"]
    CLI --> REP["Report (src/report/)"]
    CLI --> PLAN["Plan (src/plan/)"]
    CLI --> DOM["Domain (src/domain/)"]
    ENG --> STORE["Store (src/store/)"]
    ENG --> PLAN
    ENG --> CODEC["Codec (src/codec/)"]
    ENG --> DOM
    REP --> PLAN
    REP --> DIFF["Diff (src/diff.rs)"]
    REP --> CODEC
    REP --> DOM
    PLAN --> OPTIC["Optic (src/optic/)"]
    PLAN --> DIFF
    PLAN --> CODEC
    PLAN --> DOM
    OPTIC --> DOM
    DIFF --> DOM
    CODEC --> DOM
    STORE --> DOM
```

*Figure 1 — Compile-time acyclic component DAG keeps `Domain`, `Optic`, `Diff`, and `Plan` free of filesystem and wire-format side effects.*

### Layer Responsibilities & Boundaries

| Layer | Component | Core Architectural Invariant |
| :---: | :--- | :--- |
| `L0` | [src/domain/](../src/domain/) | Zero `serde` or `toml_datetime` dependencies. Models numeric equivalence (`IntVal` + `FiniteF64` without 64-bit float aliasing), native `Temporal`, validated RFC 6901 pointers (`I1`), confined path/mode types, manifest invariants, and precondition-bound `TargetOp` variants. |
| `L1` | [src/optic/](../src/optic/) | Single compiled `OwnershipOptic` trie drives `I2` validation, projection, grafting, and domain subsumption (`subsumes`) with `protojson` alias canonicalization strictly scoped inside `guardedPaths`. |
| `L1` | [src/diff.rs](../src/diff.rs) | Deterministic key-sorted map diffs and Myers array alignment (`similar`), reusing `PointerBuilder` for canonical RFC 6901 escaping. |
| `L1` | [src/codec/](../src/codec/) | Owns all untrusted parsing, `16 MiB` / depth `64` / `100,000`-node caps, iterative lexical depth pre-scans for `jsonc` and `toml`, YAML 1.2 Core Schema + `ZeroLeakStringSeed`, zero-snippet errors, canonical emission, and private baseline encoding (`codec/baseline.rs` uses sentinel encoding for `Val::Datetime` only, keeping containers unwrapped). |
| `L1` | [src/store/](../src/store/) | Owns all `rustix` POSIX syscalls: `*at`/`O_NOFOLLOW` confinement, `UID 0` guards, Phase-A read-only preflight + staging, Phase-B `(dev, ino, sha256)` CAS commits, and `LOCK_NB` `flock` baseline persistence. |
| `L2` | [src/plan/](../src/plan/) | Pure 3-way reconciliation over `LoadedSnapshot`, covering cross-target/`<stateDir>` collision checks, active targets, `stateKey` renames, whole-file vs. partial orphans, and targeted `reset` scope enforcement. `PlanOutcome` prevents emitting a `CommitBatch` on read-only, dry-run, or halted runs. |
| `L3` | [src/engine.rs](../src/engine.rs) | Verifies `--home` and manifest once (`VerifiedSession`), classifies `<stateDir>` (`UnderHome` vs. `External`), validates non-manifest `reset` selectors read-only before locking, and routes into `ReadOnlyStore` or `LockedTxnStore`. |
| `L3` | [src/report/](../src/report/) | Single-source `codec::to_json_value` value projection, EPIPE-safe (`BrokenPipe → exit 0`) writers shared with `Cli`, `88`-char plain diffs with POSIX shell quoting, and `schema_version: 1` JSON envelopes ([spec.md §3.3](spec.md#33-exit-codes--output-formats)). |
| `L4` | [src/cli.rs](../src/cli.rs) | `clap` CLI surface, isolated `EnvConfig::from_env()`, XDG discovery precedence ([spec.md §3.2](spec.md#32-cli-discovery-precedence--selector-rules)), and `should_interrupt` cancellation hook. |
| `L5` | [src/bin/cohabity.rs](../src/bin/cohabity.rs), [crates/cohabity-py](../crates/cohabity-py) | Thin native binary and `cp310-abi3` PyO3 bridge (`py.detach()` + sticky `SIGINT` → `exit 130`). |

---

## 3. Compiled Ownership Optic (`src/optic/`)

`OwnershipOptic::from_domain(&TargetDomain)` compiles `(guardedPaths, runtimePaths, aliasMode)` infallibly once into a private trie shared across all four tree operations—preventing semantic drift between validation, projection, grafting, and narrowing/widening checks:

```mermaid
flowchart LR
    DOM["TargetDomain<br/>(validated I1)"] --> TRIE["optic::trie<br/>(OpticNode tree)"]
    TRIE --> VALID["validate_desired<br/>(enforces I2)"]
    TRIE --> PROJ["optic::project<br/>(P_L, P_D without holes)"]
    TRIE --> GRAFT["optic::graft<br/>(put & put_for_reset)"]
    TRIE --> SUB["subsumes<br/>(narrowing vs. widening)"]
    ALIAS["optic::alias<br/>(protojson scoping)"] --> PROJ
    ALIAS --> GRAFT
```

*Figure 2 — One compiled `OwnershipOptic` trie keeps `I2` validation, projection, grafting, and domain subsumption semantically consistent.*

Key behavioral invariants enforced by the optic:

- **Wildcard vs. literal `"*"` isolation:** Array wildcard nodes (`ArrayTemplate`) never match a literal `"*"` object key.
- **Reset safety under alias conflicts:** Normal `apply` runs `put` in fail-on-conflict mode (`AmbiguousAlias → exit 1`); explicit `reset` runs `put_for_reset`, dropping only colliding `runtimePaths` hole leaves while preserving all unguarded siblings and non-conflicting holes (maintaining Invariant `I3`).
- **Property verification:** `proptest` suites inside [src/optic/](../src/optic/) verify Invariant `I3` across both `AliasMode::None` and `AliasMode::Protojson`, subsumption reflexivity/anti-symmetry, projection homomorphism under domain narrowing, and literal `"*"` object-key safety.

---

## 4. Capability-Split Execution & Two-Phase CAS Commit

Read-only invocations (`status`, `check`, `--dry-run`) never acquire locks or create `<stateDir>`; mutating invocations (`apply`, `reset`) separate read-only preflight and file staging (Phase A) from CAS-verified atomic commits (Phase B) and baseline persistence:

```mermaid
flowchart LR
    CLI["Cli<br/>(VerifiedSession, PlanCommand)"] --> ENG["engine::execute"]
    ENG --> CMD{"Mutating?"}
    CMD -- "No (status, check, --dry-run)" --> ROS["ReadOnlyStore::try_open<br/>(no mkdir, no flock)"]
    ROS --> PLAN_RO["Inspect + Plan → EvaluationReport"]

    CMD -- "Yes (reset <target>...)" --> PRE["ReadOnlyStore<br/>validate selectors"]
    PRE -- "Invalid / unknown" --> FAIL2["Fatal (exit 2)"]
    PRE -- "Valid" --> LOCK["LockedTxnStore::acquire_locked<br/>(LOCK_NB flock + poll interrupt)"]
    CMD -- "Yes (apply, reset --all)" --> LOCK
    LOCK --> PLAN_RW["Re-inspect + Plan under lock"]
    PLAN_RW -- "HaltedDrift or empty batch" --> DONE["Emit Report"]
    PLAN_RW -- "CommitBatch" --> PA["Phase A: Preflight CAS & backups<br/>→ stage missing parents, 0600 backups, temps"]
    PA --> PB["Phase B: Poll interrupt + per-op CAS<br/>→ renameat / linkat / unlinkat / fchmod"]
    PB --> BASE["Persist baselines<br/>(upserts before (dev,ino)-guarded removals)"]
    BASE --> DONE
```

*Figure 3 — Capability-split execution keeps read-only commands side-effect-free while serializing and CAS-guarding every disk mutation.*

**Crash recovery invariant:** `LockedTxnStore` finishes baseline persistence immediately after Phase B commits rather than discarding `Base` on a late `SIGINT`. If killed by `SIGKILL` or power loss between Phase B target renames and baseline updates, the next `apply` observes `P_L == P_D` (or `AbsentOrSymlink` for a removed orphan) and self-heals `Base` without rewriting target files.

---

## 5. Security Threat Model & POSIX Mitigations

This table maps the black-box guarantees in [spec.md §4](spec.md#4-security-safety-and-reliability-guarantees) to concrete POSIX mechanisms inside [src/store/](../src/store/) and [src/codec/](../src/codec/):

| Trust Boundary | Threat Vector | Architectural Mitigation |
| :--- | :--- | :--- |
| **`--home`, `relPath`, `retireSymlinkPrefixes`** | Symlink escape, `..` traversal, TOCTOU parent swap, cross-target clobber | Traverse from an open `--home` `OwnedFd` via `statat(SYMLINK_NOFOLLOW)` + `openat(O_DIRECTORY \| O_NOFOLLOW \| O_CLOEXEC)` (existing-target ops never recreate parents). Relative intra-home ancestor symlinks cap at `16` hops with no `/` or `..`. `readlinkat` targets for `retireSymlinkPrefixes` also forbid `..`. Physical target, backup-vs-target, and `<stateDir>` collisions halt preflight before directory creation. |
| **External `--manifest` & `desiredSourcePath`** | Store symlink rejection (`ELOOP`), FIFO hangs, oversized files | `stat` before `open(O_RDONLY \| O_NONBLOCK \| O_CLOEXEC)` allows immutable store symlinks (`/nix/store/*`) while `fstat` enforces `S_ISREG` and caps reads at `16 MiB`. |
| **`--state-dir` / `manifest.stateDir`** | Symlinked `<stateDir>`, `stateDir == --home`, non-UTF-8 truncation, macOS `/var`/`/tmp` bypasses | Lexical classification (`UnderHome` vs. `External`) without symlink dereferencing; normalizes verified `UID 0` macOS `/var`/`/tmp` → `/private/*` prefixes while rejecting bare `/var`/`/tmp` roots and non-UTF-8 segments. Enforces `0700` state dirs and `0600` lock/baseline files. |
| **Root activation (`UID 0`)** | Root creating root-owned files in a user `$HOME` or symlink spoofing | Normalizes `--home` lexically before `lstat` and validates both `lstat` and `fstat` UID ownership across `--home`, traversed/inspected entries, existing `<stateDir>`/`baselines/` components, lock files, and `ChmodRegular` targets (`exit 2`). |
| **Special files & backups** | Blocking on FIFOs/devices/sockets; symlinked backup overwrite | `statat(SYMLINK_NOFOLLOW)` precedes `openat(O_NONBLOCK \| O_NOFOLLOW \| O_CLOEXEC)` + `fstat` `S_ISREG`. Backups reject symlinks, enforce `0600`, and guard every commit with per-op CAS (`ChmodRegular` pins and `fsync`s the verified `File`, checking full `0o7777` mode bits). |
| **Config & baseline parsers** | YAML alias bombs, deep recursion stack overflow, duplicate keys, secret echoes in errors | `16 MiB` cap and `100,000` node cap across all formats; iterative `O(N)` lexical depth pre-scans (`≤ 64`) ahead of `jsonc-parser` and `toml`; zero-snippet fixed diagnostics; YAML `with_snippet: false` + `ZeroLeakStringSeed::deserialize_any`; `codec::baseline` parses stored records up to depth `128` / `400,128` nodes so valid `64`-deep temporal trees never self-DoS. |
| **Concurrency & `SIGINT`** | Racing runs, external app clobber, hung `Ctrl-C`, partial `stateKey` rename, temp `EEXIST`, FD leaks | `flock(LOCK_EX \| LOCK_NB)` with `1 ms → 25 ms` `should_interrupt` polling; `O_CLOEXEC` / `F_DUPFD_CLOEXEC` everywhere; `32` `EEXIST` temp retries with RAII `TempFileGuard` sharing parent `Rc<OwnedFd>`; per-op CAS before `renameat`/`unlinkat`; `baseline_upserts` before `(dev, ino)`-guarded `baseline_removals`. |

---

## 6. Architectural Trade-Offs & Revisit Triggers

| Design Decision | Chosen Approach | Alternative & Revisit Trigger |
| :--- | :--- | :--- |
| **Filesystem abstraction** | Concrete capability structs `ReadOnlyStore` + `LockedTxnStore` over `rustix` fds | Trait-based VFS + in-memory fake — revisit only if a remote transport (excluded by `NG7`) is added. |
| **Pointer engine** | One compiled `OwnershipOptic` trie reused across `I2`, projection, grafting, and subsumption | Separate recursive filters per phase — rejected to prevent semantic divergence between projection and grafting. |
| **Temporal representation** | Pure `domain::value::Temporal` converted inside `Codec` | Direct `toml_datetime::Datetime` inside `Domain` — avoided to keep third-party format crates out of `Domain`. |
| **Lock wait cancellation** | Non-blocking `flock(LOCK_EX \| LOCK_NB)` with `1 ms → 25 ms` `should_interrupt` polling | Blocking `flock` + `EINTR` — rejected due to pre-syscall signal races, `SA_RESTART`, and Python signal routing hangs. |
| **Lock file creation** | `open_or_create_at` in [src/store/io.rs](../src/store/io.rs): plain `openat`, then `openat(O_CREAT \| O_EXCL)` only when absent | Single `openat(O_CREAT)` — rejected because Darwin returns a spurious `ENOENT` to callers racing the first creation of one name ([golang/go#81246](https://github.com/golang/go/issues/81246)). Revisit once every supported macOS release fixes it; the function's docs list the upstream reports and the stress test that must pass before removal. |
| **Baseline storage layout** | `<stateDir>/lock` + per-target `<stateDir>/baselines/<stateKey>.json` written `upserts → removals` | Monolithic `state.json` or `removals → upserts` — rejected to isolate corruption blast radius and prevent `Base` loss on `stateKey` rename failures. |
| **Python ABI target** | Single `cp310-abi3` wheel (`requires-python >= 3.10`), verified on Python `3.10` and `3.14` | `cp314-abi3` or free-threaded `abi3t` — `cp310-abi3` covers `3.10`–`3.15+` at zero marginal build cost; revisit `abi3t` when free-threaded runtimes become default. |
| **macOS release symbols** | Omit `strip = "symbols"` in `[profile.release]` | Global release stripping — rejected because post-link stripping invalidates Apple Silicon Mach-O ad-hoc `LC_CODE_SIGNATURE` (`codesign --verify --strict`). |

---

## 7. Verification Suites

- **Unit & property tests (`src/`):** Domain invariants, `proptest` optic `I3` / subsumption laws, codec bounds and zero-leakage diagnostics, POSIX confinement, CAS races, and crash recovery.
- **Architecture conformance ([tests/architecture_conformance.rs](../tests/architecture_conformance.rs)):** Component catalog parity, narrowed `src/lib.rs` surface, and `crates/cohabity-py` boundary isolation (paired with `omnicoach code`).
- **Black-box contract suite ([tests/spec_conformance.rs](../tests/spec_conformance.rs)):** End-to-end `CUJ-1`–`CUJ-5`, all 4 formats, and adversarial security/concurrency vectors against the compiled binary.
- **Wheel parity & `SIGINT` suite ([tests/wheel/test_wheel.py](../tests/wheel/test_wheel.py)):** Native-vs-wheel CLI parity and contended-`flock` `SIGINT` → `130` verification across Python `3.10` and `3.14`.

See [AGENTS.md](../AGENTS.md#verification-scope) for the full verification gate commands.

---

## 8. References

- [On the Criteria To Be Used in Decomposing Systems into Modules (Parnas, CACM 1972)](https://doi.org/10.1145/361598.361623) — Information-hiding module boundaries isolating external parsers and OS syscalls.
- [Designing Software for Ease of Extension and Contraction (Parnas, IEEE TSE 1979)](https://doi.org/10.1109/TSE.1979.234169) — Strictly acyclic `uses` hierarchy enforced via `define_architecture!` and `define_submodules!`.
- [Effective ML Revisited (Minsky, ACM Queue 2011)](https://queue.acm.org/detail.cfm?id=2038036) — Making illegal states unrepresentable with algebraic types (`PlanCommand`, `PlanOutcome`, `TargetOp`, `DiffChange`).
- [Parse, don't validate (King, 2019)](https://lexi-lambda.github.io/blog/2019/11/05/parse-dont-validate/) — Boundary validation of manifests, baselines, paths, and RFC 6901 pointers into invariant-preserving domain types.
- [An O(ND) Difference Algorithm and Its Variations (Myers, Algorithmica 1986)](https://doi.org/10.1007/BF01840446) — Minimal array element alignment in `Diff`.
- [Functional Core, Imperative Shell (Bernhardt, 2012)](https://www.destroyallsoftware.com/screencasts/catalog/functional-core-imperative-shell) — Separating deterministic `Plan` evaluation from `ReadOnlyStore` / `LockedTxnStore` side effects.
- [POSIX `openat(2)` & `flock(2)`](https://pubs.opengroup.org/onlinepubs/9999919799/functions/openat.html) — Directory-descriptor confinement (`O_NOFOLLOW`, `AT_SYMLINK_NOFOLLOW`), non-blocking special-file checks, and exclusive file locking.
- [golang/go#81246: `Root.OpenFile` returns ENOENT when goroutines concurrently create the same path on macOS](https://github.com/golang/go/issues/81246) — Darwin kernel defect in non-exclusive `openat(O_CREAT)` behind the lock file creation trade-off, with measurements, an xnu source analysis, and the Apple reports; check it for an upstream fix before simplifying `open_or_create_at`.
