# Architecture & Software Design: `cohabity` (`v0.1.0`)

**Architectural thesis:** `cohabity` implements the locked [v1.0 interface contract](spec.md) on POSIX Linux and macOS (`NG8`) as a statically verified **Functional Core / Imperative Shell (FCIS)**. A pure, serialization-free `Domain` IR and a compiled bidirectional `OwnershipOptic` trie drive a Myers tree differ (`Diff`) and an in-memory 3-way planner (`Plan`). Side effects stay isolated behind `Codec` syntax/wire adapters, a capability-split POSIX store (`ReadOnlyStore` vs. `LockedTxnStore` with `*at`/`O_NOFOLLOW` confinement, `LOCK_NB` `flock`, and `(dev, ino, sha256)` CAS checks), EPIPE-safe reporters (`Report`), and a `cp310-abi3` CLI entrypoint (`Cli`, `Bin`, `crates/cohabity-py`).

---

## 1. Architectural Overview & Design Principles

Every layer in `cohabity` enforces three structural rules derived from the [v1.0 contract](spec.md):

1. **Pure functional core inside explicit I/O boundaries:** External parsers (`serde_json`, `jsonc-parser`, `toml`, `serde-saphyr`), schema validators, and canonical emitters live in `Codec`, while all POSIX filesystem syscalls (`rustix`) stay strictly inside `Store`. `Engine` reads validated files via `Store` and passes raw text into the in-memory planner (`Plan`), which executes zero filesystem or OS I/O.
2. **Make illegal states unrepresentable at construction:** Smart constructors and sum types eliminate invalid modes, escaping paths, malformed RFC 6901 pointers, conflicting command/scope combinations (`PlanCommand`), non-precondition-bound target writes (`TargetOp`), and partial diff/evaluation structs before planning or disk mutation begins.
3. **Static & compile-time DAG verification across components and submodules:** `define_architecture!` and `define_submodules!` in [src/architecture.rs](../src/architecture.rs) verify topological ordering of the *declared* component and submodule catalog at compile time. `tests/architecture_conformance.rs` validates `architecture_component!` declarations, top-level module parity, the narrowed `src/lib.rs` public surface (`architecture`, `cli`, and `architecture_component!`), and `crates/cohabity-py → cohabity::cli` isolation. `omnicoach code` statically checks actual source imports, sibling edges, and `owns_external` crate boundaries against that catalog.

---

## 2. Component and Submodule Architecture DAG

Figure 1 shows the runtime dependency hierarchy from pure `Domain` foundations up to standalone and Python CLI entrypoints. Dependencies point strictly downward within the directed acyclic graph; `Architecture` (`L0`, `src/architecture.rs`) provides the catalog macros checked across every component without participating in runtime data flow.

```mermaid
flowchart TD
    PY["crates/cohabity-py (cp310-abi3 PyO3 Bridge)"] --> CLI["Cli (clap Parser, EnvConfig, XDG Discovery)"]
    BIN["Bin (src/bin/cohabity.rs)"] --> CLI
    CLI --> ENG["Engine (Orchestration Shell)"]
    CLI --> REP["Report (io, plain, json)"]
    CLI --> PLAN["Plan (model, batch, active, orphan)"]
    CLI --> DOM["Domain (value, pointer, path, manifest, txn)"]
    ENG --> STORE["Store (io, confinement, staging, baselines)"]
    ENG --> PLAN
    ENG --> CODEC["Codec (seed, json, jsonc, toml, yaml, manifest, baseline)"]
    ENG --> DOM
    REP --> PLAN
    REP --> DIFF["Diff (Myers Alignment, PointerBuilder)"]
    REP --> CODEC
    REP --> DOM
    PLAN --> OPTIC["Optic (alias, trie, project, graft)"]
    PLAN --> DIFF
    PLAN --> CODEC
    PLAN --> DOM
    OPTIC --> DOM
    DIFF --> DOM
    CODEC --> DOM
    STORE --> DOM
```

*Figure 1 — Compile-time ordered component DAG isolating pure domain types, pure codec adapters, capability-split POSIX storage, and thin CLI/Python entrypoints.*

### Component & Submodule Catalog

| Layer | Component (`src/`) | Direct Component Deps | Submodule DAG (`define_submodules!`) | Owned External Crates | Visibility |
| :---: | :--- | :--- | :--- | :--- | :--- |
| `L0` | `Architecture` (`architecture.rs`) | `[]` | `—` | `strum` | `#[doc(hidden)] pub` |
| `L0` | `Domain` (`domain.rs`, `domain/`) | `[]` | `value → []`, `pointer → []`, `path → []`, `manifest → [value, pointer, path]`, `txn → [path]` | `thiserror` | Private (`mod`) |
| `L1` | `Optic` (`optic.rs`, `optic/`) | `[Domain]` | `alias → []`, `trie → []`, `project → [alias, trie]`, `graft → [alias, trie]` | `thiserror` | Private (`mod`) |
| `L1` | `Diff` (`diff.rs`) | `[Domain]` | `—` | `similar` | Private (`mod`) |
| `L1` | `Codec` (`codec.rs`, `codec/`) | `[Domain]` | `seed → []`, `json → [seed]`, `jsonc → [json]`, `toml → []`, `yaml → [seed]`, `manifest → [json]`, `baseline → [seed, json]` | `jsonc_parser`, `serde`, `serde_json`, `serde_saphyr`, `toml`, `toml_datetime` | Private (`mod`) |
| `L1` | `Store` (`store.rs`, `store/`) | `[Domain]` | `io → []`, `confinement → [io]`, `staging → [io, confinement]`, `baselines → [io, confinement, staging]` | `rustix`, `sha2`, `thiserror` | Private (`mod`) |
| `L2` | `Plan` (`plan.rs`, `plan/`) | `[Domain, Optic, Codec, Diff]` | `model → []`, `batch → [model]`, `active → [model, batch]`, `orphan → [model, batch]` | `—` | Private (`mod`) |
| `L3` | `Engine` (`engine.rs`) | `[Domain, Codec, Plan, Store]` | `—` | `—` | Private (`mod`) |
| `L3` | `Report` (`report.rs`, `report/`) | `[Domain, Diff, Codec, Plan]` | `io → []`, `plain → []`, `json → []` | `serde`, `serde_json` | Private (`mod`) |
| `L4` | `Cli` (`cli.rs`) | `[Domain, Plan, Engine, Report]` | `—` | `clap` | `pub mod cli` |
| `L5` | `Bin` (`bin/cohabity.rs`) | `[Cli]` | `—` | `—` | Binary target |

- **Module facade convention:** Multi-submodule components declare private child modules (`mod <submod>;`) and expose their intra-crate surface via `pub(crate) use` re-exports at the component root, satisfying `omnicoach code`'s `reexported-public-item` and `sibling-module-dependency` checks. Non-public root components stay private (`mod <name>;`) inside `src/lib.rs`.
- **`Domain` owns zero `serde` or `toml_datetime` dependencies:** External wire schemas (`manifest.json`, private baseline records) and structured report payloads (`report::json`) live outside `Domain`. Pure temporal values (`Temporal`) inside `domain::value` convert cleanly inside `codec::toml` and `codec::baseline`.
- **Single-source JSON value projection & EPIPE I/O:** `Report` consumes `codec::to_json_value(&Val)` rather than duplicating a `Val → serde_json::Value` matcher (`report::plain` emits `Val::Datetime` directly as unquoted temporal text rather than JSON-quoting it), and `Cli` delegates stream writes to `report::io` rather than maintaining a second `BrokenPipe`-safe writer.

---

## 3. Algebraic Domain Models & Type Contracts

Boundary validators parse untrusted text and CLI inputs once into invariant-preserving domain types so downstream modules never re-validate strings or branch on impossible state combinations:

| Submodule / Owner | Key Types | Enforced Invariant (`docs/spec.md`) |
| :--- | :--- | :--- |
| `domain::value` | `Val`, `IntVal`, `FiniteF64`, `Temporal { kind, raw }` | `IntVal` stores a private `i128` constrained to `i64::MIN..=u64::MAX`, eliminating signed/unsigned `[0, i64::MAX]` overlap. `FiniteF64` rejects `NaN`/`±Infinity` and canonicalizes `-0.0 → +0.0`. `PartialEq`/`Eq`/`Hash` normalize whole floats strictly inside `[-2^63, 2^64)` to `i128` under the exact hash discriminant of `Val::Int` (avoiding `i64::MAX as f64 == 2^63` aliasing); `Ord` is omitted. `Temporal` models TOML native timestamps without leaking `toml_datetime`. `bool` ↔ `int` coercion is forbidden. |
| `domain::pointer` | `AliasMode`, `AmbiguousAlias`, `GuardedPath`, `RuntimePath`, `RuntimeSegment { Key(String), Wildcard }`, `TargetDomain`, `PointerBuilder`, `protojson_camel_to_snake` | Single-pass RFC 6901 `~1`/`~0` unescaping (`PointerBuilder` exports canonical `~0`/`~1` encoding reused by `Diff`). Rejects bare `"/"` and `*` inside `guardedPaths`. Enforces **Invariant I1** (every `runtimePath` is non-root, strictly nested beneath a `guardedPath`, and ends in a literal key segment), pairwise prefix disjointness including wildcard overlaps, container consistency, and `protojson`-equivalent `runtimePaths` exclusion when `aliasMode == Protojson`. Owns `AliasMode` (`None`, `Protojson`) and `AmbiguousAlias { pointer, canonical, alias }`. |
| `domain::path` | `RelPath`, `StateKey`, `BackupSuffix`, `RetireSymlinkPrefix`, `DesiredSourcePath`, `StateDirPath`, `FileMode`, `ConfigFormat`, `normalize_lexical_absolute`, `normalize_lexical_relative_dir`, `normalize_target_selector` | `RelPath` forbids empty values, leading/trailing `/`, `//`, `\\`, `\0`, `.`, and `..`. `StateKey` enforces `\A[A-Za-z0-9][A-Za-z0-9._-]*\Z`. `BackupSuffix` is non-empty without `/` or `\0`. `RetireSymlinkPrefix` starts and ends with `/`, rejecting bare `"/"`, `//`, `..`, and `\0`. `DesiredSourcePath` and `StateDirPath` are non-empty without `\0` (relative `stateDir` forbids `.` and `..`). `FileMode` allows `0o001..=0o777` with `(bits & 0o600) == 0o600`; missing target parent dir mode is `0o700` when `(bits & 0o077) == 0`, else `0o755`. `normalize_lexical_relative_dir` normalizes relative `--state-dir`/`stateDir` paths beneath `--home` via shared `RelPath` validation, and `normalize_target_selector` anchors positional selectors against either lexical or canonical `--home` without dereferencing leaf symlinks. |
| `domain::manifest` | `Manifest` (private fields + read-only getters), `ManifestFile`, `BaselineRecord { rel_path, state_key, format, domain, base_projection }` | Enforces integer `version == 1`, non-empty NUL-free `remediation_command` inside `Manifest::new`, unique `rel_path`, unique `state_key`, and case-insensitive `stateKey` uniqueness to prevent silent baseline clobbering on case-insensitive macOS APFS filesystems. |
| `domain::txn` | `FileToken { dev, ino, sha256 }`, `TargetToken`, `PhysicalTargetKey`, `ResolvedTargetLocation`, `InspectedTarget`, `OrphanLiveTarget`, `BackupWrite { suffix, content_bytes }`, precondition-bound `TargetOp`, `BaselineWrite { state_key, encoded_bytes }`, `CommitBatch`, `ExitCode` | `InspectedTarget::Regular.raw_mode` captures `st_mode & 0o7777` so setuid/setgid/sticky mismatches trigger `ChmodRegular` repair. `TargetOp` binds preconditions and backups directly per variant: `Create { rel_path, mode, content_bytes }`, `RetireSymlink { rel_path, expected_link, mode, content_bytes }`, `ReplaceRegular { rel_path, expected: FileToken, backup: Option<BackupWrite>, mode, content_bytes }`, `ChmodRegular { rel_path, expected: FileToken, mode }`, `UnlinkRegular { rel_path, expected: FileToken, backup: Option<BackupWrite> }`. `BaselineWrite` carries pre-serialized bytes so `Store` stays decoupled from `Codec`. |
| `diff` | `DiffEntry { pointer: String, change: DiffChange }` | `DiffChange` sum type (`Added { actual }`, `Removed { expected }`, `Changed { expected, actual }`) eliminates partial `Option<Val>` half-states; pointers build via `domain::pointer::PointerBuilder`. |
| `plan::model` | `PlanCommand`, `CommandKind`, `ResetScope`, `NonEmptyRelPaths`, `PlanError`, `FileOutcome`, `OrphanOutcome`, `DriftDetail`, `PlanOutcome` | `PlanCommand` (`Status`, `Check`, `Apply { dry_run }`, `Reset { dry_run, scope: ResetScope }`) with `ResetScope::Targets(NonEmptyRelPaths)` makes invalid flags or empty `<target>...` resets unrepresentable. `PlanError` replaces stringly-typed planner failures. `PlanOutcome` (`ReadOnly(EvaluationReport)`, `HaltedDrift(EvaluationReport)`, `Commit { report, batch }`) prevents non-empty `CommitBatch` emissions on read-only, dry-run, or halted runs. `DriftDetail::AmbiguousAlias` carries `domain::AmbiguousAlias`. `FileOutcome` covers `Clean`, `Chmod { target_mode }`, `Create`, `Update`, `RetireSymlink`, `Drift(DriftDetail)`, and `Reset { backed_up }`; `OrphanOutcome` covers `PartialRetired`, `AbsentOrSymlink`, `CleanWholeFile`, `Drift(DriftDetail)`, and `Reset { backed_up }`. |

---

## 4. Compiled Ownership Optic (`src/optic/`)

`OwnershipOptic::from_domain(&TargetDomain) -> Self` compiles `(guarded_paths, runtime_paths, alias_mode)` infallibly once into an internal trie (`OpticNode`, declared `pub(super)` in `optic::trie` so only sibling `src/optic/` submodules read it while external crate modules see `OwnershipOptic`, `OpticError` for `I2`/deserialization validation, and `domain::AmbiguousAlias`):

```mermaid
flowchart LR
    DOM["TargetDomain (guardedPaths, runtimePaths, aliasMode)"] --> TRIE["optic::trie (Infallible pub(super) OpticNode Tree)"]
    TRIE --> VALID["validate_desired (Enforce Invariant I2 Containers)"]
    TRIE --> PROJ["optic::project (Extract P_L or P_D Without Holes)"]
    TRIE --> GRAFT["optic::graft (Graft Desired + Live Siblings & Holes)"]
    TRIE --> SUB["subsumes (Domain Narrowing vs Widening Check)"]
    ALIAS["optic::alias (protojson snake_case → camelCase)"] --> PROJ
    ALIAS --> GRAFT
```

*Figure 2 — Compiled `OwnershipOptic` trie drives four single-pass operations: `I2` validation, projection, grafting, and domain subsumption.*

### Submodule Responsibilities

1. **`optic::trie`:** Compiles disjoint `GuardedPath` prefixes and nested `RuntimePath` holes (already validated in `TargetDomain::new`) infallibly into `OpticNode` (`GuardedOpaque`, `RuntimeHole`, `Record { guarded_default, children }`, `ArrayTemplate(Box<OpticNode>)`), keeping wildcard array traversal isolated from literal `"*"` object keys. `validate_desired` returns `Result<(), OpticError>`, checking root `""` container-ness separately from non-root `GuardedOpaque` leaf scalars and expanding `*` strictly onto mapping nodes without auto-vivifying missing containers (**Invariant I2**). `OwnershipOptic::subsumes(wider_old, narrower_new)` decides domain narrowing vs. widening (`docs/spec.md` §2.3).
2. **`optic::alias`:** Reuses `domain::AmbiguousAlias` and `domain::protojson_camel_to_snake` strictly inside `AliasMode::Protojson` guarded scopes (`guarded_default == true`), matching `snake_case` keys deterministically against known canonical `camelCase` names gathered from `Desired`, compatible `Base`, and direct `runtimePaths` leaves (`camelCase → snake_case`). Rejects sibling mappings holding both a canonical `camelCase` key and its `snake_case` alias (including `runtimePaths` leaf pairs) via a single collision check returning `AmbiguousAlias` (`exit 1`). Unguarded siblings and inner `RuntimeHole` payloads remain untouched.
3. **`optic::project`:** Evaluates `get_with_references(live, references) -> Result<Val, AmbiguousAlias>` while preserving empty guarded containers intact (`Project(D)` retains structure), keeping `Val::Map({})` at partial `Record` roots when a valid live mapping omits every guarded key (emitting minimal `- /guardedPath` diffs rather than root `null` replacements), and stripping `runtimePaths` holes plus unguarded siblings (`zero-leakage` guarantee).
4. **`optic::graft`:** Evaluates `put(desired, live) -> Result<Val, AmbiguousAlias>` and infallible `put_for_reset(desired, live) -> Val` in one recursive descent via an explicit `AliasConflictMode` (`FailOnConflict` vs. `DropConflictingHole`): writing guarded fields from `Desired`, canonicalizing `snake_case` `runtimePaths` seed keys inside `Desired` to align `validate_desired` and `put` (**Invariant I3**), preserving unguarded sibling subtrees verbatim, and copying/deleting existing `runtimePaths` leaf entries from aligned `Live` parents without synthesizing missing containers. On `reset`, `put_for_reset` drops only the colliding `runtimePaths` leaf key while preserving all unguarded siblings and non-conflicting `runtimePaths` holes (**Invariant I3**: `Project(Graft(D, L, G, R), G, R) == Project(D, G, R)`).

Property tests (`proptest`) verify `I3` round-trip identity across both `AliasMode::None` and `AliasMode::Protojson`, subsumption reflexivity/anti-symmetry (`!narrow.subsumes(&broad)`) and projection homomorphism under domain narrowing, and literal `"*"` object-key safety.

---

## 5. Format Codecs and Wire Boundaries (`src/codec/`)

All untrusted syntax parsing, external wire schemas, canonical serialization, and bounded resource caps live behind `Codec`. Shared constants (`MAX_NESTING_DEPTH = 64`, `MAX_VALUE_NODES = 100_000`, `UTF8_BOM`) and `line_column_at` live in [src/codec.rs](../src/codec.rs). Every document parser enforces a `16 MiB` regular-file read cap, **`MAX_VALUE_NODES = 100_000`**, and strict zero-snippet errors (never echoing source slices, offending scalar tokens, or unguarded keys—only generic expected/found kinds and `line:column` locations):

| Submodule | Upstream Crate / Adapter | Validation & Parsing Rules | Canonical Output & Resource Budgets |
| :--- | :--- | :--- | :--- |
| `codec::seed` | `serde::de::DeserializeSeed`, `serde::ser::Serialize` | Shared `ValSeed<'budget>` / `ValVisitor<'budget>` and `ZeroLeakStringSeed` (`deserialize_any` rejecting non-string mapping keys) rejecting duplicate keys at every nesting depth, rejecting `NaN`/`±Infinity`, and counting nodes against `MAX_VALUE_NODES = 100_000`. | Exposes zero-copy `ValEncodable<'val>` (reused by JSON and YAML emitters), `codec::to_json_value(&Val)` (stringifying `Val::Datetime` for `--format json` diff payloads), and `ensure_no_temporal`. |
| `codec::json` | `serde_json` + `ValSeed<'budget>` | Strips optional UTF-8 BOM (`\u{FEFF}`); strict RFC 8259 syntax; rejects trailing tokens, comments, trailing commas, duplicate keys, and unescaped control chars. | Pretty 2-space JSON + `\n` emitted zero-copy via `ValEncodable`; default max depth `64` (`parse_with_limits` parameterized for internal baselines), `100_000` nodes; rejects `Val::Datetime`. |
| `codec::jsonc` | `jsonc-parser` (strict AST `ParseOptions`) | Runs an **iterative `O(N)` lexical depth pre-pass (`≤ 64`)** before `parse_to_ast` (skipping string literals with escapes, `/* ... */` comments, and `//` line comments terminated by `\n` or `\r`) to prevent recursive AST/drop stack overflow. Enforces AST duplicate-key rejection and rejects raw control bytes `< 0x20` inside string ranges only (preserving whitespace/comments). | Delegates emission to `codec::json::emit`; shares `MAX_NESTING_DEPTH = 64` and `MAX_VALUE_NODES = 100_000`. |
| `codec::toml` | `toml` (`1.2`) + `toml_datetime` | Runs an **iterative `O(N)` lexical depth pre-pass (`≤ 64`)** with a per-container `BracketFrame` stack saving/restoring outer `key_depth` alongside cumulative `nested_container_depth` and `[table]`/`[[array.of.tables]]` header depth while skipping TOML strings and `#` comments before invoking `toml::from_str`. Formats parse errors via fixed diagnostics (`invalid TOML syntax at line <L> column <C>` or `invalid TOML syntax` derived solely from span offsets, never interpolating `error.message()` or raw source snippets). `0`-byte TOML parses as `{}` and evaluates semantically against `Desired`/`Base` (halting as structural drift `exit 1` and writing a `0`-byte `0600` backup on `reset` if non-empty). | Canonical pretty TOML + `\n`; preserves `Val::Datetime(Temporal)`; rejects `null` on `Desired` and emit (`exit 2`; diffs appear only against compatible prior `null` baselines); shares `MAX_NESTING_DEPTH = 64` and `MAX_VALUE_NODES = 100_000`. |
| `codec::yaml` | `serde-saphyr` + `ValSeed<'budget>` | YAML 1.2 Core Schema (`strict_booleans: true` disables YAML 1.1 `yes`/`on` coercion; `underscored_numbers_as_strings: true` preserves `1_000` as string). `ZeroLeakStringSeed` implements **`deserialize_any`** accepting only `visit_str`/`visit_string` so `1`/`true` keys cannot coerce to strings. Disables custom/unknown tags (`!custom`, `reject_unsupported_tags: true`, `reject_tagged_field_names: true`), `!include`, `<<` merges (`MergeKeyPolicy::AsOrdinary`), multi-doc streams (`max_documents: 1`), duplicate keys, and snippets (`with_snippet: false`). | Canonical 2-space block YAML + `\n` via `ValEncodable`; parser depth `64`, seed depth `48`, max nodes `100_000`, scalar bytes `16 MiB`, event replay `100_000`, replay stack `64`. |
| `codec::manifest` | `codec::json::parse` + validator | Validates `version == 1` (int, not bool), `files[].mode` accepting octal strings (`"0600"`–`"0777"`) or integers, valid empty `files: []` (`CUJ-5`), unique `relPath`, unique `stateKey` (including case-insensitive uniqueness), non-empty NUL-free `remediationCommand`, and rejection of unknown keys or unexpected `null`s (`exit 2`). | One-way conversion into validated `domain::Manifest`. |
| `codec::baseline` | `codec::json::parse_with_limits(..., 128, 400_128)` | Stores `Val::Datetime` via `{"$cohabity":"datetime","kind":...,"raw":...}` sentinel objects (escaping literal `$cohabity` / `$$cohabity`... keys) while keeping all other **`Map`/`Array`/scalar values unwrapped**, consuming parsed entries directly without key cloning. Parses stored baselines up to depth `128` and node limit `400_128` (preventing depth-`64` / 100k-temporal self-DoS) while validating decoded `Base` depth `≤ 64`, `nodes ≤ 100_000`, `version == 1`, `rel_path`, `format`, `domain`, and `record.state_key == expected_key`. | Pretty JSON + `\n` storing strictly `Base` projection (zero siblings or `runtimePaths` holes). |

---

## 6. Execution Pipeline, Capability-Split Store & Recovery (`src/store/`, `src/plan/`, `src/engine.rs`)

### Read-Only vs. Mutating Capability Split

```mermaid
flowchart LR
    CLI["Cli (VerifiedSession, PlanCommand)"] --> ENG["engine::execute"]
    ENG --> CMD{"Command Mode?"}
    CMD -- "status, check, or --dry-run" --> ROS["ReadOnlyStore::try_open (No stateDir mkdir, No flock)"]
    ROS --> SNAP_RO["Inspect Live + Load Existing Baselines"]
    SNAP_RO --> PLAN_RO["plan::plan_reconciliation → EvaluationReport"]
    PLAN_RO --> OUT["EvaluationReport"]

    CMD -- "mutating reset with target selectors" --> PRE["ReadOnlyStore Preflight Target Selectors"]
    PRE -- "Invalid or unknown selector" --> FAIL2["Fatal Error (exit 2)"]
    PRE -- "Valid selectors" --> LOCK["LockedTxnStore::acquire_locked (LOCK_NB flock + poll should_interrupt)"]
    CMD -- "mutating apply or reset --all" --> LOCK
    LOCK --> SNAP_RW["Re-Inspect Live + Load Baselines Under Lock"]
    SNAP_RW --> PLAN_RW["plan::plan_reconciliation → PlanOutcome"]
    PLAN_RW -- "HaltedDrift or empty Commit" --> OUT
    PLAN_RW -- "Commit" --> CAS["Phase A: Read-Only TargetToken/Backup Preflight + Stage Missing Parents/Backups/Temps"]
    CAS --> OPS["Phase B: Poll should_interrupt + Per-Op CAS + renameat/linkat/unlinkat/fchmod"]
    OPS --> BASE["Persist Baselines (baseline_upserts Then (dev,ino)-Guarded baseline_removals)"]
    BASE --> OUT
```

*Figure 3 — Capability-split execution separates side-effect-free inspection from `LOCK_NB`-serialized CAS commits.*

### Planner Decomposition (`src/plan/`)

1. **`plan::model`:** Defines `PlanRequest` (`PlanCommand`, `home_dir`, `state_dir`), `LoadedSnapshot`, `FileEvaluation`, `OrphanEvaluation`, `DriftDetail`, `EvaluationReport`, `PlanOutcome`, and `PlanError`. `PlanOutcome` prevents byte staging on read-only commands, dry-runs, or halted drift checks.
2. **`plan::batch`:** Partitions active vs. orphan baseline records by `relPath` (rejecting duplicate `relPath`s and case-colliding baseline `stateKey`s), validates targeted `reset` selectors, rejects cross-target physical collisions (two `relPath`s resolving via intra-home ancestor symlinks to the same `(anchor_dev, anchor_ino, tail)`), backup-vs-target collisions (`<relPath><backupSuffix>` == another active `relPath`), targets inside an `UnderHome` `<stateDir>`, and active/unselected `stateKey` collisions during targeted `reset`, and hosts the shared `parse_and_project_live` pipeline consumed by `plan::active` and `plan::orphan`.
3. **`plan::active`:** Pre-parses and validates every manifest entry's `Desired` upfront via `Codec` and `OwnershipOptic::validate_desired` (`I2`), halting with `PlanError::InvalidDesired` (`exit 2`) before writes even on unselected entries during targeted `reset`. Coordinates `ActiveEvaluator<'a>` and `RegularLive<'a>` across `RetireSymlink` (no backup), `Absent` (`Create` vs. optional no-op drop), and `Regular` targets (`Clean` zero-byte write, `ChmodRegular` on mode mismatch including special bits, self-healing missing/incompatible baseline when `P_L == P_D`, `Update` when `P_L == Base`, narrowing via `OwnershipOptic::subsumes`, widening clean check, and `Drift`/`ParseError`/`AmbiguousAlias`). On drifted `reset`, calls `OwnershipOptic::put_for_reset` directly so ambiguous runtime holes never wipe unguarded siblings. During targeted `reset <target>...`, unselected active or orphan drift is skipped cleanly without halting selected resets (`exit 0` after convergence), whereas unselected fatal errors or collisions halt (`exit 2`).
4. **`plan::orphan`:** Reconciles retired baseline records whose `rel_path` is absent from the active manifest (`stateKey` rename migration for unchanged active `rel_path`s is handled inside `plan::active`) using shared `parse_and_project_live`:
   - Partial-file orphans (`G != [""]` or `R != []`) drop metadata only without touching live files.
   - `AbsentOrSymlink` orphans report non-drifted (`exit 0`) on `status`/`check` (preventing false drift after an interrupted orphan `reset`) and drop stale metadata on `apply`/`reset`.
   - Whole-file regular orphans verify exact `Base` equivalence: clean matches schedule `UnlinkRegular` + baseline removal on `apply`; drifted, `0`-byte, or unparseable whole-file orphans halt `check`/`apply` (`exit 1`) until explicit `reset` writes a `0600` backup and unlinks them. Whole-file orphan `relPath`s are valid positional `<target>` selectors for targeted `reset` (`CUJ-5`).

### Store & Engine Decomposition (`src/engine.rs`, `src/store/`)

- **`Engine` (`src/engine.rs`):** `verify_home_and_load_manifest` verifies `--home` once and returns an opaque `VerifiedSession` holding `ConfinedHome` and `Manifest`. `engine::execute` classifies `<stateDir>` once into `StateDirLocation`, checks any non-manifest `reset <target>...` selectors read-only via `ReadOnlyStore::try_open` solely on mutating runs before creating `<stateDir>` or acquiring `flock`, and hands `&StateDirLocation` into `ReadOnlyStore` or `LockedTxnStore`.
- **`store::io`:** Every `rustix` `open`/`openat` sets `OFlags::CLOEXEC`, and `dup_cloexec` (`try_clone_to_owned` / `F_DUPFD_CLOEXEC`) replaces raw `dup` across all descriptor clones. External read-only inputs (`--manifest`, `desiredSourcePath`) run `stat` first (avoiding device-node open side effects), open with `O_RDONLY | O_NONBLOCK | O_CLOEXEC` (no `O_NOFOLLOW`, allowing immutable Nix/Home Manager store symlinks), and pass the opened `Stat` via `read_capped_regular_fd_with_stat` to enforce `S_ISREG` and the `16 MiB` read cap without redundant `fstat` syscalls. `raw_mode_bits` masks `st_mode & 0o7777`, and `verify_uid_when_root` guards `UID 0` operations cleanly.
- **`store::confinement`:** `verify_home_dir` normalizes `raw_home` lexically before `fs::symlink_metadata` (blocking trailing-slash `lstat` bypasses under `UID 0`) and validates both `lstat` and `fstat` UID ownership. Traverses `relPath` from an open `--home` `OwnedFd` via a single `current_fd` (no parent FD stack) using `statat(SYMLINK_NOFOLLOW)` + `verify_uid_when_root` before `openat(O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)`, accepting up to `16` relative intra-home ancestor symlinks without leading `/` or `..`. Rejects `..` in `readlinkat` targets even for leaf `retireSymlinkPrefixes` matches (`CUJ-4`). `fchmod`s **only newly created** target parent directories (`0o700` if `(mode & 0o077) == 0`, else `0o755`; leaving pre-existing parents like `~/.config` untouched) and `fsync`s newly created parent dir entries. `classify_state_dir` classifies `<stateDir>` lexically without dereferencing symlinks, normalizing verified `UID 0` macOS `/var`/`/tmp` → `/private/var`/`/private/tmp` prefixes for overlap checking and rejecting `stateDir == --home` lexically and by `(st_dev, st_ino)`. External `<stateDir>` walks fail closed on non-UTF-8 segments, reject direct `/tmp` or `/var` endpoints on macOS, accept only verified `UID 0` `/var` / `/tmp` → `private/*` root symlinks, and share `open_existing_state_segment` with `store::baselines` for `<stateDir>/baselines`.
- **`store::staging`:** Shares parent `Rc<OwnedFd>` across `TargetParentHandle` and `TempFileGuard` (`1` FD per staged op; zero temp-guard `dup` failure leaks), retries `O_CREAT | O_EXCL` temp file creation up to `32` attempts on `Errno::EXIST` (PID reuse), routes existing-target ops (`RetireSymlink`, `ReplaceRegular`, `ChmodRegular`, `UnlinkRegular`) strictly through `traverse_existing_target_parent`, and verifies opened parent directories never alias `<stateDir>` or `baselines/`. Phase A runs a read-only preflight over all ops (verifying existing parents, CAS tokens, and backup slots) before Pass 2 creates missing directories for `Create` and writes staged `fsync`ed `0600` backups and target temps; Phase B checks `should_interrupt`, re-verifies each target's CAS token immediately before `renameat`, `unlinkat`, or `linkat` + `unlinkat(tmp)`, and `fsync`s parent directories. `ChmodRegular` opens with `O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC`, verifies `fstat` (`S_ISREG`, `UID 0`, and `(dev, ino, sha256)` on the same `File`), calls `fchmod`, and `fsync`s the descriptor.
- **`store::baselines`:** `ReadOnlyStore` skips `.cohabity-tmp-*` and tolerates `ENOENT` on concurrent edits while failing closed on symlinks, FIFOs, or unexpected directories in `<stateDir>` or `<stateDir>/baselines` (via shared `open_existing_state_segment`). `LockedTxnStore` declares `_lock_fd` last (dropping `baselines_dir_fd` before releasing `flock`), checks pre-open UID ownership and opens `<stateDir>/lock` (`0600`) with `O_NONBLOCK`, and acquires `flock(fd, LOCK_EX | LOCK_NB)` polling `should_interrupt()` across `1 ms → 25 ms` bounded backoff sleeps. Under lock, it prunes verified non-symlink `.cohabity-tmp-*` files in `baselines/`, writes staged `0600` baselines with `fsync` + `renameat` + `baselines/` `fsync`, and executes **`baseline_upserts` before `baseline_removals`**, skipping removal if target `(dev, ino)` matches a freshly upserted baseline.
- **Crash recovery:** `LockedTxnStore` completes baseline persistence immediately after Phase B target mutations commit rather than discarding `Base` on late `SIGINT`. If killed by `SIGKILL` or power loss between Phase B target commits and baseline persistence, the next `apply` detects `P_L == P_D` (or `AbsentOrSymlink` orphan state) and persists the clean baseline update without rewriting the target file (`inode` and `mtime` preserved).

---

## 7. Security Threat Model & POSIX Safety Guarantees

| Trust Boundary / Entry Point | Threat Vector | Concrete Architectural Mitigation |
| :--- | :--- | :--- |
| **`--home`, `relPath` targets & `retireSymlinkPrefixes`** | Symlink escape out of `--home`, `..` traversal, TOCTOU parent swap, cross-target clobber | Directory steps traverse from an open `--home` `OwnedFd` via `statat(SYMLINK_NOFOLLOW)` + `openat(O_DIRECTORY \| O_NOFOLLOW \| O_CLOEXEC)` (no parent recreation for existing-target ops). Relative intra-home ancestor symlinks cap at `16` hops without `/` or `..`. Leaf `retireSymlinkPrefixes` targets also forbid `..` (`CUJ-4`). Physical target, backup-vs-target, and `<stateDir>`/`baselines/` collisions halt preflight before directory creation. |
| **External `--manifest` & `desiredSourcePath`** | Tier-1 store symlinks rejected (`ELOOP`), FIFO hangs, oversized inputs | `stat` (avoiding device-node open effects) followed by `open(O_RDONLY \| O_NONBLOCK \| O_CLOEXEC)` allows immutable `/nix/store/*` symlinks while `fstat` enforces `S_ISREG` and caps reads at `16 MiB` (`exit 2`). |
| **`--state-dir` / `manifest.stateDir`** | Symlinked `<stateDir>`, `stateDir == --home`, non-UTF-8 segment truncation, macOS `/var`/`/tmp` bypasses, world-readable state | Lexical classification without symlink dereferencing separates `UnderHome` vs. `External`, normalizing verified `UID 0` macOS `/var`/`/tmp` prefixes and rejecting non-UTF-8 segments and bare `/var`/`/tmp` roots. Both `ReadOnlyStore` (when present) and `LockedTxnStore` reject `ELOOP` / non-regular entries and verify `(st_dev, st_ino) != --home`. Mutating runs enforce `0700` XDG parents/`<stateDir>`/`baselines/` and `0600` lock/baseline files. |
| **Root workstation activation (`UID 0`)** | Root writing root-owned files inside user `$HOME` or spoofing symlinks | `verify_home_dir` normalizes lexical `--home` before `lstat` and validates **both** `lstat` and `fstat` UID ownership on `--home`, traversed/inspected entries beneath `--home`, existing `<stateDir>`/`baselines/` components, lock files, and `ChmodRegular` targets (`exit 2`). |
| **Special files & backup overwrites** | Opening FIFOs/devices/sockets hangs or triggers drivers; symlinked `.cohabity-old` overwrite | `statat(SYMLINK_NOFOLLOW)` precedes `openat(O_NONBLOCK \| O_NOFOLLOW \| O_CLOEXEC)` + `fstat` `S_ISREG`. Backups verify non-symlink regular files, force `0600`, and guard every mutation with tight pre-commit CAS (`ChmodRegular` pins and `fsync`s the verified `File`, while `raw_mode_bits` checks `0o7777` including special bits). |
| **Config & baseline parsers** | Billion-laughs YAML alias bombs, `50_000`-depth stack overflow, inline-table counter wrap, duplicate keys, error secret echoes | `16 MiB` cap and `MAX_VALUE_NODES = 100_000` apply across all 4 formats. Iterative `O(N)` lexical depth pre-scans (`≤ 64`) run before `jsonc-parser` and `toml` (`BracketFrame` stack tracks per-container key depths accurately). All parsers emit zero-snippet fixed diagnostics (`toml` emits span `line:col` only; YAML sets `with_snippet: false` + `ZeroLeakStringSeed::deserialize_any`). `codec::baseline` keeps containers unwrapped and uses `parse_with_limits(..., 128, 400_128)`. |
| **Concurrent runs & signal cancellation** | Racing `apply`/`reset`, external app clobber, hung `Ctrl-C`, partial `stateKey` rename, temp `EEXIST`, FD inheritance | `flock(LOCK_EX \| LOCK_NB)` + `1 ms → 25 ms` `should_interrupt` polling avoids `EINTR`/`SA_RESTART`/thread hangs; `dup_cloexec` (`F_DUPFD_CLOEXEC`) prevents FD leaks across `exec`. `write_staged_temp_file` retries `EEXIST` up to 32 times; RAII `TempFileGuard` shares parent `Rc<OwnedFd>` and cleans interrupted temps. Tight per-target CAS re-checks run before each `renameat`/`unlinkat`; `baseline_upserts` precede `(dev, ino)`-guarded `baseline_removals`. |
| **Unguarded siblings & runtime holes** | Secret fields leaked to stdout, JSON, backups, or reset fallbacks | `OwnershipOptic::get` projects guarded keys minus `runtimePaths` holes before diffing, reporting, or baseline serialization; `put_for_reset` drops only ambiguous runtime holes without discarding sibling subtrees; `reset` saves raw `0600` backups only upon real divergence. |

---

## 8. Reporting, CLI Dispatch & Python Packaging (`src/report/`, `src/cli.rs`, `crates/cohabity-py`)

1. **`Report` (`src/report/`):**
   - **`report::io`:** Writes and explicitly flushes unlocked `io::stdout()` / `io::stderr()`, mapping `io::ErrorKind::BrokenPipe` → `ExitCode::Clean (0)` and all other I/O failures → `ExitCode::Fatal (2)` (shared with `Cli` pre-report errors).
   - **`report::plain`:** Renders status labels (`clean`, `chmod (needs 0NNN)`, `pending (create|update|retire-symlink)`, active/orphan `drift`), sorted diffs (`+ <pointer>: live has <preview>`, `- <pointer>: expected <preview> (missing on disk)`, `~ <pointer>: expected <preview>, live has <preview>`, displaying `<root>` for empty pointers), single-line JSON value previews truncated at `88` characters (`...` suffix), and unquoted distinct `Val::Datetime` formatting. Appends remediation hints quoting `manifest.remediationCommand` and drifted targets (POSIX single-quoting target paths containing spaces or shell metacharacters) when drift remains.
   - **`report::json`:** Emits one `schema_version: 1` envelope on stdout (`JsonReportEnvelope`: `schema_version`, `command`, `exit_code`, `home_dir`, `state_dir`, `files`, `orphans`). Each entry in `files` and `orphans` serializes `{ rel_path, state_key, status, reason, parse_error, diffs }`, mapping `DriftDetail::Structural` (`diffs` array), `ParseError(msg)` (`reason: "parse_error"`, `parse_error: Some(msg)`), and `AmbiguousAlias` (`reason: "ambiguous_alias"`). Each diff entry emits `{ kind: "added"|"removed"|"changed", pointer, expected, actual }` with explicit `null` for any absent side (`expected` or `actual`) via `codec::to_json_value`. Post-parse fatal errors emit `JsonFatalEnvelope` (`schema_version: 1`, nullable `command`/`home_dir`/`state_dir`, `exit_code: 2`, `error`, empty `files`/`orphans`), while pre-dispatch `clap` parse errors write usage diagnostics to `stderr` (`exit 2`).
2. **`Cli` (`src/cli.rs`):**
   - Configures global flags (`--manifest`, `--home`, `--state-dir`, `--format`) with `global = true`.
   - Isolates all `std::env::var_os` lookups inside `EnvConfig::from_env()` (`omnicoach code` `environment-variable-in-function` boundary).
   - Enforces explicit discovery precedence (`--manifest` → `COHABITY_MANIFEST` → `$XDG_CONFIG_HOME` → `<--home>/.config`; `--state-dir` → `manifest.stateDir` → `$XDG_STATE_HOME` → `<--home>/.local/state`). Fallbacks and relative `--state-dir`/`manifest.stateDir` values resolve beneath `home_dir` before reporting (`--format json` always emits an absolute `state_dir`), empty or relative XDG values fall back cleanly to `--home`-relative defaults, and empty `--home ""` exits `2`.
   - Normalizes positional `<target>` selectors directly using `normalize_target_selector(session.raw_home(), session.canonical_home(), raw)` and enforces command semantics: `status` exits `0` on valid config/IO even when displaying drift; `apply --dry-run` exits `1` on drift; `reset` requires exactly one of `--all` or `<target>...` (`exit 2`).
3. **Python Packaging (`crates/cohabity-py`):**
   - Exposes `_cohabity.run_cli(args: list[str]) -> int` as a single `cp310-abi3` (`requires-python = ">=3.10"`) wheel per OS/architecture, verified on Python `3.10` and `3.14` (aligning repository release checks when the build template updates from `3.13` to `3.14`).
   - Releases the GIL during execution (`py.detach()`) and re-attaches inside a sticky `should_interrupt` (`if pending_signal_error.is_some() { return true; }` before `Python::attach(|py| py.check_signals())`) so `SIGINT` cancels contended `LOCK_NB` `flock` loops cleanly (`KeyboardInterrupt` → `SystemExit(130)` without traceback).
   - `[profile.release]` enables `lto = "fat"` and omits `strip = "symbols"` so Apple Silicon Mach-O `LC_CODE_SIGNATURE` stays intact.

---

## 9. Architectural Trade-Offs & Deferred Options

| Design Decision | Chosen Approach | Alternative & Concrete Revisit Trigger |
| :--- | :--- | :--- |
| **Filesystem abstraction** | Concrete capability structs `ReadOnlyStore` + `LockedTxnStore` over `rustix` POSIX fds | Trait-based VFS + in-memory fake — revisit only if a second target transport (e.g., SSH/remote daemon, excluded by `NG7`) is introduced. |
| **Pointer engine** | Single compiled `OwnershipOptic` trie reused across `I2`, projection, grafting, and subsumption | Ad-hoc recursive pointer filters per phase — rejected to eliminate semantic drift between projection and grafting rules. |
| **Temporal representation** | Pure `domain::value::Temporal` converted inside `Codec` | Direct `toml_datetime::Datetime` inside `Domain` — avoided to keep third-party TOML types quarantined inside `Codec`. |
| **Lock wait cancellation** | Non-blocking `flock(LOCK_EX \| LOCK_NB)` with `1 ms → 25 ms` `should_interrupt` polling | Blocking `flock` + `EINTR` — rejected due to pre-syscall signal race, `SA_RESTART`, and multi-threaded Python signal routing hangs. |
| **State persistence layout** | Split `<stateDir>/lock` + per-target `<stateDir>/baselines/<stateKey>.json` written `upserts → removals` | Monolithic `state.json` or `removals → upserts` — rejected to isolate corruption blast radius, avoid rewriting clean records, and prevent `Base` loss on `stateKey` rename failures. |
| **Python ABI target** | `cp310-abi3` (`requires-python = ">=3.10"`), verified on Python `3.10` and `3.14` | `cp314-abi3` or free-threaded `abi3t` — `cp310-abi3` covers `3.10`–`3.15+` at zero marginal build cost; revisit `abi3t` once free-threaded hosts become default. |
| **Platform scope** | POSIX-only (`rustix` Linux + macOS, matching `NG8`) | Windows ACL / reparse-point confinement — out of scope per `NG8`. |
| **Commit granularity** | Vertical end-to-end slices passing workspace `dead_code = "deny"` on every commit | Horizontal layer-by-layer commits — avoided because pure foundation commits fail `dead_code = "deny"` before callers exist. |

---

## 10. Atomic Implementation Plan & Verification Strategy

Implementation builds from the initial repository template in **8 vertical, independently verifiable atomic commits**. Every commit passes `cargo fmt --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --locked`, public & private `RUSTDOCFLAGS="-D warnings" cargo doc`, `tests/architecture_conformance.rs`, and `omnicoach code` with zero `#[allow(dead_code)]` suppressions:

| Commit | Subject & Scope | Submodules / Files Added or Updated | Primary Verification Focus |
| :---: | :--- | :--- | :--- |
| **1** | `docs(design): add architecture design document and atomic implementation plan` | [docs/design.md](design.md) | Architectural consistency and `docs/spec.md` contract coverage. |
| **2** | `feat(core): implement end-to-end whole-file JSON reconciler` | `Cargo.toml`, `Cargo.lock`, `src/architecture.rs`, `src/lib.rs`, `domain/{value,pointer,path,manifest,txn}`, `optic/{trie,project,graft}` (whole-file core), `diff`, `codec/{seed,json,manifest,baseline}`, `store/{io,confinement,staging,baselines}` (core), `plan/{model,batch,active}` (whole-file core), `engine`, `report/{io,plain,json}`, `cli`, `crates/cohabity-py` | Non-public modules stay private `mod` in `src/lib.rs`; omits Commit 3–6 variants/helpers (`Temporal`, `RuntimeSegment::Wildcard`, `ArrayTemplate`, `subsumes`, `AmbiguousAlias`, `UnlinkRegular`, `OrphanOutcome`) to satisfy `dead_code = "deny"`. Tests whole-file JSON lifecycle, `0` semantic diff, schema v1 JSON, `EnvConfig::from_env`, XDG discovery, and `EPIPE` writer. |
| **3** | `feat(optic): add partial-subtree guardedPaths, wildcard runtimePaths, protojson aliasing, and domain subsumption` | `Cargo.toml`, `Cargo.lock`, `src/architecture.rs`, `domain::pointer`, `optic/alias.rs`, `optic/{trie,project,graft}`, `codec/{baseline,manifest}`, `plan/{active,batch,model}`, `report/{json,plain}` | Adds `proptest` dev-dependency and declares `optic::alias`; verifies pairwise disjointness, `I1`–`I3` properties, literal `"*"` safety, `protojson` normalization + `AmbiguousAlias`, and narrowing/widening rules. |
| **4** | `feat(codec): add JSONC, TOML, and YAML 1.2 Core Schema parsers and emitters` | `Cargo.toml`, `Cargo.lock`, `src/architecture.rs`, `domain/{path,value}`, `codec/{seed,json,jsonc,toml,yaml,baseline}`, `report::plain` | Adds `jsonc-parser`, `toml`, `toml_datetime`, `serde-saphyr` and declares `codec::{jsonc,toml,yaml}`; verifies iterative `≤ 64` lexical pre-scans (`BracketFrame` for TOML, `\n`/`\r` comments for JSONC), zero-snippet fixed errors, `MAX_VALUE_NODES`, TOML `0`-byte/`null`/temporals, and YAML 1.2 `ZeroLeakStringSeed::deserialize_any` + underscored numbers as strings. |
| **5** | `feat(store): split Phase-A staging from CAS commits and cover store invariants` | `src/store/{io.rs, confinement.rs, staging.rs, baselines.rs}` | Separates Phase-A read-only preflight and temp/backup staging from Phase-B CAS commits (`PreflightParent`, `Rc<OwnedFd>` parent sharing, `EEXIST` temp retries), verifies `UID 0` ownership guards across home/`<stateDir>`/`baselines/`/inspect/chmod and macOS `/var`/`/tmp` prefix rules, and adds targeted store unit tests for confinement, staging, CAS races, `flock` `SIGINT` cancellation, and crash recovery. |
| **6** | `feat(plan): add orphan retirement, stateKey rename migration, and targeted reset safety` | `src/architecture.rs`, `src/domain/{path.rs, pointer.rs, txn.rs}`, `src/plan.rs`, `src/plan/{model.rs, batch.rs, active.rs, orphan.rs}`, `src/store/{confinement.rs, staging.rs}`, `src/engine.rs`, `src/report/` | Declares `plan::orphan`; verifies whole-file vs. partial orphans, `AbsentOrSymlink` `exit 0`, `0`-byte orphan backups, `upserts → (dev, ino)-guarded removals`, cross-target/`<stateDir>` collision checks, and targeted `reset` orphan selectors. |
| **7** | `test(spec): add black-box v1.0 conformance suite and wheel end-to-end tests` | `tests/spec_conformance.rs`, `tests/wheel/test_wheel.py` | Black-box conformance suite covering `CUJ-1`–`CUJ-5`, all 4 formats (including YAML alias bombs and zero-leakage parse errors), partial optics/aliases, POSIX security/confinement, concurrency, and CLI discovery; wheel-vs-native CLI parity across Python `3.10` & `3.14`; and contended-`flock` `SIGINT`→`130` tests executing the installed `cohabity` console script and synchronizing on the `0o644 → 0o600` lock-file permission transition via bounded readiness polling. |
| **8** | `docs(readme): update 0.1.0 status, docs links, and Unix-only release roadmap` | `README.md` | Links to [docs/spec.md](spec.md) and [docs/design.md](design.md); Linux/macOS (`4`-target) release checklist for `0.1.0`. |

### Full Release Verification Gate

Run cleanly on the final implementation commit and verify every commit `1..8` passes workspace compilation and tests individually:

- `cargo fmt --check`
- `cargo clippy --workspace --all-targets --locked -- -D warnings`
- `cargo test --workspace --locked`
- `cargo check --bin cohabity --locked --target x86_64-unknown-linux-musl`
- `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked`
- `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --document-private-items --locked`
- `omnicoach code`
- `maturin build` + `maturin sdist` + `pytest tests/wheel --python 3.10 --python 3.14` (referencing the `target/release/cohabity` binary)

---

## 11. References

- [On the Criteria To Be Used in Decomposing Systems into Modules (Parnas, CACM 1972)](https://doi.org/10.1145/361598.361623) — Information-hiding module decomposition isolating boundary adapters and state representations behind narrow interfaces.
- [Designing Software for Ease of Extension and Contraction (Parnas, IEEE TSE 1979)](https://doi.org/10.1109/TSE.1979.234169) — Strictly acyclic `uses` hierarchy enforced via `define_architecture!` and `define_submodules!`.
- [A Rational Design Process: How and Why to Fake It (Parnas & Clements, IEEE TSE 1986)](https://doi.org/10.1109/TSE.1986.6312940) — Capturing final rationalized system structure cleanly for independent review and long-term maintenance.
- [Effective ML Revisited (Minsky, ACM Queue 2011)](https://queue.acm.org/detail.cfm?id=2038036) — Making illegal states unrepresentable via algebraic sum and product types (`PlanCommand`, `PlanOutcome`, `TargetOp`, `DiffChange`, `DriftDetail`).
- [Parse, don't validate (King, 2019)](https://lexi-lambda.github.io/blog/2019/11/05/parse-dont-validate/) — Validating untrusted manifests, baselines, paths, and RFC 6901 pointers once at the boundary into invariant-preserving domain types.
- [An O(ND) Difference Algorithm and Its Variations (Myers, Algorithmica 1986)](https://doi.org/10.1007/BF01840446) — Minimal array element alignment underlying `similar::capture_diff_slices` in `Diff`.
- [Functional Core, Imperative Shell (Bernhardt, 2012)](https://www.destroyallsoftware.com/screencasts/catalog/functional-core-imperative-shell) — Separating deterministic `Plan` evaluation from `ReadOnlyStore` / `LockedTxnStore` side effects.
- [The Purely Functional Software Deployment Model (Dolstra, 2006)](https://edolstra.github.io/pubs/phd-thesis.pdf) — Activation-boundary reconciliation and retiring immutable store symlinks safely.
- [POSIX `openat(2)` & `flock(2)`](https://pubs.opengroup.org/onlinepubs/9999919799/functions/openat.html) — Directory-descriptor-relative confinement (`O_NOFOLLOW`, `AT_SYMLINK_NOFOLLOW`), non-blocking special-file checks, and exclusive file locking.
- [RFC 6901: JavaScript Object Notation (JSON) Pointer](https://datatracker.ietf.org/doc/html/rfc6901), [RFC 8259: JSON](https://datatracker.ietf.org/doc/html/rfc8259), [TOML v1.0.0](https://toml.io/en/v1.0.0), [YAML 1.2.2](https://yaml.org/spec/1.2.2/), [Protobuf JSON Mapping](https://protobuf.dev/programming-guides/json/), [XDG Base Directory Spec](https://specifications.freedesktop.org/basedir-spec/latest/), and [PEP 384 (`abi3`)](https://peps.python.org/pep-0384/) — Normative syntax, schema, and ABI compatibility standards.
