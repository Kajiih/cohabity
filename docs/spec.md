# Interface & Requirements Specification (`v2` Contract)

This document is the single normative reference for `cohabity`'s external contract: behavioral goals and non-goals, format semantics, projection/grafting invariants, manifest and baseline `version = 2` schemas, host-location precedence, uniform target selectors, exit codes (`{0, 1, 2, 3, 130}`), `--format json` (`schema_version: 2`) envelopes, security guarantees, and black-box acceptance criteria.

For the visual mental model see [Core Concepts](concepts.md); for worked configuration examples see [Recipes](recipes.md); for CLI flag syntax run `cohabity --help` ([src/cli.rs](../src/cli.rs)); for internal Rust architecture see [Architecture & Design](design.md).

---

## 1. Scope, Goals, Non-Goals, and Deployment Constraints

Declarative configuration splits into three ownership tiers ([ownership tiers visual](concepts.md#1-where-cohabity-fits-the-three-ownership-tiers)); `cohabity` owns **Tier 2** (mutable structured files) exclusively.

### Target Consumer Archetypes

1. **Full-file declarative configs subject to atomic writes or GUI drift:** Editor settings (`settings.json`, `keybindings.json` in `jsonc`), formatter/linter configs, and TOML/YAML application configs where out-of-band UI toggles must halt deployment rather than silently disappearing.
2. **Partial-subtree daemon configs:** Shared files such as `~/.config/agent-cli/config.json` where only `/userSettings` is declarative while sibling subtrees (`/plugins`, `/skills`, `/auth`, `/sessions`) hold daemon registries and credentials that remain untouched and absent from diffs.
3. **Array-wildcard runtime holes:** Documents such as `karabiner.json` where declarative structure coexists with nested per-device runtime flags (`/profiles/*/selected`, `/profiles/*/devices`).
4. **`protojson` casing-tolerant daemons:** Services that emit or rewrite `camelCase` fields as `snake_case` inside guarded subtrees without changing semantic values.
5. **Daemon-bootstrapped optional configs (`createIfMissing = false`):** Targets that stay absent until the owning application initializes them, then enter guarded reconciliation automatically.
6. **Migration away from Tier-1 symlinks:** Atomically retiring matching read-only store symlinks (for example `/nix/store/*`) into regular guarded files when upstream modules move a target from Tier 1 to Tier 2.
7. **Unordered scalar-set lists & short-lived local waivers:** Permission allowlists or tag lists where applications append or reorder entries without changing membership (`setPaths`), paired with explicit host-local pinned waivers (`ignore`) for temporary local drift until promoted upstream or reset.

### Behavioral Goals (`G1`–`G7`)

- **G1 — Preflight fail-on-drift:** Validate every active manifest target and retired whole-file orphan before modifying any target on disk; halt with `exit 1` and a concise structural diff whenever live state diverges from both `Desired` and `Base` (unless covered by an active `ignore` waiver).
- **G2 — Partial-file and wildcard-hole ownership:** Support multi-root `guardedPaths` and wildcard-capable `runtimePaths` holes so unguarded siblings, secrets, and machine-local toggles survive updates untouched and never appear in diffs, JSON reports, or baselines.
- **G3 — Format-agnostic structured semantics:** Support `json`, `jsonc`, `toml`, and `yaml` (YAML 1.2 Core Schema) under unified semantic equality and structural diff rules.
- **G4 — Zero-write idempotence:** When guarded live projections match `Desired`, write zero target bytes on disk (preserving inodes, mtimes, and existing formatting/comments, and avoiding spurious live-reload triggers).
- **G5 — Safe, crash-tolerant mutations:** Enforce home-directory symlink confinement, serialized mutating runs, concurrent external-edit detection, crash-safe self-healing commits, `0600` drift backups written strictly on `reset` when discarding actual drift or updating a target with active ignores, and restrictive file permissions (`0600` / `0644`).
- **G6 — Tool-agnostic portability & multiplexer composability:** Embed zero hardcoded host paths, Nix assumptions, or repository names; configure state locations, backup suffixes, retiring symlink prefixes, target groups, and argv remediation prefixes externally while exposing `{0, 1, 2, 3, 130}` exit codes, strictly `O(1)` host discovery (`info`), offline validation (`validate`), and `--format json` (`schema_version: 2`) envelopes.
- **G7 — Self-contained offline distribution:** Operate completely offline with fast cold startup and zero runtime virtualenv or toolchain fragility.

### Non-Goals (`NG1`–`NG8`)

| Non-Goal | Rationale |
| :--- | :--- |
| **NG1: Interactive 3-way TUI merge or line conflict editor** | Declarative source control is authoritative; local changes are promoted upstream, temporarily pinned on the host via `ignore`, or explicitly discarded via `reset` with a `0600` backup. |
| **NG2: Multi-surface hook multiplexing or Tier-3 package/extension sync** | Package managers and multi-surface CLI orchestrators belong outside `cohabity`; `cohabity` composes into them via `{0, 1, 2, 3, 130}` exit codes and `--format json`. |
| **NG3: Preserving comments or custom formatting on mutated writes** | Formatting and comments belong in upstream declarative sources. Untouched clean targets never write (`G4`), while mutated writes (`create`, `retire-symlink`, `update`, `reset`) emit deterministic canonical syntax. |
| **NG4: Secret management, KMS decryption, or template rendering** | Upstream generators render `desiredSourcePath`; `cohabity` only shields unguarded sibling subtrees from diff/baseline exposure and enforces restrictive permissions. |
| **NG5: Unstructured text, INI, or shell RC line patching** | Line-oriented files lack deterministic tree semantics; partial ownership requires structured key/sequence models. |
| **NG6: Silent drift overwrite or silent drift suppression** | Unacknowledged local drift must halt convergence (`exit 1`) until promoted upstream, explicitly pinned via `ignore` (surfaced on `status`, `diff`, and `apply`), or explicitly reset. |
| **NG7: Multi-host remote orchestration / SSH fleet sync** | One invocation reconciles one local `--home` directory; fleet tools run `cohabity` per host. |
| **NG8: Windows ACL / reparse-point parity** | Target release environments are POSIX Linux (`x86_64`, `aarch64`) and Apple Silicon macOS (`aarch64`). |

### Host and Deployment Constraints

- **Target platforms:** Linux (`x86_64`, `aarch64`) and Apple Silicon macOS (`aarch64`). Intel macOS and Windows are not release targets.
- **Zero activation-time network & runtime fragility:** Runs offline during early host activation with fast cold startup and zero runtime installs.
- **Binary-allowlisting compatibility (e.g., macOS Santa Lockdown):** Distributed both as standalone native binaries and as a PEP 384 Stable-ABI Python wheel (`cp310-abi3`, `requires-python >= 3.10`) for allowlisted host Python runtimes.

---

## 2. Behavioral Semantics

```mermaid
flowchart LR
    GEN["Declarative Generator<br/>(manifest.json v2 & desired files)"] --> ENG["cohabity Engine"]
    ACT["Host Activator, Multiplexer,<br/>or Interactive CLI"] --> ENG
    ENG --> HOME["Managed Targets &<br/>0600 Backups under --home"]
    ENG --> STATE["Private 0700 State<br/>under stateDir"]
    ENG --> OUT["Plain Output or JSON v2<br/>+ Exit Code {0, 1, 2, 3, 130}"]
```

*Figure 1 — `cohabity` separates declarative inputs from `--home` target writes, private baseline state, and structured CLI/JSON results.*

### 2.1 Supported Formats, Semantic Equivalence, and Canonical Output

Per `NG3`, `cohabity` reconciles parsed semantic trees; clean targets remain untouched byte-for-byte (`G4`), while mutated writes emit deterministic canonical syntax with a trailing `\n`. Every parser enforces a `16 MiB` regular-file read cap, nesting depth `≤ 64`, `≤ 100,000` value nodes, and zero-snippet parse errors ([src/codec/](../src/codec/)).

| Format | Accepted Input & Validation Rules | Canonical Output & Type Rules |
| :--- | :--- | :--- |
| **`json`** | Optional UTF-8 BOM; strict RFC 8259. Rejects comments, trailing commas, `NaN`, `±Infinity`, and duplicate object keys. | Pretty 2-space RFC 8259 JSON preserving unescaped UTF-8 with trailing `\n`. |
| **`jsonc`** | Optional UTF-8 BOM, `//` and `/* ... */` comments, and trailing commas in objects/arrays. Rejects unclosed `/*`, empty array slots (`[,]`), unquoted keys, duplicate keys, and non-finite numbers. | Canonical 2-space JSON with trailing `\n` on mutated writes; comments do not participate in semantic equality. |
| **`toml`** | TOML v1.0.0 with mapping root. Distinguishes native temporal values (`OffsetDateTime`, `LocalDateTime`, `LocalDate`, `LocalTime`) from plain strings. | Canonical TOML table syntax preserving temporal types; rejects `null` in `Desired` (`toml` has no null type). |
| **`yaml`** | YAML 1.2 Core Schema only (unquoted `yes`/`on`/`off`, underscored numerals, and leading-zero decimal integers stay strings). Rejects multi-document streams (`---`), duplicate keys, non-string mapping keys, custom executable tags, and unbounded alias expansion bombs (`16 MiB` expanded scalar cap). | Canonical 2-space YAML 1.2 block syntax with trailing `\n`. |

**Semantic equality, diffing, and 3-way reconciliation rules ([src/diff.rs](../src/diff.rs), [src/plan/reconcile.rs](../src/plan/reconcile.rs)):**

1. **Strict bool vs. number separation:** `true` and `false` never compare equal to `1` or `0`.
2. **Numeric equivalence:** Whole floats equal matching integers (`0 == 0.0`, `750 == 750.0`) without precision loss across 64-bit signed/unsigned boundaries. Non-finite floats (`NaN`, `±Infinity`) are invalid everywhere.
3. **Order sensitivity & `setPaths`:** Mappings are key-order-insensitive; arrays are element-order-sensitive by default. Paths listed in `files[].setPaths` are reconciled as **strict unordered sets of unique non-null scalars** (`bool`, integer, finite float, string, temporal) under the same numeric-equivalence rules: when `Live` and `Desired` (or `effective_desired` when active ignores apply) have identical scalar membership—even if reordered or containing duplicate copies of already-desired scalars—`cohabity` treats them as equal and writes zero target bytes (`G4`). Whenever a real target write occurs (`create`, `retire-symlink`, `update`, or `reset`), `cohabity` emits canonical **`Desired` order** on every `setPath` (appending active `set_add` ignores in stored order and omitting active `set_remove` ignores during convergent writes). Temporal values equal only matching temporal values.
4. **Sequential forward patches vs. unified 3-way reconciliation:**
   - **Pending updates (`Change::Update`)** emit sequential forward RFC 6901 patch operations (`add`, `remove`, `replace`) transforming `live -> desired` (or `live -> effective_desired` when active ignores apply). Array operations track updated post-edit indices via Myers alignment so applying the emitted patch sequentially to `live` reconstructs that target tree exactly.
   - **Per-pointer 3-way reconciliation & structural drift (`Drift::Structural`)** evaluate convergence and minimal conflicts in one pass over per-pointer baseline coverage (`Uncovered`, `Covered(Absent)`, `Covered(Present(v))`). Clean pointers (matching `Desired`, matching a covered `Base`, or newly claimed and absent on disk) converge automatically—including mixed promoted local edits and upstream updates in the same file—while drifted pointers emit deterministic key-sorted `conflicts[]` entries tagged by `"kind"`:
     - **`"value"`:** `{ kind: "value", pointer, base_covered, base?, desired?, live? }`, omitting absent sides while preserving literal JSON `null`. Active conflicts recurse into ordinary arrays element-by-element only when all present sides are index-aligned; otherwise they emit one whole-array conflict at the array pointer.
     - **`"set"`:** `{ kind: "set", pointer, base_covered, missing, extra }` for `setPaths` where both `Desired` (or `effective_desired` when active ignores apply) and `Live` are arrays of non-null scalars. When `Base` is `Covered(Present(base_arr))` with a valid scalar array (`base_covered: true`), `missing` holds elements in `(Desired \ Live) ∩ Base` and `extra` holds deduplicated elements in `(Live \ Desired) \ Base`. For `Covered(Absent)` with absent `Live` and unchanged non-scalar-array `Covered(Present(v))`, `Live == Base` still converges cleanly; otherwise, when `Base` is `Uncovered` (`base_covered: false`), `Covered(Absent)` (`base_covered: true`), `Covered(Present(v))` with a non-scalar-array `v` (`base_covered: true`), or a partially covered prior mapping (`base_covered: false`, after allowing an unchanged formerly guarded prior mapping with any removed holes absent to converge), reconciliation fails closed with `missing = Desired \ Live` and deduplicated `extra = Live \ Desired` (and returns no conflict when both sides have equal membership). Otherwise, if `Live` is not an array, contains `null` or container elements (even at equal length), or is absent when `Base` is `Covered(Present(_))` or a partially covered prior mapping (including when the prior mapping was an unguarded routing ancestor widened into `guardedPaths`, not itself guarded), or is absent inside a present differing `Uncovered` mapping (`base_covered: false`), reconciliation halts immediately with a single non-ignorable `"value"` conflict at the `setPath` pointer. Plain text renders set conflicts without truncation (`  - <pointer>: missing <val>` and `  + <pointer>: extra <val>`).
   - **Non-mapping routing ancestors (`Drift::NonMappingAncestor`)** halt preflight (`exit 1`) with only the canonical RFC 6901 pointer to the unowned non-mapping ancestor (payload withheld for zero-leakage) so newly claimed keys never silently overwrite a non-mapping value on disk.

**`aliasMode = "protojson"` rules:**

- Applies **strictly inside `guardedPaths`** (including the `guardedPaths` keys themselves): never inspects unguarded siblings and never recurses into payloads inside `runtimePaths` holes (hole leaf keys themselves canonicalize bidirectionally).
- Intrinsically canonicalizes valid round-tripping `snake_case` ↔ `lowerCamelCase` keys to canonical `lowerCamelCase` during projection, so `Base`, `Desired`, and `Live` comparisons stay symmetric regardless of spelling changes across runs.
- If a single mapping (or `Desired` / `guardedPaths`) contains **both** a canonical key and its `snake_case` alias simultaneously, invalid desired/manifest definitions fail validation (`exit 2`), while live collisions halt as an **ambiguous-alias drift error (`exit 1`)**; `reset` captures a `0600` backup and restores canonical keys while preserving unguarded siblings.
- Normalization occurs logically during comparison; when the canonicalized live projection already matches `Desired`, zero bytes are written merely to convert key casing.

### 2.2 Projection and Grafting Algebra (`I1`–`I3`)

Paths use RFC 6901 JSON Pointers plus an array wildcard (`*`) restricted exclusively to `runtimePaths` ([src/domain/pointer.rs](../src/domain/pointer.rs), [src/optic/](../src/optic/)):

- **Pointer syntax:** `""` denotes document root; bare `"/"` is rejected as ambiguous; non-root pointers must start with `'/'`. Escape sequences decode `~1` → `'/'` and `~0` → `'~'` in a single pass; malformed `~` escapes fail validation (`exit 2`).
- **`guardedPaths`:** Non-empty, pairwise prefix-disjoint, zero `*` wildcards.
- **`runtimePaths`:** Pairwise prefix-disjoint (including wildcard overlaps), strictly deeper beneath at least one `guardedPath`, and `*` matches **array elements only** (never a literal `"*"` object key).
- **`setPaths`:** Optional (`[]` by default), zero `*` wildcards (`""` allowed), pairwise prefix-disjoint under `aliasMode`, each located at or beneath a `guardedPath`, and disjoint plus container-consistent with every `runtimePath` (a `runtimePath` may not traverse through or overlap a `setPath`).

| Invariant | Normative Rule |
| :---: | :--- |
| **`I1`** | Every `runtimePath` must be non-root, sit strictly beneath a `guardedPath`, and end in a literal mapping key segment (never `*`). |
| **`I2`** | When `""` is guarded, `Desired` root must be a mapping or array (mapping only for TOML). Every non-root `g ∈ guardedPaths` must resolve through mapping containers to a present node in `Desired`. Every `r ∈ runtimePaths` parent (stepping into map keys and expanding `*` across arrays) must resolve strictly onto mapping nodes. Every `s ∈ setPaths` must resolve through mapping containers to a present array of unique non-null scalars (checked under numeric equivalence; `Absent` and non-mapping ancestor diagnostics are not duplicated with `guardedPaths` errors). |
| **`I3`** | `Project(tree, G, R)` keeps empty guarded containers intact and strips `R` leaf keys; `Graft(D, L, G, R)` replaces guarded subtrees with `D`, preserves unguarded siblings from `L`, and copies/deletes `R` leaf keys from aligned `L` parents without auto-vivifying containers. For every valid `D` and parseable `L`: **`Project(Graft(D, L, G, R), G, R) == Project(D, G, R)`**. |

### 2.3 Lifecycle & Reconciliation Rules

See [Core Concepts §3–§4](concepts.md#3-three-way-reconciliation-base-live-desired) for the 3-way decision visual and lifecycle state flowchart. Normative lifecycle contracts:

| Lifecycle Scenario | Required Observable Behavior |
| :--- | :--- |
| **Atomic all-or-nothing preflight** | Every active manifest target and retired orphan in scope is evaluated (and every manifest `desiredSourcePath` is validated for `I2` and collisions globally) before modifying any target file. If any entry fails (`exit 1` or `exit 2`), zero target files change on disk. |
| **Domain narrowing** (`G_new ⊆ G_old`, prior `R` holes retained or outside `G_new`) | Re-projects prior `Base` onto the narrower `(G_new, R_new)` domain so tightening ownership or returning keys to runtime causes no false drift. |
| **Domain widening & simultaneous narrow+widen** | Projects prior `Base` per pointer onto `(G_new, R_new)`: keys remaining in `D_old ∩ D_new` retain baseline coverage (including across adding `guardedPaths`, removing map `runtimePaths` holes, and widening a key into its parent container), while newly claimed keys (`D_new \ D_old`) auto-converge when absent on disk (with absent or mapping routing ancestors) or already equal to `Desired`, and halt (`exit 1`) on any present differing value or non-mapping routing ancestor. Cold adoption of a pre-existing unmanaged `Guarded` boundary with zero baseline overlap (`D_old ∩ subtree = ∅`) and `Live ≠ Desired`, removing a `*` array wildcard hole, or simultaneously removing a map hole while replacing that map with a non-map scalar all halt safely (`exit 1`). |
| **`stateKey` rename & `group` metadata edits** | Changing `stateKey` or `group` while keeping `relPath` active self-heals the stored baseline cleanly without rewriting the live file (`summary.verdict: "housekeeping"`, `counts.target_mutations: 0`, `counts.housekeeping ≥ 1`, `diff` exits `0`). |
| **Retired whole-file orphan** (`G == [""]` and `R == []`) | Once removed from the manifest: missing/symlink target drops stale baseline only; regular target matching `Base` (comparing `domain.set_paths` as unordered scalar sets, disregarding any stored `ignores`) is unlinked on `apply`; drifted (including targets with only previously ignored drift) or unparseable live target (including `0`-byte files) halts `diff`/`check`/`apply` (`exit 1`) until explicit `reset` (which saves a `0600` backup before removal). Retains its last persisted `group` in baseline v2 so `-g/--group` selects it cleanly. Selectors matching only retired orphans are rejected on `ignore` with `selector_ineligible` (`exit 2`). |
| **Retired partial-file orphan** | Drops internal baseline tracking only and leaves the live target file intact on disk. Selectable on `status`/`diff`/`check`/`apply` and included in `reset --all`, but rejected on targeted `reset` (and on `ignore` when a selector matches only retired orphans) with `selector_ineligible` (`exit 2`). |
| **Host-local pinned drift waivers (`ignore`)** | `cohabity ignore` stores explicit, sticky waivers pinned to exact drift (`set_add`, `set_remove`, or strict `value` `{ desired?, live? }`) inside the target's existing private baseline file without modifying the target file or `Base` (updating the existing baseline record in place at its recorded `state_key`, preserving `rel_path`, `group`, `format`, `domain`, and `base` so pending upstream updates stay clean). Stored waivers activate during `status`/`diff`/`check`/`apply` only when the baseline's `format` and `aliasMode` match the manifest, layering onto an effective desired projection (pruning emptied unowned routing ancestors absent on disk) while `apply` continues persisting `Desired` as `Base`; stored waiver pointers must already be canonical under `aliasMode` (non-canonical spellings never activate). Both `set_add(v)` and `set_remove(v)` require the pointer to remain a `setPath` whose `Live` value resolves strictly through mapping containers to an array of non-null scalars so numeric segments never alias live array elements (`set_add` requires `v ∉ Desired` and `v ∈ Live`; `set_remove` requires `v ∈ Desired` and `v ∉ Live`). A `value` waiver requires the pointer to remain a strict guarded path (neither overlapping a `setPath`, nor an unowned routing ancestor, nor inside a `runtimePath`), with matching prefix container kinds (absent unowned routing ancestors are allowed only up to the `guardedPath` boundary when `live` is absent, not nested inside an absent guarded subtree), equal-length arrays with present elements on both sides for array indices, a non-root pointer when `live` is absent, `Desired[p] == desired`, and `Live[p] == live`. Otherwise a waiver auto-retires (when promoted upstream or reverted on disk) or invalidates (when either side changes, halting with `exit 1`). Escalating a `value` waiver to an ancestor pins `desired` against `Desired` (never `effective_desired`) and drops overlapping child waivers. `ignore --clear` removes all (or `-p`-matching) stored waivers without touching target files, including under non-structural drift (`parse_error`, `ambiguous_alias`, `non_mapping_ancestor`), leaving unmatched stored entries untouched. |
| **Explicit `reset` backup & cold-write invariants** | `reset` disregards and clears all stored `ignores` (`[]`) on selected targets. It writes raw pre-reset live bytes to `<filename><backupSuffix>` (`0600`) **only** when discarding actual drift (including drift covered by active ignores), parse errors, ambiguous aliases, or non-mapping routing ancestors (including drifted `0`-byte files), or when updating a target with active ignores—clean pending upstream updates with no active ignores and already-clean targets (including those with only stale ignores) write no backup and leave existing backups untouched. Cold writes (`create`, `retire-symlink`, and `reset` of an unparseable live file) write the validated `desiredSourcePath` tree verbatim (preserving unguarded skeleton keys), while `reset` of a parseable drifted file writes `Graft(Desired, Live)` preserving unguarded siblings and non-conflicting `runtimePaths` holes. |

---

## 3. External Interfaces & Wire Contracts

### 3.1 Manifest & Baseline Schema (`version = 2`)

Validated in [src/codec/manifest.rs](../src/codec/manifest.rs), [src/codec/baseline.rs](../src/codec/baseline.rs), and [src/analysis/manifest.rs](../src/analysis/manifest.rs); unknown keys (reported with RFC 6901-escaped pointers) and unexpected `null` values fail with `exit 2`. Both `manifest.json` and private baseline files (`<stateDir>/baselines/<stateKey>.json`) keep `"version": 2`.

| Field | Type / Default | Validation Rule |
| :--- | :--- | :--- |
| **`version`** | Integer `2` (required) | Reject booleans or any integer `≠ 2` (`exit 2`). |
| **`stateDir`** | `string` (optional) | Overrides XDG default state directory; relative paths anchor beneath `--home`; overridden by `--state-dir`. |
| **`backupSuffix`** | `string` (default `".cohabity-old"`) | Non-empty filename suffix containing neither `'/'`, `'\\'`, nor `'\0'`. |
| **`retireSymlinkPrefixes`** | `string[]` (default `[]`) | Each non-root prefix must start and end with `'/'` and contain no `.`, `..`, `//`, or NUL bytes. |
| **`remediationCommand`** | `string[]` (default `["cohabity", "reset"]`) | Non-empty array of non-empty NUL-free argument strings used to prefix `"reset"` steps in `next_steps` (`"ignore"` steps always use `["cohabity", "ignore"]`). Explicit CLI overrides (`--home`, `--manifest`, `--state-dir`, formatted as `--flag=value` when a value starts with `-`) and `-k <stateKey>` pairs for each unapplied drifted target (expanded transitively across active baseline migration chains so replaying `next_steps` never hits `scope_collision`) are appended after this prefix. If any explicit host override is non-UTF-8, `next_steps` is omitted instead of emitting lossy replacement characters. `argv[0]` containing `=` or a POSIX reserved word is single-quoted in the rendered `command` string. Do not end `remediationCommand` with `cohabity`'s own `--` separator. |
| **`files`** | `object[]` (required) | Ordered list of managed targets (`[]` is valid and reconciles orphans only). |
| **`files[].relPath`** | `string` (required, unique) | Relative POSIX path; rejects leading/trailing `'/'`, `'\\'`, `'\0'`, `//`, `.`, and `..`. |
| **`files[].stateKey`** | `string` (required, unique) | Matches `\A[A-Za-z0-9][A-Za-z0-9._-]*\Z`; case-insensitively unique across the manifest (protects APFS and other case-insensitive filesystems). |
| **`files[].group`** | `string` (optional) | Disjoint group label matching `\A[a-z0-9][a-z0-9._-]{0,63}\Z`; persisted in baseline v2 (`"group"`, omitted when absent) so retired orphans remain selectable by `-g/--group`. |
| **`files[].format`** | `"json"` \| `"jsonc"` \| `"toml"` \| `"yaml"` (default `"json"`) | Unsupported formats fail validation (`exit 2`). |
| **`files[].mode`** | Octal `"0600"`–`"0777"` or int (default `"0600"`) | Must satisfy `0001 ≤ mode ≤ 0777` and `(mode & 0600) == 0600`. |
| **`files[].createIfMissing`** | `bool` (default `true`) | `true` creates absent targets on `apply`; `false` treats absent targets as clean no-ops. |
| **`files[].aliasMode`** | `"none"` \| `"protojson"` (default `"none"`) | Controls `snake_case` → `camelCase` canonicalization inside `guardedPaths`. |
| **`files[].guardedPaths`** | `string[]` (default `[""]`) | Non-empty, pairwise prefix-disjoint RFC 6901 pointers without `*`. |
| **`files[].runtimePaths`** | `string[]` (default `[]`) | Pairwise prefix-disjoint pointers strictly beneath `guardedPaths`, satisfying Invariant `I1`. |
| **`files[].setPaths`** | `string[]` (default `[]`) | Wildcard-free RFC 6901 pointers (`""` allowed), pairwise prefix-disjoint under `aliasMode`, at or beneath `guardedPaths`, and disjoint plus container-consistent with `runtimePaths`. Each must resolve in `Desired` to an array of unique non-null scalars (`I2`). |
| **`files[].desiredSourcePath`** | `string` (required) | Immutable source file holding desired config text in the target's `format`. |

**Private baseline record (`<stateDir>/baselines/<stateKey>.json`, `0600`, `version = 2`):**

Each baseline encodes `{ version: 2, rel_path, state_key, group?, format, domain: { alias_mode, guarded_paths, runtime_paths, set_paths }, base, ignores }`. Both `domain.set_paths` and top-level `ignores` are always serialized (`[]` when empty) and required on decode (baseline files written without those fields are rejected with `baseline` and require deleting the old files under `<stateDir>/baselines`, since `cohabity reset` also refuses to load them). Each element of `ignores[]` is tagged by `"kind"` using the baseline temporal sentinel encoding:

- `{ kind: "set_add", pointer, value }` / `{ kind: "set_remove", pointer, value }` — `value` must be a non-null scalar.
- `{ kind: "value", pointer, desired?, live? }` — omitted side means absent (distinct from literal `null`); `desired` and `live` must differ.

Baseline encoding and decoding both reject pointers exceeding `64` segments across both `domain.*` and `ignores[]`, `domain` objects exceeding `100,000` total paths across `guarded_paths`, `runtime_paths`, and `set_paths`, `ignores` arrays exceeding `200,000` entries (checked on encode and before decoding any entry past the limit, since each valid entry holds at least one decoded value node), duplicate set ignore entries (under numeric equivalence), and prefix-overlapping `"value"` pointers (via zero-allocation segment-order sorting in `O(N)` extra memory, avoiding per-segment trie allocations and quadratic pairwise checks), and enforce the `16 MiB` file cap (encoding streams through a bounded `16 MiB` writer so oversized baselines fail immediately before buffering the full payload or staging). Decoding also validates ignore RFC 6901 pointer syntax without allocating decoded segments. To fit the outer envelope, `domain` paths, `ignores` array, entry wrapper (`3` JSON nodes per entry), and leaf temporal sentinels without truncating valid `64`-depth values, decoding runs an `O(1)`-memory lexical pre-scan (depth `≤ 68`, i.e., `64 + 4`) and streams directly into per-field budgets (`base ≤ 100,000` and `ignores ≤ 200,000` decoded nodes), collapsing temporal sentinels on the fly.

### 3.2 CLI Surface, Discovery Precedence, and Uniform Selectors

`cohabity` exposes a flat set of **8 subcommands** with zero aliases ([src/cli.rs](../src/cli.rs)). Global options (`--format plain|json`, mutually exclusive `-q/--quiet` and `-v/--verbose`) are accepted in any position; host options (`--home`, `--manifest`, `--state-dir`) belong to host-touching subcommands, and `validate` accepts only `--manifest`:

```text
cohabity [--format plain|json] [-q|--quiet | -v|--verbose] <COMMAND>

HOST OPTIONS (status, diff, check, apply, reset, ignore, info):
  --home <DIR>  --manifest <PATH>  --state-dir <DIR>

COMMANDS:
  status   [HOST OPTIONS] [-k KEY]... [-g GROUP]... [PATH]...
  diff     [HOST OPTIONS] [-k KEY]... [-g GROUP]... [PATH]...
  check    [HOST OPTIONS] [-k KEY]... [-g GROUP]... [PATH]...
  apply    [-n|--dry-run] [HOST OPTIONS] [-k KEY]... [-g GROUP]... [PATH]...
  reset    [-n|--dry-run] (-a|--all | -k KEY... | -g GROUP... | PATH...) [HOST OPTIONS]
  ignore   [-n|--dry-run] [--clear] (-k KEY... | -g GROUP... | PATH...) [-p POINTER]... [HOST OPTIONS]
  info     [HOST OPTIONS]
  validate [--manifest <PATH>]
```

- **No-subcommand behavior:** Running bare `cohabity` (zero arguments) prints root help on stdout (`exit 0`). Passing any flag without a subcommand (such as `cohabity --format json` or `cohabity -q`) fails with a `usage` diagnostic (`exit 2`, rendered as JSON v2 on stdout when `--format json` is active). `--help` and `--version` always exit `0` on stdout.
- **`--format` override & usage errors:** `--format` is case-sensitive (`plain` or `json`) and last-value-wins across repeated occurrences. When `--format json` is active, parse/usage errors and pre-start interrupts emit a `schema_version: 2` error envelope on stdout with `exit 2` (or `130` on interrupt).

| Setting | Resolution Precedence (First Set Wins) | Notes |
| :--- | :--- | :--- |
| **Home directory** | `--home <DIR>` → `$HOME` | Must be an absolute normalized directory; fatal `exit 2` (`location`) if unset, empty, or relative. (`validate` never reads `$HOME` when `--manifest`, `$COHABITY_MANIFEST`, or `$XDG_CONFIG_HOME` is set; if it falls back to `$HOME`, it applies the same `AbsDir` validation.) |
| **Manifest path** | `--manifest <PATH>` → `$COHABITY_MANIFEST` → `$XDG_CONFIG_HOME/cohabity/manifest.json` *(only when `--home` was NOT passed)* → `<home>/.config/cohabity/manifest.json` | Explicit `--home <DIR>` confines default discovery beneath `<DIR>` and ignores ambient `$XDG_CONFIG_HOME`. |
| **State directory** | `--state-dir <DIR>` → `manifest.stateDir` → `$XDG_STATE_HOME/cohabity` *(only when `--home` was NOT passed)* → `<home>/.local/state/cohabity` | Explicit `--home <DIR>` ignores ambient `$XDG_STATE_HOME`. Validated uniformly with `--home` (`location` on invalid paths). Private and opaque (`0700`); created only on mutating runs. Relative/invalid `$XDG_*` env vars are ignored per XDG spec. |

**Uniform selector rules (`status`, `diff`, `check`, `apply`, `reset`, `ignore`):**

- Selectors combine by **set union** across repeatable `-k`/`--key <STATE_KEY>`, repeatable `-g`/`--group <GROUP>`, and positional `[PATH]...` arguments.
- `[PATH]` arguments resolve **relative to the current working directory** (via `std::path::absolute` + lexical `..` normalization) and must stay strictly inside `--home` (checked against both raw and canonical home roots). There is **no built-in `~` expansion** (the invoking shell expands unquoted `~`; a literal `~/...` targets a directory literally named `~`).
- Bare `[PATH]` without a trailing `/` selects an **exact** `relPath` only (`exact`). A trailing `/` selects **strict descendants** only (`under`). Paths resolving to the home root itself are rejected (`exit 2`).
- Every individual selector must match at least one eligible active target or orphan baseline; unmatched selectors fail closed (`exit 2`, `selector_unmatched`) before creating `<stateDir>` or acquiring `flock`.
- `reset` uses a required `ArgGroup`: either `--all` (`-a`) or at least one selector (`-k`, `-g`, or `PATH`), and rejects combining both (`exit 2`).
- `ignore` requires at least one selector (`-k`, `-g`, or `PATH`) and intentionally provides **no `--all` flag**. Optional repeatable `-p`/`--pointer <POINTER>` restricts ignoring (to exact canonical conflict pointers) or `--clear` (to exact canonical stored-ignore pointers, leaving unmatched stored entries untouched) across the union of selected targets; pointers are canonicalized under each target's `aliasMode`, and any unmatched `-p` fails closed (`exit 2`, `selector_unmatched`). `ignore` rejects selectors matching only retired orphans, targets without a matching baseline (missing baseline or mismatched `format`/`aliasMode`), non-structural drift (`parse_error`, `ambiguous_alias`, `non_mapping_ancestor`, except when `--clear` is passed), and selected bare `"/"` (top-level empty-string key) conflicts, `"value"` conflicts overlapping any `setPath` (such as absent keys, non-array, non-scalar live values, or conflicting ancestors), or unspliceable `"value"` conflicts (such as a child conflict beneath an absent live parent after widening a `guardedPath`) with `exit 2` (`selector_ineligible`); targets with any such conflict are omitted from `"ignore"` entries in `next_steps`.
- Global `I2`, `<stateDir>` overlap, and target/backup collision checks remain active on scoped runs; `status`, `diff`, `check`, `apply`, and `reset` (including `--dry-run`) reject `stateKey` collisions against unselected active baselines and unselected retired whole-file orphans (`scope_collision`), while permitting reclamation of an unselected retired partial-file orphan's `stateKey` (whose live file is never modified). `ignore` updates each selected target's existing baseline record in place at its recorded `state_key` (without reclaiming an unselected key), so it skips unselected-key overwrite collisions.
- `validate` is strictly offline: `--home` and `--state-dir` are rejected at parse time (`usage`, `exit 2`), `<stateDir>` is never inspected, and `validate --manifest <PATH>` succeeds under an empty environment (`env -i`).

### 3.3 Exit Codes & Output Formats

Implemented in [src/report.rs](../src/report.rs), [src/report/io.rs](../src/report/io.rs), [src/report/plain.rs](../src/report/plain.rs), and [src/report/json.rs](../src/report/json.rs).

- **Exit code set:** `{0, 1, 2, 3, 130}` (`0` clean, `1` drift, `2` fatal/usage/location/conflict, `3` pending target writes on `diff`, `130` interrupted by signal).
- **`BrokenPipe` (`EPIPE`) invariant:** Writing to a closed stdout/stderr pipe terminates quietly **without altering the planned exit code** (for example `cohabity check | head -n 1` still exits `1` on drift). Non-pipe stdout write errors emit a best-effort `error[io]: failed to write stdout: ...` notice on stderr and escalate `0` or `3` to `2` while leaving `1`, `2`, and `130` intact.
- **Plain diagnostics:** Formatted as `error[<code>]: <message>` (or `error[<code>]: <message> (<pointer>)` when an RFC 6901 pointer is attached, displaying `<root>` for `""`).

| Command | Plain Output (`--format plain`) | `0` | `1` | `2` | `3` |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`status`** | Non-clean targets and any target with active ignores (`<path>: clean (N ignored)`; `All N targets clean.` is printed only when zero ignores are active; `-v` includes converged & baseline housekeeping rows; `-q` keeps only unapplied drift) + remediation hints on drift | Clean, housekeeping, pending, or drift | — | Fatal / usage / selector | — |
| **`diff`** | Sequential forward patches (`+`/`-`/`~ old -> new`) for pending updates, action labels for pending writes, untruncated active ignores (`  ignored <pointer>: ...`), and 3-way drift conflicts (untruncated for `set` conflicts) + remediation hints; silent on `0` when zero active ignores exist (`-q` suppresses pending and active-ignore items; `-v` includes converged & baseline housekeeping rows) | Zero `--home` target writes (clean, active ignores only, or baseline-only housekeeping) | Unignored drift in scope (takes precedence) | Fatal / usage / selector | Pending `--home` target writes & zero unignored drift |
| **`check`** | **Silent (`0` bytes)** on `0` unless `-v` is passed (including when active ignores exist); 3-way drift conflicts + remediation hints on `1` | Safe: zero unignored drift in scope | Unignored drift in scope | Fatal / usage / selector | — |
| **`apply [-n]`** | Non-clean applied/previewed targets and any target with active ignores (`clean (N ignored)` / `updated (N ignored)`; never prints `All N targets clean.` while ignores are active; `-v` includes converged rows; `-q` keeps only unapplied drift) + remediation hints on drift | Clean / converged (or dry-run safe) | Unignored drift in scope (zero writes) | Fatal / usage / selector / conflict / I/O | — |
| **`reset [-n]`** | Non-clean reset/previewed targets with `(0600 backup)` when discarding drift or updating with active ignores, clearing stored ignores (dry-run includes 3-way conflict detail; `-v` includes converged rows; `-q` suppresses clean/applied resets) | Clean / reset committed (or dry-run valid) | — | Fatal / missing scope / selector / `selector_ineligible` / conflict / I/O | — |
| **`ignore [-n]`** | Per-target ignore outcome (`ignores updated (N ignored)` or `(N stored)` when inactive/unresolvable entries remain, `ignores cleared`, `pending ignore update (...)`, `pending ignore clear`, `clean`, `clean (...)`, or `unchanged` / `unchanged (...)` when a pending or drifted target has no baseline change) plus any remaining unignored drift detail; `-q` silent on `0` | Ignores updated/cleared or no-op (or dry-run valid) | — | Fatal / missing scope / selector / `selector_ineligible` / `selector_unmatched` / I/O | — |
| **`info`** | Stable `key: value` lines (`host_state`, `home_dir`, `manifest`, `state_dir`, optional `groups`) on stdout for `0` (`-q` silent on `0`); structured `error[<code>]: ...` lines on stderr for `2` | `configured` \| `uninitialized` \| `orphaned_state` | — | `invalid_manifest` \| `invalid_state_dir` \| fatal | — |
| **`validate`** | `Manifest valid (N targets).` on stdout (`-q` silent) for `0`; one `error[<code>]: <message>` (with optional `(<pointer>)`) line per diagnostic on stderr for `2` | Manifest & all desired sources valid | — | `≥ 1` diagnostic \| usage \| fatal | — |

**JSON output (`--format json`, `schema_version: 2`):**

Every invocation emits one pretty-printed JSON document on stdout (`-q` and `-v` never alter JSON). Every envelope shares the same header (`schema_version`, `command`, `exit_code`, `outcome`, `context`) and top-level `diagnostics[]` array.

- **Reconciliation & partial-commit failures (`status`, `diff`, `check`, `apply`, `reset`, `ignore`):**

```json
{
  "schema_version": 2,
  "command": "status",
  "exit_code": 0,
  "outcome": "ok",
  "context": {
    "home": { "path": "/home/alice", "source": "env_var" },
    "manifest": { "path": "/home/alice/.config/cohabity/manifest.json", "source": "home_default" },
    "state_dir": { "path": "/home/alice/.local/state/cohabity", "source": "home_default" },
    "scope": { "kind": "all" }
  },
  "mode": "inspect",
  "summary": {
    "verdict": "drift",
    "counts": {
      "total": 1,
      "converged": 0,
      "pending": 0,
      "drifted": 1,
      "retired": 0,
      "target_mutations": 0,
      "housekeeping": 0,
      "blocked": 1
    }
  },
  "entries": [
    {
      "target": {
        "key": "agent-cli-config",
        "path": ".config/agent-cli/config.json",
        "group": "agents",
        "retired": false
      },
      "condition": {
        "kind": "drifted",
        "drift": {
          "kind": "structural",
          "conflicts": [
            {
              "kind": "value",
              "pointer": "/userSettings/theme",
              "base_covered": true,
              "base": "dark",
              "desired": "dark",
              "live": "light"
            }
          ]
        }
      },
      "action": { "kind": "blocked" },
      "result": { "kind": "not_attempted" }
    }
  ],
  "next_steps": [
    {
      "action": "reset",
      "argv": ["cohabity", "reset", "-k", "agent-cli-config"],
      "command": "cohabity reset -k agent-cli-config"
    },
    {
      "action": "ignore",
      "argv": ["cohabity", "ignore", "-k", "agent-cli-config"],
      "command": "cohabity ignore -k agent-cli-config"
    }
  ],
  "diagnostics": []
}
```

  - `outcome`: Strictly 1-to-1 with `exit_code`: `"ok"` (`0`) \| `"drift"` (`1`) \| `"error"` (`2`) \| `"pending"` (`3`) \| `"interrupted"` (`130`).
  - `mode`: `"inspect"` \| `"dry_run"` \| `"execute"`.
  - `context.scope`: `{ "kind": "all" }` or `{ "kind": "selected", "selectors": [{ "kind": "exact" | "under" | "key" | "group", "value": "..." }] }` (`null` before selector resolution completes).
  - `summary.verdict`: `"clean"` \| `"housekeeping"` \| `"pending"` \| `"drift"`, folded directly from `entries[]` alongside exact `counts`.
  - `entries[].condition`: tagged by `"kind"`: `"converged"`, `"pending"` (`change.kind`: `"create"`, `"retire_symlink"`, `"chmod"` `{ from, to }`, `"update"` `{ patch: [{ op: "add", pointer, value } | { op: "remove", pointer, old } | { op: "replace", pointer, old, new }] }`, `"unlink"`, `"drop_baseline"` `{ reason: "partial_orphan" | "absent_or_symlink" }`), or `"drifted"` (`drift.kind`: `"structural"` `{ conflicts }`, `"parse_error"` `{ message }`, `"ambiguous_alias"` `{ pointer, canonical, alias }`, `"non_mapping_ancestor"` `{ pointer }`). Each entry in `conflicts[]` is tagged by `"kind"`: `"value"` carries `{ pointer, base_covered, base?, desired?, live? }` (`base_covered: false` marks uncovered pointers with `base` omitted, `base_covered: true` with `base` omitted marks pointers covered and absent in `Base`, and literal `null` values serialize as `null`); `"set"` carries `{ pointer, base_covered, missing, extra }`.
  - `entries[].active_ignores`: optional array (omitted when empty) of active host-local pinned waivers for this entry, tagged by `"kind"`: `{ kind: "set_add" | "set_remove", pointer, value }` or `{ kind: "value", pointer, desired?, live? }`.
  - `entries[].action`: tagged by `"kind"`: `"none"`, `"baseline"` `{ baseline: { kind: "upsert" } | { kind: "remove", key } | { kind: "migrate", remove_key } }`, `"target"` `{ op: "create" | "retire_symlink" | "replace_regular" | "chmod_regular" | "unlink_regular", backup, baseline? }`, or `"blocked"`.
  - `entries[].result`: monotonic per-entry status tagged by `"kind"`: `"not_attempted"`, `"partial"` `{ diagnostic? }` (a backup, target write, or baseline rename/unlink was published on disk, while a subsequent step or directory `fsync` did not complete), `"applied"` (every planned step completed durably), or `"failed"` `{ diagnostic }` (failed before publishing any mutation for this entry).
  - `next_steps[]`: copy-pasteable follow-up commands `{ action, argv, command }` for unapplied drifted targets (empty when clean, applied, on `ignore`, or when an explicit host override is non-UTF-8). `"reset"` uses `remediationCommand` for all unapplied drifted keys (expanded across active migration chains); on convergent verbs (`status`, `diff`, `check`, `apply`), when any active drifted target has a matching baseline and exclusively ignorable structural conflicts (per §3.2), `"ignore"` follows with `["cohabity", "ignore", ...]` (forwarding explicit host overrides) for those eligible keys.
  - Mid-commit failures reuse the exact reconciliation envelope shape with `exit_code: 2`, `outcome: "error"`, per-entry `result` values populated, `next_steps: []`, and `diagnostics[]` describing the failure.

- **Host discovery (`info --format json`):** Emits `{ ...header, host_state, manifest, state_dir, diagnostics }` on stdout even on `exit 2`. `manifest` is tagged `{ kind: "missing" }` \| `{ kind: "defective", defect: "broken_symlink" | "not_regular_file" | "unreadable" | "invalid" }` \| `{ kind: "valid", target_count, groups }`. `state_dir` is tagged `{ kind: "unknown", reason: "invalid_manifest" }` \| `{ kind: "probed", health: "present" | "missing" | "unsafe" }`. Full structured diagnostics (including `manifest_collision`, entry subjects, and RFC 6901 pointers) appear solely in top-level `diagnostics[]` without duplicate inline messages.
- **Offline validation (`validate --format json`):** Emits `{ ...header, target_count, groups, diagnostics }` (`context.home` and `context.state_dir` remain `null`), accumulating every `manifest_io`, `manifest_schema`, `manifest_collision`, `desired_io`, `desired_syntax`, and `desired_i2` finding in one pass.
- **Pre-commit fatal, usage, and interrupted errors (`exit 2` or `exit 130`):** Emit `{ ...header, diagnostics }` with progressively populated `context` (`command` is `null` if no valid subcommand was parsed). Each diagnostic has `{ code, subject, pointer?, message }` using the closed `DiagnosticCode` set (`usage`, `location`, `manifest_io`, `manifest_schema`, `manifest_collision`, `desired_io`, `desired_syntax`, `desired_i2`, `baseline`, `selector_unmatched`, `selector_ineligible`, `scope_collision`, `target_collision`, `io`, `conflict`, `interrupted`) and tagged `subject` (`{ kind: "invocation" }`, `{ kind: "home" }`, `{ kind: "manifest" }`, `{ kind: "manifest_entry", index, path?, key? }`, `{ kind: "state_dir" }`, `{ kind: "target", path }`, `{ kind: "baseline", key }`, or `{ kind: "selector", selector }`).

### 3.4 Host Activation Contract

Host declarative systems invoke `cohabity` symmetrically around their mutation boundary (`check` before Tier-1 link/package switches, `apply` immediately after; see [Workflows §2](workflows.md#2-host-activation-hook-pattern-nix--home-manager--dotfiles)):

- **Privilege drop:** Root system activation scripts must drop privileges to the target user (`sudo -u "$USER" -H ...`).
- **Strictly `O(1)` readiness discovery (`info`):** Orchestrators inspect host state via `cohabity info` (`lstat` + manifest read only; zero `mkdir`, `flock`, or `readdir`, `UID 0`-safe) to distinguish `configured`, `uninitialized`, `orphaned_state`, `invalid_manifest`, and `invalid_state_dir`.
- **First-boot bootstrap invariant:** Activation wrappers may skip preflight **only** when **both** the `cohabity` executable and `<stateDir>` do not yet exist. Once `<stateDir>` exists on disk, a missing executable **must** fail closed (`exit 2`).

---

## 4. Security, Safety, and Reliability Guarantees

| Risk / Failure Scenario | Mandatory Black-Box Guarantee |
| :--- | :--- |
| **Symlink escape / traversal** | Confine all target reads, creates, backups, and updates beneath `--home`; accept relative intra-home ancestor symlinks only while they remain inside `--home`; reject any escaping parent/leaf symlink, any symlink containing `..`, any leaf symlink outside `retireSymlinkPrefixes`, and any symlink at `<stateDir>` or its internal files (`exit 2`). |
| **Root activation corrupting ownership** | Reject effective `UID 0` invocations when an existing `--home` is owned by a non-root UID (`exit 2`), including on `info`. |
| **Special-file hangs & resource exhaustion** | Refuse FIFOs, sockets, device nodes, and directories non-blockingly (`exit 2`); enforce `16 MiB` file-read, `64` depth, and `100,000` node caps (`exit 2`) for external configs and manifests (see §3.1 for baseline streaming lexical headroom, pointer-depth, `domain` path-count, and `ignores` entry/node budgets, and the `16 MiB` encoded-baseline cap). |
| **Concurrent reconciler runs** | Serialize overlapping mutating runs (`apply`, `reset`, `ignore`) against the same `<stateDir>` without corruption; read-only runs (`status`, `diff`, `check`, `info`, `validate`, `--dry-run`) never create or mutate `<stateDir>`. |
| **Concurrent external writes** | Detect out-of-band modifications between preflight inspection and atomic replacement; never silently overwrite external writes (`exit 2`, `code: "conflict"`). |
| **Abrupt crash mid-convergence** | Never leave truncated or partial target files; if interrupted after committing a target and before updating `Base`, the next run sees `P_L == P_D` and self-heals without false drift. On mid-commit I/O or CAS failures, per-entry `result` reports `partial` whenever a backup, target write, or un-`fsync`ed baseline mutation occurred. |
| **Secret, backup, and permission hygiene** | Unguarded subtrees and `runtimePaths` holes never appear in diffs, JSON reports, or baselines. `<stateDir>` is `0700`; internal state and `.cohabity-old` files are `0600`; missing parents created for `0600` targets get `0700` (`0755` for shared targets); target modes require owner `rw`. |
| **Zero-write idempotence** | Clean targets experience zero target modifications (`inode` and `mtime` preserved). |

---

## 5. Black-Box Acceptance Criteria

Verified by [tests/spec_conformance.rs](../tests/spec_conformance.rs) and [tests/wheel/test_wheel.py](../tests/wheel/test_wheel.py).

| CUJ | Scenario | Required Observable Outcome |
| :---: | :--- | :--- |
| **CUJ-1** | Cold creation & repeat idempotence | First `apply` creates `createIfMissing = true` targets at exact `mode` (`exit 0`); repeat `apply` modifies zero bytes and leaves `inode` and `mtime` unchanged. |
| **CUJ-2** | Partial subtree & wildcard hole preservation | Upstream updates inside `guardedPaths` converge cleanly while unguarded siblings and wildcard `runtimePaths` holes (`/profiles/*/selected`) stay intact and absent from diffs and JSON reports. |
| **CUJ-3** | Drift preflight halt & explicit reset | Local mutation on any guarded key (or a non-mapping routing ancestor) causes `diff`, `check`, and `apply` to exit `1` with minimal RFC 6901 3-way conflicts (`base_covered`, absent vs. `null`) or `non_mapping_ancestor` and zero mutations to any target; `check` prints `0` bytes when clean or pending; `BrokenPipe` preserves `exit 1`; remediation `next_steps` uses `-k <stateKey>`; `reset` writes `0600` `<file><backupSuffix>`, restores `Graft(Desired, Live)`, and leaves saved backups untouched on subsequent clean resets. |
| **CUJ-4** | Store-symlink retirement & symlink refusal | Leaf symlinks matching `retireSymlinkPrefixes` converge atomically to regular files with zero backup; non-matching leaf symlinks, `..`-containing symlink targets, and escaping ancestor symlinks fail with `exit 2`. |
| **CUJ-5** | `stateKey` rename, `group` self-heal, & orphan lifecycle | Renaming `stateKey` or editing `group` for an unchanged `relPath` self-heals baselines without rewriting targets (`diff` exits `0` with `summary.verdict: "housekeeping"`); retiring a whole-file entry removes clean targets, halts (`exit 1`) on drifted/0-byte retired targets, remains selectable by `-g/--group`, and backs up + unlinks only on explicit `reset`; retiring a partial-file entry drops baseline tracking while keeping the file (and rejects targeted `reset` with `exit 2`, `selector_ineligible`). |
| **CUJ-6** | Scoped selection, `diff` exit lattice, `info`, offline `validate`, & JSON usage errors | Cwd-relative exact paths, trailing-`/` `under` prefixes, `-k/--key`, and `-g/--group` selectors filter `status`/`diff`/`check`/`apply`/`reset`/`ignore` without built-in `~` expansion and fail closed (`exit 2`, zero state writes) on unknown or home-root selectors; `diff` exits `0`/`3`/`1`; `info` classifies all 5 host states in `O(1)` without creating `<stateDir>` and preserves full typed diagnostics (`manifest_collision`, entry subjects, pointers); `validate` runs offline under empty env (`env -i`), rejects `--home`/`--state-dir` at parse time, validates `$HOME` when falling back to it, and accumulates all diagnostics in one pass; usage errors with `--format json` emit valid `schema_version: 2` envelopes (`exit 2`). |
| **CUJ-7** | Strict unordered `setPaths` reconciliation | Reordering or duplicating already-desired scalars inside a `setPath` converges with zero target writes; drifted missing or extra live scalars halt (`exit 1`) with untruncated `"set"` conflicts (`missing`/`extra`), while non-array or non-scalar-array live values (including equal-length aligned arrays), or absent live values under `Covered(Present(_))`, a partially covered prior mapping (including when the prior mapping was an unguarded routing ancestor widened into `guardedPaths`, not itself guarded), or inside a present differing `Uncovered` mapping (`base_covered: false`), halt with a single `"value"` conflict at the `setPath` pointer (`Covered(Absent)` with absent `Live`, unchanged non-scalar-array `Covered(Present(v))`, and unchanged formerly guarded prior mappings with any removed holes absent still converge cleanly); any real write emits canonical `Desired` order; `Uncovered` (`base_covered: false`), `Covered(Absent)` (`base_covered: true`), non-scalar-array `Covered(Present(v))` (`base_covered: true`), and partially covered prior mappings (`base_covered: false`) fail closed against differing live scalar arrays; retired whole-file orphans compare `domain.set_paths` as unordered sets. |
| **CUJ-8** | Pinned host-local `ignore` lifecycle | `cohabity ignore` (requiring explicit selectors, no `--all`) records `set_add`/`set_remove`/`value` waivers in the target's existing `0600` baseline without writing the target file or advancing `Base`; `status` and `apply` display active ignores (never printing `All N targets clean.`), `diff` prints them untruncated and exits `0` when no writes are pending and no unignored drift remains, `check` remains `0` bytes on `exit 0`, and JSON emits `entries[].active_ignores`; waivers auto-retire on upstream promotion or local revert, invalidate if container kind, array length, or either pinned side changes, clear via `ignore --clear` (including under non-structural drift) or `reset` (writing a `0600` backup when discarding drift or updating with active ignores), and are ignored when evaluating retired orphans. |

---

## 6. Normative Standards & References

- [RFC 6901: JavaScript Object Notation (JSON) Pointer](https://datatracker.ietf.org/doc/html/rfc6901) — Pointer grammar, `~1`/`~0` unescaping order, and root semantics.
- [RFC 8259: The JSON Data Interchange Format](https://datatracker.ietf.org/doc/html/rfc8259) — Strict JSON syntax excluding comments, trailing commas, and non-finite numbers.
- [TOML v1.0.0 Specification](https://toml.io/en/v1.0.0) — Canonical TOML mapping, table, and native temporal semantics.
- [YAML Ain't Markup Language (YAML) Version 1.2.2](https://yaml.org/spec/1.2.2/) — YAML 1.2 Core Schema eliminating legacy implicit-boolean hazards.
- [Protobuf JSON Mapping Guide](https://protobuf.dev/programming-guides/json/) — Canonical `snake_case` ↔ `camelCase` equivalence rules for `aliasMode = "protojson"`.
- [XDG Base Directory Specification](https://specifications.freedesktop.org/basedir-spec/latest/) — Default `$XDG_STATE_HOME` / `$XDG_CONFIG_HOME` user directory conventions.
- [The Purely Functional Software Deployment Model (Dolstra, 2006)](https://edolstra.github.io/pubs/phd-thesis.pdf) — Store immutability and activation-boundary reconciliation principles.
- [PEP 384: Defining a Stable ABI (`abi3`)](https://peps.python.org/pep-0384/) — Cross-minor-version binary extension compatibility for interpreter-allowlisted endpoints.
