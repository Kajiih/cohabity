# Interface & Requirements Specification: `cohabity` (v1.0 Contract)

**Design thesis:** Declarative workstation and system managers (Nix/Home Manager, Chezmoi, Ansible, Stow) break down whenever applications overwrite read-only symlinks atomically, persist runtime UI state back into configuration files, or share one config document between declarative preferences and daemon-owned secrets/registries. `cohabity` solves that Tier-2 ownership problem as a standalone, composable 3-way fail-on-drift reconciler (`Base`, `Live`, `Desired`) over JSON, JSONC, TOML, and YAML with RFC 6901 partial-tree projection/grafting and clean `{0, 1, 2}` CLI + JSON interfaces designed to compose into host activation hooks or external drift multiplexers.

> [!IMPORTANT]
> **Contract-Only Scope Boundary:** This document specifies **only** the external consumer interface, behavioral semantics, deployment constraints, security/reliability guarantees, and black-box acceptance criteria for `cohabity`. Internal architecture, implementation language and libraries, parser internals, baseline persistence schema, locking mechanisms, and OS-level confinement techniques belong to the standalone `cohabity` repository's independent Research and Design phases.

---

## 1. Consumer Use Cases, Goals, Non-Goals, and Deployment Constraints

Declarative configuration splits naturally into three ownership tiers, with `cohabity` owning **Tier 2** exclusively:

| Ownership Tier | Mechanism | Appropriate Targets | Runtime & Drift Semantics |
| :--- | :--- | :--- | :--- |
| **Tier 1: Immutable Store Links** | Read-only symlinks to content-addressed store artifacts | Apps that only read config files | In-place writes fail at OS permission level; managed by the host dotfile/system tool. |
| **Tier 2: Guarded Mutable Structured Files** | **`cohabity`** | Structured `json`, `jsonc`, `toml`, and `yaml` configs overwritten atomically, mutated by app GUIs, or shared with runtime subtrees | Preflights every target before mutating disk state; converges clean updates (`Live == Base`), halts (`exit 1`) with structural diff on local drift, and resets only on explicit `reset` (`0600` backup). |
| **Tier 3: External Package Sets & Multiplexers** | Out of scope (`cohabity` composes into external tools) | Package/extension CLI registries and multi-surface orchestrators | External orchestrators invoke `cohabity status`, `check`, and `reset` via deterministic `{0, 1, 2}` exit codes and structured `--format json` output. |

### Target Consumer Use-Case Archetypes

1. **Full-file declarative configs subject to atomic writes or GUI drift:** Editor settings (`settings.json`, `keybindings.json` in `jsonc`), formatter/linter configs, and TOML/YAML application configs where out-of-band UI toggles must halt deployment rather than silently disappearing.
2. **Partial-subtree daemon configs:** Shared files such as `~/.config/agent-cli/config.json` where only `/userSettings` is declarative while root sibling subtrees (`/plugins`, `/skills`, `/auth`, `/sessions`) hold daemon registries and OAuth credentials that must remain untouched and absent from diffs.
3. **Array-wildcard runtime holes:** Documents such as `karabiner.json` where declarative structure coexists with nested per-device runtime flags (`/profiles/*/selected`, `/profiles/*/devices`).
4. **`protojson` casing-tolerant daemons:** Services that emit or rewrite camelCase fields as `snake_case` inside guarded subtrees without changing semantic values.
5. **Daemon-bootstrapped optional configs (`createIfMissing = false`):** Targets that remain absent until the owning application initializes them, then fall under guarded reconciliation automatically.
6. **Migration away from Tier-1 symlinks:** Atomically retiring matching read-only store symlinks (for example `/nix/store/*`) into regular guarded files when upstream modules shift a target from Tier 1 to Tier 2.

### Behavioral Goals (`G1`–`G7`)

- **G1 — Preflight fail-on-drift:** Validate every active manifest target and retired whole-file entry before modifying any target on disk; halt with `exit 1` and a concise structural diff whenever live state diverges from both `Desired` and `Base`.
- **G2 — Partial-file and wildcard-hole ownership:** Support multi-root `guardedPaths` and wildcard-capable `runtimePaths` holes so unguarded siblings, secrets, and machine-local toggles survive updates untouched and never appear in diffs or baseline state.
- **G3 — Format-agnostic structured semantics:** Support `json`, `jsonc`, `toml`, and `yaml` (YAML 1.2 Core Schema) under unified semantic equality and structural diff rules.
- **G4 — Zero-write idempotence:** When guarded live projections match `Desired`, write zero target bytes on disk (preserving inodes, timestamps, and comments/formatting on untouched files, and avoiding spurious live-reload triggers).
- **G5 — Safe, crash-tolerant mutations:** Enforce home-directory symlink confinement, serialized mutating runs, concurrent external-edit detection, crash-safe self-healing commits, `0600` drift backups written strictly when discarding actual drift, and restrictive file permissions (`0600` / `0644`).
- **G6 — Tool-agnostic portability & multiplexer composability:** Embed zero hardcoded host paths, Nix assumptions, or repository names; configure state locations, backup suffixes, retiring symlink prefixes, and remediation hints externally while exposing clean `{0, 1, 2}` exit codes and `--format json` envelopes.
- **G7 — Self-contained offline distribution:** Operate completely offline with fast cold startup and zero runtime virtualenv or toolchain fragility.

### Non-Goals (`NG1`–`NG8`)

| Non-Goal | Rationale |
| :--- | :--- |
| **NG1: Interactive 3-way TUI merge or line conflict editor** | Declarative source control is authoritative; local changes are promoted upstream or explicitly discarded via `reset` with a `0600` backup. |
| **NG2: Multi-surface hook multiplexing or Tier-3 package/extension sync** | Package managers and multi-surface CLI orchestrators belong outside `cohabity`; `cohabity` provides `{0, 1, 2}` exit codes and `--format json` so dedicated or external multiplexers compose it cleanly. |
| **NG3: Preserving comments or custom formatting on mutated writes** | Formatting and comments belong in upstream declarative sources/templates. Untouched clean targets never write (`G4`), while mutated writes (`create`, `update`, `reset`) emit deterministic canonical syntax. |
| **NG4: Secret management, KMS decryption, or template rendering** | Upstream generators render `desiredSourcePath`; `cohabity` only shields unguarded sibling subtrees from diff/baseline exposure and enforces restrictive permissions. |
| **NG5: Unstructured text, INI, or shell RC line patching** | Line-oriented files lack deterministic tree semantics; partial ownership requires structured key/sequence models. |
| **NG6: Silent drift overwrite or silent drift suppression** | Unacknowledged local drift must halt convergence (`exit 1`) until promoted upstream or explicitly reset. |
| **NG7: Multi-host remote orchestration / SSH fleet sync** | One invocation reconciles one local `--home` directory; fleet tools run `cohabity` per host. |
| **NG8: Windows ACL / reparse-point parity in v1** | Target v1 deployment environments are POSIX Linux and macOS workstations. |

### Host and Deployment Constraints

- **Target platforms:** Linux (`x86_64`, `aarch64`) and macOS (`aarch64`, `x86_64`).
- **Zero activation-time network & runtime fragility:** Must run offline during early activation phases with fast cold startup suitable for frequent preflight and interactive `status` checks, without runtime package installs or interpreter version churn.
- **Binary-allowlisting compatibility (e.g., macOS Santa Lockdown):** Managed corporate macOS endpoints often restrict ad-hoc unsigned executables while allowing execution through allowlisted host interpreters. Distribution must support both standalone native binaries for standard/Nix hosts and a PEP 384 Stable-ABI launcher/extension option (`cp310-abi3` or equivalent) for allowlisted Python runtimes.

---

## 2. System Boundary and Black-Box Behavioral Semantics

```mermaid
flowchart LR
    GEN["Declarative Generator (manifest.json and desired files)"] --> ENG["cohabity Engine (Black Box)"]
    ACT["Host Activation, External Multiplexer, or User CLI"] --> ENG
    ENG --> HOME["Managed Target Files and backups under HOME"]
    ENG --> STATE["Private Opaque Baseline State under stateDir"]
    ENG --> OUT["Plain Diffs or JSON Output + Exit Code 0, 1, or 2"]
```

### 2.1 Supported Formats, Semantic Equivalence, and Canonical Output

Per `NG3`, `cohabity` validates and reconciles semantic structured trees; whenever a mutation actually writes to disk (`create`, `retire-symlink`, `update`, `reset`), the written target emits deterministic canonical syntax for its declared `format` (with a trailing newline), while clean targets remain untouched byte-for-byte (`G4`).

| Format | Input Parsing & Validation Rules | Canonical Output & Type Rules |
| :--- | :--- | :--- |
| **`json`** | Accept optional leading UTF-8 BOM; enforce strict RFC 8259 syntax. Reject comments, trailing commas, `NaN`, `±Infinity`, and duplicate object keys. | Pretty 2-space indented RFC 8259 JSON preserving unescaped UTF-8 with trailing `\n`. |
| **`jsonc`** | Accept optional leading UTF-8 BOM, `//` line comments, `/* ... */` block comments, and trailing commas in objects/arrays. Reject unclosed `/*` comments, empty array slots (`[,]`), unquoted object keys, duplicate keys, and non-finite numeric constants. | Canonical 2-space formatted JSON with trailing `\n` on mutated writes; comments do not participate in semantic equality. |
| **`toml`** | Enforce TOML v1.0.0 syntax with mapping root. Distinguish native TOML temporal values (`OffsetDateTime`, `LocalDateTime`, `LocalDate`, `LocalTime`) from plain strings. | Canonical TOML table syntax preserving temporal types; reject `null` values in `Desired` TOML configs (`toml` has no null type). |
| **`yaml`** | Enforce YAML 1.2 Core Schema only (never coerce YAML 1.1 unquoted `yes`/`on` into booleans). Reject multi-document streams (`---`), duplicate mapping keys, non-string mapping keys, custom executable tags, and unbounded alias expansion bombs. | Canonical 2-space YAML 1.2 block syntax with trailing `\n`. |

**Semantic equality and diffing rules:**

1. **Strict bool vs. number separation:** `true` and `false` never compare equal to `1` or `0`.
2. **Numeric equivalence:** Whole floats equal matching integers (`0 == 0.0`, `750 == 750.0`) without precision loss across 64-bit signed/unsigned boundary cases. Non-finite floats (`NaN`, `±Infinity`) are invalid everywhere.
3. **Order sensitivity:** Mapping comparisons are key-order-insensitive; sequence/array comparisons are element-order-sensitive. Temporal values equal only matching temporal values.
4. **Concise structural diffs:** Mapping differences sort keys deterministically and emit minimal RFC 6901 `added`, `removed`, and `changed` entries. Array differences align unchanged elements across insertions/deletions and recurse into paired modified elements rather than dumping entire arrays.

**`aliasMode = "protojson"` semantics:**

- Applies **strictly inside `guardedPaths`**: never modifies or inspects unguarded sibling subtrees, and never recurses into values stored inside `runtimePaths` holes (hole leaf keys themselves may canonicalize).
- Normalizes `snake_case` aliases to canonical `camelCase` against known field names gathered from `Desired`, compatible `Base`, and direct `runtimePaths` leaves at the current object depth.
- If a single mapping contains **both** a canonical key and its `snake_case` alias simultaneously, reconciliation treats the condition as an **ambiguous-alias drift error (`exit 1`)**, allowing `reset` to capture a `0600` backup and restore ground truth.
- Normalization occurs logically during comparison; when the canonicalized live projection already matches `Desired`, **zero bytes are written** merely to convert key casing.

### 2.2 Projection and Grafting Algebra (`guardedPaths`, `runtimePaths`)

Document paths use RFC 6901 JSON Pointers plus an array wildcard extension (`*`) restricted exclusively to `runtimePaths`:

- **Pointer syntax:** `""` denotes document root; bare `"/"` is **rejected** as ambiguous (in RFC 6901 `"/"` addresses empty key `""`, not root); non-root pointers must start with `'/'`. Escape sequences decode `~1` → `'/'` and `~0` → `'~'` in a single pass; malformed `~` escapes fail validation (`exit 2`).
- **`guardedPaths`:** Non-empty list, pairwise prefix-disjoint, zero `*` wildcards. Addresses the root or specific object-key subtrees owned by the declarative source.
- **`runtimePaths`:** Pairwise prefix-disjoint (including wildcard overlaps), every entry strictly deeper beneath at least one `guardedPath` with matching prefix segments, and **Invariant I1:** every `runtimePath` must be non-root and end in a literal mapping key segment (never `*`). Any `*` segment matches **array elements only**, never a literal `"*"` object key.

```text
Invariant I2 (Desired Container Validity):
  - When `""` is guarded, Desired root must be a mapping or array (mapping only for TOML).
  - Every non-root g in guardedPaths must resolve through existing mapping containers to a present node in Desired.
  - Every r in runtimePaths must resolve along its parent segments in Desired
    (stepping into mapping keys and expanding all elements at '*' on arrays) strictly onto mapping nodes.

Invariant I3 (Projection–Grafting Identity):
  - Project(tree, G, R) keeps empty parent mappings inside G intact and removes runtime hole leaves R.
  - Graft(Desired, Live, G, R) replaces guarded subtrees with Desired while preserving unguarded siblings
    from Live, and copies/deletes R leaf keys from aligned Live parents without auto-vivifying missing containers.
  - Across every valid Desired D and parseable Live L:
      Project(Graft(D, L, G, R), G, R) == Project(D, G, R)
```

### 2.3 3-Way Reconciliation and Lifecycle Transitions

```mermaid
flowchart LR
    IN["Inspect Live Target + Baseline State"] --> KIND{"Live Target State?"}
    KIND -- "Non-regular file or disallowed symlink" --> E2["Fatal Error (exit 2)"]
    KIND -- "Symlink matching retireSymlinkPrefixes" --> RET["Retire symlink -> write Desired (no backup)"]
    KIND -- "Absent" --> CIM{"createIfMissing?"}
    CIM -- "false" --> NOOP_A["Clean No-Op (drop stale baseline)"]
    CIM -- "true" --> CREATE["Write Desired at mode (no backup)"]
    KIND -- "Regular file" --> PARSE{"Valid syntax & alias check?"}
    PARSE -- "No" --> RST1{"Explicit reset?"}
    PARSE -- "Yes" --> EQD{"P_L == P_D (semantically equal)?"}
    EQD -- "Yes" --> NOOP_C["Clean No-Op (0 content bytes written; fix mode if needed)"]
    EQD -- "No" --> EQB{"Compatible Base exists AND P_L == Base?"}
    EQB -- "Yes" --> UPD["Converge Update via Graft(D, L) (no backup)"]
    EQB -- "No" --> RST2{"Explicit reset?"}
    RST1 -- "Yes" --> BACK["Save 0600 backup + reset to Desired"]
    RST1 -- "No" --> HALT["Halt Drift (exit 1; zero target writes)"]
    RST2 -- "Yes" --> BACK2["Save 0600 backup + reset to Graft(D, L)"]
    RST2 -- "No" --> HALT
```

| Lifecycle Scenario | Required Observable Behavior |
| :--- | :--- |
| **Atomic all-or-nothing preflight** | Every manifest target and retired orphan is evaluated before modifying any target file. If any entry fails (`exit 1` or `exit 2`), zero target files change on disk. |
| **Domain narrowing** (`G_new` ⊆ `G_old`, `R_old` holes retained or outside `G_new`) | Re-projects prior baseline onto the narrower `(G_new, R_new)` domain so tightening or handing keys back to runtime does not cause false drift. |
| **Domain widening** | Newly claimed keys or removed `runtimePaths` lack prior baseline coverage (`Base` incompatible): converges automatically **only** if `P_L == P_D`; otherwise halts (`exit 1`) requiring confirmation or `reset`. |
| **`stateKey` rename** | If a manifest changes an entry's `stateKey` while keeping `relPath` active, the engine migrates the existing baseline seamlessly under the new `stateKey` without deleting or needlessly rewriting the live file. |
| **Retired whole-file orphan** (`G == [""]` and `R == []`) | Once removed from the manifest: missing/symlink target drops stale baseline only; regular target equal to `Base` is removed cleanly during `apply`; drifted or unparseable live target (including `0` bytes) halts `check`/`apply` (`exit 1`) until explicitly `reset` (which saves `0600` backup before removal). |
| **Retired partial-file orphan** | Drops internal baseline tracking only and leaves the live target file intact on disk. |
| **Explicit `reset` backup invariant** | Writes raw pre-reset live bytes to `<filename><backupSuffix>` (`0600`) **only** when discarding actual drift or parse/alias errors (including drifted `0`-byte files). Running `reset` on an already-clean file leaves existing backups untouched. |

---

## 3. External Interfaces and Wire Contracts

### 3.1 Manifest Schema (`manifest.json`, `version = 1`)

```json
{
  "version": 1,
  "stateDir": ".local/state/cohabity",
  "backupSuffix": ".cohabity-old",
  "retireSymlinkPrefixes": ["/nix/store/"],
  "remediationCommand": "cohabity reset",
  "files": [
    {
      "relPath": ".config/karabiner/karabiner.json",
      "stateKey": "karabiner",
      "format": "json",
      "mode": "0600",
      "createIfMissing": true,
      "aliasMode": "none",
      "guardedPaths": [""],
      "runtimePaths": ["/profiles/*/selected", "/profiles/*/devices"],
      "desiredSourcePath": "/path/to/immutable/desired-karabiner.json"
    },
    {
      "relPath": ".config/agent-cli/config.json",
      "stateKey": "agent-cli-config",
      "format": "jsonc",
      "mode": "0600",
      "createIfMissing": false,
      "aliasMode": "protojson",
      "guardedPaths": ["/userSettings"],
      "runtimePaths": ["/userSettings/localHostname"],
      "desiredSourcePath": "/path/to/immutable/desired-agent-config.json"
    }
  ]
}
```

| Field | Type / Default | Hard Validation Rule |
| :--- | :--- | :--- |
| **`version`** | Integer `1` (required) | Reject booleans or any integer != `1` (`exit 2`). |
| **`stateDir`** | `string` (optional) | Overrides XDG default state directory; relative paths resolve beneath `--home`; overridden by `--state-dir`. |
| **`backupSuffix`** | `string` (optional, default `".cohabity-old"`) | Non-empty filename suffix containing neither `'/'` nor `'\0'`. |
| **`retireSymlinkPrefixes`** | `string[]` (optional, default `[]`) | Each prefix must start and end with `'/'` and contain no `..` segments. |
| **`remediationCommand`** | `string` (optional, default `"cohabity reset"`) | Display prefix formatted into human-readable remediation instructions. |
| **`files[].relPath`** | `string` (required, unique) | Relative POSIX path; forbid leading/trailing `'/'`, `'\\'`, `'\0'`, empty segments (`//`), `.`, or `..`. |
| **`files[].stateKey`** | `string` (required, unique) | Must match `\A[A-Za-z0-9][A-Za-z0-9._-]*\Z` and must not equal `.` or `..`. |
| **`files[].format`** | `"json"`, `"jsonc"`, `"toml"`, or `"yaml"` (default `"json"`) | Unsupported formats fail validation (`exit 2`). |
| **`files[].mode`** | Octal `"0600"`–`"0777"` or int (default `"0600"`) | Must satisfy POSIX mode bounds (`0001`–`0777`) and include owner read/write bits (`(mode & 0600) == 0600`). |
| **`files[].createIfMissing`** | `bool` (default `true`) | Controls absent target creation vs. absent no-op. |
| **`files[].aliasMode`** | `"none"` or `"protojson"` (default `"none"`) | Controls `snake_case` → `camelCase` alias canonicalization inside `guardedPaths`. |
| **`files[].guardedPaths`** | `string[]` (default `[""]`) | Non-empty, pairwise prefix-disjoint RFC 6901 pointers without `*`. |
| **`files[].runtimePaths`** | `string[]` (default `[]`) | Pairwise prefix-disjoint, strictly beneath `guardedPaths`, ending in a literal key (**Invariant I1**). |
| **`files[].desiredSourcePath`** | `string` (required) | Immutable source file holding desired configuration text in the target's `format`. |

### 3.2 CLI Command Surface and Discovery Precedence

```text
cohabity [--home <DIR>] [--manifest <PATH>] [--state-dir <DIR>] [--format <plain|json>]
           <status | check | apply [-n|--dry-run] | reset [-n|--dry-run] (-a|--all | <target>...)>
```

1. **Discovery precedence (strictly explicit & XDG, no ambient sibling lookup):**
   - **Manifest path:** `--manifest` CLI flag → `COHABITY_MANIFEST` env var → `$XDG_CONFIG_HOME/cohabity/manifest.json` (fallback `$HOME/.config/cohabity/manifest.json`). Missing or unreadable manifest fails immediately (`exit 2`).
   - **Home directory (`--home`):** Defaults to environment `HOME` (fatal `exit 2` if unset or empty).
   - **State directory (`<stateDir>`):** `--state-dir` CLI flag → manifest `stateDir` → `$XDG_STATE_HOME/cohabity` (fallback `$HOME/.local/state/cohabity`). Strictly private and opaque to `cohabity`.
2. **Subcommand & target rules:**
   - `reset` rejects combining `--all` (`-a`) with positional `<target>...`, and rejects omitting both (`exit 2`).
   - Positional `<target>...` paths accept relative paths, `./...`, `~/...` (expanded relative to `--home`, not ambient `HOME` when overridden), and absolute paths under `--home` without dereferencing leaf symlinks; unknown or out-of-home targets fail (`exit 2`) before any disk mutations.
   - `status` displays `clean`, `chmod (needs 0NNN)`, `pending (create|update|retire-symlink)`, and active/orphan `drift` summaries.

### 3.3 Output and Exit-Code Contract

| Exit Code | Semantics Across Commands |
| :---: | :--- |
| **`0`** | Clean (`check`), converged/dry-run succeeded (`apply`, `reset`), or read-only inspection succeeded (`status` always exits `0` on valid config/IO even when displaying drift so interactive status tools do not fail). |
| **`1`** | Unacknowledged drift detected on `check` or `apply` (content diff, syntax/UTF-8 error, ambiguous protojson alias, or drifted whole-file orphan). Zero target mutations occur. |
| **`2`** | Invalid CLI arguments/manifest/pointers, symlink escape, non-regular target/state file, `UID 0` targeting non-root `--home`, lock/I/O error, or concurrent-edit retry failure. |

- **Human-readable output (`--format plain`):** Structural diffs render concisely (`+ <pointer>: live has ...`, `- <pointer>: expected ... (missing on disk)`, `~ <pointer>: expected ..., live has ...`) with single-line JSON value previews truncated at `88` characters plus a remediation hint quoting `manifest.remediationCommand` and drifted targets.
- **Machine-readable output (`--format json`):** Emits one single-document JSON envelope (`schema_version: 1`) on stdout for external orchestrators and multiplexers:

```json
{
  "schema_version": 1,
  "command": "check",
  "exit_code": 1,
  "home_dir": "/home/alice",
  "state_dir": "/home/alice/.local/state/cohabity",
  "files": [
    {
      "rel_path": ".config/agent-cli/config.json",
      "state_key": "agent-cli-config",
      "status": "drift",
      "reason": null,
      "parse_error": null,
      "diffs": [
        { "kind": "changed", "pointer": "/userSettings/theme", "expected": "dark", "actual": "light" }
      ]
    }
  ],
  "orphans": []
}
```

### 3.4 Host Activation and External Multiplexer Integration Contract

Host declarative systems integrate `cohabity` symmetrically around their mutation boundary:

```text
1. Preflight Check (before immutable symlinks or system package changes):
     cohabity --home "$HOME" --manifest /immutable/manifest.json check
     (When invoked from a root system activation script on macOS/Linux, drop privileges: `sudo -u "$USER" -H ...`)

2. Link / Package Mutation Phase:
     Host orchestrator swaps immutable store symlinks / installs packages.

3. Converge Apply (immediately after link generation):
     cohabity --home "$HOME" --manifest /immutable/manifest.json apply [--dry-run]
```

- **First-boot bootstrap invariant:** When out-of-band tooling installs the `cohabity` launcher *after* initial machine provisioning (e.g., an interpreter-wheel install on binary-allowlisted endpoints), host activation wrappers may skip preflight **only** when **both** the `cohabity` executable and `<stateDir>` do not yet exist. Once `<stateDir>` exists on disk, a missing executable **must** fail closed (`exit 2`).
- **External multiplexer composability:** Any dedicated or external hook multiplexer invokes `cohabity [--manifest ...]` as a regular CLI sub-step (`status` / `check` / `reset [--dry-run] [--all | <target>...]`), consumes `{0, 1, 2}` directly, or parses `--format json` when aggregating multi-surface summaries.

---

## 4. Required Security, Safety, and Reliability Guarantees

| Risk / Failure Scenario | Mandatory Black-Box Guarantee |
| :--- | :--- |
| **Symlink escape / directory traversal** | Confine all target reads, creates, backups, and updates beneath `--home`; accept harmless relative intra-home ancestor symlinks only while they remain inside `--home`; reject any parent or leaf symlink escaping `--home`, any symlink containing `..`, any leaf symlink outside `retireSymlinkPrefixes`, and any symlink at `<stateDir>` or its internal state files (`exit 2`). |
| **Root activation corrupting user ownership** | Reject invocations running as effective `UID 0` when an existing `--home` is owned by a non-root UID (`exit 2`, directing callers to drop privileges). |
| **Special-file hangs & resource exhaustion** | Refuse FIFOs, sockets, device nodes, and directories without blocking (`exit 2`); enforce safe upper size limits on manifest, desired, and live config reads (`exit 2`). |
| **Concurrent reconciler invocations** | Overlapping mutating runs (`apply` / `reset`) against the same `--home` / `<stateDir>` must serialize cleanly without state corruption, leaving read-only invocations (`status`, `check`, `--dry-run`) completely side-effect-free (never creating or mutating `<stateDir>`). |
| **Concurrent external application writes** | Detect out-of-band target modifications occurring between preflight inspection and atomic replacement; never silently overwrite external writes made during reconciliation. |
| **Abrupt crash mid-convergence** | Never leave partially written or truncated target files on disk; if interrupted immediately after committing an updated target and before recording the new baseline, subsequent invocations must detect clean equivalence (`P_L == P_D`) and self-heal without spurious drift halts. |
| **Secret, backup, and permission hygiene** | Unguarded subtrees and `runtimePaths` holes must never appear in stdout/stderr diffs, JSON output, or persisted baselines. `<stateDir>` is strictly private (`0700`) and internal files (`0600`) belong solely to `cohabity`; `.cohabity-old` files are strictly `0600`; missing parent directories created for `0600` targets must be `0700` (`0755` for shared targets); configured target modes require owner `rw`. |
| **Zero-write idempotence** | Clean targets experience zero target modifications (`inode` and `mtime` preserved). |

---

## 5. Black-Box Acceptance Criteria

### Critical User Journeys (`CUJ-1`–`CUJ-5`)

| CUJ | Scenario | Required Observable Outcome |
| :--- | :--- | :--- |
| **CUJ-1** | Cold creation & repeat idempotence | First `apply` creates `createIfMissing = true` targets at exact `mode` (`exit 0`); repeat `apply` modifies zero bytes and leaves target `inode` and `mtime` unchanged. |
| **CUJ-2** | Partial subtree & wildcard hole preservation | Upstream updates inside `guardedPaths` converge cleanly while unguarded siblings and wildcard `runtimePaths` holes (`/profiles/*/selected`) remain intact and absent from diffs and JSON reports. |
| **CUJ-3** | Drift preflight halt & explicit reset | Local mutation on any guarded key causes `check` and `apply` to **exit `1`** with a minimal RFC 6901 diff and **zero mutations to any target**; `reset <target>` writes `0600` `<file><backupSuffix>`, restores `Desired + runtimePaths`, and leaves the saved backup untouched on subsequent clean resets. |
| **CUJ-4** | Store-symlink retirement & symlink refusal | Leaf symlinks matching `retireSymlinkPrefixes` converge atomically to regular files with zero backup; non-matching leaf symlinks, `..`-containing symlink targets, and escaping ancestor symlinks fail with `exit 2`. |
| **CUJ-5** | `stateKey` rename & orphan lifecycle | Renaming `stateKey` for an unchanged `relPath` preserves the target cleanly; retiring a whole-file entry removes clean targets, halts (`exit 1`) on drifted or `0`-byte retired targets, and unlinks/backs up only on explicit `reset`; retiring a partial-file entry drops baseline tracking while keeping the file. |

### Adversarial Conformance Vectors

- **Projection/Grafting:** Property/edge cases verifying Invariant `I3` across deeply nested maps/arrays, `*` wildcard ignoring literal `"*"` object keys, domain narrowing vs. domain widening, and ambiguous protojson alias conflicts halting (`exit 1`) + `reset` backup.
- **Format Semantics:** Strict JSON rejecting comments/`NaN`; JSONC accepting comments/trailing commas while rejecting unclosed `/*`, `[,]`, and unquoted keys; TOML preserving native datetime vs. string distinction across resets and rejecting `null` desired values; YAML 1.2 refusing `yes`/`on` boolean coercion, duplicate keys, non-string map keys, and alias bombs.
- **Security & Concurrency:** Escaping ancestor symlinks, symlinked `<stateDir>`, FIFO target pipe (non-blocking `exit 2`), `UID 0` against non-root `--home` (`exit 2`), `0700` private parent creation, mode rejecting `0400`/`0000`, read-only `status`/`check`/`--dry-run` creating zero state files, racing mutating runs, mid-write external modifications aborted cleanly, `0`-byte drifted target + `0`-byte drifted orphan producing `0`-byte `0600` backups on `reset`, zero unguarded secret leakage across CLI/JSON outputs, and explicit `--manifest` / env var / XDG precedence rejecting missing manifests (`exit 2`).

---

## 6. Normative Standards & References

- [RFC 6901: JavaScript Object Notation (JSON) Pointer](https://datatracker.ietf.org/doc/html/rfc6901) — Pointer grammar, `~1`/`~0` unescaping order, and root semantics.
- [RFC 8259: The JSON Data Interchange Format](https://datatracker.ietf.org/doc/html/rfc8259) — Strict JSON syntax excluding comments, trailing commas, and non-finite numbers.
- [TOML v1.0.0 Specification](https://toml.io/en/v1.0.0) — Canonical TOML mapping, table, and native temporal semantics.
- [YAML Ain't Markup Language (YAML) Version 1.2.2](https://yaml.org/spec/1.2.2/) — YAML 1.2 Core Schema eliminating legacy implicit-boolean hazards.
- [Protobuf JSON Mapping Guide](https://protobuf.dev/programming-guides/json/) — Canonical `snake_case` ↔ `camelCase` equivalence rules for `aliasMode = "protojson"`.
- [XDG Base Directory Specification](https://specifications.freedesktop.org/basedir-spec/latest/) — Default `$XDG_STATE_HOME` / `$XDG_CONFIG_HOME` user directory conventions.
- [The Purely Functional Software Deployment Model (Dolstra, 2006)](https://edolstra.github.io/pubs/phd-thesis.pdf) — Store immutability and activation-boundary reconciliation principles.
- [PEP 384: Defining a Stable ABI (`abi3`)](https://peps.python.org/pep-0384/) — Cross-minor-version binary extension compatibility relevant to interpreter-allowlisted endpoints.
