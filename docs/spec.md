# Interface & Requirements Specification (`v1.0` Contract)

This document is the single normative reference for `cohabity`'s external contract: behavioral goals and non-goals, format semantics, projection/grafting invariants, manifest `version = 1` schema, discovery precedence, exit codes, `--format json` output, security guarantees, and black-box acceptance criteria.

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

### Behavioral Goals (`G1`–`G7`)

- **G1 — Preflight fail-on-drift:** Validate every active manifest target and retired whole-file orphan before modifying any target on disk; halt with `exit 1` and a concise structural diff whenever live state diverges from both `Desired` and `Base`.
- **G2 — Partial-file and wildcard-hole ownership:** Support multi-root `guardedPaths` and wildcard-capable `runtimePaths` holes so unguarded siblings, secrets, and machine-local toggles survive updates untouched and never appear in diffs, JSON reports, or baselines.
- **G3 — Format-agnostic structured semantics:** Support `json`, `jsonc`, `toml`, and `yaml` (YAML 1.2 Core Schema) under unified semantic equality and structural diff rules.
- **G4 — Zero-write idempotence:** When guarded live projections match `Desired`, write zero target bytes on disk (preserving inodes, mtimes, and existing formatting/comments, and avoiding spurious live-reload triggers).
- **G5 — Safe, crash-tolerant mutations:** Enforce home-directory symlink confinement, serialized mutating runs, concurrent external-edit detection, crash-safe self-healing commits, `0600` drift backups written strictly when discarding actual drift, and restrictive file permissions (`0600` / `0644`).
- **G6 — Tool-agnostic portability & multiplexer composability:** Embed zero hardcoded host paths, Nix assumptions, or repository names; configure state locations, backup suffixes, retiring symlink prefixes, and remediation hints externally while exposing `{0, 1, 2}` exit codes and `--format json` envelopes.
- **G7 — Self-contained offline distribution:** Operate completely offline with fast cold startup and zero runtime virtualenv or toolchain fragility.

### Non-Goals (`NG1`–`NG8`)

| Non-Goal | Rationale |
| :--- | :--- |
| **NG1: Interactive 3-way TUI merge or line conflict editor** | Declarative source control is authoritative; local changes are promoted upstream or explicitly discarded via `reset` with a `0600` backup. |
| **NG2: Multi-surface hook multiplexing or Tier-3 package/extension sync** | Package managers and multi-surface CLI orchestrators belong outside `cohabity`; `cohabity` composes into them via `{0, 1, 2}` exit codes and `--format json`. |
| **NG3: Preserving comments or custom formatting on mutated writes** | Formatting and comments belong in upstream declarative sources. Untouched clean targets never write (`G4`), while mutated writes (`create`, `retire-symlink`, `update`, `reset`) emit deterministic canonical syntax. |
| **NG4: Secret management, KMS decryption, or template rendering** | Upstream generators render `desiredSourcePath`; `cohabity` only shields unguarded sibling subtrees from diff/baseline exposure and enforces restrictive permissions. |
| **NG5: Unstructured text, INI, or shell RC line patching** | Line-oriented files lack deterministic tree semantics; partial ownership requires structured key/sequence models. |
| **NG6: Silent drift overwrite or silent drift suppression** | Unacknowledged local drift must halt convergence (`exit 1`) until promoted upstream or explicitly reset. |
| **NG7: Multi-host remote orchestration / SSH fleet sync** | One invocation reconciles one local `--home` directory; fleet tools run `cohabity` per host. |
| **NG8: Windows ACL / reparse-point parity in v1** | Target v1 deployment environments are POSIX Linux (`x86_64`, `aarch64`) and Apple Silicon macOS (`aarch64`). |

### Host and Deployment Constraints

- **Target platforms:** Linux (`x86_64`, `aarch64`) and Apple Silicon macOS (`aarch64`). Intel macOS and Windows are not release targets.
- **Zero activation-time network & runtime fragility:** Runs offline during early host activation with fast cold startup and zero runtime installs.
- **Binary-allowlisting compatibility (e.g., macOS Santa Lockdown):** Distributed both as standalone native binaries and as a PEP 384 Stable-ABI Python wheel (`cp310-abi3`, `requires-python >= 3.10`) for allowlisted host Python runtimes.

---

## 2. Behavioral Semantics

```mermaid
flowchart LR
    GEN["Declarative Generator<br/>(manifest.json & desired files)"] --> ENG["cohabity Engine"]
    ACT["Host Activator, Multiplexer,<br/>or Interactive CLI"] --> ENG
    ENG --> HOME["Managed Targets &<br/>0600 Backups under --home"]
    ENG --> STATE["Private 0700 State<br/>under stateDir"]
    ENG --> OUT["Plain Diffs or JSON v1<br/>+ Exit Code {0, 1, 2}"]
```

*Figure 1 — `cohabity` separates declarative inputs from `--home` target writes, private baseline state, and structured CLI/JSON results.*

### 2.1 Supported Formats, Semantic Equivalence, and Canonical Output

Per `NG3`, `cohabity` reconciles parsed semantic trees; clean targets remain untouched byte-for-byte (`G4`), while mutated writes emit deterministic canonical syntax with a trailing `\n`. Every parser enforces a `16 MiB` regular-file read cap, nesting depth `≤ 64`, `≤ 100,000` value nodes, and zero-snippet parse errors ([src/codec/](../src/codec/)).

| Format | Accepted Input & Validation Rules | Canonical Output & Type Rules |
| :--- | :--- | :--- |
| **`json`** | Optional UTF-8 BOM; strict RFC 8259. Rejects comments, trailing commas, `NaN`, `±Infinity`, and duplicate object keys. | Pretty 2-space RFC 8259 JSON preserving unescaped UTF-8 with trailing `\n`. |
| **`jsonc`** | Optional UTF-8 BOM, `//` and `/* ... */` comments, and trailing commas in objects/arrays. Rejects unclosed `/*`, empty array slots (`[,]`), unquoted keys, duplicate keys, and non-finite numbers. | Canonical 2-space JSON with trailing `\n` on mutated writes; comments do not participate in semantic equality. |
| **`toml`** | TOML v1.0.0 with mapping root. Distinguishes native temporal values (`OffsetDateTime`, `LocalDateTime`, `LocalDate`, `LocalTime`) from plain strings. | Canonical TOML table syntax preserving temporal types; rejects `null` in `Desired` (`toml` has no null type). |
| **`yaml`** | YAML 1.2 Core Schema only (unquoted `yes`/`on`/`off` stay strings). Rejects multi-document streams (`---`), duplicate keys, non-string mapping keys, custom executable tags, and unbounded alias expansion bombs. | Canonical 2-space YAML 1.2 block syntax with trailing `\n`. |

**Semantic equality and diff rules:**

1. **Strict bool vs. number separation:** `true` and `false` never compare equal to `1` or `0`.
2. **Numeric equivalence:** Whole floats equal matching integers (`0 == 0.0`, `750 == 750.0`) without precision loss across 64-bit signed/unsigned boundaries. Non-finite floats (`NaN`, `±Infinity`) are invalid everywhere.
3. **Order sensitivity:** Mappings are key-order-insensitive; arrays are element-order-sensitive. Temporal values equal only matching temporal values.
4. **Concise structural diffs:** Mapping diffs sort keys deterministically and emit minimal RFC 6901 `added`, `removed`, and `changed` entries. Array diffs align unchanged elements across insertions/deletions and recurse into paired modified elements rather than dumping entire arrays.

**`aliasMode = "protojson"` rules:**

- Applies **strictly inside `guardedPaths`**: never inspects unguarded siblings and never recurses into payloads inside `runtimePaths` holes (hole leaf keys themselves may canonicalize).
- Normalizes `snake_case` aliases to canonical `camelCase` against known field names gathered from `Desired`, compatible `Base`, and direct `runtimePaths` leaves at the current object depth.
- If a single mapping contains **both** a canonical key and its `snake_case` alias simultaneously, reconciliation halts as an **ambiguous-alias drift error (`exit 1`)**; `reset` captures a `0600` backup and restores canonical keys while preserving unguarded siblings.
- Normalization occurs logically during comparison; when the canonicalized live projection already matches `Desired`, zero bytes are written merely to convert key casing.

### 2.2 Projection and Grafting Algebra (`I1`–`I3`)

Paths use RFC 6901 JSON Pointers plus an array wildcard (`*`) restricted exclusively to `runtimePaths` ([src/domain/pointer.rs](../src/domain/pointer.rs), [src/optic/](../src/optic/)):

- **Pointer syntax:** `""` denotes document root; bare `"/"` is rejected as ambiguous; non-root pointers must start with `'/'`. Escape sequences decode `~1` → `'/'` and `~0` → `'~'` in a single pass; malformed `~` escapes fail validation (`exit 2`).
- **`guardedPaths`:** Non-empty, pairwise prefix-disjoint, zero `*` wildcards.
- **`runtimePaths`:** Pairwise prefix-disjoint (including wildcard overlaps), strictly deeper beneath at least one `guardedPath`, and `*` matches **array elements only** (never a literal `"*"` object key).

| Invariant | Normative Rule |
| :---: | :--- |
| **`I1`** | Every `runtimePath` must be non-root, sit strictly beneath a `guardedPath`, and end in a literal mapping key segment (never `*`). |
| **`I2`** | When `""` is guarded, `Desired` root must be a mapping or array (mapping only for TOML). Every non-root `g ∈ guardedPaths` must resolve through mapping containers to a present node in `Desired`. Every `r ∈ runtimePaths` parent (stepping into map keys and expanding `*` across arrays) must resolve strictly onto mapping nodes. |
| **`I3`** | `Project(tree, G, R)` keeps empty guarded containers intact and strips `R` leaf keys; `Graft(D, L, G, R)` replaces guarded subtrees with `D`, preserves unguarded siblings from `L`, and copies/deletes `R` leaf keys from aligned `L` parents without auto-vivifying containers. For every valid `D` and parseable `L`: **`Project(Graft(D, L, G, R), G, R) == Project(D, G, R)`**. |

### 2.3 Lifecycle & Reconciliation Rules

See [Core Concepts §3–§4](concepts.md#3-three-way-reconciliation-base-live-desired) for the 3-way decision visual and lifecycle state flowchart. Normative lifecycle contracts:

| Lifecycle Scenario | Required Observable Behavior |
| :--- | :--- |
| **Atomic all-or-nothing preflight** | Every active manifest target and retired orphan is evaluated before modifying any target file. If any entry fails (`exit 1` or `exit 2`), zero target files change on disk. |
| **Domain narrowing** (`G_new ⊆ G_old`, prior `R` holes retained or outside `G_new`) | Re-projects prior `Base` onto the narrower `(G_new, R_new)` domain so tightening ownership or returning keys to runtime causes no false drift. |
| **Domain widening** | Newly claimed keys or removed `runtimePaths` lack prior `Base` coverage: converges automatically **only** if `P_L == P_D`; otherwise halts (`exit 1`) requiring upstream alignment or `reset`. |
| **`stateKey` rename** | Changing `stateKey` while keeping `relPath` active migrates the existing baseline cleanly under the new key without deleting or rewriting the live file. |
| **Retired whole-file orphan** (`G == [""]` and `R == []`) | Once removed from the manifest: missing/symlink target drops stale baseline only; regular target matching `Base` is unlinked on `apply`; drifted or unparseable live target (including `0`-byte files) halts `check`/`apply` (`exit 1`) until explicit `reset` (which saves a `0600` backup before removal). |
| **Retired partial-file orphan** | Drops internal baseline tracking only and leaves the live target file intact on disk. |
| **Explicit `reset` backup invariant** | Writes raw pre-reset live bytes to `<filename><backupSuffix>` (`0600`) **only** when discarding actual drift, parse errors, or ambiguous aliases (including drifted `0`-byte files). Running `reset` on an already-clean file leaves existing backups untouched. |

---

## 3. External Interfaces & Wire Contracts

### 3.1 Manifest Schema (`manifest.json`, `version = 1`)

Validated in [src/codec/manifest.rs](../src/codec/manifest.rs) and [src/domain/manifest.rs](../src/domain/manifest.rs); unknown keys and unexpected `null` values fail with `exit 2`.

| Field | Type / Default | Validation Rule |
| :--- | :--- | :--- |
| **`version`** | Integer `1` (required) | Reject booleans or any integer `≠ 1` (`exit 2`). |
| **`stateDir`** | `string` (optional) | Overrides XDG default state directory; relative paths anchor beneath `--home`; overridden by `--state-dir`. |
| **`backupSuffix`** | `string` (default `".cohabity-old"`) | Non-empty filename suffix containing neither `'/'` nor `'\0'`. |
| **`retireSymlinkPrefixes`** | `string[]` (default `[]`) | Each prefix must start and end with `'/'` and contain no `..` segments. |
| **`remediationCommand`** | `string` (default `"cohabity reset"`) | Non-empty NUL-free prefix printed in human-readable remediation hints. |
| **`files`** | `object[]` (required) | Ordered list of managed targets (`[]` is valid and reconciles orphans only). |
| **`files[].relPath`** | `string` (required, unique) | Relative POSIX path; rejects leading/trailing `'/'`, `'\\'`, `'\0'`, `//`, `.`, and `..`. |
| **`files[].stateKey`** | `string` (required, unique) | Matches `\A[A-Za-z0-9][A-Za-z0-9._-]*\Z`; case-insensitively unique across the manifest (protects APFS and other case-insensitive filesystems). |
| **`files[].format`** | `"json"` \| `"jsonc"` \| `"toml"` \| `"yaml"` (default `"json"`) | Unsupported formats fail validation (`exit 2`). |
| **`files[].mode`** | Octal `"0600"`–`"0777"` or int (default `"0600"`) | Must satisfy `0001 ≤ mode ≤ 0777` and `(mode & 0600) == 0600`. |
| **`files[].createIfMissing`** | `bool` (default `true`) | `true` creates absent targets on `apply`; `false` treats absent targets as clean no-ops. |
| **`files[].aliasMode`** | `"none"` \| `"protojson"` (default `"none"`) | Controls `snake_case` → `camelCase` canonicalization inside `guardedPaths`. |
| **`files[].guardedPaths`** | `string[]` (default `[""]`) | Non-empty, pairwise prefix-disjoint RFC 6901 pointers without `*`. |
| **`files[].runtimePaths`** | `string[]` (default `[]`) | Pairwise prefix-disjoint pointers strictly beneath `guardedPaths`, satisfying Invariant `I1`. |
| **`files[].desiredSourcePath`** | `string` (required) | Immutable source file holding desired config text in the target's `format`. |

### 3.2 CLI Discovery Precedence & Selector Rules

Run `cohabity --help` and `cohabity <subcommand> --help` for authoritative flag syntax ([src/cli.rs](../src/cli.rs)).

| Setting | Resolution Precedence (First Set Wins) | Notes |
| :--- | :--- | :--- |
| **Home directory** | `--home <DIR>` → `$HOME` | Fatal `exit 2` if unset or empty. |
| **Manifest path** | `--manifest <PATH>` → `$COHABITY_MANIFEST` → `$XDG_CONFIG_HOME/cohabity/manifest.json` → `<home>/.config/cohabity/manifest.json` | No ambient sibling lookup; missing or unreadable manifest fails immediately (`exit 2`). |
| **State directory** | `--state-dir <DIR>` → `manifest.stateDir` → `$XDG_STATE_HOME/cohabity` → `<home>/.local/state/cohabity` | Private and opaque (`0700`); created only on mutating runs. Relative `$XDG_*` env vars are ignored per XDG spec. |

**Subcommand & selector rules:**

- `reset` rejects combining `--all` (`-a`) with positional `<target>...`, and rejects omitting both (`exit 2`).
- Positional `<target>...` selectors accept relative paths, `./...`, `~/...` (expanded relative to `--home`, not ambient `$HOME`), and absolute paths beneath `--home` without dereferencing leaf symlinks; unknown or out-of-home selectors fail (`exit 2`) before any lock acquisition or disk write.
- Whole-file orphan `relPath`s are valid positional `<target>` selectors for `reset`.

### 3.3 Exit Codes & Output Formats

Implemented in [src/report/plain.rs](../src/report/plain.rs) and [src/report/json.rs](../src/report/json.rs).

| Exit Code | Semantics |
| :---: | :--- |
| **`0`** | Clean (`check`), converged or dry-run plan clean (`apply`, `reset`), or read-only inspection completed (`status` always exits `0` on valid config/I/O even when displaying drift). `EPIPE` (`BrokenPipe`) on stdout/stderr also exits `0`. |
| **`1`** | Unacknowledged drift on `check` or `apply` (structural diff, live parse/UTF-8 error, ambiguous `protojson` alias, or drifted whole-file orphan). Zero target writes occur. |
| **`2`** | Invalid CLI invocation, manifest/pointer violation, symlink escape, non-regular target/state file, `UID 0` targeting non-root `--home`, lock/I/O error, or concurrent-edit CAS mismatch. |
| **`130`** | Cancelled cleanly via `SIGINT` (including during contended lock waits). |

- **Plain output (`--format plain`, default):** Emits per-target status (`clean`, `chmod (needs 0NNN)`, `pending (create|update|retire-symlink)`, `drift`, and applied equivalents), sorted minimal RFC 6901 diffs (`+ <ptr>: live has ...`, `- <ptr>: expected ... (missing on disk)`, `~ <ptr>: expected ..., live has ...`, with `<root>` for empty pointer and single-line previews truncated at `88` chars), plus a shell-quoted remediation footer (`manifest.remediationCommand`, inserting `--` when any target starts with `-`).
- **JSON output (`--format json`, `schema_version: 1`):** Emits one JSON document on stdout:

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

- **`files[].status`:** `"clean"`, `"chmod"`, `"create"`, `"update"`, `"retire_symlink"`, `"reset"`, `"drift"`.
- **`orphans[].status`:** `"partial_retired"`, `"absent_or_symlink"`, `"clean_whole_file"`, `"reset"`, `"drift"`.
- **`reason` (when `status == "drift"`):** `null` (structural diff in `diffs[]`), `"parse_error"` (`parse_error` populated), or `"ambiguous_alias"`.
- **`diffs[].kind`:** `"added"` (`expected: null`), `"removed"` (`actual: null`), `"changed"` (both present).
- **Post-parse fatal errors (`exit 2`):** Emit the same `schema_version: 1` envelope with `exit_code: 2`, nullable `command`/`home_dir`/`state_dir`, an `error` string, and empty `files`/`orphans`.

### 3.4 Host Activation Contract

Host declarative systems invoke `cohabity` symmetrically around their mutation boundary (`check` before Tier-1 link/package switches, `apply` immediately after; see [Workflows §2](workflows.md#2-host-activation-hook-pattern-nix--home-manager--dotfiles) for the sequence diagram and wrapper):

- **Privilege drop:** Root system activation scripts must drop privileges to the target user (`sudo -u "$USER" -H ...`).
- **First-boot bootstrap invariant:** Activation wrappers may skip preflight **only** when **both** the `cohabity` executable and `<stateDir>` do not yet exist. Once `<stateDir>` exists on disk, a missing executable **must** fail closed (`exit 2`).

---

## 4. Security, Safety, and Reliability Guarantees

| Risk / Failure Scenario | Mandatory Black-Box Guarantee |
| :--- | :--- |
| **Symlink escape / traversal** | Confine all target reads, creates, backups, and updates beneath `--home`; accept relative intra-home ancestor symlinks only while they remain inside `--home`; reject any escaping parent/leaf symlink, any symlink containing `..`, any leaf symlink outside `retireSymlinkPrefixes`, and any symlink at `<stateDir>` or its internal files (`exit 2`). |
| **Root activation corrupting ownership** | Reject effective `UID 0` invocations when an existing `--home` is owned by a non-root UID (`exit 2`). |
| **Special-file hangs & resource exhaustion** | Refuse FIFOs, sockets, device nodes, and directories non-blockingly (`exit 2`); enforce `16 MiB` file, `64` depth, and `100,000` node caps (`exit 2`). |
| **Concurrent reconciler runs** | Serialize overlapping mutating runs (`apply`, `reset`) against the same `<stateDir>` without corruption; read-only runs (`status`, `check`, `--dry-run`) never create or mutate `<stateDir>`. |
| **Concurrent external writes** | Detect out-of-band modifications between preflight inspection and atomic replacement; never silently overwrite external writes (`exit 2`). |
| **Abrupt crash mid-convergence** | Never leave truncated or partial target files; if interrupted after committing a target and before updating `Base`, the next run sees `P_L == P_D` and self-heals without false drift. |
| **Secret, backup, and permission hygiene** | Unguarded subtrees and `runtimePaths` holes never appear in diffs, JSON reports, or baselines. `<stateDir>` is `0700`; internal state and `.cohabity-old` files are `0600`; missing parents created for `0600` targets get `0700` (`0755` for shared targets); target modes require owner `rw`. |
| **Zero-write idempotence** | Clean targets experience zero target modifications (`inode` and `mtime` preserved). |

---

## 5. Black-Box Acceptance Criteria

Verified by [tests/spec_conformance.rs](../tests/spec_conformance.rs) and [tests/wheel/test_wheel.py](../tests/wheel/test_wheel.py).

| CUJ | Scenario | Required Observable Outcome |
| :---: | :--- | :--- |
| **CUJ-1** | Cold creation & repeat idempotence | First `apply` creates `createIfMissing = true` targets at exact `mode` (`exit 0`); repeat `apply` modifies zero bytes and leaves `inode` and `mtime` unchanged. |
| **CUJ-2** | Partial subtree & wildcard hole preservation | Upstream updates inside `guardedPaths` converge cleanly while unguarded siblings and wildcard `runtimePaths` holes (`/profiles/*/selected`) stay intact and absent from diffs and JSON reports. |
| **CUJ-3** | Drift preflight halt & explicit reset | Local mutation on any guarded key causes `check` and `apply` to exit `1` with a minimal RFC 6901 diff and zero mutations to any target; `reset <target>` writes `0600` `<file><backupSuffix>`, restores `Graft(Desired, Live)`, and leaves saved backups untouched on subsequent clean resets. |
| **CUJ-4** | Store-symlink retirement & symlink refusal | Leaf symlinks matching `retireSymlinkPrefixes` converge atomically to regular files with zero backup; non-matching leaf symlinks, `..`-containing symlink targets, and escaping ancestor symlinks fail with `exit 2`. |
| **CUJ-5** | `stateKey` rename & orphan lifecycle | Renaming `stateKey` for an unchanged `relPath` preserves the target cleanly; retiring a whole-file entry removes clean targets, halts (`exit 1`) on drifted or `0`-byte retired targets, and backs up + unlinks only on explicit `reset`; retiring a partial-file entry drops baseline tracking while keeping the file. |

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
