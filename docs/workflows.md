# Workflows, Recovery & Integrations

This guide covers daily CLI operations, resolving drift safely, wiring `cohabity` into host activation hooks and multiplexers, and troubleshooting failures.

For authoritative discovery precedence, uniform selectors, exit codes (`{0, 1, 2, 3, 130}`), and the `--format json` (`schema_version: 2`) envelope schemas, see [docs/spec.md §3](spec.md#3-external-interfaces--wire-contracts). For full CLI flags, run `cohabity --help`.

---

## 1. Daily Operations & Drift Recovery

### Inspect Without Failing (`status`) and Preview Changes (`diff`)

`status` reports non-clean active targets, targets carrying active `ignore` waivers, and retired orphans without acquiring locks, creating `<stateDir>`, or returning `exit 1` on drift—making it safe in shell prompts and status dashboards. Pass `-v`/`--verbose` to include clean and housekeeping rows, or `-q`/`--quiet` to suppress clean and pending chatter while keeping unapplied drift:

```bash
cohabity status
```

```text
.config/alacritty/alacritty.toml: pending (update)
.config/agent-cli/config.json: drift
  ~ /userSettings/theme: desired "dark", live "light"

Run `cohabity reset -k agent-cli-config` to reset drifted targets.
Run `cohabity ignore -k agent-cli-config` to ignore current drift on this host.
```

`diff` shows sequential forward patches for pending updates (`live -> desired`, or `live -> effective_desired` when active ignores apply), untruncated active `ignore` waivers, and 3-way drift conflicts, exiting `0` when no `--home` target writes are needed (including active ignores only or baseline-only housekeeping), `3` when pending target writes exist with zero unignored drift, and `1` when unignored drift is present (`-v` includes converged and baseline housekeeping rows; `-q` suppresses pending and active-ignore rows):

```bash
cohabity diff
```

```text
.config/alacritty/alacritty.toml: update
  ~ /font/size: 13 -> 14
```

### Preflight (`check`), Preview (`apply -n`), and Converge (`apply`)

- `cohabity check` runs the full read-only preflight silently (`0` bytes on `exit 0` unless `-v` is passed, whether clean, pending, or carrying active ignores) and exits `1` with 3-way drift conflicts and remediation commands on any unignored drift, parse error, ambiguous `protojson` alias, non-mapping routing ancestor, or drifted whole-file orphan.
- `cohabity apply --dry-run` (`-n`) prints planned non-clean actions (`pending (create)`, `pending (update)`, `pending (retire-symlink)`, `pending (chmod 0644 -> 0600)`) and any target with active ignores without locking or touching disk, and exits `1` on unignored drift.
- `cohabity apply` atomically stages, verifies `(dev, ino, sha256)` preconditions, and commits all clean updates (still listing targets with active ignores such as `clean (2 ignored)` and never printing `All N targets clean.` while ignores remain)—or exits `1` with zero target writes if anything drifted.

All six reconciliation commands (`status`, `diff`, `check`, `apply`, `reset`, `ignore`) accept the same selectors by union: cwd-relative exact paths (no built-in `~` expansion; the shell expands unquoted `~`), trailing-`/` strict-descendant directory prefixes, repeatable `-k`/`--key <STATE_KEY>`, and repeatable `-g`/`--group <GROUP>`.

### Host Discovery (`info`) and Offline CI Validation (`validate`)

- `cohabity info` probes resolved paths and host readiness (`configured`, `uninitialized`, `orphaned_state`, `invalid_manifest`, `invalid_state_dir`) in strictly `O(1)` (`lstat` + manifest read only; zero `mkdir`, `flock`, or `readdir`; `-q` silent on `exit 0`). In `--format json`, it emits the typed discovery envelope with full structured `diagnostics[]` even on `exit 2`.
- `cohabity validate --manifest ./manifest.json` validates manifest v2 schema, cross-entry collisions, desired-file syntax, and Invariant `I2` across every entry in one pass without touching `$HOME` or `<stateDir>` (ideal for Nix/CI checks under an empty environment).

### Resolving Drift (Promote, `ignore`, or `reset`)

When `diff`, `check`, or `apply` halts (`exit 1`), choose one of three paths:

1. **Keep the local change:** Update `desiredSourcePath` upstream with the diffed setting and re-run `cohabity apply`. Because `Project(Live) == Project(Desired)`, `apply` updates the baseline with zero target writes (and auto-retires any matching ignore).
2. **Temporarily waive the exact drift on this host (`ignore`):** Record a pinned waiver in the target's private baseline file without touching the target file (no `--all` flag; explicit target selectors are required):

   ```bash
   # Preview or record pinned ignores for current structural drift on a target
   cohabity ignore --dry-run -k agent-cli-config
   cohabity ignore -k agent-cli-config

   # Limit to one specific RFC 6901 pointer (repeatable)
   cohabity ignore -k agent-cli-config -p /userSettings/permissions/allow

   # Clear all (or specific) stored ignores without touching the target file
   cohabity ignore --clear -k agent-cli-config
   cohabity ignore --clear -k agent-cli-config -p /userSettings/permissions/allow
   ```

   Waivers remain sticky until promoted upstream or reverted on disk, and invalidate automatically if a pinned value changes on either side (or if its ancestor container kind or array length changes); any new unignored addition or removal in a `setPath` leaves existing pinned waivers active while still halting convergence. Both `status` and `apply` keep printing targets with active ignores (`clean (1 ignored)`), and `diff` prints them untruncated (`  ignored <pointer>: ...`).
3. **Discard the local change (`reset`):** Preview or apply an explicit `reset` (which also clears all stored ignores on selected targets):

```bash
# Preview which files will be backed up and restored (includes 3-way conflict details)
cohabity reset --dry-run -k agent-cli-config

# Reset specific targets by --key (-k), --group (-g), exact path, or trailing-/ directory prefix
cohabity reset -k agent-cli-config
cohabity reset ~/.config/agent-cli/config.json
cohabity reset ~/.config/agent-cli/
cohabity reset -g editors

# Or reset every drifted target and drifted orphan in the manifest
cohabity reset --all
```

> [!NOTE]
> `reset` clears all stored `ignores` on selected targets and writes raw pre-reset bytes to `<filename><backupSuffix>` (`0600`, default `.cohabity-old`) **strictly when discarding actual drift** (including drift covered by active ignores), parse errors, ambiguous aliases, or non-mapping routing ancestors (including `0`-byte drifted files), or when updating a target with active ignores—clean pending upstream updates with no active ignores and already-clean targets (including those with only stale ignores) leave existing backups untouched.
>
> Generated `next_steps` remediation hints target `-k <stateKey>` so commands work from any working directory, including for paths starting with `-` or literal `~`. When passing a leading-dash path interactively, separate it with `--` (for example `cohabity reset -- -custom.json`).

---

## 2. Host Activation Hook Pattern (Nix / Home Manager / Dotfiles)

Wrap host activation symmetrically around its mutation phase so Tier-2 drift aborts the switch **before** any Tier-1 store symlinks or packages change:

```mermaid
sequenceDiagram
    autonumber
    actor User
    participant Host as Host Activator (Nix / Home Manager)
    participant Cohabity as cohabity
    participant Disk as Target Files & State

    User->>Host: Run host switch / activation
    Host->>Cohabity: Preflight: cohabity check
    Cohabity->>Disk: Read-only inspect (no lock, no writes)
    alt Drift detected (exit 1) or fatal error (exit 2)
        Cohabity-->>Host: Structural diff + non-zero exit
        Host-->>User: Abort activation (0 symlinks or targets mutated)
    else All targets clean or cleanly updateable (exit 0)
        Cohabity-->>Host: exit 0
        Host->>Disk: Switch Tier-1 store symlinks & packages
        Host->>Cohabity: Converge: cohabity apply
        Cohabity->>Disk: Lock → stage → fsync → CAS rename → save Base
        Cohabity-->>Host: exit 0 (converged)
        Host-->>User: Activation complete
    end
```

*Figure 1 — Symmetric preflight `check` and post-link `apply` abort host switches before Tier-1 links or packages mutate.*

### Activation Wrapper Snippet

```bash
#!/usr/bin/env bash
set -euo pipefail

MANIFEST="/path/to/immutable/manifest.json"
STATE_DIR="${XDG_STATE_HOME:-$HOME/.local/state}/cohabity"

# First-boot bootstrap invariant (docs/spec.md §3.4):
# Skip only when BOTH the executable and state directory do not exist yet.
# Once stateDir exists, a missing executable MUST fail closed (exit 2).
if ! command -v cohabity >/dev/null 2>&1; then
  if [[ -e "$STATE_DIR" ]]; then
    echo "error: cohabity binary missing while state directory exists: $STATE_DIR" >&2
    exit 2
  fi
  exit 0
fi

# Phase 1: Preflight before Tier-1 link generation
cohabity check --home "$HOME" --manifest "$MANIFEST" --state-dir "$STATE_DIR"

# Phase 2: Host activator updates Tier-1 symlinks / packages here ...

# Phase 3: Converge Tier-2 files after link generation
cohabity apply --home "$HOME" --manifest "$MANIFEST" --state-dir "$STATE_DIR"
```

### Root System Activations (`nix-darwin` / `nixos-rebuild`)

`cohabity` refuses effective `UID 0` runs against a non-root `--home` (`exit 2`). Drop privileges explicitly when invoking from a root activation script:

```bash
sudo -u "$TARGET_USER" -H cohabity check --home "$TARGET_HOME" --manifest "$MANIFEST"
```

---

## 3. Multiplexers & Binary-Allowlisted Endpoints

- **External hook multiplexers and CI:** Invoke `cohabity status --format json` (always `exit 0` on valid config/I/O, including derived `summary`, unified `entries[]`, `next_steps[]`, and `diagnostics[]` so rich callers can parse with `check=True`), `cohabity info --format json` for `O(1)` readiness discovery, `cohabity diff` for `{0, 1, 3}` change-gate branching, and `cohabity validate --manifest <PATH>` in offline CI checks ([spec.md §3.3](spec.md#33-exit-codes--output-formats)). Usage errors under `--format json` emit a valid `schema_version: 2` error envelope on stdout (`exit 2`), and piping into `head` preserves the planned exit code on `BrokenPipe`.
- **Managed macOS endpoints (e.g., Santa Lockdown):** Where unsigned standalone executables are blocked, install the `cp310-abi3` wheel under an allowlisted Python `≥ 3.10` runtime (for example via `uv tool install`). The wheel exposes the identical `cohabity` CLI backed by `_cohabity.abi3.so`, with full parity on exit codes, `--format json`, and `SIGINT` cancellation (`exit 130`).

---

## 4. Troubleshooting

| Symptom / Exit Code | Likely Cause | Resolution |
| :--- | :--- | :--- |
| `exit 1` with structural diff | Local edit or UI toggle changed a guarded key (or added/removed an item in a `setPath`). | Promote the change into `desiredSourcePath`, temporarily pin it with `cohabity ignore -k <stateKey>`, or run `cohabity reset -k <stateKey>` (creates a `0600` backup first). |
| `exit 1` with `parse error` | Live file is truncated, malformed syntax, or invalid UTF-8 (including `0`-byte JSON, JSONC, and YAML files; an empty TOML file is a valid empty mapping). | Inspect the live file, or run `cohabity reset -k <stateKey>` to save a `0600` backup and restore `Desired`. |
| `exit 1` with `ambiguous alias` | Under `aliasMode: "protojson"`, both `camelCase` and `snake_case` keys exist in one object. | Remove the duplicate key manually, or run `cohabity reset -k <stateKey>` to preserve unguarded siblings and restore canonical keys. |
| `exit 1` with `non-mapping ancestor` | An unowned routing ancestor on disk holds a scalar or array instead of a mapping container. | Inspect the live file, or run `cohabity reset -k <stateKey>` to save a `0600` backup and restore the guarded subtree while preserving unguarded siblings. |
| `exit 1` with `orphan drift` | A retired whole-file target was edited locally after its last baseline. | Save any wanted settings elsewhere, then run `cohabity reset -k <stateKey>` to back up (`0600`) and remove it. |
| `exit 2`: symlink refusal | Leaf symlink points outside `retireSymlinkPrefixes`, contains `..`, or an ancestor symlink escapes `--home`. | Add the store prefix to `retireSymlinkPrefixes` when retiring a Tier-1 store link, or replace the escaping symlink manually. |
| `exit 2`: `UID 0` refusal | Invoked as `root` against a non-root `--home`. | Drop privileges (`sudo -u "$USER" -H cohabity ...`). |
| `exit 2`: CAS mismatch | An app modified the target between preflight inspection and atomic commit. | Wait for the app to finish writing, inspect with `cohabity status`, and re-run `cohabity apply`. |
| `exit 2`: lock error | `<stateDir>/lock` is a symlink/non-regular file, or the OS rejected `flock`. (Concurrent `apply`/`reset`/`ignore` runs wait cleanly and cancel with `exit 130` on `Ctrl-C`.) | Inspect `<stateDir>/lock` permissions/type and retry once the filesystem issue is resolved. |
| `exit 2`: `baseline` (missing `set_paths` or `ignores`) | Baseline files were created by `cohabity` `0.2.0` before those fields became required. | Delete the old baseline files once (`rm -rf <stateDir>/baselines`, since `cohabity reset` also refuses to load them) and re-run `cohabity apply` (matching targets re-seed baselines with zero writes). |
| `exit 2`: `selector_ineligible` / `selector_unmatched` on `ignore` | Selector matches only retired orphans, target lacks a matching baseline (missing or different `format`/`aliasMode`), has non-structural drift, has a selected bare `"/"` (top-level empty-string key) conflict, a selected `"value"` conflict overlapping a `setPath` (such as a missing/non-array/non-scalar-array value or conflicting ancestor), or a selected unspliceable `"value"` conflict (such as a child conflict beneath an absent live parent after widening a `guardedPath`), or a `-p` pointer matched no exact canonical conflict (or stored ignore with `--clear`). | Run `cohabity apply` first to seed a matching baseline, fix or `reset` non-structural drift or invalid `setPath` values (note `ignore --clear` still works under non-structural drift), or verify the exact RFC 6901 pointer against `cohabity diff`. |
