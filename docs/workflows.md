# Workflows, Recovery & Integrations

This guide covers daily CLI operations, resolving drift safely, wiring `cohabity` into host activation hooks and multiplexers, and troubleshooting failures.

For authoritative discovery precedence, exit codes, and the `--format json` (`schema_version: 1`) envelope schema, see [docs/spec.md §3](spec.md#3-external-interfaces--wire-contracts). For full CLI flags, run `cohabity --help`.

---

## 1. Daily Operations & Drift Recovery

### Inspect Without Failing (`status`)

`status` reports every active target and retired orphan without acquiring locks, creating `<stateDir>`, or returning `exit 1` on drift—making it safe in shell prompts and status dashboards:

```bash
cohabity status
```

```text
.config/karabiner/karabiner.json: clean
.config/alacritty/alacritty.toml: pending (update)
.config/agent-cli/config.json: drift
  ~ /userSettings/theme: expected "dark", live has "light"

Run `cohabity reset .config/agent-cli/config.json` to reset drifted targets.
```

### Preflight (`check`), Preview (`apply -n`), and Converge (`apply`)

- `cohabity check` runs the full read-only preflight and exits `1` on any drift, parse error, ambiguous `protojson` alias, or drifted whole-file orphan.
- `cohabity apply --dry-run` (`-n`) prints planned actions (`pending (create)`, `pending (update)`, `pending (retire-symlink)`, `chmod (needs 0600)`) without locking or touching disk, and exits `1` on drift.
- `cohabity apply` atomically stages, verifies `(dev, ino, sha256)` preconditions, and commits all clean updates—or exits `1` with zero target writes if anything drifted.

### Resolving Drift (`reset` vs. Upstream Promotion)

When `check` or `apply` halts (`exit 1`), choose one of two paths:

1. **Keep the local change:** Update `desiredSourcePath` upstream with the diffed setting and re-run `cohabity apply`. Because `Project(Live) == Project(Desired)`, `apply` updates the baseline with zero target writes.
2. **Discard the local change:** Preview or apply an explicit `reset`:

```bash
# Preview which files will be backed up and restored
cohabity reset --dry-run .config/agent-cli/config.json

# Reset specific targets (accepts relative, ./..., ~/..., or --home-contained absolute paths)
cohabity reset .config/agent-cli/config.json

# Or reset every drifted target and drifted orphan in the manifest
cohabity reset --all
```

> [!NOTE]
> `reset` writes raw pre-reset bytes to `<filename><backupSuffix>` (`0600`, default `.cohabity-old`) **strictly when discarding actual drift, parse errors, or ambiguous aliases** (including `0`-byte drifted files). Running `reset` on an already-clean target leaves existing backups untouched.
>
> Separate target paths starting with `-` using `--` (for example `cohabity reset -- -custom.json`); `cohabity` inserts `--` automatically in remediation hints.

---

## 2. Host Activation Hook Pattern (Nix / Home Manager / Dotfiles)

Wrap host activation symmetrically around its mutation phase so Tier-2 drift aborts the switch **before** any Tier-1 store symlinks or packages change:

```mermaid
sequenceDiagram
    autonumber
    actor User
    participant Host as Host Activator (Nix / Home Manager)
    participant DG as cohabity
    participant Disk as Target Files & State

    User->>Host: Run host switch / activation
    Host->>DG: Preflight: cohabity check
    DG->>Disk: Read-only inspect (no lock, no writes)
    alt Drift detected (exit 1) or fatal error (exit 2)
        DG-->>Host: Structural diff + non-zero exit
        Host-->>User: Abort activation (0 symlinks or targets mutated)
    else All targets clean or cleanly updateable (exit 0)
        DG-->>Host: exit 0
        Host->>Disk: Switch Tier-1 store symlinks & packages
        Host->>DG: Converge: cohabity apply
        DG->>Disk: Lock → stage → fsync → CAS rename → save Base
        DG-->>Host: exit 0 (converged)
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
cohabity --home "$HOME" --manifest "$MANIFEST" check

# Phase 2: Host activator updates Tier-1 symlinks / packages here ...

# Phase 3: Converge Tier-2 files after link generation
cohabity --home "$HOME" --manifest "$MANIFEST" apply
```

### Root System Activations (`nix-darwin` / `nixos-rebuild`)

`cohabity` refuses effective `UID 0` runs against a non-root `--home` (`exit 2`). Drop privileges explicitly when invoking from a root activation script:

```bash
sudo -u "$TARGET_USER" -H cohabity --home "$TARGET_HOME" --manifest "$MANIFEST" check
```

---

## 3. Multiplexers & Binary-Allowlisted Endpoints

- **External hook multiplexers and CI:** Invoke `cohabity --format json <subcommand>` and branch on `{0, 1, 2}` exit codes or inspect the `schema_version: 1` envelope ([spec.md §3.3](spec.md#33-exit-codes--output-formats)).
- **Managed macOS endpoints (e.g., Santa Lockdown):** Where unsigned standalone executables are blocked, install the `cp310-abi3` wheel under an allowlisted Python `≥ 3.10` runtime (for example via `uv tool install`). The wheel exposes the identical `cohabity` CLI backed by `_cohabity.abi3.so`, with full parity on exit codes, `--format json`, and `SIGINT` cancellation (`exit 130`).

---

## 4. Troubleshooting

| Symptom / Exit Code | Likely Cause | Resolution |
| :--- | :--- | :--- |
| `exit 1` with structural diff | Local edit or UI toggle changed a guarded key. | Promote the change into `desiredSourcePath`, or run `cohabity reset <relPath>` (creates a `0600` backup first). |
| `exit 1` with `parse error` | Live file is truncated, malformed syntax, or invalid UTF-8 (including `0`-byte files). | Inspect the live file, or run `cohabity reset <relPath>` to save a `0600` backup and restore `Desired`. |
| `exit 1` with `ambiguous alias` | Under `aliasMode: "protojson"`, both `camelCase` and `snake_case` keys exist in one object. | Remove the duplicate key manually, or run `cohabity reset <relPath>` to preserve unguarded siblings and restore canonical keys. |
| `exit 1` with `orphan drift` | A retired whole-file target was edited locally after its last baseline. | Save any wanted settings elsewhere, then run `cohabity reset <relPath>` to back up (`0600`) and remove it. |
| `exit 2`: symlink refusal | Leaf symlink points outside `retireSymlinkPrefixes`, contains `..`, or an ancestor symlink escapes `--home`. | Add the store prefix to `retireSymlinkPrefixes` when retiring a Tier-1 store link, or replace the escaping symlink manually. |
| `exit 2`: `UID 0` refusal | Invoked as `root` against a non-root `--home`. | Drop privileges (`sudo -u "$USER" -H cohabity ...`). |
| `exit 2`: CAS mismatch | An app modified the target between preflight inspection and atomic commit. | Wait for the app to finish writing, inspect with `cohabity status`, and re-run `cohabity apply`. |
| `exit 2`: lock busy | Another `apply` or `reset` holds `<stateDir>/lock`. | Wait for the concurrent run to finish, then retry. |
