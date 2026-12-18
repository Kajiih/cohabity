# `cohabity`

**`cohabity`** is a standalone reconciler for mutable structured configuration files (`json`, `jsonc`, `toml`, and `yaml`) shared between a declarative source (Nix, Home Manager, Chezmoi, Ansible, or dotfiles) and a running application.

It solves the failure mode of read-only symlinks: applications that overwrite config files atomically, persist GUI toggles back to disk, or mix declarative settings with local runtime state and secrets in one document. `cohabity` converges clean upstream changes automatically, leaves unguarded subtrees and runtime holes untouched, and halts before any write (`exit 1`) with a concise structural diff whenever unexpected local drift occurs.

![Projection strips runtime holes and siblings; grafting updates only guarded keys](docs/assets/projection-grafting.svg)

## Key Properties

- **Shared ownership inside one file:** Declare `guardedPaths` for declarative keys, `runtimePaths` (including `*` array wildcards) for app-owned holes, and `setPaths` for guarded arrays reconciled as strict unordered sets of unique non-null scalars (zero writes on order-only changes; canonical `Desired` order on real writes). Unguarded siblings (OAuth tokens, plugin registries, sessions) never enter diffs, JSON output, or baselines.
- **Preflight fail-on-drift:** Every `check` and `apply` evaluates all targets and retired orphans before writing a single byte. Local edits halt the run (`exit 1`) until promoted upstream, temporarily pinned on the host via `ignore` (surfaced loudly on `status`, `diff`, and `apply`), or explicitly discarded via `reset` (which writes a `0600` backup first).
- **Zero-write idempotence:** Clean targets perform zero target writes, preserving inodes, mtimes, and existing formatting/comments.
- **POSIX confinement and crash safety:** `*at`/`O_NOFOLLOW` traversal confines mutations beneath `--home`, `flock` serializes mutating runs, `(dev, ino, sha256)` compare-and-swap catches concurrent external writes, and `UID 0` targeting a non-root `--home` fails closed (`exit 2`).

## Quickstart

Create a desired config file and a `manifest.json` (by default loaded from `$XDG_CONFIG_HOME/cohabity/manifest.json` or `~/.config/cohabity/manifest.json`):

```json
// desired/app.json
{
  "userSettings": {
    "theme": "dark",
    "fontSize": 14,
    "localHostname": ""
  }
}
```

```json
// manifest.json
{
  "version": 2,
  "files": [
    {
      "relPath": ".config/app/config.json",
      "stateKey": "app-config",
      "group": "app",
      "format": "json",
      "mode": "0600",
      "guardedPaths": ["/userSettings"],
      "runtimePaths": ["/userSettings/localHostname"],
      "desiredSourcePath": "/path/to/desired/app.json"
    }
  ]
}
```

### 1. Converge (`apply`)

```bash
cohabity apply --manifest ./manifest.json
```

```text
.config/app/config.json: created
```

Re-running `apply` writes zero bytes (`inode` and `mtime` stay unchanged):

```text
All 1 target clean.
```

### 2. Local edit triggers a preflight halt (`check`)

Suppose the app updates `/userSettings/localHostname` (a runtime hole) and writes `/auth/oauthToken` (an unguarded sibling), while you change `/userSettings/theme` to `"light"` in the UI:

```bash
cohabity check --manifest ./manifest.json
```

```text
.config/app/config.json: drift
  ~ /userSettings/theme: desired "dark", live "light"

Run `cohabity reset --manifest ./manifest.json -k app-config` to reset drifted targets.
Run `cohabity ignore --manifest ./manifest.json -k app-config` to ignore current drift on this host.
```

`check` exits `1` (and prints zero bytes when clean or pending); neither `/userSettings/localHostname` nor `/auth/oauthToken` appears in the diff.

### 3. Promote upstream, temporarily `ignore`, or explicitly `reset`

Update `desired/app.json` to `"light"` (so `apply` converges with zero writes), temporarily pin that exact host-local change with `cohabity ignore --manifest ./manifest.json -k app-config` (it auto-retires once promoted or reverted and stays visible in `status`, `diff`, and `apply`), or discard it with `reset`:

```bash
cohabity reset --manifest ./manifest.json -k app-config
```

```text
.config/app/config.json: reset (0600 backup)
```

`reset` saves raw pre-reset bytes to `~/.config/app/config.json.cohabity-old` (`0600`) and restores `/userSettings/theme` to `"dark"` while preserving `/userSettings/localHostname` and `/auth/oauthToken`.

## Commands at a Glance

- `cohabity status [SELECTORS...]` — Concise read-only inspection (non-clean targets and targets with active ignores by default; `-v`/`--verbose` includes clean and housekeeping rows); always exits `0` on valid config/I/O even on drift.
- `cohabity diff [SELECTORS...]` — Sequential forward patches for pending updates, untruncated active ignores, and 3-way drift conflicts (`exit 0` no target writes, `exit 3` pending target writes, `exit 1` drift).
- `cohabity check [SELECTORS...]` — Silent read-only preflight gate (`0` bytes on `exit 0`; drift conflicts + remediation hints on `exit 1`).
- `cohabity apply [-n|--dry-run] [SELECTORS...]` — Converge clean updates and missing targets (still listing targets with active ignores); halts (`exit 1`) with zero writes on drift.
- `cohabity reset [-n|--dry-run] (--all | SELECTORS...)` — Clear stored ignores, and explicitly discard drift (or apply updates carrying active ignores) after writing a `0600` backup.
- `cohabity ignore [-n|--dry-run] [--clear] SELECTORS... [-p POINTER]...` — Record or clear host-local waivers pinned to exact drift without touching target files (no `--all`).
- `cohabity info` — Strictly `O(1)` host discovery (`configured`, `uninitialized`, `orphaned_state`, `invalid_manifest`, `invalid_state_dir`) with zero `mkdir`, `flock`, or `readdir`.
- `cohabity validate [--manifest <PATH>]` — Offline static validation of manifest schema, collisions, and desired sources without touching `$HOME` or `<stateDir>`.

Global options (`--format plain|json`, mutually exclusive `-q`/`--quiet` and `-v`/`--verbose`) work in any position; host flags (`--home`, `--manifest`, `--state-dir`) live on host-touching subcommands (`validate` accepts only `--manifest`). Selectors work uniformly across `status`, `diff`, `check`, `apply`, `reset`, and `ignore` via cwd-relative exact paths or trailing-`/` descendant prefixes, `-k`/`--key <STATE_KEY>`, and `-g`/`--group <GROUP>`. Run `cohabity --help` for full flag syntax, or see [docs/spec.md](docs/spec.md#3-external-interfaces--wire-contracts) for discovery precedence, `{0, 1, 2, 3, 130}` exit-code semantics, and `--format json` (`schema_version: 2`).

## Platform Support & Packaging

`cohabity` targets POSIX **Linux** (`x86_64`, `aarch64`) and **Apple Silicon macOS** (`aarch64`); Intel macOS and Windows are not release targets (`NG8`):

- **Native binaries:** Static Linux `musl` and macOS executables (`cargo build --release --locked` or release archives).
- **Python `cp310-abi3` wheels (`requires-python >= 3.10`):** Packages the same Rust CLI as a PEP 384 Stable-ABI extension (`_cohabity.abi3.so`) for endpoints where binary allowlisting permits execution through an allowlisted Python interpreter.

## Documentation

| Document | Role |
| :--- | :--- |
| [Core Concepts](docs/concepts.md) | Visual mental model: ownership tiers, projection/grafting, 3-way reconciliation, and lifecycle transitions. |
| [Manifest Recipes](docs/recipes.md) | Worked configurations for `jsonc` editors, shared daemon configs, array wildcards, `protojson`, symlink retirement, and `setPaths` / `ignore`. |
| [Workflows & Integrations](docs/workflows.md) | Daily operations, drift recovery, Nix / Home Manager activation hooks, allowlisted-Python deployment, and troubleshooting. |
| [Interface Specification](docs/spec.md) | Single normative reference for the `v2` contract: manifest `version = 2` schema, uniform selectors, format rules, exit codes, JSON `v2` envelopes, guarantees, and acceptance criteria. |
| [Architecture & Design](docs/design.md) | Internal Rust FCIS architecture, component DAG, POSIX threat model, and design trade-offs. |

## License

Licensed under the [MIT License](LICENSE).
