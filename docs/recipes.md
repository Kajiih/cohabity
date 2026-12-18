# Manifest Recipes

These worked recipes show how to configure `manifest.json` (`version = 2`) for the six most common Tier-2 config scenarios. For the complete manifest field schema and per-format parsing/emission rules (`json`, `jsonc`, `toml`, `yaml`), see [docs/spec.md §2.1](spec.md#21-supported-formats-semantic-equivalence-and-canonical-output) and [§3.1](spec.md#31-manifest--baseline-schema-version--2).

| Scenario | Key Manifest Settings | Jump To |
| :--- | :--- | :--- |
| Whole-file editor settings with comments & UI toggles | `format: "jsonc"`, `guardedPaths: [""]` | [Recipe 1](#recipe-1-whole-file-editor-settings-jsonc) |
| Daemon config mixing user preferences with secrets & registries | `guardedPaths: ["/userSettings"]`, `createIfMissing: false`, `mode: "0600"` | [Recipe 2](#recipe-2-shared-daemon-config-with-secrets-and-lazy-bootstrap) |
| Array of profiles with per-device runtime flags | `runtimePaths: ["/profiles/*/selected", ...]` | [Recipe 3](#recipe-3-array-wildcard-runtime-holes-karabinerjson) |
| Protobuf daemon rewriting `camelCase` ↔ `snake_case` | `aliasMode: "protojson"` | [Recipe 4](#recipe-4-protojson-casing-tolerant-daemons) |
| Migrating from Tier-1 symlinks, renaming `stateKey`, retiring targets | `retireSymlinkPrefixes: ["/nix/store/"]` | [Recipe 5](#recipe-5-migrating-from-tier-1-symlinks-renaming-statekey-and-retiring-targets) |
| Unordered permission allowlists with temporary local waivers | `setPaths: ["/userSettings/permissions/allow", ...]` + `cohabity ignore` | [Recipe 6](#recipe-6-unordered-scalar-sets-and-temporary-waivers) |

---

## Recipe 1: Whole-File Editor Settings (`jsonc`)

Editor configs such as VS Code's `settings.json` allow comments and trailing commas, and users often toggle settings through the GUI. Managing the whole file catches out-of-band UI toggles while accepting `jsonc` comments in your upstream template:

```json
{
  "relPath": ".config/Code/User/settings.json",
  "stateKey": "vscode-settings",
  "group": "editors",
  "format": "jsonc",
  "mode": "0644",
  "guardedPaths": [""],
  "desiredSourcePath": "/etc/dotfiles/vscode/settings.jsonc"
}
```

- Omitting `runtimePaths` (default `[]`) with `guardedPaths: [""]` puts every key under declarative control.
- When `settings.json` already matches semantically, `apply` writes zero bytes—leaving existing comments and formatting untouched.
- Toggling any setting in the UI causes the next `check` or `apply` to halt (`exit 1`) with the exact RFC 6901 pointer that changed.

---

## Recipe 2: Shared Daemon Config with Secrets and Lazy Bootstrap

Agent CLIs and desktop daemons often store OAuth tokens, sessions, and plugin registries inside the same JSON file as user preferences, and only create that file on first login:

```json
{
  "relPath": ".config/agent-cli/config.json",
  "stateKey": "agent-cli-config",
  "format": "json",
  "mode": "0600",
  "createIfMissing": false,
  "guardedPaths": ["/userSettings"],
  "runtimePaths": ["/userSettings/localHostname"],
  "desiredSourcePath": "/etc/dotfiles/agent-cli/config.json"
}
```

- `createIfMissing: false` leaves the target absent until `agent-cli` bootstraps it; once present, `cohabity` starts reconciling `/userSettings` automatically.
- Sibling subtrees (`/auth`, `/plugins`, `/sessions`) remain untouched and never appear in diffs, JSON reports, or baseline state.
- Carving out `/userSettings/localHostname` in `runtimePaths` preserves the per-machine value while keeping the rest of `/userSettings` declarative.
- `mode: "0600"` ensures any missing parent directory created by `cohabity` receives `0700` permissions.

---

## Recipe 3: Array-Wildcard Runtime Holes (`karabiner.json`)

Applications such as Karabiner-Elements keep declarative rules inside an array of profile objects where each element also carries per-machine runtime flags:

```json
{
  "relPath": ".config/karabiner/karabiner.json",
  "stateKey": "karabiner",
  "format": "json",
  "mode": "0600",
  "guardedPaths": [""],
  "runtimePaths": [
    "/profiles/*/selected",
    "/profiles/*/devices"
  ],
  "desiredSourcePath": "/etc/dotfiles/karabiner/karabiner.json"
}
```

- `*` expands across array elements of `/profiles` only (never matching a literal `"*"` object key).
- Every `runtimePath` ends in a literal key (**Invariant `I1`**), and every `/profiles/*` element in `desiredSourcePath` must be a mapping (**Invariant `I2`**).
- Switching profiles or connecting a new keyboard updates `selected` and `devices` without triggering drift; editing a keybinding rule halts with a diff on that exact profile index.

---

## Recipe 4: `protojson` Casing-Tolerant Daemons

Protobuf-backed services frequently accept `camelCase` configs and serialize fields back to disk in `snake_case`:

```json
{
  "relPath": ".config/proto-daemon/settings.json",
  "stateKey": "proto-daemon",
  "format": "jsonc",
  "mode": "0600",
  "aliasMode": "protojson",
  "guardedPaths": ["/userSettings"],
  "runtimePaths": ["/userSettings/localHost"],
  "desiredSourcePath": "/etc/dotfiles/proto-daemon/settings.json"
}
```

- When `Desired` declares `/userSettings/autoSave: true` and the daemon rewrites it as `auto_save: true`, `cohabity` treats them as equal and writes zero bytes.
- If both `autoSave` and `auto_save` appear in the same object, `cohabity` halts (`exit 1`) with an `ambiguous_alias` drift error. Running `reset` captures a `0600` backup and restores canonical keys while preserving unguarded siblings.

---

## Recipe 5: Migrating from Tier-1 Symlinks, Renaming `stateKey`, and Retiring Targets

### Retiring a Read-Only Store Symlink into Tier 2

Declare the immutable store prefix in top-level `retireSymlinkPrefixes`:

```json
{
  "version": 2,
  "retireSymlinkPrefixes": ["/nix/store/"],
  "remediationCommand": ["cohabity", "reset"],
  "files": [
    {
      "relPath": ".config/alacritty/alacritty.toml",
      "stateKey": "alacritty",
      "group": "terminal",
      "format": "toml",
      "mode": "0644",
      "desiredSourcePath": "/nix/store/abc123-alacritty.toml"
    }
  ]
}
```

- When `~/.config/alacritty/alacritty.toml` is a symlink pointing into `/nix/store/`, `apply` atomically replaces it with a regular `0644` file containing `Desired` (with no backup).
- Any leaf symlink pointing outside `retireSymlinkPrefixes`—or containing `..` segments—fails closed (`exit 2`).

### Renaming `stateKey` Without Churn

Change `stateKey` (for example `"alacritty"` → `"alacritty-toml"`) while keeping `relPath` unchanged. The next `apply` migrates the stored baseline under the new key without touching or rewriting the live file.

### Retiring a Managed Target

Remove its entry from `files[]`:

- **Partial-file target** (`guardedPaths ≠ [""]` or non-empty `runtimePaths`): `apply` drops baseline tracking and leaves the shared live file on disk.
- **Whole-file target** (`guardedPaths: [""]`, `runtimePaths: []`): `apply` unlinks the live file only if `Live == Base` (comparing `domain.set_paths` as unordered scalar sets, and disregarding any stored `ignores`). If locally modified—even if the edit was previously ignored—`check` and `apply` halt (`exit 1`) until you explicitly run `cohabity reset -k <stateKey>` (or pass the path selector relative to your current working directory), saving a `0600` backup before unlinking.

---

## Recipe 6: Unordered Scalar Sets and Temporary Waivers

Permission buckets and allowlists often behave as mathematical sets: your declarative source sorts entries canonically, while the application appends UI-approved grants in arbitrary order. Declare those arrays in `setPaths` and keep them strictly owned:

```json
{
  "relPath": ".config/agent-cli/config.json",
  "stateKey": "agent-cli-config",
  "format": "json",
  "mode": "0600",
  "guardedPaths": ["/userSettings"],
  "setPaths": [
    "/userSettings/permissions/allow",
    "/userSettings/permissions/ask",
    "/userSettings/permissions/deny"
  ],
  "desiredSourcePath": "/etc/dotfiles/agent-cli/config.json"
}
```

- Every entry in `setPaths` must resolve in `desiredSourcePath` to an array of unique non-null scalars (`I2`).
- If the app reorders or duplicates already-desired entries, `apply` writes zero bytes; when another change triggers a write, `cohabity` restores canonical `Desired` order.
- Approving a temporary extra permission in the UI still halts `check` and `apply` with untruncated `+ /userSettings/permissions/allow: extra "..."` lines. Pin that exact entry on the current host with `cohabity ignore -k agent-cli-config -p /userSettings/permissions/allow`: any *other* new entry still halts convergence, `status` and `apply` keep reporting `clean (1 ignored)`, and the waiver retires automatically once promoted upstream (or is cleared while the file reverts on `cohabity reset -k agent-cli-config`).
