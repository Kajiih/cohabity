# `cohabity`

**`cohabity`** is a standalone Tier-2 configuration reconciler for declarative workstations and systems. It safely manages mutable structured configuration files (`json`, `jsonc`, `toml`, and `yaml`) that applications overwrite atomically, update via GUI/CLI actions, or share between declarative settings and local runtime state.

Using RFC 6901 partial-tree projection and grafting (`guardedPaths`, `runtimePaths`) paired with 3-way reconciliation (`Base`, `Live`, `Desired`), `cohabity` preflights every target before writing to disk, converges clean upstream changes automatically, and halts with an actionable structural diff (`exit 1`) on unexpected local drift. Clean `{0, 1, 2}` exit codes and `--format json` output compose cleanly into host activation pipelines and external hook multiplexers.

## Status

- **v1.0 interface contract finalized** — see [docs/spec.md](docs/spec.md).
- Independent research, architecture design, and implementation are next — see [AGENTS.md](AGENTS.md).

## Documents

- [Interface & Requirements Specification (v1.0 Contract)](docs/spec.md)
- [Agent Handoff & Engineering Guidelines](AGENTS.md)
- [MIT License](LICENSE)
