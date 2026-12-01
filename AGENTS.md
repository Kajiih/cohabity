# Agent Guidelines for `cohabity`

## Authoritative Interface Contract

The external interface, behavioral semantics, CLI flags, `manifest.json` schema, exit codes (`{0, 1, 2}`), `--format json` envelope, security/safety guarantees, and black-box acceptance criteria in [docs/spec.md](docs/spec.md) are **locked (v1.0 contract)**.

- Do not alter CLI subcommands, flag names, manifest schema fields, projection/grafting invariants (`I1`–`I3`), or exit-code contracts silently without explicit user sign-off.
- Treat `NG1`–`NG8` in [docs/spec.md](docs/spec.md) as hard boundaries: keep `cohabity` focused strictly on Tier-2 structured files, leaving comment/whitespace formatting to upstream declarative sources (`NG3`) and multi-surface hook multiplexing to external orchestrators (`NG2`).

## Next Engineering Phase

Begin directly with independent **Research and Architecture Design** (`phased-engineering-workflow` Phases 2–3) against [docs/spec.md](docs/spec.md):

1. Evaluate implementation language and crate/library options, internal module/layer boundaries, and test strategy (including property-based testing across `I1`–`I3`).
2. Design format codecs (`json`, `jsonc`, `toml`, `yaml`), exact numeric/temporal canonicalization, opaque baseline persistence under `<stateDir>`, POSIX home/symlink confinement, advisory locking, concurrent external-write detection, and crash-safe atomic commits.
3. Design dual offline distribution covering static Linux (`x86_64`, `aarch64`) and macOS (`aarch64`, `x86_64`) native binaries plus a PEP 384 Stable-ABI (`cp310-abi3` or equivalent) launcher/extension option for binary-allowlisted macOS endpoints.
4. Have the architecture design independently reviewed against every CUJ and adversarial conformance requirement in [docs/spec.md](docs/spec.md) before writing production code.

## Repository Hygiene

- This is a colocated Jujutsu (`jj`) and Git repository tracking `main`. Keep commits atomic, focused, and reviewable (`jj` subcommand first before global flags).
- Keep all repository files 100% open-source safe: never commit private hostnames, internal usernames, org-internal tools, or internal shortlinks.
