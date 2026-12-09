# Agent Guidelines

## Authoritative Interface Contract

The external interface, behavioral semantics, CLI flags, `manifest.json` (`version: 2`) schema, exit codes (`{0, 1, 2, 3, 130}`), `--format json` (`schema_version: 2`) envelope, security/safety guarantees, and black-box acceptance criteria in [docs/spec.md](docs/spec.md) are **locked (v2 contract)**.

- Do not alter CLI subcommands, flag names, manifest schema fields, projection/grafting invariants (`I1`–`I3`), or exit-code contracts silently without explicit user sign-off.
- Treat `NG1`–`NG8` in [docs/spec.md](docs/spec.md) as hard boundaries: keep `cohabity` focused strictly on Tier-2 structured files, leaving comment/whitespace formatting to upstream declarative sources (`NG3`) and multi-surface hook multiplexing to external orchestrators (`NG2`).
- Keep all repository files 100% open-source safe: never commit private hostnames, internal usernames, org-internal tools, or internal shortlinks.

## Verification Scope

Run the narrowest verification checks covering your changes, and run the full gate before committing:

- `cargo fmt --check`
- `cargo clippy --workspace --all-targets --locked -- -D warnings`
- `cargo test --workspace --locked`
- `RUSTDOCFLAGS=-D warnings cargo doc --workspace --no-deps --locked`
- `RUSTDOCFLAGS=-D warnings cargo doc --workspace --no-deps --document-private-items --locked`
- `omnicoach code`
- `cargo publish --dry-run --locked`
- `uv run --no-project --with 'pytest>=8.3,<10' pytest -q -p no:cacheprovider tests/wheel --wheel-dir <wheels> --sdist-dir <sdist> --reference-binary target/release/cohabity --python 3.10 --python 3.14`

## Architecture & Component Boundaries

`cohabity` enforces compile-time acyclicity across the declared component catalog in `src/architecture.rs` and verifies root declarations and top-level module parity, the narrowed `src/lib.rs` public surface (`architecture`, `cli`, and `architecture_component!`), and the `crates/cohabity-py` -> `cohabity::cli` boundary in `tests/architecture_conformance.rs`. `omnicoach code` statically enforces actual intra-crate component/submodule imports and `owns_external` crate ownership against this catalog.

When adding a new top-level module under `src/`:

1. Declare the component in topological order inside `define_architecture!` in `src/architecture.rs` (including its `owns_external` dependencies).
2. Add `architecture_component!(<Variant>);` at the top of `src/<module>.rs`.
3. Keep domain modules `pub(crate)` unless intentionally exposed on the public crate surface.

## Packaging & Security Invariants

- **No post-link `strip` on macOS:** `[profile.release]` intentionally omits `strip = "symbols"` so Apple Silicon binaries and `cp310-abi3` wheels (`_cohabity.abi3.so`) keep their linker-generated ad-hoc `LC_CODE_SIGNATURE` intact (`codesign --verify --strict`). Only Linux release artifacts strip symbols explicitly in `Kajiih/CrabForge`'s reusable `rust-release-artifacts.yml`.
- **Release tags match the crate version:** Bump `[workspace.package] version` in `Cargo.toml` before pushing a `v<version>` tag; the release workflow refuses to publish a tag that disagrees with it.
- **EPIPE-safe output:** Write CLI output via unlocked `io::stdout()` / `io::stderr()` handles and preserve the planned `ExitCode` silently on `io::ErrorKind::BrokenPipe` (escalating non-pipe stdout errors on `Clean`/`PendingWrites` to `Fatal` with a best-effort stderr notice).

## Template Synchronization (`CrabForge`)

This repository is managed by [`Kajiih/CrabForge`](https://github.com/Kajiih/CrabForge) via `.copier-answers.yml` (never edit `.copier-answers.yml` manually). Template updates own `.github/workflows/ci.yml` and `.github/workflows/release.yml`, and Renovate leaves them alone; add repository-specific jobs in separate workflow files so updates merge cleanly. To pull upstream template updates in a colocated `jj` repository:

```bash
jj new -m "chore: update project template"
jj git export
uvx --from 'copier>=9.4,<10' copier update --defaults --skip-answered
jj status
```

## Structural Navigation

Use `omnicoach graph` before broad file exploration:

- `omnicoach graph <file>` for intra-file call hierarchy and helper clusters.
- `omnicoach graph <dir>` for component and module maps.
- `omnicoach graph find <pattern>` to locate symbols across the repository.
- `omnicoach graph slice <symbol>...` for cross-module callers, callees, and signatures.
