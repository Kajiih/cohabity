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
- `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked`
- `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --document-private-items --locked`
- `omnicoach code`
- `omnicoach arch`
- `ruff check .`
- `ruff format --check .`
- `cargo deny --workspace --locked check`
- `zizmor --offline --strict-collection .` *(when editing `.github/workflows/`)*
- `cargo publish --dry-run --locked --allow-dirty`

When touching CLI or Python packaging, also build and verify the wheel and sdist:

```bash
cargo build --locked --release --bin cohabity
uvx --from 'maturin>=1.15,<2.0' maturin build --release --locked --out dist/wheels
uvx --from 'maturin>=1.15,<2.0' maturin sdist --out dist/sdist
uv run --no-project --with 'pytest>=8.3,<10' pytest -q -p no:cacheprovider tests/wheel \
  --wheel-dir dist/wheels --sdist-dir dist/sdist \
  --reference-binary target/release/cohabity --python 3.10 --python 3.14
```

## Architecture & Component Boundaries

`cohabity` declares its compile-time acyclic component catalog in `src/architecture.rs` via `omnicoach_arch::define_architecture!`. `omnicoach arch` enforces root declarations, module coverage, intra-crate component and submodule edges, and `owns_external` crate ownership. `tests/architecture_conformance.rs` verifies packaging boundaries outside `omnicoach arch`: the `#[doc(hidden)]`-only `src/lib.rs` surface (`architecture` and `cli`, with no `#[macro_export]`) and the `crates/cohabity-py` -> `cohabity::cli` boundary.

When adding a new top-level module under `src/`:

1. Declare the component in topological order inside `omnicoach_arch::define_architecture!` in `src/architecture.rs` (including its `owns_external` dependencies; leave `omnicoach_arch` omitted from `owns_external` so every component root can invoke its marker macro).
2. Add `omnicoach_arch::architecture_component!(<Variant>);` at the top of `src/<module>.rs` (or `omnicoach_arch::architecture_component!(cohabity::<Variant>);` for binary targets under `src/bin/`).
3. Keep domain modules `pub(crate)` (the crate root only exposes `#[doc(hidden)]` `architecture` and `cli`).

## Packaging & Security Invariants

- **No post-link `strip` on macOS:** `[profile.release]` intentionally omits `strip = "symbols"` so Apple Silicon binaries and `cp310-abi3` wheels (`_cohabity.abi3.so`) keep their linker-generated ad-hoc `LC_CODE_SIGNATURE` intact (`codesign --verify --strict`). Only Linux release artifacts strip symbols explicitly in `Kajiih/CrabForge`'s reusable `rust-release-artifacts.yml`.
- **Release tags match the crate version:** Bump `[workspace.package] version` in `Cargo.toml` before pushing a `v<version>` tag; the release workflow refuses to publish a tag that disagrees with it.
- **Release license files:** By default, release artifacts bundle `LICENSE`. When adding or renaming license or notice files (for example `THIRD_PARTY_NOTICES`), list them in `Cargo.toml` (`include`), `.github/workflows/release.yml` (`with.license_files`, newline-separated relative paths without a leading `/`), and `pyproject.toml` (`license-files` without a leading `/`, plus `license` if the SPDX expression changes).
- **EPIPE-safe output:** Write CLI output via unlocked `io::stdout()` / `io::stderr()` handles and preserve the planned `ExitCode` silently on `io::ErrorKind::BrokenPipe` (escalating non-pipe stdout errors on `Clean`/`PendingWrites` to `Fatal` with a best-effort stderr notice).

## Template Synchronization (`CrabForge`)

This repository is managed by [`Kajiih/CrabForge`](https://github.com/Kajiih/CrabForge) via `.copier-answers.yml` (never edit `.copier-answers.yml` manually). Template updates own `.github/workflows/ci.yml` and `.github/workflows/release.yml`, and Renovate leaves them alone; customizing caller `with:` inputs (such as `license_files` or `extra_test_tools`) merges cleanly via Copier, while repository-specific jobs belong in separate workflow files. To pull upstream template updates in a colocated `jj` repository:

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
