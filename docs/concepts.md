# Core Concepts & Mental Model

`cohabity` manages structured configuration files that have two simultaneous writers: a declarative source of truth and a live application on disk. It prevents either writer from silently clobbering the other by combining **partial-tree projection and grafting** with **3-way fail-on-drift reconciliation**.

For exact normative schemas, invariants, and security guarantees, see [docs/spec.md](spec.md).

---

## 1. Where `cohabity` Fits: The Three Ownership Tiers

Declarative workstation and system managers divide configuration into three ownership tiers. `cohabity` owns **Tier 2** exclusively.

![Cohabity fills Tier 2: mutable structured files that break read-only symlinks](assets/ownership-tiers.svg)

Read-only store symlinks (Tier 1) break whenever an application replaces its config via `rename(2)`, persists UI toggles back to disk, or stores OAuth tokens and device registries alongside user preferences. Leaving those files unmanaged loses declarative convergence; overwriting them on every rebuild destroys local tweaks and runtime state. `cohabity` handles those mutable structured files while staying out of package management and multi-surface hook multiplexing (Tier 3, `NG2`).

---

## 2. Shared Ownership: Projection and Grafting

To let a declarative source and an application share one file cleanly, each manifest entry partitions ownership with `guardedPaths` and `runtimePaths`, plus an optional `setPaths` list refining array comparison inside `guardedPaths`:

- **`guardedPaths`** (default `[""]`): Document root or object-key subtrees owned by the declarative source (no `*` wildcards).
- **`runtimePaths`** (default `[]`): Specific leaf keys nested strictly inside `guardedPaths` that stay owned by the live application. Supports `*` wildcards over array elements only (never a literal `"*"` object key).
- **`setPaths`** (default `[]`, optional): Specific guarded arrays (no `*` wildcards, `""` allowed, disjoint from `runtimePaths`) compared as **strict unordered sets of unique non-null scalars**. `setPaths` does not weaken ownership: extra or missing elements still count as drift, while order-only or duplicate-only differences write zero bytes and any real write restores canonical `Desired` order.

![Projection strips runtime holes and siblings; grafting updates only guarded keys](assets/projection-grafting.svg)

Two pure tree operations turn that partition into safe updates:

1. **Projection (`Project(tree, G, R)`):** Extracts only the subtrees inside `guardedPaths` (`G`) and strips every leaf addressed by `runtimePaths` (`R`). Empty guarded containers stay intact; unguarded sibling subtrees and runtime holes vanish.
2. **Grafting (`Graft(Desired, Live, G, R)`):** Starts from `Live` (preserving every unguarded sibling verbatim), replaces each guarded subtree with `Desired`, and copies or deletes each `runtimePaths` leaf key from its aligned parent in `Live` without fabricating missing parent containers.

Two practical guarantees follow directly from the formal invariants `I1`–`I3` ([spec.md §2.2](spec.md#22-projection-and-grafting-algebra-i1i3)):

- **Zero-leakage by construction:** Because diffs, `--format json` reports, and persisted baselines only ever see `Project(...)`, unguarded secrets (such as `/auth/oauthToken`) and runtime payloads never leave the live file.
- **Guaranteed convergence (`I3`):** Immediately after `apply` writes `Graft(Desired, Live)`, projecting the resulting file yields `Project(Desired)`—so a repeat `apply` always sees a clean match and writes zero bytes.

---

## 3. Three-Way Reconciliation (`Base`, `Live`, `Desired`)

Two-way comparison (`Live` vs. `Desired`) cannot tell whether a difference came from an intentional upstream change or an unacknowledged local edit. `cohabity` stores the last applied guarded projection (`Base`) inside its private `0700` state directory so every `check` and `apply` decides unambiguously:

![Three-way comparison separates clean updates from unacknowledged local drift](assets/three-way-reconciliation.svg)

Comparisons run on parsed semantic trees rather than raw text: key order in mappings is ignored, arrays are ordered by default unless listed in `setPaths` (which compare unique non-null scalar membership and rewrite to canonical `Desired` order only when another change triggers a write), forward update patches align arrays via Myers diffing while 3-way conflicts recurse element-by-element only on index-aligned arrays, booleans never equal numbers, whole floats equal matching integers, and clean targets write zero bytes (keeping comments and formatting intact). On mutated writes, `cohabity` emits deterministic canonical syntax for the target's format (`NG3`; see [spec.md §2.1](spec.md#21-supported-formats-semantic-equivalence-and-canonical-output) for per-format rules and `protojson` casing tolerance).

When a local edit is genuinely temporary (such as a short-lived permission grant approved in a UI), `cohabity ignore` separates **temporary drift waivers** from the ownership schema: it stores a host-local waiver inside the target's private baseline file pinned to the exact ignored scalar element or `(desired, live)` pair, keeping `Project` and `Graft` pure 2-argument lenses. Active waivers are layered onto an effective desired projection while `ignore` leaves `Base` at its prior snapshot and `apply` continues persisting `Desired` (never the effective desired projection); they surface loudly on `status`, `diff`, and `apply`, stay sticky until promoted upstream or reverted on disk (or cleared via `ignore --clear` / `reset`), and immediately invalidate if container kind, array length, or either pinned side changes.

---

## 4. Target Lifecycle & Orphans

Over time, configs migrate from Tier-1 symlinks to Tier 2, ownership domains narrow or widen, `stateKey` names change, or obsolete entries leave the manifest. Every transition follows deterministic fail-closed rules:

```mermaid
flowchart LR
    classDef clean fill:#ecfdf5,stroke:#10b981,color:#047857
    classDef write fill:#eff6ff,stroke:#3b82f6,color:#1d4ed8
    classDef drift fill:#fff1f2,stroke:#e11d48,color:#be123c
    classDef fatal fill:#f1f5f9,stroke:#64748b,color:#334155

    START["Inspect Live + Base"] --> ACTIVE{"In current manifest?"}

    ACTIVE -- "Yes: absent" --> CIM{"createIfMissing?"}
    CIM -- "false" --> NOOP_A["Clean no-op<br/>(drop stale Base)"]:::clean
    CIM -- "true" --> CREATE["Create at mode<br/>(no backup)"]:::write

    ACTIVE -- "Yes: symlink" --> RET{"Matches<br/>retireSymlinkPrefixes?"}
    RET -- "Yes" --> RETIRE["Retire symlink →<br/>regular file (no backup)"]:::write
    RET -- "No" --> FATAL["Fatal error (exit 2)"]:::fatal

    ACTIVE -- "Yes: regular file" --> CMP["Per-pointer 3-way<br/>reconcile (Base, P_L, P_D)"]
    CMP -- "P_L == P_D" --> CLEAN["Clean no-op<br/>(chmod if mode drifted)"]:::clean
    CMP -- "Every pointer clean<br/>(matches Base/Desired or absent new)" --> UPD["Converge via Graft(D, L)<br/>(no backup)"]:::write
    CMP -- "Drift / parse error /<br/>non-mapping ancestor" --> HALT["Halt batch (exit 1)<br/>or reset with 0600 backup"]:::drift

    ACTIVE -- "No (retired orphan)" --> KIND{"Was whole-file<br/>(G=root, R=empty)?"}
    KIND -- "No (partial)" --> PART["Drop Base only<br/>(keep live file)"]:::clean
    KIND -- "Yes (whole-file)" --> ORPH{"Live == Base?"}
    ORPH -- "Yes (regular == Base)" --> RM["Unlink clean file<br/>+ drop Base"]:::write
    ORPH -- "Absent / symlink" --> DROP["Drop stale Base only<br/>(keep symlink)"]:::clean
    ORPH -- "Drifted / invalid" --> HALT
```

*Figure 4 — Partial retirements never delete shared files, and drifted whole-file orphans halt until explicitly backed up and reset.*

Key domain-evolution behaviors (full normative rules in [spec.md §2.3](spec.md#23-lifecycle--reconciliation-rules)):

- **Narrowing vs. widening ownership:** Baseline coverage is projected per pointer onto the new domain. Narrowing `guardedPaths` or adding `runtimePaths` preserves `Base` on remaining keys so handing keys back to an app never triggers false drift. Widening ownership (adding `guardedPaths`, removing map `runtimePaths` holes, or widening a key into its parent container) preserves `Base` on previously guarded keys and auto-converges newly claimed keys when absent on disk or already equal to `Desired`, halting (`exit 1`) on any pre-existing differing value or non-mapping routing ancestor.
- **Seamless `stateKey` renames & `group` edits:** Renaming `stateKey` or updating `group` for an unchanged `relPath` self-heals the stored baseline without deleting or rewriting the live file.
- **Safety and confinement:** All reads, writes, locks, and backups obey home-directory `*at`/`O_NOFOLLOW` confinement, `UID 0` safety refusals, and crash-safe CAS commits ([spec.md §4](spec.md#4-security-safety-and-reliability-guarantees) and [design.md §5](design.md#5-security-threat-model--posix-mitigations)).

---

## References

- [Combinators for Bidirectional Tree Transformations: A Linguistic Approach to the View-Update Problem (Foster et al., ACM TOPLAS, 2007)](https://doi.org/10.1145/1232420.1232424) — Formal foundation for bidirectional lenses (`get` projection and `putback` update) and the round-trip PutGet law mirrored by Invariant `I3`.
- [RFC 6901: JavaScript Object Notation (JSON) Pointer](https://datatracker.ietf.org/doc/html/rfc6901) — Pointer grammar, single-pass `~1`/`~0` unescaping, and root semantics.
- [The Purely Functional Software Deployment Model (Dolstra, 2006)](https://edolstra.github.io/pubs/phd-thesis.pdf) — Content-addressed immutable store principles defining the Tier-1 / Tier-2 boundary.
- [XDG Base Directory Specification](https://specifications.freedesktop.org/basedir-spec/latest/) — Standard `$XDG_CONFIG_HOME` and `$XDG_STATE_HOME` conventions.
