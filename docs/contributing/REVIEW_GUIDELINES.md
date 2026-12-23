# Code Review Guidelines

Reusable, zero-cost code review playbook for repositories with LLM-assisted code. Load this document when planning or conducting a review; do not keep it permanently in the coding prompt.

## 1. Core principles

- **Do not run a single generic "review this repo" prompt.** On a non-trivial codebase, a single-pass generalist review suffers from context rot, confirmation bias toward existing code, and a mix of shallow nitpicks with missed structural defects.
- **Run deterministic tools before LLMs.** Compilers, strict linters, dependency checks, coverage, and targeted mutation testing surface objective hotspots cheaply and without hallucinations.
- **Separate factual findings from teaching.** A review report must clearly state *where* a problem is, *what* the code does today, and *why* it hurts correctness, maintainability, or clarity. Save language lessons and before/after walkthroughs for the interactive refactoring phase using `git` diffs, rather than compressing half-explained lessons into the findings report.
- **Do not mix large structural refactoring into a feature branch.** On a feature branch, fix only real bugs and low-risk issues relevant to that branch; schedule structural review and refactoring on a dedicated branch.

## 2. Three-level review workflow

### Level 1 — Fast, deterministic baseline

Run mechanical checks first and record exact numbers:

- **Repository shape:** file sizes (production vs tests), test counts, largest files, and change scope (full baseline review vs PR diff).
- **Strict diagnostic linting (non-blocking):** run the language's strict lint suites (in Rust: `clippy::pedantic`, `clippy::nursery`, `unwrap_used`, `expect_used`, `indexing_slicing`, `cognitive_complexity`, `too_many_lines`, `unused_async`, `significant_drop_*`, `large_futures`). Separate stylistic noise from real hotspots—never apply pedantic or nursery lints blindly.
- **Supply chain and dependency hygiene:** run license/advisory/ban checks (in Rust: `cargo deny`, `cargo audit`) and check for unused or duplicated direct dependencies.
- **Targeted mutation testing and coverage (when warranted):** run mutation testing (such as `cargo-mutants`) on core logic modules to expose tautological or weak tests that stay green even when conditions are inverted.

### Level 2 — Parallel read-only review agents + skeptical verifier

Launch focused read-only agents with fresh context, each assigned a single vertical lens and explicit file targets guided by Level 1 hotspots:

1. **Correctness, concurrency, and domain semantics:** race conditions, cancellation safety, partial-failure consistency, idempotency, panic paths, secret handling, and shutdown behavior.
2. **Architecture, boundaries, and abstractions:** package/module boundaries, dependency direction, trait/interface ergonomics, YAGNI over-engineering, and decomposition plans for monolithic files.
3. **Language idioms, ownership, and algorithms:** type-driven design, unnecessary copies/clones, algorithmic complexity (`O(n^2)` scans, repeated allocations), and public API ergonomics.
4. **Observability and operations (when applicable):** metric cardinality, span/metric semantics, async context propagation, log noise in tight loops, and behavior in constrained environments.
5. **Test quality and cross-module drift:** tautological tests, heavy boilerplate duplication, weak assertions, brittle coupling to private internals, missing failure paths, and style drift across modules written in different sessions.
6. **Human readability, documentation, and `WRITING_STYLE.md`:** library entry-point docs (overview, workspace role, working usage example), hunting down `missing_docs` "polished slop" (undefined internal jargon, empty summaries), checking whether multi-step functions have guiding `//` comments and sensible decomposition, and checking repository navigability and feedback speed.
7. **Skeptical verifier (synthesis):** re-read every reported finding against the actual source code, discard false positives and low-value nitpicks, verify all file paths and line numbers, enforce the report format rules below, and prioritize findings by impact.

### Level 3 — Interactive refactoring and learning

Work through verified findings in prioritized batches on a dedicated branch:

- Fix one cohesive topic per commit so `git diff` stays easy to review and revert.
- When the user wants to learn language idioms or design patterns from a finding, explain the principle alongside the live code change, using the concrete before/after diff rather than abstract prose.

## 3. Report format rules (mandatory)

Every review report must follow `WRITING_STYLE.md` and these strict rules:

- **Always use full repository-relative file paths with line numbers** (for example, `crates/routeros_ddns/src/ddns/mod.rs:1109`, never `ddns/mod.rs:1109`). In multi-package repositories, abbreviated paths waste time and cause ambiguity.
- **Explain every metric or lint score in plain words on first use.** Never write bare scores like `50/25` without explaining what the metric measures and what the threshold means.
- **Keep findings concrete and self-contained.** State what the code currently does, why it is a problem for a human maintainer or at runtime, and which file/symbol is affected. Do not assume the reader remembers earlier tables or rule IDs.
- **Distinguish verified facts from hypotheses and false positives.** If a linter warning turns out to be a false positive after reading the code, explicitly say so.

## 4. Living catalog of LLM-authored bad patterns

Check explicitly for these patterns in every review, and append new ones as they appear:

### Code and design
- **Borrow-checker / type-checker escape hatches:** cloning whole collections or structs, adding `any`/unsafe casts, or introducing needless indirection just to silence the compiler.
- **Monolithic multi-step orchestrators:** single functions of 100–400+ lines combining I/O, validation, diffing, side effects, and persistence with high nesting and few or no guiding comments.
- **Stringly-typed validation:** checking strings against hardcoded arrays before parsing them into domain types, or comparing serialized strings instead of typed values.
- **Cross-session style drift:** multiple inconsistent conventions for locks, errors, retries, or logging across modules written by different models or sessions.
- **Over-engineering (YAGNI):** single-implementation interfaces, redundant DTOs, or heavy wrappers that add indirection without isolating anything.
- **Legacy `async` and hidden allocations:** `async` functions with no `.await`, eager fallback arguments (`unwrap_or(format!(...))`), and hidden `O(n^2)` loops.
- **Poor repository ergonomics:** huge files, hard-to-find entry points, or slow/awkward local test loops that discourage human maintenance.
- **Disproportionate code volume / verbosity:** total lines of production and test code that are inflated relative to what the application actually does (for example, triple-serialized config layers, duplicate domain structs, or verbose test fixtures)—always ask what can be deleted or simplified without sacrificing clarity or safety invariants.

### Documentation and readability
- **Lint-driven "polished slop":** doc comments written only to pass `missing_docs = "deny"` that sound formal but rely on undefined internal labels (such as *"semantic state"* or *"reconciliation classifications"*) and fail to explain what the code actually does.
- **Missing landing pages for libraries:** crate/package root docs that immediately defer to external guides and list modules without explaining the package's purpose, its relationship to sibling packages, or a concrete usage example.
- **Unmarked multi-step procedures:** 80+ line functions with zero inline `//` comments orienting a human reader through the phases and invariants.

### Tests
- **Tautological / self-confirming tests:** tests written alongside broken code that mirror the implementation or test mocks rather than observable contracts.
- **Boilerplate inflation:** dozens of lines of repeated setup copied across dozens of tests instead of shared fixtures or table-driven cases.
- **Weak assertions and happy-path bias:** checking only `is_ok()` or collection length while omitting partial failures, timeouts, malformed responses, and error recovery.
- **Over-coupled tests:** tests tied to private fields, non-contractual wording, or rigid internal call sequences that break during safe refactoring.
