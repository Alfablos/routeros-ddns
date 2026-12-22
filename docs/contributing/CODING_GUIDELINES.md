# Coding Guidelines

> Canonical living version: SilverBullet (`knowledge` space), `projects/agent_collaboration/coding_guidelines`.

Language-agnostic guidelines for writing maintainable code, comments, documentation, and tests.

## Structure and complexity

- **Decompose multi-step workflows into named phases.** Do not build monolithic functions of 100–400+ lines that mix fetching, validation, state diffing, side effects, and persistence in one body. Extract cohesive helpers whose names tell the story of the workflow, so a human maintainer can read the orchestrator top-to-bottom in under a minute.
- **Keep nesting shallow.** Prefer early returns and guard clauses over deeply nested `if`/`match` ladders. High cognitive complexity makes maintenance slow and error-prone even when the code compiles cleanly.
- **Avoid speculative abstractions (YAGNI).** Do not introduce traits, interfaces, wrapper structs, or factory layers for a single concrete implementation unless an explicit project boundary requires substitution (such as a documented storage or provider contract).
- **Parse once at the boundary, then work with typed domain values.** Do not validate strings repeatedly against hardcoded lists or pass raw booleans and loosely coupled optional fields where a small domain type or enum makes invalid states impossible.
- **Choose appropriate data structures.** Avoid linear scans inside loops (`O(n^2)`) when a map or set expresses the lookup more clearly and scales cleanly.

## Code comments and documentation

- **Apply `WRITING_STYLE.md` to doc comments and code comments too.** Never satisfy a documentation lint with abstract, compressed prose ("polished slop") that uses undefined internal jargon (such as *"select output by semantic state, without changing reconciliation classifications"*). Every public doc comment must state in plain words what the item does, what its inputs and outputs mean, and any important side effects or error conditions.
- **Guide the reader through multi-step logic with inline comments.** Whenever a function performs several logical steps, branch invariants, or non-obvious state transitions, add brief inline comments (`//`) marking each step and explaining *why* it happens in that order. Never write comments that merely paraphrase a single obvious line (such as `// increment counter`), and never leave an 80+ line workflow without signposts.
- **Make every library entry point self-contained.** The top-level documentation of a package or library must explain what the package does, how it relates to sibling packages in the repository, and include at least one concrete, minimal usage example showing what a caller does after adding it as a dependency. External guides may expand on details, but they must not replace an understandable landing page.

## Consistency, errors, and safety

- **Match existing repository conventions.** When multiple sessions or models work on a codebase, style drift accumulates fast (for example, handling lock failures or mapping errors three different ways across three files). Check how sibling modules handle errors, logging, locks, and configuration before introducing a new pattern; if an existing convention is flawed, discuss standardizing it rather than silently adding a third variant.
- **Never swallow errors or double-log them.** Do not hide failures with silent defaults unless a missing value is genuinely valid domain behavior. Log an error at the boundary that handles it, not at every intermediate layer that propagates it.
- **Protect secrets by construction.** Never derive default debug printing on types holding passwords, tokens, or private keys, and never attach secrets to logs, traces, or metric attributes.

## Tests

- **Test observable behavior and failure paths, not just happy paths.** Cover partial failures, timeouts, malformed inputs, conflicts, and persistence errors—not five slight variations of the same valid input.
- **Avoid tautological and brittle tests.** Never write tests that merely mirror internal implementation details or assert only that a call succeeded (`is_ok()`) without verifying the resulting state or error.
- **Keep test setup compact.** When several tests share the same setup, extract focused helper builders or use table-driven cases instead of duplicating 40–60 lines of boilerplate per test.

## Repository ergonomics and fast feedback

- **Optimize for human navigation and fast iteration.** Keep files cohesive and reasonably sized, place code where a newcomer expects to find it, and ensure local checks and targeted tests can be run quickly without rebuilding the entire repository or guessing undocumented flags.
- **Keep check output and diagnostics actionable.** Avoid introducing noisy warnings or flaky test fixtures that force humans to wade through unrelated output to find real failures.
