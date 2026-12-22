# Rust Coding Guidelines

> Canonical living version: SilverBullet (`knowledge` space), `projects/agent_collaboration/coding_guidelines_rust`.

Rust-specific addendum to `CODING_GUIDELINES.md`.

## Ownership, borrowing, and allocations

- **Design lifetimes and borrows before reaching for `.clone()`.** Do not clone whole maps, vectors, or state structs solely to work around a live borrow; narrow the scope of the borrow or reorder reads before mutating instead. When a clone is genuinely required (such as sharing across tasks or storing owned snapshots), keep it localized and intentional.
- **Use idiomatic borrowed parameter types.** Accept `&str`, `&[T]`, or `Option<&str>` rather than `&String`, `&Vec<T>`, `&Option<T>`, or `&Option<&String>`. Avoid passing owned values by value when the function only reads them.
- **Keep fallbacks lazy.** Use `unwrap_or_else(|| ...)` and `ok_or_else(|| ...)` whenever the fallback allocates, formats a string, or constructs an error, so the happy path does no wasted work.
- **Avoid building strings with repeated `format!` allocations.** Use `std::fmt::Write` (`write!` / `writeln!`) into a buffer when assembling multi-part text.

## Panics, indexing, and error handling

- **Avoid `unwrap()`, `expect()`, and unchecked indexing (`slice[i]`) in production code.** Propagate errors with `?`, use `.get(...)`, or use structural pattern matching that proves invariants at compile time (for example, matching `(iter.next(), iter.next())` instead of checking `vec.len() == 1` followed by `vec.pop().expect(...)`).
- **Reserve `expect()` in production only for compile-time or statically verified invariants** (such as static regex literals or `writeln!` into a `String`), and state the invariant clearly in the message.
- **Standardize `Mutex` lock handling across the workspace.** Pick one convention (such as `.lock().unwrap_or_else(PoisonError::into_inner)` behind a small `lock()` helper) and apply it consistently instead of mixing `.unwrap()`, `.expect()`, and poison recovery across crates.
- **Parse once into typed enums or newtypes.** Replace repeated string comparisons against hardcoded arrays with a single `FromStr` / `TryFrom` parse at the boundary.

## Async and concurrency

- **Never mark a function `async` unless it actually awaits.** Legacy `async fn` signatures with no `.await` mislead callers and complicate sync call sites.
- **Never hold locks or entered `tracing` spans across `.await`.** Scope lock guards inside explicit blocks before awaiting, and attach spans to futures with `.instrument(span)` rather than `.enter()`.
- **Keep lock guards out of `match` scrutinees** (including in examples and documentation), because temporaries in a `match` scrutinee remain alive until the entire `match` finishes.

## Crate documentation and workspace hygiene

- **Treat `src/lib.rs` as the crate's `docs.rs` landing page.** Start with what the crate does in plain English, explain how it relates to sibling crates in the workspace, and include a minimal, compiling usage example (doctest or `no_run` snippet when network/IO is required) before listing modules.
- **Centralize shared dependency versions in `[workspace.dependencies]`** for multi-crate workspaces so version drift does not creep in across manifests.
- **Keep core library dependencies lean.** Do not pull a heavy runtime or utility crate into a core library solely to re-export one tiny data type when a small local struct or a lighter boundary avoids the coupling.
- **Keep public examples as clean as production code.** Examples (`examples/*.rs`) are copied by users; avoid lock-scoping mistakes, panic-prone shortcuts, or stale patterns in them.
