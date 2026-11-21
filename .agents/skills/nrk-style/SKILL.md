---
name: nrk-style
description: Use when writing or reviewing C for shiba, or when NRK-style C is requested. Apply the data-oriented C style observed in NRK's xuv and slashtmp; for shiba follow AGENTS.md and established code and tests, with NRK style first and skeeto-style as a fallback where NRK leaves a question unsettled.
---

# NRK-style C

Write straightforward, data-oriented C, as illustrated by NRK's xuv (his
single-file C executable) and slashtmp (his C project whose INI parser and
uscaler are referenced). uscaler is slashtmp's single-header embeddable
media/UI library. These are observations from working code, not a formal style
guide: follow the surrounding project when it already settles a detail. For
shiba, follow [AGENTS.md](../../../AGENTS.md), established code and
conventions, and tests: use C11, NRK style first, and
[skeeto-style](../skeeto-style/SKILL.md) as the fallback where NRK leaves a
question unsettled. NRK is xuv's author and prefers reusing its code in shiba
where appropriate; adapt and test it for shiba. Preserve applicable
third-party license notices and obligations.

## Layout and naming

- Indent with tabs. Put a function's return type and name on separate lines,
  with the opening brace on its own line. Control statements use `if (x) {`
  and `} else {`; `case` labels align with `switch`. Simple guards and loops
  may omit braces or fit on one line when clear.
- Use `snake_case` for functions and fields, `PascalCase` for typedefs, and
  `UPPER_CASE` for constants and macros. Prefix library names to avoid
  collisions (`usc_resize`, `UscImageInfo`, `USC_PIX_ARGB32`); uscaler uses
  `usc__` for private helpers. Local abbreviations are fine when clear.
- Keep comments direct: explain contracts, tricky cases and reasons. Use `//`
  and `/* ... */` for ordinary comments, and `///` for API documentation.
  Align related declarations or tables where useful, not mechanically.

## Data and control flow

- Prefer plain structs, enums, `static` helpers, explicit loops, and small
  functions over frameworks, generic containers or elaborate macro layers.
  Compound literals and designated initializers are useful for simple data.
- Use counted strings and byte spans rather than repeated NUL scanning. Make
  ownership, mutability, length and lifetime clear; convert at external API
  boundaries. Choose the size type per interface and match it rather than
  mixing signed and unsigned sizes unchecked: xuv's `Str` uses a signed
  `ptrdiff_t` size, while slashtmp's INI parser uses `size_t` and slices into
  a mutable input buffer.
- Do not open `Str` bytes by hand at call sites. Use the `str_` helpers
  (`str_shave_head`, `str_chop`, `str_match_start`, `str_match_tok`,
  `str_is_digits`, ...) so bounds and the expected shape live in one place
  with assertions; add a helper beside them when a shape is missing. Index
  bytes directly only in code that owns a just-checked fixed buffer, such as
  a rolling window, and keep that loop in one helper.
- Group ordinary allocations by lifetime with arenas when appropriate. Keep
  scratch and persistent data distinct; bound capacities and check arithmetic
  *before* adding or multiplying. For shiba, credentials and other secrets use
  separate locked, bounded storage, not an ordinary arena.
- Allocate temporary scratch from a by-value copy of the arena (`Arena scratch =
  *a;`), which "frees" it when the copy is dropped; never allocate from the
  original in between, or the two hand out the same bytes. Name a permanent
  arena `a` and a scratch one `scratch`.
- A function that uses an arena only for scratch takes it by value (`Arena
  scratch`), which tells the caller that nothing it allocates outlives the
  call. A function that returns arena-backed data takes `Arena *a`. Do not
  chain arena-allocating calls, and never put two of them in one call's
  argument list: argument evaluation order is unspecified, so one can stomp the
  other. Use an intermediate variable.
- Model parsers as explicit state over bounded input. The standalone INI
  parser advances through writable input and returns a key/value, done, or
  error result; its slices borrow the input's lifetime. Do not assume input
  is valid, NUL-terminated, or immutable. Validate and bound untrusted input,
  and follow shiba's existing parser hardening and fuzzing patterns.
- Return explicit status or result values and report useful context. Use a
  shared cleanup path whenever resources need releasing, so all exits release
  them once. Runtime errors, malformed input, I/O failures and exhaustion need
  real handling; assertions describe internal invariants, not validation. Some
  reference assertions use `__builtin_unreachable`: do not rely on them for
  safety.
- Return several results in a small struct rather than through pointer out
  parameters (`StrPair` is the existing example), so a call site reads as an
  assignment. A pointer parameter is for state the function keeps working on
  (a parser's state struct) and for arrays, not for one extra result.
- Let code work naturally without absence branches. When an output is
  optional, hand it a silent sink (for shiba, a zero-length memory `Out` with
  no log level) rather than `NULL`, so the same path runs and logging is a
  no-op; do not thread `if (x)` checks through the call sites.
- Separate platform operations from application logic with a small interface.
  For shiba use the existing `Out` and `os_*` platform layer, handling partial
  I/O, interruptions and failures. Avoid introducing global state or optional
  abstraction machinery without a need.
- Do not use `atexit` or spend normal exit paths freeing process-lifetime
  memory, file descriptors and similar resources the OS reclaims. If debug
  tooling needs that cleanup, make the conscious choice explicit in a
  `#if DEBUG` path instead of registering exit handlers.

## Verify

Use C11-compatible constructs and the project's build and warning settings.
Test boundaries, overflow, empty and malformed inputs, ownership and failure
paths; run ASan and UBSan where available, and fuzz parsers. Keep code direct
and profile before optimizing. Packaging is project-specific: a single
executable or an embeddable single-header library with configurable allocation
are both valid choices; choose what the project needs rather than copying a
reference's packaging.

## References

- [xuv source at 2a179e0](https://codeberg.org/NRK/xuv/src/commit/2a179e0c48f1407aa15acb1f2bbf6564cc793a18/xuv.c): strings, arena, config parsing and application style. NRK prefers reusing suitable code in shiba.
- [slashtmp INI parser at a491e1d](https://codeberg.org/NRK/slashtmp/src/commit/a491e1d40562d7ddf8459eec67c0aaf860182140/parsers/ini.c): stateful slice-based parser, example and fuzz target. The repository defaults to MPL-2.0; preserve its license and meet its requirements if incorporating it.
- [uscaler at a491e1d](https://codeberg.org/NRK/slashtmp/src/commit/a491e1d40562d7ddf8459eec67c0aaf860182140/media/uscaler/uscaler.h): library names, explicit allocation and cleanup. This file carries its own Unlicense dedication.
