---
name: nrk-style
description: Use when writing, refactoring, or reviewing C in NRK style, or extending codebases with unity builds, Arena, Size, Str, Out, and minimal os_* platform seams.
---

# NRK-style C

Straightforward, data-oriented C11 (C99 for embeddable libraries): plain structs, explicit loops, arenas, counted slices, buffered I/O, and zero abstraction bloat. Follow the surrounding project where it already settles a detail; otherwise apply these rules.

## Reference files

Load only what the task touches:

- **[ref/style-and-builds.md](ref/style-and-builds.md)** — Formatting examples, compiler/sanitizer flags, unity-build layouts, and single-header library packaging (`PREFIX_API`, `prefix__`). Load when setting up a build, packaging a library, or checking exact layout rules.
- **[ref/base.md](ref/base.md)** — Base typedefs/macros and signed `Size` overflow checks. Load when writing bounds arithmetic or starting a new module.
- **[ref/arena.md](ref/arena.md)** — The `Arena` bump allocator and its lifetime conventions. Load when writing allocators or managing scratch memory.
- **[ref/sized-strings.md](ref/sized-strings.md)** — Counted `Str` slices and `str_*` helpers. Load when parsing or manipulating text.
- **[ref/hashing.md](ref/hashing.md)** — Load for non-cryptographic hash function preferences.
- **[ref/buffered-io.md](ref/buffered-io.md)** — `Out` buffered output, silent sinks, and fixed/arena-tail string builders. Load when formatting output or building strings.
- **[ref/platfrom-layer.md](ref/platfrom-layer.md)** — Minimal `os_*` seams and zero-allocation `OptCtx` option parsing. Load when adding platform wrappers or CLI options.

## Code style and comments

- **Tabs indent, spaces align.** Use tabs for block indentation, and spaces after tabs to align struct fields, declaration columns, wrapped conditions, and tables.
- **Always brace.** Wrap every `if`, `else`, `for`, and `while` body in `{ ... }`, including single-line guards. Use `if (cond) {` and `} else {`; put `{` on its own line when a multi-line condition wraps. Align `case` labels with `switch`.
- **Function headers.** Put `static` (and attributes) plus the return type on the line above the function name, and `{` on the line after the parameter list.
- **Naming.** Use `snake_case` for functions, variables, and fields; `PascalCase` for `typedef` types; `UPPER_CASE` for macros and enum constants. Namespace public library symbols (`usc_`, `Usc`, `USC_`) and private library internals (`usc__`).
- **Pike/suckless comments.** Comment *why*, invariants, and edge cases; omit narration of what the syntax already shows. Use short, lowercase fragments in `//` or `/* ... */` locally, and `///` for public library API docs. Skip decorative banners and boilerplate docblocks.

## Builds and platform surface

- **Unity builds.** Compile each executable as one translation unit: either a single `.c` file or `main_<platform>.c` including the core `.c` (which includes its `.c` sub-modules). Keep internal symbols `static` with no internal headers, and keep build commands as one direct compiler invocation.
- **Debug builds.** Enable `-Wall -Wextra -Wshadow -Wconversion -Wno-sign-conversion` and `-fsanitize=address,undefined -fsanitize-trap` so `ASSERT` (`__builtin_unreachable()`) traps in the debugger at the failing line.
- **Minimal platform seam.** Domain-specific tools (e.g., an X11/Unix daemon) may call system APIs directly. Portable programs keep application logic free of libc I/O and `malloc`/`free` (`<stddef.h>`, `<stdint.h>`, `<stdbool.h>`, `<limits.h>` only), isolating all OS calls behind a minimal `os_*` prototype table. Spend extra thought to keep that table as small as possible instead of adding primitives on a whim—a tiny seam makes both OS ports (`main_<platform>.c`) and dummy/in-memory platforms (`main_test.c`, `main_fuzz.c`) trivial to write.
- **Process exit.** Let the OS reclaim process-lifetime memory and descriptors on exit instead of registering `atexit` or writing teardown paths (gate leak-checker cleanup behind `#if DEBUG` if needed).

## Memory, sizes, and strings

- **Signed sizes.** Use `Size` (`ptrdiff_t`) for lengths, counts, capacities, and indices. Reserve unsigned types (`u32`, `u64`, `uintptr_t`) for hashing, bitmasks, alignment math, and external ABIs. Use `MAXOF(T)` for a type's maximum value in generic bounds and parsing code.
- **No large stack allocations.** Never use `alloca`, VLAs, or stack arrays larger than about 1 KiB. Use an `Arena scratch` for temporaries and arena-backed structs for buffers.
- **Arenas.** Obtain memory blocks once at startup and bump-allocate with `arena_item`, `arena_array`, and `arena_array_zero`. Design structs so `{0}` is a valid empty state.
  - Pass `Arena *a` when allocations must outlive the call.
  - Pass `Arena scratch` by value for temporary work discarded on return; inside loops, take a fresh copy per iteration (`Arena tmp = scratch;`).
  - Handle OOM non-locally (`os_exit` / `abort`) or via explicit per-record capacity checks; callers check allocations only at those boundaries.
- **Sized strings.** Represent text as `Str { u8 *s; Size len; }` with `S("...")` and `SC("...")` literals. `s == NULL` means absent; `s != NULL && len == 0` means present but empty/0-length string. Convert NUL-terminated C strings (`str_from_cstr` / `str_to_cstr`) only at OS/library boundaries.
- **Value returns.** Return multi-value splits and parse results in small structs (`StrPair { head, tail, found }`, `{ val, ok }`) rather than pointer out-parameters; reserve pointer parameters for mutable state or arrays.
- **Flags over `bool` arguments.** Prefer typed bitmask flags with named constants (`f(STR_NOCASE | STR_HEAD)`, `arena_alloc(..., ARENA_ZERO)`) over boolean arguments (`f(true)`). Call sites become self-documenting, and multiple independent tunings compose through one parameter—making functions deeper without signature churn. Pass no flags as `0x0`.
- **Make the empty case work naturally.** Structure data so the normal path handles empty/disabled states without repeated `if (x != NULL)` guards—e.g. initialize optional pointers to a static zeroed/dummy struct whose fields are safe no-ops (`0`), pass a silent `Out` sink instead of `NULL`, or represent empty slices with `len = 0` so loops execute zero times.

## Data structures

Keep data structures small, intrusive where natural, and `{0}`-initializable.

- **Linked lists:** use for long-lived sequential data that is iterated linearly without `O(1)` random access—pointer-stable nodes never move or leave reallocation holes in arenas. Build LIFO with `head` (`n->next = head; head = n;`), or insertion-order FIFO with `Node **tail = &head`. See [ref/linked-lists.md](ref/linked-lists.md).
- **Temporary dynamic arrays (vec):** use `{ T *data; Size len, cap; }` with `vec_push` in a temporary/scratch arena; interleaved allocations are fine there (long-lived arenas would keep dead holes on reallocation). See [ref/dynamic-arrays.md](ref/dynamic-arrays.md).
- **Segmented arrays (bag):** long-lived sequences needing O(1) random access; a fixed table of doubling chunks allocated once in the arena. See [ref/segmented-arrays.md](ref/segmented-arrays.md).
- **Hash tries:** use a 4-ary trie (`child[4]`, shifted 2 bits per level) for long-lived maps or sets—`NULL` is empty, nodes are pointer-stable and never resize (plays cleanly with arenas), and it embeds directly into domain structs. Combine `child[4]` with a `next` list pointer when you need both map lookup and linear/ordered iteration. See [ref/hash-tries.md](ref/hash-tries.md).
- **MSI hash tables:** use a fixed power-of-two Mask-Step-Index table (up to ~80% load) when capacity is bounded or when indexing an existing dense array or list. See [ref/msi-hash-tables.md](ref/msi-hash-tables.md).

## Buffered I/O (`Out`)

- Stream output and integer formatting through `Out` (`out_str`, `out_strv`, `out_i64`, `out_flush`) with a sticky `err` field checked once on flush/exit; skip `printf`-style format strings.
- Use `Out` memory sinks as string builders: `out_mem_create(buf, cap)` + `out_mem_finalize` for bounded buffers, or an arena-tail `Out` when final size is unknown.
- Pass a silent sink (`fd = -2` or `lvl = 0`) for optional logging instead of `NULL` checks at call sites.

## Common pitfalls to avoid

- **Integer overflows:** validate bounds with subtraction or division *before* arithmetic (`a <= PTRDIFF_MAX - b`, `cnt <= avail / size`) and compare integers rather than wrapping pointers (`p + n > end` is UB).
- **Arena stomping:** finish using any `Arena scratch = *a;` copy before allocating from `*a`, and bind each `Arena *`-allocating call to its own statement instead of putting two in one expression or argument list (evaluation order is unspecified). Interleaved allocations also prevent `str_cat` from extending in place.
- **Needless string concatenation:** stream parts directly to an `Out` via `out_strv` / `out_str` / `out_i64` instead of concatenating temporary strings just to log or print them.
- **Direct string indexing:** operate on `Str` via `str_*` helpers (`str_shave`, `str_chop`, `str_match`, `str_index`, ...) rather than indexing `s.s[i]` or offsetting `s.s += n` inline at call sites; write a new `str_*` helper when a shape is missing so bounds `ASSERT`s and `NULL + 0` guards live in one place. Reading a byte directly inside a plain indexed loop (`for (Size i = 0; i < s.len; ++i) { u8 ch = s.s[i]; ... }`) is fine.
- **Unsafe invariants and NULLs:** use `ASSERT` (`__builtin_unreachable()`) strictly for internal invariants (validate untrusted input and I/O errors with explicit error returns), and guard zero-length `memcpy`/`memcmp` and `NULL + 0` pointer arithmetic explicitly.
