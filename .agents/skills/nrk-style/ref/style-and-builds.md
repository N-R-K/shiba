# Style, Comments, and Builds

## Formatting

Zero-initialize structs with `{0}`, and place `break;` inside or on the same line after `case` blocks:

```c
typedef struct {
	u16  port;
	bool ok;
} PortParsed;

static PortParsed
parse_port(Str s)
{
	PortParsed ret = {0};
	if (s.len == 0) {
		return ret;
	}
	if (long_condition_one(s) &&
	    long_condition_two(s))
	{
		return ret;
	}
	switch (str_index(S("0"), s.s[0], 0x0)) {
	case 0:
		return ret;
	default:
		break;
	}
	ret.ok = true;
	return ret;
}
```

## Comments (Pike / suckless style)

- Keep comments focused on **why**, non-obvious invariants, contracts, and edge cases; omit narration of what the syntax already shows.
- Write local comments as short, lowercase fragments with `//` or `/* ... */`; use `///` for public library API doc comments.
- Use a short `////` or `// Section` divider between major sections rather than decorative banners or boilerplate docblocks.

```c
// LSB order; assumes high bits of `c` are clear.
// `right_idx` is the last source pixel touched by [left_box, right_box).
```

## API and control-flow habits

- **Bitmask flags over `bool` parameters.** A call like `str_match(a, b, true)` hides its meaning at the call site and forces signature changes when a second option appears. Take a typed flags enum with power-of-two bits so callers read cleanly and multiple tunings compose into a deeper function:

```c
typedef enum StrFlags {
	STR_NOCASE = 1 << 0,
	STR_HEAD   = 1 << 2,
} StrFlags;

// clear at call site, extensible without adding parameters:
if (str_match(line, S("content-type:"), STR_NOCASE | STR_HEAD)) {
	...
}
```

- **Structure code so empty/disabled cases work naturally.** Avoid littering callers with `if (p != NULL)` guards. Point unset or disabled references at a static zeroed/dummy object whose fields represent safe no-ops (`0`), pass a silent `Out` sink (`fd = -2`) instead of `NULL`, and keep `{0}` structs and `len = 0` slices valid so loops and reads run cleanly without special cases:

```c
static const Config DUMMY_CFG = {0}; // disabled/default reads 0 without NULL checks

const Config *cfg = found ? found : &DUMMY_CFG;
if (cfg->timeout_ms > 0) {
	...
}
```

## Unity builds and flags

Compile each binary as a single translation unit:

- **Small tools:** one `.c` file, application logic on top, `#if defined(__unix__)` / `#elif defined(_WIN32)` platform section at the bottom, and build/debug commands in a `#if 0` shell block or header comment.
- **Larger programs:** one `main_<platform>.c` entry point per target that `#include`s system headers, `#include`s the core `.c` file (which in turn `#include`s its sub-modules), and implements the `os_*` functions. All internal symbols are `static`; there are no internal `.h` files.

```c
#if 0
cc -std=c11 -O2 -s -o prog prog.c
cc -std=c11 -Wall -Wextra -Wshadow -Wconversion -Wno-sign-conversion \
	-g3 -DDEBUG -fsanitize=address,undefined -fsanitize-trap -o prog-dbg prog.c
exit $?
#endif
```

- Use `-std=c11` for applications (`-std=c99` for embeddable libraries so callers on older toolchains can compile cleanly).
- Compile with `-Wall -Wextra -Wconversion -Wno-sign-conversion` and `-fsanitize=address,undefined -fsanitize-trap` during development so `ASSERT` traps immediately in a debugger.
- For static analysis, run `gcc -fanalyzer`, `cppcheck`, or `clang-tidy` against the single translation unit.

## Single-header embeddable libraries

When packaging a reusable single-header library:

- Prefix all public symbols (`UscImageInfo`, `usc_resize`, `USC_PIX_ARGB32`) and double-underscore all private ones (`usc__pix4`, `Usc__Fx64`).
- Expose `PREFIX_API` (default `extern` in `.h`, or `static` when embedded directly) and `PREFIX_ASSERT` (overridable; default `__builtin_unreachable()`).
- Guard implementation with `#ifdef PREFIX_IMPLEMENTATION` (or `#if !defined(PREFIX_ONLY_HEADER)` for `.c` libraries).
- Accept optional allocator hooks (`alloc(userdata, n, size)`, `dealloc(userdata, ptr, size)`) with an internal `malloc`/`free` fallback gated by `#if !defined(PREFIX_NO_STDLIB)`. Check `size && (PTRDIFF_MAX / size) < n` before multiplying inside the fallback allocator.
- Zero-initialize caller-provided context structs at `init` and clear them on `release`.
