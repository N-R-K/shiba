# Platform layer and CLI parsing

## Platform boundary (`os_*`)

Match the boundary to the program's portability goals:

- **Platform-specific tools** (e.g. a Linux/X11 daemon): calling POSIX/X11 directly is fine; keep OS glue grouped cleanly at the bottom of the file or in a dedicated section.
- **Portable programs:** keep application logic free of libc (`stdio.h`, `stdlib.h`, `string.h`) and declare a minimal `os_*` prototype table at the top of the core. Each `main_<platform>.c` implements only those primitives (`os_read`, `os_write`, `os_open_read`, `os_exit`, ...) and hands the core its startup arena memory and converted `Str *args`.

Design rules for the `os_*` seam:

- **Keep the surface tiny.** Treat every new `os_*` function as a design cost—before adding one on a whim, check whether an existing primitive or core helper can cover it. A minimal seam makes porting to another OS straightforward and lets you swap in dummy/in-memory platforms (`main_test.c`, `main_fuzz.c`) for deterministic testing and fuzzing without touching core code.
- Declare small explicit result structs (`OsReadResult`, `OsOpenResult`) instead of exposing `errno` or platform headers in the core.
- Convert `Str` to NUL-terminated C strings (`str_to_cstr(path, &scratch)`) or UTF-16 inside the platform layer using a by-value `Arena scratch`.
- Keep buffering, parsing, and formatting in the core; keep syscalls and encoding conversions in the platform layer.
- **Prefer retrying interrupted calls and short transfers.** Retry `read`/`write` on `EINTR`; loop writes until
  every byte is sent, and treat a short read as normal, looping until EOF or the expected count. A non-blocking
  primitive can return a short count; keep the offset and return to the poll loop.

## CLI parsing (`OptCtx`)

Simple, zero-allocation option iterator over `Str *args, Size nargs`:

```c
enum { OPT_ERR_UNKNOWN = 1, OPT_ERR_TOO_MANY, OPT_ERR_NOT_ENOUGH };

typedef struct {
	Str  *args;
	Size  nargs;
	Str   cur;
	Str   flag;
	Str   arg;
	int   err;
	bool  flag_accepted;
	u8    shortopt_buf[2];
} OptCtx;
```

`opt_next(&o)` yields each short (`-abc` chained) or long (`--key=val` or `--key val`) option, stops on `--` (consuming it) or the first non-flag positional argument, and records `OPT_ERR_UNKNOWN` if no `opt(&o, 'c', S("long"))` call accepted the previous flag.
