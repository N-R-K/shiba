# shiba

shiba watches IMAP mailboxes and a local Maildir and runs `mbsync` when either
changes; it never touches mail itself.

Design context: [docs/AGENTS.md](docs/AGENTS.md) — architecture decisions, invariants and future design direction. This file is the primary entry point; `README.md` is the user-facing overview.

Keep `README.md` slop-free and end-user friendly: a short working setup, the gist, and links to the manpages; no implementation detail or exhaustive option dumps.

README and manpages are user facing docs, need to be updated if any of the user facing behavior changes.

Style: C11/NRK conventions first; [skeeto-style](.agents/skills/skeeto-style/SKILL.md) is a fallback where NRK leaves a question unsettled. Details: [.agents/skills/nrk-style/SKILL.md](.agents/skills/nrk-style/SKILL.md).

## Unity build

```
main_posix.c -> watcher_inotify.h -> shiba.c -> core.c, config.c, pass.c, imap.c, imapcon.c, watch.c
main_posix.c -> tls.c, watcher_inotify.c, dir_posix.c  (none includes local files)
```

Production is one translation unit per platform entry point, with no local
headers except `watcher_inotify.h`: every `.c` but `main_posix.c` is included,
never compiled alone, and its symbols are `static`. `watcher_inotify.h` only
announces the inotify watch-state size and is included before `shiba.c`. Test
and fuzz binaries are separate entry points; those that need the real platform
include `main_posix.c` under `#define main shiba_test_main`.

`core.c` knows only the seam it declares (`os_*`, `conn_*`, `tls_init`) — no
stdio, malloc or libc I/O.
`tls.c` alone touches Mbed TLS; `watcher_inotify.c` alone touches inotify;
`dir_posix.c` owns the directory seam and is shared with the fake-seam test.
`pass.c` owns password loading; the one long-lived copy is a locked page owned
by the platform layer.

## Subsystems

`Str` (`core.c`) is a counted, non-NUL-terminated slice `{ u8 *s; Size len; }`
with `Size` a signed `ptrdiff_t`; literals come from `S("...")`/`SC("...")`.
Strings are borrowed unless `str_dup`/`str_cat` allocate them from an `Arena`.
Production avoids printf-style formatting:
integers go into fixed caller-owned buffers (`str_from_i64`, `out_i64`). Seam
paths and event names need `s[len] == 0`; use `str_to_cstr` for a copy.

`Arena` is a bump allocator with no free, so its contents live as long as it
does. Allocate with `arena_item`/`arena_array(_zero)`; running out calls `oom()`,
where `arena_item_soft` returns NULL instead. `ctx->mem` is the process-wide
arena: copy it (`Arena scratch = ctx->mem`) for anything that must not outlive a
call. In DEBUG builds arenas are ASan-poisoned at create; `arena_alloc`
unpoisons the requested slice, leaves an `align*4` poisoned hole and re-poisons
the tail; `arena_rm_gap` reclaims the tip gap for explicit back-to-back growth
(`str_cat`, `vec__grow`).

`Out` is a buffered writer (`{ buf, off, end, fd, err, lvl }`) built by
`out_create`, written with `out_str`/`out_strv`/`out_i64` and drained by
`out_flush`; failures land in `->err`, never as a separate return.
`out_mem_create(buf, size)` makes a memory sink for string building: write the
parts, then `out_mem_finalize` returns the counted `Str`; a full sink sets `->err`
and drops the rest. Logging is `log(out, LOG_*, S(...), ...)` over an `Out`,
gated by its `lvl` bitmask, which `--log-lvl` sets. Log outcomes, no raw protocol
bytes, mail, or credentials; sanitized ALERT text is the explicit exception.

The platform seam (`core.c`, the `os_*` and `conn_*` declarations plus
`tls_init`) is the whole porting surface, and only the POSIX implementation
exists. It is non-blocking throughout: `OsIo` with `OK`/`AGAIN`/`EOF`/`ERR`,
`os_poll` with a millisecond timeout, deadlines as absolute `os_now_ms`
milliseconds, signals on a self-pipe in the poll set, child spawn/wait
(`OsWait`)/kill, TLS connection wrappers and `os_watch_*`.

`Watch` (`watch.c`) holds a fixed pool of Maildir directory watches; `os_dir_*`
drives the walk and events from `os_watch_*` drive rescan and rebuild. The
configured root's symlink is followed once.

The event loop (`Daemon` in `shiba.c`) is one struct, a fixed dispatch order
(signals, timers, then fds) and a fixed-size poll array (`MAX_CONS = 32`), with no
persistent allocation in the loop (see [docs/architecture.md](docs/architecture.md)
for the nuance). It owns the watcher, connections, the mbsync child, the
dirty/debounce/cooldown/backoff/safety-net timers and shutdown grace.
Child handling follows [docs/mbsync.md](docs/mbsync.md).

## Building and testing

`make mbedtls` once (use `MBED_DOWNLOAD_CONFIRM=1` to skip interactive tty
prompt), then `make` for `./shiba`. `make -f etc/dev.mk test` builds every
suite under ASan/UBSan, runs them and checks `./shiba-debug` end to end; the
TLS checks drive `tests/tls-test` against a local `openssl s_server`. Success is
silent: `make --silent -f etc/dev.mk test` must print nothing and exit 0;
failure prints diagnostics, so keep suites and recipes that way.

Tests exist to validate the code; they MUST NEVER dictate how the code is/will
be written. If a valid code change breaks a test, it's the test that's at fault
and need updating.

## Ignore

`third_party/` holds vendored sources; keep edits/reviews in shiba's own files.
