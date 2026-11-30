# NRK-style violations

Working list of places the code contradicts the style rules in
[../.agents/skills/nrk-style/SKILL.md](../.agents/skills/nrk-style/SKILL.md).
Each item is to fix or to investigate and then either fix or record as an
intentional exception. Style-only unless noted.

Documented exceptions, not to be "fixed" without revisiting
[docs/architecture.md](architecture.md):

- `watch.c` walks directories with `opendir`/`readdir`/`openat` directly; the
  seam is `os_watch_*` and `watch.c` owns the walk.
- mbedTLS internals allocate through libc: `mbedtls_platform_set_calloc_free`
  is process-global and mbedTLS frees mid-life, so the arena cannot back it.
  shiba's own TLS slot and DNS copy are arena-backed; a distro build may still
  allocate through libc.

## Bool arguments instead of named flags

Prefer `unsigned flags` with named bitmask constants over `bool` arguments.

- [ ] `str_match_tok(Str, Str, bool nocase)` [core.c:453](../core.c#L453);
      callers pass bare `true`/`false`: [imap.c:156](../imap.c#L156),
      [159](../imap.c#L159), [162](../imap.c#L162), [218](../imap.c#L218),
      [227](../imap.c#L227), [234](../imap.c#L234), [243-245](../imap.c#L243),
      [267](../imap.c#L267), [271-272](../imap.c#L271). Inconsistent with
      `str_match`, which already uses `STR_MATCH_*`.
- [ ] `watch_add(..., bool follow)` [watch.c:134](../watch.c#L134) and
      `os_watch_add(..., bool follow)` [core.c:183](../core.c#L183),
      [watcher_inotify.c:35](../watcher_inotify.c#L35); callers
      [watch.c:229](../watch.c#L229), [232](../watch.c#L232),
      [300](../watch.c#L300), [345](../watch.c#L345), [433](../watch.c#L433).
- [ ] `watch_maildir`/`watch_walk`/`watch_scan(..., bool report, ...)`
      [watch.c:214](../watch.c#L214), [246](../watch.c#L246),
      [314](../watch.c#L314); callers pass bare `false` at
      [watch.c:370](../watch.c#L370), [395](../watch.c#L395),
      [552](../watch.c#L552).
- [ ] `imap_con_fail(ImapCon *, bool permanent, Str)` [imapcon.c:117](../imapcon.c#L117),
      with ~15 literal `true`/`false` call sites [imapcon.c:134](../imapcon.c#L134)
      through [523](../imapcon.c#L523).
- [ ] `os_conn_want(const OsConn *, bool write_pending)` [core.c:129](../core.c#L129),
      [tls.c:588](../tls.c#L588); call [imapcon.c:449](../imapcon.c#L449).

## Pointer out-params instead of value structs

Return multi-value splits and parse results in small structs rather than
pointer out-parameters.

- [x] `imap_marker` now returns an `ImapMarker` value struct (`ImapMarkerKind`
      plus `count`) instead of a magic `int` and a `u64 *count` out-param.
- [x] `watch_path` now returns a `WatchPath` value struct (`Str path` plus
      `bool ok`); the pool-overflow flag is scan state on `Watch`
      (`w->overflow`) rather than a `bool *` threaded through the walk.

## Direct `Str` indexing at call sites

Operate on `Str` via `str_*` helpers; direct `s.s[i]` belongs inside `core.c`.

- [ ] [config.c:45](../config.c#L45), [47](../config.c#L47), [50](../config.c#L50),
      [68](../config.c#L68), [93](../config.c#L93), [95](../config.c#L95),
      [98](../config.c#L98), [101](../config.c#L101), [103](../config.c#L103),
      [261](../config.c#L261), [318](../config.c#L318), [329](../config.c#L329),
      [550](../config.c#L550)
- [ ] [pass.c:25](../pass.c#L25), [32](../pass.c#L32), [48](../pass.c#L48),
      [65](../pass.c#L65)
- [ ] [imapcon.c:54](../imapcon.c#L54), [111](../imapcon.c#L111),
      [158](../imapcon.c#L158), [185](../imapcon.c#L185),
      [190](../imapcon.c#L190), [195](../imapcon.c#L195)
- [ ] [watch.c:84](../watch.c#L84), [199](../watch.c#L199)
- [ ] [shiba.c:92](../shiba.c#L92), [137](../shiba.c#L137)

## Unbraced single-line bodies

Accepted as-is (2026-11-30): these compact single-line bodies are intentionally
left unbraced and are not to be "fixed". The occurrences in `core.c` and
`main_posix.c` stay as they are.

## Libc allocation in test entry points

Low severity: test harnesses, but the style applies repo-wide.

- [x] `calloc` [tests/imapcon-test.c:780](../tests/imapcon-test.c#L780); now a
      stack slot.
- [ ] `malloc`/`free` [tests/lock-test.c:33](../tests/lock-test.c#L33),
      [148](../tests/lock-test.c#L148); [tests/pass-posix-test.c:54](../tests/pass-posix-test.c#L54),
      [65](../tests/pass-posix-test.c#L65), [72](../tests/pass-posix-test.c#L72),
      [133](../tests/pass-posix-test.c#L133); [tests/test.c:137](../tests/test.c#L137),
      [140](../tests/test.c#L140)
- [ ] `malloc`/`free`/`strdup` [tests/loop-test.c:251](../tests/loop-test.c#L251),
      [253](../tests/loop-test.c#L253), [305](../tests/loop-test.c#L305),
      [311](../tests/loop-test.c#L311), [326](../tests/loop-test.c#L326),
      [336](../tests/loop-test.c#L336)
- [ ] `malloc`/`free` [tests/watch-fake-test.c:315](../tests/watch-fake-test.c#L315),
      [325](../tests/watch-fake-test.c#L325), [436](../tests/watch-fake-test.c#L436),
      [460](../tests/watch-fake-test.c#L460); [tests/watch-test.c:123](../tests/watch-test.c#L123),
      [434](../tests/watch-test.c#L434), [438](../tests/watch-test.c#L438),
      [467-468](../tests/watch-test.c#L467), [491](../tests/watch-test.c#L491)

## Borderline, investigate

- [ ] `u64` for protocol counts (`imap_marker` `count`, `ImapCon.ncmd`
      [imapcon.c:36](../imapcon.c#L36)) rather than `Size`; likely fine as an
      external/IMAP ABI value.
- [ ] `main_posix.c:479` `malloc` for the process arena is the platform
      boundary, which the guide permits; `#if DEBUG free` at
      [:498](../main_posix.c#L498) is explicitly allowed. Record as an
      exception if confirmed.
