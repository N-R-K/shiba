# shiba tests

Run from the repository root.

```console
$ make -f etc/dev.mk fuzz
$ make -f etc/dev.mk fuzz-imap
$ make -f etc/dev.mk tests/fuzz
$ make -f etc/dev.mk tests/fuzz-imap
```

`fuzz` and `fuzz-imap` run AFL++ for minutes; the `tests/...` targets only
compile the config and classifier harnesses. Config fuzz seeds come from
`tests/fuzz-in` and `etc/example.ini`; IMAP fuzz seeds come from
`tests/fuzz-imap-in`.

## Suites

| Suite | Covers |
| --- | --- |
| `tests/test.c` | core units against a capturing platform stub. |
| `tests/config-test.c` | parser and schema, reading `etc/example.ini` from the repository root. |
| `tests/app-test.c` | `shiba_run` over a test platform layer. |
| `tests/pass-test.c`, `tests/pass-posix-test.c` | password loading and deadlines, and the real POSIX secure page and file/command loading. |
| `tests/lock-test.c` | the real lock, including its refusals. |
| `tests/loop-test.c` | the real clock, poll, non-blocking I/O and self-pipe. |
| `tests/imap-test.c`, `tests/imapcon-test.c` | the classifier and the session state machine over a fake clock and socketpair. |
| `tests/tls-test.c`, `tests/tls-ticket-test.c` | real TLS modes against `openssl s_server` and bounded session-ticket handling. |
| `tests/watch-test.c`, `tests/watch-fake-test.c` | the watcher over real inotify and a fake platform. |
| `tests/e2e.sh` | real-IMAP end to end via `make -f etc/dev.mk e2e`; prerequisites and the pinned maddy download are in the script. |
| `tests/smoke.sh` | quick end-to-end checks run by `make -f etc/dev.mk test`: config and password failures, mbsync argv, signals and TLS. |

## Conventions

Add cases to the suite that already covers the behaviour; keep stub and
real-platform variants in their existing suites. Prefer the capturing platform
stub; use the real POSIX layer only for clock, poll, I/O, locks, TLS, inotify,
child processes and end-to-end checks. Use each suite's existing check helpers,
count every case, and name the failing case in diagnostics. Print counts to
stderr only on failure and return 1 then, otherwise 0.
