# mbsync as a supervised child

**Evidence base.** isync git checkout `42cfa1a` (2026-08-27, post-1.5.1) in
`/tmp/prospero-1000/20261122-154256-459b/isync`, read and built locally
(`./configure --without-ssl --without-sasl`) on this Linux host. No `mbsync` or `man` is
installed here, so the manual was read as `src/mbsync.1.in`. Paths are relative to that checkout;
*observed* means reproduced with the built binary.

## Verdict

mbsync is well behaved for shiba's purpose: it stays in the foreground, never daemonizes, never
reads stdin, sends diagnostics to stderr and notices/progress to stdout, has documented exit
codes, and is idempotent with a crash-safe state file. Three hazards matter. It blocks forever on
a password prompt if it has a controlling terminal and its config lacks `Pass`/`PassCmd`. It
handles neither `SIGTERM` nor `SIGINT`, so it dies instantly and can orphan `PassCmd`/`Tunnel`
children — kill the process group. Some waits (maildir mtime sleep, blocking `UIDVALIDITY` lock)
have no timeout, so shiba needs its own run timeout. There is no internal retry: shiba's cooldown
is the only retry control.

## Behaviors

| Behavior | Finding | Evidence |
| --- | --- | --- |
| Exit codes | `0` ok, `1` any error (config, unknown channel, connect, auth, box). `-e` adds 32/64 for changed far/near messages: `0/32/64/96` success, `33/65/97` changes plus failure. `3`, `100`, `127` occur only in debug/test modes. | `src/main_sync.c:354-377,706-718`; `src/main.c:155,162`; `mbsync.1.in:80-87`; *observed* 0, 1, 64 |
| stdin / TTY | stdin is never read; only `isatty(1)` matters (progress counters). With no `Pass`/`PassCmd` it prompts with `getpass()` on `/dev/tty`. | `src/main.c:546-548`; `src/drv_imap.c:2366-2375` |
| Prompt hang | Controlling tty, no password configured: prints `Password (fake): ` and waits forever. No controlling tty: exits 1 at once. | *observed*, pty vs. `setsid` |
| Output streams and volume | Notices, verbose info, progress and the summary go to stdout, all `warn`/`error` to stderr; a default run prints a few lines. `-q` keeps warnings and errors, `-q -q` errors only; errors always print; progress only on a tty. No credentials appear without `-D`, which echoes argv and dumps protocol — never pass it. | `src/util.c:105-164`; `mbsync.1.in:117-122`; `src/main.c:539-545`; *observed* |
| Signals | No `SIGTERM`/`SIGINT` handler: instant death, no cleanup, no message. `SIGPIPE` ignored. | `src/main.c:564`; *observed* termsig 15, 2 |
| Children | Forks only for DNS resolution, `Tunnel` (`/bin/sh -c`) and `popen()` for `PassCmd`/`UserCmd`. Killing the mbsync pid left the `PassCmd` shell and grandchild alive, reparented. | `src/socket.c:472-478,515-520`; `src/drv_imap.c:2298`; *observed* via `ps` |
| Locking | Per mailbox pair `<state>.lock` via non-blocking `fcntl(F_SETLK)`: a concurrent run fails fast ("channel ... is locked", exit 1, no wait), but only after both stores connect and boxes open, so it stops corruption, not wasted work. The file is unlinked at exit; a stale one after `SIGKILL` is harmless. | `src/sync_state.c:71-102`; `src/sync.c:523,1928-1935`; *observed* |
| Network/auth errors | Reported on stderr, exit 1; auth is FAIL_FINAL, connect FAIL_WAIT, and a failed store makes later channels skip. No retry, no reconnect. `LOGIN` is refused on unencrypted connections unless `AuthMechs LOGIN`. | `src/drv_imap.c:2176,2212,2529`; `src/main_sync.c:432-438`; `mbsync.1.in:397-405`; *observed* |
| Timeouts | `Timeout` (default 20 s, `0` unlimited) covers connect and each read/write; expiry gives "Socket error on …: timeout" and exit 1. Not a run timeout. | `mbsync.1.in:333-337`; `src/drv_imap.c:3718`; `src/socket.c:925-926,1275-1285` |
| Timeless waits | Maildir scan sleeps 1 s and retries while a `new/`/`cur/` mtime equals the current second ("sleeping due to recent directory modification"), routine right after a change; the `UIDVALIDITY` lock is blocking `F_SETLKW`. | `src/drv_maildir.c:941-952,729`; *observed* ≥1 s per run |
| Partial failure and retries | A bad box fails only that box; the process still exits 1 (plus 32/64 with `-e`). State goes to `.new` then rename, and a killed run leaves a `.journal` replayed next run; a no-op re-run exits 0. | `src/main_sync.c:706-718`; `src/sync_state.c:433-460,490-533`; *observed* second run `+0` |
| Config/state paths | `-c` used verbatim (relative to CWD). Otherwise `$XDG_CONFIG_HOME/isyncrc`, else `~/.config/isyncrc`; `~/.mbsyncrc` is used only when the former is absent, and both present warns and uses the former. State `$XDG_STATE_HOME/isync/`, else `~/.local/state/isync/`, else `~/.mbsync/` if only that exists. Both state dirs existing is a hard error, unset `HOME` is fatal (exit 1). | `src/config.c:445-460,668-687`; `src/main.c:179-182`; *observed* |
| CLI parsing | Options precede channels; each positional is `channel[:box,...]`, a `group`, or `-a` (command-line channels then ignored). Unknown channel/group/option and config errors → exit 1 (config errors with `file:line:` on stderr). `-l`/`-ls` list without syncing. | `src/main.c:187-531`; `src/main_sync.c:239-360`; *observed* |
| Self-triggering writes | A run produces `cur`/`new` renames and `.uidvalidity` inside the Maildir, plus state files outside it — all visible to shiba's inotify. | *observed* |

## Recommendations for shiba

- **Spawn** `{"mbsync", "-q", "-c", CONFIG, "--", CHANNEL}` (omit `-c` and CONFIG when
  unset), no shell, no `-D`, no `-V`. `--` ends option parsing, so a channel may start with `-`.
  Use `-e` just for change bits: `code & 1` is failure, `0/32/64/96` success. Never `-a`, `-l`,
  groups or box overrides.
- **Environment/fds**: pass the environment through (the default state directory needs
  `XDG_STATE_HOME`/`HOME`, and `PassCmd` usually needs both), set a fixed CWD, give the child
  `stdin = /dev/null`, and `setsid()` it so a missing password fails fast instead of hanging.
  Document that the mbsync account itself must have `PassCmd`/`Pass`.
- **Wait**: reap with `waitpid`, never blocking the loop. `WIFSIGNALED` means killed or crashed, not
  sync failure; `1` means failure — log the last stderr lines and back off; mbsync never retries.
- **Kill**: own process group, `kill(-pgid, SIGTERM)`, then `SIGKILL` after a short grace, then
  reap. Instant death without cleanup is safe (journal replay; stale `.lock` harmless), but the
  group kill is what stops orphaned `PassCmd`/`Tunnel` children. Enforce shiba's own timeout on top
  of `Timeout`.
- **Log**: drain stdout and stderr to EOF with a byte cap; a full pipe blocks mbsync, and a closed
  one kills nothing (`SIGPIPE` ignored) and merely loses output.
- **Overlap**: keep shiba's per-target serialization plus mbsync's lock, and set the cooldown above
  the ~1-2 s mbsync spends waiting for "recent directory modification".

## Checked — not verified

- No installed `mbsync` or `man`; findings come from the git checkout built `--without-ssl
  --without-sasl`, so TLS/STARTTLS/SASL paths and 1.4-vs-1.5 differences were untested.
- Real server conditions — connection limits, mid-sync drops/`BYE`, quota, permissions — were not
  reproduced; only connection-refused and "no acceptable authentication mechanism" were.
- Exit codes such as `65` were reasoned from source, not observed; `getpass` was checked on glibc
  only, on small mailboxes, with a shell `sleep` instead of a real `PassCmd`+GnuPG flow.
