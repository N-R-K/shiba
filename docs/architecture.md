# shiba architecture notes

Durable design context for the invariants below. The top-level `AGENTS.md`
owns the file map and commands; this document explains why the code is shaped
this way, not what the code says.

## Boundaries

- shiba is a change detector and trigger. It notices local Maildir and IMAP
  changes, coalesces them and runs `mbsync` for the whole channel. mbsync owns
  message, flag, deletion and state semantics; shiba never reads, writes or
  creates mail or state. One daemon owns one target (an account and its mbsync
  channel) and at most one mbsync run at a time; separate targets mean separate
  instances.

## IMAP: classify, not parse

- `imap.c` is a byte classifier, not a session parser. It reports only the facts
  the loop needs: the expected tag completion, `+` continuation,
  `* n EXISTS`/`EXPUNGE`/`FETCH`, `* BYE`, untagged `OK`/`PREAUTH`, `ALERT`,
  temporary response codes and a literal over 64 KiB (`IMAP_EV_BIG_LIT`, drained
  by `imapcon.c` as a rate-limited warning). Every other response is discarded,
  so no unneeded server text is interpreted. Across refills only a fixed prefix
  buffer, the completed line (read by ALERT handling), and literal scanner state
  (`lit_state`, `lit_count`, `lit_left`, `saw_cr`, `state`) persist; session
  state belongs in `imapcon.c`.
- Skipping is literal-aware: CRLF is data inside a literal, so an `{n}` marker
  counts only at the exact end of a line and must survive refills. The shape is
  recognized as its bytes arrive and its count is accumulated, so no part of the
  line is kept and any amount of leading zeros is harmless. A count above
  `INT32_MAX` is a protocol error; a count above 64 KiB only warns and continues.
  Literal bytes are discarded in O(1) memory. Treating literal-shaped text inside
  a quoted string as a literal desynchronizes the stream, which is why the
  classifier never searches a line for a marker.

## Watcher

- The walk is recursive: any real directory containing real `new/`, `cur/` and
  `tmp/` is a Maildir, including one created after startup. `new/` and `cur/`
  are watched for entry changes; a Maildir's `tmp/` subtree is never watched
  because delivery churn there is not a channel change. Other directories are
  watched for new children and watch loss.
- Queue overflow, dropped events, unexpected watch removal, unmount and watched
  directory replacement invalidate observations: rebuild the whole watch set
  and mark the channel dirty. Path-pool overflow and watch-install failures
  leave the walk degraded with no promised later rescan: `watch_tick` acts only
  when `retry` is set. Startup always marks dirty, and the safety-net timer
  forces a full-channel sync independently.
- `os_watch_*` and `os_dir_*` are the portability seam: `watch.c` owns the walk,
  table and event translation; only the kernel backend sees inotify. `os_dir_next`
  yields only real subdirectories and `os_dir_exists` is the nofollow Maildir
  probe.

## Event loop

- One process, one thread, one poll loop with a fixed dispatch order: signal
  pipe, timers, then ready fds. Poll slots, timers and connection records are
  fixed structures reserved before the first poll; a reconnect reuses its
  connection record rather than growing a queue. The no-allocation invariant is
  about persistent state: shiba's TLS slot and DNS copy are fixed arena storage
  reused on reconnect; mbedTLS internals and the libc DNS cache may still
  allocate, so the loop is not literally allocation-free.
- One dirty flag coalesces local and remote changes behind quiet/debounce timers;
  a change during a run re-dirties the channel. The safety-net timer carries its
  own flag so retry backoff cannot postpone the full-channel sync.
- Watcher startup and rebuilds mark dirty. A bare reconnect is not currently
  counted as a change: only facts the session observed dirty the channel, and
  the safety net covers missed remote events. The design rule remains that a
  reconnect or an incomplete scan must not be read as "no change".

## Credentials and trust

- The password is loaded once into a dedicated bounded locked page owned by the
  platform layer (`mmap`, `mlock`, best-effort `MADV_DONTDUMP`), never into an
  ordinary arena or scratch copy. There is no fallback and no explicit wipe,
  unmap or unlock on normal exit: the kernel reclaims the page. Only the
  transient LOGIN buffer is wiped. Fatal setup failures are reported after
  `--log-lvl` is parsed, at the chosen level, and never override it.
- The trust boundary is config-derived and command-derived input on one side and
  untrusted network and filesystem data on the other. Untrusted bytes are
  bounded and checked for overflow and I/O failure; logs carry outcomes, no raw
  protocol bytes, mail, or credentials, with sanitized ALERT text the one explicit
  exception.

## Errors, not assertions

- Untrusted input and capacity exhaustion are runtime errors to report and
  handle; OOM is fatal (`oom()` writes a fatal line and exits 2). Assertions
  express only internal invariants already established by the program. That is
  why path-pool exhaustion degrades the watcher and a literal over 64 KiB only
  warns: a recognized count above `INT32_MAX` fails the connection rather than
  trapping.

## Locking

- The lock is per channel: a `flock` on a file in the lock directory named from
  a hash of the mbsync channel. It serializes shiba instances for that channel
  and does not coordinate with mbsync runs started elsewhere. The directory is
  created restrictive and checked; a hostile world-writable `/tmp` can deny a
  lock but cannot compromise content. The lock file is intentionally left in
  place: the kernel releases the lock at exit.

## TLS and build guarantees

- Implicit TLS only: system trust or an explicit CA, certificate and hostname
  verification, no plaintext fallback. Connect and handshake are non-blocking
  steps so the poll loop is never stalled.
- The unconditional guarantee is a bounded number of TLS contexts: one
  process-wide configuration plus one arena-backed context in each fixed
  connection slot, one per configured IDLE mailbox (`nidle`, at most
  `MAX_CONS`). shiba's slot and per-connection DNS copy come from the process
  arena; a bounded allocator pool for mbedTLS itself is guaranteed only when
  its allocator hooks are wired, which they are not, so a distro build may
  still allocate through libc. Do not claim a stronger pool guarantee.

## Not implemented / future direction

- `idle_secondary`: a separate key for mailboxes polled over one shared,
  low-priority connection. It stays distinct from `idle`; an `idle` entry must
  never be silently degraded into polling.
- NOTIFY (RFC 5465): when a server advertises it, watch the configured mailboxes
  over one connection, keeping IDLE as the capability-gated fallback.
- Native sync backend: keep the dirty-to-sync seam; a future backend would own
  Maildir, state, UID and crash-safety semantics. It must never co-own a mailbox
  with mbsync, and the mbsync backend stays selectable per target.
