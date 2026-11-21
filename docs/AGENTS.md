# shiba docs

[../AGENTS.md](../AGENTS.md) is the primary entry point. This index only
discloses durable design context:

- **Architecture invariants** — non-obvious decisions and clearly marked future direction; read when changing the event loop, watcher, IMAP/auth, locking, TLS or build guarantees. See [architecture.md](architecture.md).
- **mbsync child evidence** — observed invocation, lifecycle and status handling; read when changing spawning, timeouts, kill paths or exit-status handling. See [mbsync.md](mbsync.md).
