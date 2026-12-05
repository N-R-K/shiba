// portable core: included by shiba.c, never compiled alone
// no stdio, malloc or libc I/O: only bool, size and fixed-width types
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

//////////////

#define NOP()           ((void)0)
#define SIZEOF(...)     ((Size)sizeof(__VA_ARGS__))
#define ARRLEN(...)     (SIZEOF(__VA_ARGS__) / SIZEOF(0[__VA_ARGS__]))
#define S(X)            ((Str){ .s = (u8 *)(X), .len = ARRLEN(X) - 1 })
#define SC(X)           { (u8 *)(X), ARRLEN(X) - 1 }
#define MIN(A, B)       ((A) < (B) ? (A) : (B))
#define MAX(A, B)       ((A) > (B) ? (A) : (B))
#ifdef __GNUC__
	// gcc/clang with -fsanitize=undefined -fsanitize-trap=undefined
	// traps unreachable paths while debugging
	#define ASSERT(X)  ((X) ? (void)0 : __builtin_unreachable())
#else
	#define ASSERT(X)  ((void)0)
#endif

#define ASSERT_STR_FLAGS(FLAGS, ALLOWED) ASSERT(((FLAGS) & ~(ALLOWED)) == 0)
#define ASSERT_VALID_STR(X) \
	ASSERT((X).len >= 0 && ((X).s != NULL || (X).len == 0))

typedef uint8_t     u8;
typedef uint16_t    u16;
typedef uint32_t    u32;
typedef uint64_t    u64;
typedef int8_t      i8;
typedef int16_t     i16;
typedef int32_t     i32;
typedef int64_t     i64;
typedef ptrdiff_t   Size;
typedef struct { u8 *s; Size len; } Str;
typedef struct { Str head, tail; bool found; } StrPair;
typedef enum {
	STR_NOCASE  = 1 << 0,
	STR_REVERSE = 1 << 1,
	STR_HEAD    = 1 << 2,  STR_START = STR_HEAD, STR_PREFIX = STR_HEAD,
	STR_TAIL    = 1 << 3,  STR_END   = STR_TAIL, STR_SUFFIX = STR_TAIL,
	STR_ENDEX   = 1 << 4,
} StrFlags;
typedef struct {
	u8 *beg, *end;
#if DEBUG
	u8 *gap_beg, *gap_end;
#endif
} Arena;
typedef struct { Str *data; Size len, cap; } Strs;
enum { ARENA_ZERO = 0x1, ARENA_SOFTFAIL = 0x2 };

typedef enum {
	LOG_ERROR  = 1 << 0,
	LOG_WARN   = 1 << 1,
	LOG_INFO   = 1 << 2,
	LOG_DEBUG  = 1 << 3,
	LOG_COLOR  = 1 << 4,
	LOG_FATAL  = 1 << 5, // the process is ending: this is its last word
} LogLVL;

static const struct { Str name; LogLVL lvl; } LOG_MAP[] = {
	{ SC("fatal"), LOG_FATAL, },
	{ SC("error"), LOG_ERROR, },
	{ SC("warn"),  LOG_WARN,  },
	{ SC("info"),  LOG_INFO,  },
	{ SC("debug"), LOG_DEBUG, },
	{ SC("color"), LOG_COLOR, },
	// `all` excludes color
	{ SC("all"), (~0) & (~LOG_COLOR), },
};

typedef struct { u8 *buf, *off, *end; int fd; int err; LogLVL lvl; } Out;

////////////// Platform API

// Read all of `path` into `a`. The text borrows from the arena.
typedef enum {
	OS_FILE_OK,
	OS_FILE_OPEN, // missing, a directory or any other non-regular file, or not readable
	OS_FILE_READ, // failed part way through
	OS_FILE_BIG,  // larger than the arena can still hold
} OsFileErr;
typedef struct {
	OsFileErr err;
	Str       text;
} OsFile;
static OsFile os_read_file(Arena *a, Str path);
// Take an exclusive, non-blocking lock on `path` for `channel`, creating `dir`
// (0700) and the file (0600) when needed. `scratch` is by value: nothing it
// allocates outlives the call. The file is kept for the process lifetime and
// `channel` is written into it unchanged, for human debugging. `fd` is -1 on
// failure and `err` is the reason, already worded as a clause.
typedef struct {
	int fd;
	Str err;
} OsLock;
static OsLock os_lock_acquire(Arena scratch, Str dir, Str path, Str channel);
// Bits in OsPoll.ev and OsPoll.rev.
enum { OS_READ = 1 << 0, OS_WRITE = 1 << 1 };
typedef struct { int fd; u8 ev, rev; } OsPoll;
// How os_poll failed. A negative return is never a count.
enum { OS_POLL_INTR = -1, OS_POLL_ERR = -2 };
// Wait for any of `set`'s fds to become ready, at most `timeout_ms` milliseconds
// (negative waits forever). Returns the number of entries with `rev` set,
// OS_POLL_INTR when a signal interrupted the wait, OS_POLL_ERR on any other
// error — which a caller must not retry, since a descriptor fault returns
// immediately every time.
static int os_poll(OsPoll *set, Size n, i64 timeout_ms);
// Milliseconds on a monotonic clock, for deadlines: never goes backwards, no
// relation to the wall clock.
static i64 os_now_ms(void);
// Wall-clock time for log prefixes, HH:MM:SS.mmm in the caller's buffer.
// Local time with no zone marker: a stamp for humans, never a deadline.
enum { LOG_STAMP_LEN = 12 };
static Str os_log_stamp(u8 *buf, Size cap);
// One non-blocking attempt. `n` is what it transferred, which for a read is 0
// only when `len` is 0: a closed peer is OS_IO_EOF and is not the same as
// would-block, or a caller would poll a closed fd forever.
typedef enum { OS_IO_OK, OS_IO_AGAIN, OS_IO_EOF, OS_IO_ERR } OsIoRes;
typedef struct { OsIoRes err; Size n; } OsIo;
static OsIo os_read(int fd, u8 *buf, Size len);
// One of OS_WRITE_ALL (write all of `buf`, retrying partial writes and EINTR:
// the log path, where losing bytes is worse than blocking) or
// OS_WRITE_NONBLOCK (one attempt, `n` written, OS_IO_AGAIN when it would
// block). Never a bare 0 or 1 at the call site.
enum { OS_WRITE_ALL = 1 << 0, OS_WRITE_NONBLOCK = 1 << 1 };
static OsIo os_write(int fd, u8 *buf, Size len, u32 flags);
static void os_close(int fd);
// The TLS slot storage. `tls.c` defines `struct ConnTls`; naming it here keeps
// mbedTLS out of core.c while the seam can hand slots to connections.
typedef struct ConnTls ConnTls;
typedef struct { ConnTls **slots; bool ok; } TlsSlots;
// A connected stream: a plain socket or implicit TLS. `impl` is opaque platform
// state, NULL for a plain socket. The caller opens the fd non-blocking and `fd`
// is what the poll set waits on.
typedef enum { CONN_PLAIN, CONN_TLS } ConnKind;
typedef struct { int fd; ConnKind kind; void *impl; } Conn;
static OsIo conn_read(Conn *, u8 *, Size);
static OsIo conn_write(Conn *, u8 *, Size);
// The poll directions the connection needs, OS_READ and OS_WRITE ORed. A
// queued write asks for OS_WRITE unless the transport is already waiting on a
// read for it; plain sockets simply ask for OS_WRITE while it is queued.
static u8 conn_want(const Conn *, bool write_pending);
static i64 conn_next_ms(const Conn *, i64 now);
// Why the connection failed, as a clause owned by it; null before a failure.
static Str conn_err(const Conn *);
static void conn_close(Conn *);
// wrap an open non-blocking fd; TLS starts with conn_connect
static Conn conn_open(int fd);
// Start a non-blocking implicit-TLS connection to `host`:`port`, verifying
// with `ca_file` when non-empty. False only when the attempt cannot start;
// on false `conn_err` says why and `conn_close` is still safe. A true
// return only means `fd >= 0`: the first read or write drives the TCP connect
// and the TLS handshake to completion. `scratch` backs the host and port
// strings for this call only. `slot` is the connection's own carved TLS state.
static bool conn_connect(Conn *, Str host, u16 port, Arena scratch,
                         ConnTls *slot);
// Initialize TLS once for the process and carve `n` connection slots from
// `mem`; logs its own fatal line on failure.
static TlsSlots tls_init(Out *eout, Str ca_file, Arena *mem, Size n);
// Release the TLS state shared by a slot carved from `tls_init`.
static void tls_free(ConnTls *slot);
// Create the signal self-pipe, install the SIGINT/SIGTERM/SIGHUP/SIGCHLD
// handlers and return the read end, or -1 when either fails. A byte is the
// signal number, except SIGCHLD which writes 0 (signal bytes are 1..255).
static int os_signal_init(void);
// Platform-neutral child signals: terminate or kill the child's process group.
typedef enum { OS_SIG_TERM, OS_SIG_KILL } OsSignal;
// A child process id, -1 on spawn failure; the POSIX layer converts to pid_t.
typedef i64 OsPid;
// Opaque argv built from counted strings; its arena must outlive the handle.
typedef struct { void *argv; bool capture; } OsCmd;
// Copy `cmd` into `a` as a NUL-terminated argv, program first; empty is zero.
static OsCmd os_cmd_build(Arena *a, Strs cmd);
// Spawn a command with a new session, default signal dispositions and inherited
// environment. The child always gets /dev/null on stdin; with `capture` it also
// gets a pipe on stdout, with stderr inherited: `fd` is the non-blocking read
// end of that pipe. Without capture `fd` is -1. `pid` is -1 on failure.
typedef struct { OsPid pid; int fd; } OsSpawn;
static OsSpawn os_spawn(OsCmd cmd);
// One non-blocking waitpid attempt. `reaped` only when a child was reaped;
// then `signaled` says it died of a signal and `code` is its exit code, or
// 128 + signal when signaled.
typedef struct {
	bool reaped;
	bool signaled;
	int  code;
} OsWait;
static OsWait os_wait(OsPid pid);
// Signal the child's process group; harmless when it is already gone.
static void os_kill(OsPid pid, OsSignal sig);
// A local directory watch. `path.s[path.len]` is 0; `follow` is only for the
// configured root, whose symlink is intentionally followed once. The caller
// supplies `state`, `OS_WATCH_STATE_SIZE` bytes aligned to `max_align_t`,
// allocated from the arena; the platform treats it as opaque and casts it
// internally. `os_watch_read` yields one event (1), 0 when drained and -1 on a
// hard read error. An event's `name` is a counted slice into the state buffer,
// NUL terminated at `name.s[name.len]`, valid until the next read. A failed
// init or add carries its reason in `err`, for warnings.
typedef enum {
	OS_WATCH_CREATE, OS_WATCH_MOVE_IN, OS_WATCH_MOVE_OUT, OS_WATCH_DELETE,
	OS_WATCH_SELF_DELETE, OS_WATCH_SELF_MOVE, OS_WATCH_IGNORED,
	OS_WATCH_UNMOUNT, OS_WATCH_OVERFLOW,
} OsWatchOp;
typedef struct { int wd; OsWatchOp op; bool dir; Str name; } OsWatchEvent;
typedef struct { int fd; Str err; } OsWatchInit;
typedef struct { int wd; Str err; } OsWatchAdd;
struct OsWatchState;
static OsWatchInit os_watch_init(struct OsWatchState *state);
static OsWatchAdd os_watch_add(int fd, Str path, bool follow);
static void os_watch_rm(int fd, int wd);
static Size os_watch_read(int fd, OsWatchEvent *ev, struct OsWatchState *state);
static void os_watch_close(int fd);
// A directory handle. `state` is NULL for OS_DIR_PATH, a closed handle and an
// open failure; `path` is true only for the OS_DIR_PATH sentinel; `err` is the
// reason an open failed. `state` is the platform's opaque directory cursor.
struct OsDirState;
typedef struct {
	struct OsDirState *state;
	bool               path;
	Str                err;
} OsDir;
static const OsDir OS_DIR_PATH = { .path = true };

// Open a directory. With `parent == OS_DIR_PATH`, `path` is a full path and a
// final symlink is followed (the configured root and parent rescans). Otherwise
// `path` is a name under `parent` and a symlink is not followed. `path.s[path.len]`
// is 0. On failure `state` is NULL and `err` is a clause.
static OsDir os_dir_open(OsDir parent, Str path);

// One entry of a directory listing. `OS_DIR_NEXT` means `name` is a real
// subdirectory (no files, no "."/"..", no symlinks), NUL terminated at
// `name.s[name.len]` and valid until the next os_dir_next or os_dir_close.
// `OS_DIR_END` is the end of the listing; `OS_DIR_ERR` carries `err`.
typedef enum { OS_DIR_NEXT, OS_DIR_END, OS_DIR_ERR } OsDirNext;
typedef struct {
	OsDirNext res;
	Str       name;
	Str       err;
} OsDirEntry;
static OsDirEntry os_dir_next(OsDir dir);

// Whether `name` under `parent` is a real directory, without following a
// symlink. False on any failure, like the old watch_is_dir.
static bool os_dir_exists(OsDir parent, Str name);

// Close a live handle. A no-op for the zero handle and OS_DIR_PATH. Never fails.
static void os_dir_close(OsDir dir);

// The event loop's compile-time budget: at most MAX_CONS IDLE connections, so a
// poll set of MAX_CONS plus the self-pipe and the watcher.
enum { MAX_CONS = 32, MAX_POLL = MAX_CONS + 2 };

// Password loading: the cap is on the whole output, including one optional final
// newline. The deadline is fixed, with a warning each ten seconds before it.
enum {
	PASS_MAX = 4096, PASS_WARN_MS = 10 * 1000, PASS_DEADLINE_MS = 60 * 1000,
};

static _Noreturn void os_exit(int status);

// What the platform hands the application: the process wide arena and the
// environment values it needs. The platform reads the environment once, so
// the core never has to look at a NUL terminated string.
typedef struct {
	Arena mem;
	bool stderr_isatty;
	// platform-created locked page, at least PASS_MAX bytes, never freed in-process
	Str secure;
	// null on success; otherwise a short reason clause for shiba_run to log
	Str secure_err;
	// unset: null `s` (len 0); set empty: non-null `s`
	struct {
		Str NO_COLOR;
		Str XDG_CONFIG_HOME;
		Str HOME;
		Str TMPDIR;
	} env;
} AppCtx;

// forward declarations so home_expand stays next to AppCtx
static Str str_shave(Str, Size, StrFlags);
static bool str_match(Str, Str, StrFlags);
static Str str_cat(Arena *, Str, Str);

// A leading `~/` is $HOME, as in a shell; $HOME must be absolute when used.
typedef struct {
	Str  path;
	bool ok;
} HomeExpand;
static HomeExpand
home_expand(Arena *a, AppCtx *ctx, Str path)
{
	if (!str_match(path, S("~/"), STR_PREFIX)) {
		return (HomeExpand){ .path = path, .ok = true };
	}
	Str home = ctx->env.HOME;
	if (!str_match(home, S("/"), STR_PREFIX)) {
		return (HomeExpand){ .path = path, .ok = false };
	}
	return (HomeExpand){ .path = str_cat(a, home, str_shave(path, 1, STR_HEAD)),
		.ok = true };
}

// args omit the program name; returns the process exit status
static int shiba_run(AppCtx *ctx, Str *args, Size nargs);

_Noreturn static void oom(void);

//////////////////// Arena

#if DEBUG
extern void __asan_poison_memory_region(void const volatile *, size_t);
extern void __asan_unpoison_memory_region(void const volatile *, size_t);
#define POISON(P, L)   __asan_poison_memory_region((P), (L))
#define UNPOISON(P, L) __asan_unpoison_memory_region((P), (L))
#else
#define POISON(P, L)   ((void)0)
#define UNPOISON(P, L) ((void)0)
#endif

static Arena
arena_create(u8 *start, Size size)
{
	Arena ret = {0};
	ASSERT(size >= 0);
	ret.beg = start ? start : (u8 *)"";
	ret.end = ret.beg + (start ? size : 0);
#if DEBUG
	POISON(ret.beg, (size_t)(ret.end - ret.beg));
	ret.gap_beg = ret.beg;
	ret.gap_end = ret.beg;
#endif
	return ret;
}

static void *
arena_alloc(Arena *a, Size cnt, Size size, Size align, int flags)
{
	ASSERT(size > 0); ASSERT(cnt >= 0); ASSERT(align > 0 && (align & (align - 1)) == 0);
	Size avail = a->end - a->beg;
	Size pad = -(uintptr_t)a->beg & (align - 1);
	if (!((avail-pad) >= 0 && cnt <= (avail-pad)/size)) {
		if (flags & ARENA_SOFTFAIL) {
			return NULL;
		}
		oom();
	}
	u8 *ret = a->beg + pad;
	Size total = size*cnt, gap = 0;
	u8 *alloc_end = ret + total;
#if DEBUG
	gap = MIN(align * 4, a->end - alloc_end);
#endif

	a->beg = alloc_end + gap;

#if DEBUG
	UNPOISON(ret, (size_t)total);
	POISON(alloc_end, (size_t)(a->end - alloc_end));
	a->gap_beg = alloc_end;
	a->gap_end = a->beg;
#endif
	if (flags & ARENA_ZERO) for (Size i = 0; i < total; ++i) {
		ret[i] = 0x0;
	}
	return ret;
}
#define arena_item(A, T) ((T *)arena_alloc( \
	(A), 1, (Size)sizeof(T), (Size)_Alignof(T), ARENA_ZERO \
))
#define arena_item_soft(A, T) ((T *)arena_alloc( \
	(A), 1, (Size)sizeof(T), (Size)_Alignof(T), ARENA_ZERO | ARENA_SOFTFAIL \
))
#define arena_array(A, T, CNT) ((T *)arena_alloc( \
	(A), (CNT), (Size)sizeof(T), (Size)_Alignof(T), 0x0 \
))
#define arena_array_zero(A, T, CNT) ((T *)arena_alloc( \
	(A), (CNT), (Size)sizeof(T), (Size)_Alignof(T), ARENA_ZERO \
))

static void
arena_rm_gap(Arena *a)
{
#if DEBUG
	if (a->beg == a->gap_end) {
		a->beg = a->gap_beg;
		a->gap_end = a->gap_beg;
	}
#else
	(void)a;
#endif
}

static void *
vec__grow(Arena *a, void *data, Size *cap, Size elemsize, Size align)
{
	arena_rm_gap(a);
	if (data == NULL || a->beg != (u8 *)data + *cap * elemsize) {
		void *copy = arena_alloc(a, *cap, elemsize, align, 0x0);
		for (Size i = 0; i < *cap * elemsize; ++i) {
			((u8 *)copy)[i] = ((u8 *)data)[i];
		}
		data = copy;
	}
	Size extend = *cap ? *cap : 4;
	if (extend > PTRDIFF_MAX - *cap) {
		oom();
	}
	arena_rm_gap(a);
	arena_alloc(a, extend, elemsize, align, 0x0);
	*cap += extend;
	return data;
}
#define vec_push(V, A) ( \
	((V)->data = ((V)->len >= (V)->cap) ? \
		vec__grow((A), (V)->data, &(V)->cap, \
			SIZEOF((V)->data[0]), _Alignof(__typeof__((V)->data[0]))) : \
		(V)->data), \
	(V)->data + (V)->len++ \
)


//////////////////// String utils

static bool
ascii_isdigit(u8 ch)
{
	return ch >= '0' && ch <= '9';
}

static Str
str_shave(Str s, Size n, StrFlags flags)
{
	ASSERT_STR_FLAGS(flags, STR_HEAD | STR_TAIL);
	StrFlags dir = flags & (STR_HEAD | STR_TAIL);
	ASSERT(dir == STR_HEAD || dir == STR_TAIL);
	ASSERT_VALID_STR(s);
	ASSERT(n >= 0 && n <= s.len);
	if (dir == STR_HEAD) {
		if (n > 0) { // NULL + 0 is UB in C
			s.s += n;
		}
		s.len -= n;
	} else {
		s.len -= n;
	}
	return s;
}

static Str
str_grab(Str s, Size n, StrFlags flags)
{
	ASSERT_STR_FLAGS(flags, STR_HEAD | STR_TAIL);
	StrFlags dir = flags & (STR_HEAD | STR_TAIL);
	ASSERT(dir == STR_HEAD || dir == STR_TAIL);
	ASSERT_VALID_STR(s);
	ASSERT(n >= 0 && n <= s.len);
	if (dir == STR_TAIL && n > 0) {
		s.s += s.len - n;
	}
	s.len = n;
	return s;
}

static Str
str_from_cstr(const char *s)
{
	Str ret = { (u8 *)s, 0 };
	if (s) {
		for (; ret.s[ret.len] != '\0'; ++ret.len) {}
	}
	return ret;
}

static Str
str_from_span(u8 *beg, u8 *end)
{
	if (beg == end) {
		return (Str){ beg, 0 };
	}
	ASSERT(beg != NULL && end != NULL && beg < end);
	return (Str){ beg, end - beg };
}

static bool
str_eq(Str a, Str b)
{
	ASSERT_VALID_STR(a);
	ASSERT_VALID_STR(b);
	if (a.len != b.len) {
		return false;
	}
	for (Size i = 0; i < a.len; ++i) {
		if (a.s[i] != b.s[i]) {
			return false;
		}
	}
	return true;
}

static int
str_cmp(Str a, Str b)
{
	ASSERT_VALID_STR(a);
	ASSERT_VALID_STR(b);
	Size len = a.len < b.len ? a.len : b.len;
	for (Size i = 0; i < len; ++i) {
		if (a.s[i] < b.s[i]) {
			return -1;
		} else if (a.s[i] > b.s[i]) {
			return 1;
		}
	}
	return (a.len == b.len) ? 0 : (a.len < b.len) ? -1 : 1;
}

static bool
str_match(Str s, Str match, StrFlags flags)
{
	ASSERT_STR_FLAGS(flags, STR_NOCASE | STR_HEAD | STR_TAIL);
	StrFlags dir = flags & (STR_HEAD | STR_TAIL);
	ASSERT(dir != (STR_HEAD | STR_TAIL));
	ASSERT_VALID_STR(s);
	ASSERT_VALID_STR(match);
	Str slice = s;
	if (dir != 0) {
		if (s.len < match.len) {
			return false;
		}
		slice = str_grab(s, match.len, dir);
	}
	if (!(flags & STR_NOCASE)) {
		return str_eq(slice, match);
	}
	if (slice.len != match.len) {
		return false;
	}
	for (Size i = 0; i < slice.len; ++i) {
		u8 a = slice.s[i];
		u8 b = match.s[i];
		if (a >= 'A' && a <= 'Z') {
			a = (u8)(a + ('a' - 'A'));
		}
		if (b >= 'A' && b <= 'Z') {
			b = (u8)(b + ('a' - 'A'));
		}
		if (a != b) {
			return false;
		}
	}
	return true;
}

// token ends at s.len or a SP
static bool
str_match_tok(Str s, Str match, StrFlags flags)
{
	ASSERT(match.len > 0);
	if (!str_match(s, match, flags | STR_PREFIX)) {
		return false;
	}
	Str rest = str_shave(s, match.len, STR_HEAD);
	return rest.len == 0 || str_match(rest, S(" "), STR_PREFIX);
}

static Size
str_index(Str s, u8 ch, StrFlags flags)
{
	ASSERT_STR_FLAGS(flags, STR_REVERSE | STR_ENDEX);
	ASSERT((flags & (STR_REVERSE | STR_ENDEX)) != (STR_REVERSE | STR_ENDEX));
	ASSERT_VALID_STR(s);
	if (flags & STR_REVERSE) for (Size i = s.len - 1; i >= 0; --i) {
		if (s.s[i] == ch) {
			return i;
		}
	} else for (Size i = 0; i < s.len; ++i) {
		if (s.s[i] == ch) {
			return i;
		}
	}
	return (flags & STR_ENDEX) ? s.len : -1;
}

static Size
str_index_set(Str s, Str needles, StrFlags flags)
{
	ASSERT_STR_FLAGS(flags, STR_REVERSE | STR_ENDEX);
	ASSERT((flags & (STR_REVERSE | STR_ENDEX)) != (STR_REVERSE | STR_ENDEX));
	ASSERT_VALID_STR(s);
	ASSERT_VALID_STR(needles);
	u8 map[256] = {0};
	for (Size i = 0; i < needles.len; ++i) {
		map[needles.s[i]] = 1;
	}
	if (flags & STR_REVERSE) for (Size i = s.len - 1; i >= 0; --i) {
		if (map[s.s[i]]) {
			return i;
		}
	} else for (Size i = 0; i < s.len; ++i) {
		if (map[s.s[i]]) {
			return i;
		}
	}
	return (flags & STR_ENDEX) ? s.len : -1;
}

static StrPair
str_chop(Str s, u8 delim, StrFlags flags)
{
	ASSERT_STR_FLAGS(flags, STR_REVERSE);
	StrPair ret = {0};
	Size n = str_index(s, delim, flags);
	ret.found = n >= 0;
	if (!ret.found) {
		n = (flags & STR_REVERSE) ? 0 : s.len;
	}
	ret.head = str_grab(s, n, STR_HEAD);
	ret.tail = str_shave(s, n + (ret.found ? 1 : 0), STR_HEAD);
	return ret;
}

static StrPair
str_chop_set(Str s, Str chopset, StrFlags flags)
{
	ASSERT_STR_FLAGS(flags, STR_REVERSE);
	StrPair ret = {0};
	Size n = str_index_set(s, chopset, flags);
	ret.found = n >= 0;
	if (!ret.found) {
		n = (flags & STR_REVERSE) ? 0 : s.len;
	}
	ret.head = str_grab(s, n, STR_HEAD);
	ret.tail = str_shave(s, n + (ret.found ? 1 : 0), STR_HEAD);
	return ret;
}

static Str
str_trim(Str s, Str trimset, StrFlags flags)
{
	ASSERT_STR_FLAGS(flags, STR_HEAD | STR_TAIL);
	ASSERT(flags != 0);
	ASSERT_VALID_STR(s);
	ASSERT_VALID_STR(trimset);
	if (flags & STR_HEAD) {
		while (s.len > 0 && str_index(trimset, s.s[0], 0x0) >= 0) {
			s = str_shave(s, 1, STR_HEAD);
		}
	}
	if (flags & STR_TAIL) {
		while (s.len > 0 && str_index(trimset, s.s[s.len - 1], 0x0) >= 0) {
			s = str_shave(s, 1, STR_TAIL);
		}
	}
	return s;
}

// ret.found is unused
static StrPair
str_tokenize(Str s, Str delim)
{
	StrPair ret = {0};
	s = str_trim(s, delim, STR_HEAD);
	StrPair res = str_chop_set(s, delim, 0x0);
	ret.head = res.head;
	ret.tail = str_trim(res.tail, delim, STR_HEAD);
	return ret;
}

static u64
str_hash(Str s)
{
	ASSERT_VALID_STR(s);
	u64 h = 55555;
	for (Size i = 0; i < s.len; ++i) {
		h ^= s.s[i];
		h *= 1111111111111111111;
	}
	h ^= s.len;
	h *= 1111111111111111111;
	h ^= h >> 33;
	return h;
}

static Str
str_dup(Arena *a, Str s)
{
	ASSERT_VALID_STR(s);
	Str ret = { arena_array(a, u8, s.len), s.len };
	for (Size i = 0; i < s.len; ++i) {
		ret.s[i] = s.s[i];
	}
	return ret;
}

// extends `head` in place if it sits at the arena front
static Str
str_cat(Arena *a, Str head, Str tail)
{
	ASSERT_VALID_STR(head);
	ASSERT_VALID_STR(tail);
	arena_rm_gap(a);
	if (head.s == NULL || head.s + head.len != a->beg) {
		head = str_dup(a, head);
		arena_rm_gap(a);
	}
	Str appended = str_dup(a, tail);
	ASSERT(head.len == 0 ? head.s == appended.s : head.s + head.len == appended.s);
	head.len += appended.len;
	return head;
}

static char *
str_to_cstr(Str s, Arena *a)
{
	return (char *)str_cat(a, s, S("\0")).s;
}

static bool
str_is_digits(Str s)
{
	ASSERT_VALID_STR(s);
	for (Size i = 0; i < s.len; ++i) {
		if (!ascii_isdigit(s.s[i])) {
			return false;
		}
	}
	return s.len > 0;
}

// A base 10 integer parsed out of a string, with an optional sign. `ok` is
// false on any character that is not a digit, or when the digits would
// overflow an i64.
typedef struct {
	i64  n;
	bool ok;
} I64Read;
static I64Read str_to_i64(Str s)
{
	I64Read ret = {0};
	ASSERT_VALID_STR(s);
	bool neg = false;
	if (s.len > 0 && (s.s[0] == '-' || s.s[0] == '+')) {
		neg = (s.s[0] == '-');
		s = str_shave(s, 1, STR_HEAD);
	}
	if (s.len == 0) {
		return ret;
	}
	for (Size i = 0; i < s.len; ++i) {
		if (s.s[i] < '0' || s.s[i] > '9') {
			return ret;
		}
		i64 d = s.s[i] - '0';
		if (ret.n > (INT64_MAX - d) / 10) {
			return ret;
		}
		ret.n = (ret.n * 10) + d;
	}
	ret.n = neg ? -ret.n : ret.n;
	ret.ok = true;
	return ret;
}

// Format `n` in base 10 into `buf`, whose last byte the digits end on. `buf`
// must hold 20 digits and a sign.
static Str
str_from_i64(u8 *buf, Size size, i64 n)
{
	ASSERT(size >= 20); // INT64_MIN: 19 digits and a sign
	u8 *end = buf + size, *p = end;
	int neg = n < 0 ? -1 : 1;
	do {
		*--p = (u8)(((n % 10) * neg) + '0');
	} while (n /= 10);
	if (neg < 0) {
		*--p = '-';
	}
	return (Str){ p, end - p };
}


//////////////////// Buffered I/O

static Out *
out_create(Arena *a, intptr_t fd, Size bufsize)
{
	Out *ret = arena_item(a, Out);
	ret->buf = ret->off = arena_array(a, u8, bufsize);
	ret->end = ret->buf + bufsize;
	ret->fd  = (int)fd;
	return ret;
}

static void
out_flush(Out *out)
{
	if (out->fd < 0) {
		out->err = 1; // full memory buffer: keep what fit, drop the rest
		return;
	}
	Size n = out->off - out->buf;
	out->off = out->buf;
	out->err = out->err || os_write(out->fd, out->buf, n, OS_WRITE_ALL).err != OS_IO_OK;
}

static void
out_str(Out *out, Str str)
{
	u8 *s = str.s;
	u8 *end = (str.len > 0) ? s + str.len : s;
	while (!out->err && s < end) {
		if (out->off == out->end) {
			out_flush(out);
		} else while (out->off < out->end && s < end) {
			*out->off++ = *s++;
		}
	}
}

static void
out_strv(Out *out, Str *sv, Size n)
{
	for (Size i = 0; i < n; ++i) out_str(out, sv[i]);
}
#define out_strv(O, ...) out_strv((O), (Str []){  __VA_ARGS__ }, ARRLEN((Str []){ __VA_ARGS__ }))

static void
out_i64(Out *out, i64 n)
{
	u8 buf[64], *end = buf+ARRLEN(buf), *p = end;
	int neg = n < 0 ? -1 : 1;
	do {
		*--p = (u8)(((n % 10) * neg) + '0');
	} while (n /= 10);
	if (neg < 0) {
		*--p = '-';
	}
	out_str(out, (Str){ p, end - p });
}

static Out
out_mem_create(u8 *buf, Size bufsize)
{
	Out ret = {0};
	ret.buf = ret.off = buf;
	ret.end = bufsize > 0 ? buf + bufsize : buf;
	ret.fd = -1;
	return ret;
}

static Str
out_mem_finalize(Out *o)
{
	Str ret = str_from_span(o->buf, o->off);
	return ret;
}


//////////////////// Logging

#define LOG_BLOCK(O, L) for ( \
	int log__i = (log__start((O), (L)), 0); \
	log__i < 1 && (O)->lvl & (L); \
	++log__i, log__end((O))  \
)

static void
log__start(Out *o, LogLVL lvl)
{
	if ((o->lvl & lvl) == 0)
		return;
	if (o->fd >= 0) {
		o->err = 0; // one failed log line must not silence the next one
	}

	Str grn = S("\033[32m"), grn_end = S("\033[0m");
	Str cb = S("\033[1;"), cn = S("\033[0;");
	Str red = S("31m"), blu = S("34m");
	Str ylo = S("33m"), wht = S("37m");
	if ((o->lvl & LOG_COLOR) == 0) {
		red = ylo = blu = wht = cb = cn = grn = grn_end = S("");
	}

	u8 stampbuf[LOG_STAMP_LEN];
	out_strv(o, grn, S("["), os_log_stamp(stampbuf, SIZEOF(stampbuf)), S("]"), grn_end, );

	Str n = S("[shiba]");

	switch (lvl) {
	case LOG_DEBUG: out_strv(o, cb, wht, n, S("[DEBUG] "), cn, wht,); break;
	case LOG_INFO:  out_strv(o, cb, blu, n, S("[INFO]  "), cn, blu,); break;
	case LOG_WARN:  out_strv(o, cb, ylo, n, S("[WARN]  "), cn, ylo,); break;
	case LOG_ERROR: out_strv(o, cb, red, n, S("[ERROR] "), cn, red,); break;
	case LOG_FATAL: out_strv(o, cb, red, n, S("[FATAL] "), cn, red,); break;
	default: ASSERT(0 && "unreachable"); break;
	}
}

static void
log__end(Out *o)
{
	out_str(o, S("\n"));
	if (o->lvl & LOG_COLOR) {
		Str reset = S("\033[0m");
		out_str(o, reset);
	}
	out_flush(o);
}

static void
log_(Out *o, LogLVL lvl, Str *sv, Size n)
{
	if ((o->lvl & lvl) == 0)
		return;

	log__start(o, lvl);
	for (Size i = 0; i < n; ++i) out_str(o, sv[i]);
	log__end(o);
}
#define log(O, L, ...) log_((O), (L), (Str []){  __VA_ARGS__ }, ARRLEN((Str []){ __VA_ARGS__ }))

_Noreturn static void
log_fatal(Out *eout, Str *sv, Size n)
{
	log_(eout, LOG_FATAL, sv, n);
	os_exit(1);
}
#define log_fatal(O, ...) log_fatal((O), (Str []){  __VA_ARGS__ }, ARRLEN((Str []){ __VA_ARGS__ }))

_Noreturn static void
oom(void)
{
	Str s = S("[shiba][FATAL] out of memory\n"); // always: there is no log here
	os_write(2, s.s, s.len, OS_WRITE_ALL);
	os_exit(2);
}


//////////////////// CLI argument parser

enum { OptErrUnknown = 1, OptErrTooMany, OptErrNotEnough };
static const Str OPT_ERR[] = {
	[OptErrUnknown]   = SC("unknown flag"),
	[OptErrTooMany]   = SC("doesn't accept any argument"),
	[OptErrNotEnough] = SC("requires an argument"),
};
typedef struct {
	Str   *args;
	Size   nargs;
	/////////
	int    err;
	Str    cur;
	Str    flag;
	Str    arg;
	bool   flag_accepted;
	u8     shortopt_buf[2];
} OptCtx;

static int
opt_next(OptCtx *opt)
{
	if (opt->err) {
		return 0;
	}
	if (!opt->flag_accepted && opt->flag.len > 0) {
		opt->err = OptErrUnknown;
		return 0;
	}
	if (opt->arg.s != NULL) {
		opt->err = OptErrTooMany;
		return 0;
	}
	if (opt->nargs == 0 && opt->cur.len == 0) {
		return 0;
	}
	opt->flag_accepted = 0;
	if (opt->cur.len == 0) {
		Str flag = opt->args[0];
		++opt->args; --opt->nargs;
		if (str_eq(flag, S("--"))) {
			return 0;
		} else if (str_match(flag, S("--"), STR_PREFIX) && flag.len > 2) {
			StrPair c = str_chop(flag, '=', 0x0);
			opt->flag = c.head;
			opt->arg  = c.found ? c.tail : (Str){0};
			return 1;
		} else if (str_match(flag, S("-"), STR_PREFIX) && flag.len > 1) {
			opt->cur = str_shave(flag, 1, STR_HEAD);
			goto shortopt;
		} else {
			--opt->args; ++opt->nargs;
			return 0;
		}
	} else {
shortopt:
		opt->shortopt_buf[0] = '-';
		opt->shortopt_buf[1] = opt->cur.s[0];
		opt->flag = (Str){ opt->shortopt_buf, 2 };
		opt->cur  = str_shave(opt->cur, 1, STR_HEAD);
		return 1;
	}
}

static int
opt_arg(OptCtx *opt, Str *out)
{
	if (opt->flag.len == 2) {
		if (opt->cur.len > 0) {
			*out = opt->cur;
			opt->cur = (Str){0};
			return 1;
		}
	} else {
		ASSERT(str_match(opt->flag, S("--"), STR_PREFIX));
		if (opt->arg.s != NULL) {
			*out = opt->arg;
			opt->arg = (Str){0};
			return 1;
		}
	}
	if (opt->nargs == 0) {
		opt->err = OptErrNotEnough;
		return 0;
	}
	*out = opt->args[0];
	++opt->args; --opt->nargs;
	return 1;
}

static int
opt(OptCtx *opt, u8 sopt, Str lopt)
{
	bool match = false;
	ASSERT(sopt || lopt.len > 0);
	if (opt->flag.len == 2) {
		match = sopt && opt->flag.s[1] == sopt;
	} else {
		ASSERT(str_match(opt->flag, S("--"), STR_PREFIX));
		match = str_eq(str_shave(opt->flag, 2, STR_HEAD), lopt);
	}
	if (match) {
		opt->flag_accepted = true;
	}
	return match;
}
