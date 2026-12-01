// CLI tests: call shiba_run with a test platform layer
#define _GNU_SOURCE // watch.c needs POSIX.1-2008 declarations under -std=c11
#include "../shiba.c"

#include <signal.h> // SIGTERM and friends mean the real numbers here
#include <sys/wait.h> // WIFEXITED and friends decode the fake child status
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

////////////// test platform

enum { CAPSIZE = 1 << 16, SIGFD = 9, PASSFD = 10, POLL_GIVEUP = 400,
	FAKE_PID = 4242, PASS_PID = 4243 };
static u8 cap[3][CAPSIZE];
static Str pass_text;
static OsFileErr pass_err;
static Size pass_pos, pass_waits;
static Size caplen[3];
static bool write_fail;
static Str tls_ca_seen;

// The loop's fakes: a monotonic clock, the bytes "in" the signal pipe, what
// os_poll is scripted to answer, and the recordings the cases assert on.
static i64  loop_ms;
static u8   sigbuf[8];
static Size siglen, sighead;
static bool sig_eof, poll_err, signal_fail;
static int  poll_intr;
static Size polls;
static i64  poll_timeout;

typedef struct { OsPid pid; OsSignal sig; } KillRec;
static KillRec kill_log[8];
static Size nkills, spawns, waits;
static Strs built[3];
static Size nbuilt;
static bool spawn_fail, child_reap, child_reaped;
static Size reap_fails;
static int child_status, statuses[8];
static Size nstatuses;
enum { NSCRIPTS = 8, NDIRTY = 4 };
static Size sig_poll[NSCRIPTS], sig_nbytes[NSCRIPTS], nscripts;
static u8 sig_bytes[NSCRIPTS][2];
static Size dirty_polls[NDIRTY], ndirty_polls;
typedef struct { Size spawns, waits; u8 byte; bool done; } EvSig;
static EvSig ev_sigs[8];
static Size nev_sigs;
static i64 spawn_at[8];
static Daemon *child_daemon;
static Target no_target;
static void sig_clear(void);
static void script_bytes(Size poll, const u8 *b, Size n);
static void script_sig(Size poll, u8 b);
static void script_dirty(Size poll);
static void sig_push(u8 b);

enum {
	FC_BASE = 11, FC_SLOTS = 64, FC_REPLIES = 8, FC_BUF = 512,
	FC_REPLY = 256, WATCH_FD = 8,
};
typedef struct {
	int fd;
	Str err;
	u8 srv[FC_BUF]; Size slen, sidx;
	u8 cli[FC_BUF]; Size clen;
	u8 reply[FC_REPLIES][FC_REPLY]; Size reply_len[FC_REPLIES];
	u8 extra[FC_REPLIES][FC_REPLY]; Size extra_len[FC_REPLIES];
	bool extra_sent[FC_REPLIES];
	Size reply_no, ncmd;
	bool eof, eof_pending; Size eof_after;
} FakeConn;
static FakeConn fcons[FC_SLOTS];
static Size ncon, conn_fail_at = (Size)-1, nconn_close;
static i64 conn_at[FC_SLOTS];
static ConnTls *fake_tls[FC_SLOTS];
// `ConnTls` is incomplete here (no `tls.c` in this suite), so a slot is an
// opaque token: one distinct byte per connection stands in for the real slot.
static u8 tls_tokens[FC_SLOTS];
static ConnTls *conn_tls[FC_SLOTS]; // the slot each connection was handed
static bool watch_ready;
static u8 order[4];
static Size norder;
static int conn_status;
static Str conn_err_text;

static void
conn_feed(FakeConn *f, u8 *b, Size n, Size no)
{
	ASSERT(n <= SIZEOF(f->srv));
	memcpy(f->srv, b, (size_t)n);
	f->slen = n;
	f->sidx = 0;
	f->reply_no = no;
}

// The reply to client command `cmd` (0 is the greeting); `extra` follows it
// on the next read, so a change fact can arrive only after that reply.
static void
conn_script(Size slot, Size cmd, Str bytes, bool extra)
{
	ASSERT(slot < FC_SLOTS && cmd < FC_REPLIES && bytes.len < FC_REPLY);
	FakeConn *f = &fcons[slot];
	u8 (*dst)[FC_REPLY] = extra ? f->extra : f->reply;
	Size *len = extra ? f->extra_len : f->reply_len;
	memcpy(dst[cmd], bytes.s, (size_t)bytes.len);
	len[cmd] = bytes.len;
}

static void
conn_reply(Size slot, Size cmd, Str bytes)
{
	conn_script(slot, cmd, bytes, false);
}

static void
conn_extra(Size slot, Size cmd, Str bytes)
{
	conn_script(slot, cmd, bytes, true);
}

static void
conn_eof_after(Size slot, Size cmd)
{
	ASSERT(slot < FC_SLOTS && cmd < FC_REPLIES);
	fcons[slot].eof_pending = true;
	fcons[slot].eof_after = cmd;
}

static void
conn_fail_on(Size slot)
{
	ASSERT(slot < FC_SLOTS);
	conn_fail_at = slot;
	fcons[slot].err = S("cannot start TLS connection");
}

static Str
conn_cli(Size slot)
{
	return (Str){ fcons[slot].cli, fcons[slot].clen };
}

static Str
os_log_stamp(u8 *buf, Size n)
{
	(void)buf; (void)n;
	return S("00:00:00.000");
}

static OsIo
os_write(int fd, u8 *buf, Size len, u32 flags)
{
	(void)flags;
	if (write_fail || caplen[fd]+len+1 > CAPSIZE) {
		return (OsIo){ .err = OS_IO_ERR };
	}
	memcpy(cap[fd]+caplen[fd], buf, (size_t)len);
	caplen[fd] += len;
	cap[fd][caplen[fd]] = '\0';
	return (OsIo){ .err = OS_IO_OK, .n = len };
}

static OsIo
os_read(int fd, u8 *buf, Size len)
{
	if (fd == PASSFD) {
		if (pass_pos >= pass_text.len || len < 1) {
			return (OsIo){ .err = OS_IO_EOF };
		}
		buf[0] = pass_text.s[pass_pos++];
		return (OsIo){ .err = OS_IO_OK, .n = 1 };
	}
	if (sig_eof) {
		return (OsIo){ .err = OS_IO_EOF };
	}
	if (sighead >= siglen || len < 1) {
		return (OsIo){ .err = OS_IO_AGAIN };
	}
	buf[0] = sigbuf[sighead++];
	if (fd == SIGFD && norder < SIZEOF(order)) {
		order[norder++] = 1;
	}
	return (OsIo){ .err = OS_IO_OK, .n = 1 };
}

static void
os_close(int fd)
{
	(void)fd;
}

// A scripted implicit-TLS transport: replies are fed after the matching client
// write, and a fake fd is ready when a reply, EOF or a pending write exists.
static bool
conn_connect(Conn *c, Str host, u16 port, Arena scratch, ConnTls *tls_slot)
{
	(void)host;
	(void)port;
	(void)scratch;
	ASSERT(tls_slot != NULL); // the daemon must hand each connection a slot
	ASSERT(ncon < FC_SLOTS);
	Size slot = ncon++;
	conn_tls[slot] = tls_slot;
	FakeConn *f = &fcons[slot];
	conn_at[slot] = loop_ms;
	f->fd = FC_BASE + (int)slot;
	*c = (Conn){ .fd = f->fd, .kind = CONN_TLS, .impl = f };
	if (slot == conn_fail_at) {
		f->fd = -1;
		c->fd = -1;
		return false;
	}
	if (f->reply_len[0] > 0) {
		conn_feed(f, f->reply[0], f->reply_len[0], 0);
	}
	return true;
}

static OsIo
conn_read(Conn *c, u8 *buf, Size len)
{
	FakeConn *f = c->impl;
	ASSERT(f != NULL);
	if (len == 0) {
		return (OsIo){ .err = OS_IO_OK };
	}
	if (f->sidx >= f->slen) {
		return (OsIo){ .err = f->eof ? OS_IO_EOF : OS_IO_AGAIN };
	}
	Size n = MIN(len, f->slen - f->sidx);
	memcpy(buf, f->srv + f->sidx, (size_t)n);
	f->sidx += n;
	if (f->sidx >= f->slen) {
		Size no = f->reply_no;
		if (no < FC_REPLIES && f->extra_len[no] > 0 && !f->extra_sent[no]) {
			f->extra_sent[no] = true;
			conn_feed(f, f->extra[no], f->extra_len[no], no);
		} else if (f->eof_pending && no == f->eof_after) {
			f->eof = true;
		}
	}
	return (OsIo){ .err = OS_IO_OK, .n = n };
}

static OsIo
conn_write(Conn *c, u8 *buf, Size len)
{
	FakeConn *f = c->impl;
	ASSERT(f != NULL);
	if (f->clen + len + 1 > SIZEOF(f->cli)) {
		return (OsIo){ .err = OS_IO_ERR };
	}
	memcpy(f->cli + f->clen, buf, (size_t)len);
	f->clen += len;
	f->cli[f->clen] = '\0';
	if (norder < SIZEOF(order)) {
		order[norder++] = 3;
	}
	if (len > 0 && f->clen >= 2 &&
	    f->cli[f->clen-2] == '\r' && f->cli[f->clen-1] == '\n') {
		Size cmd = ++f->ncmd;
		if (cmd < FC_REPLIES && f->reply_len[cmd] > 0) {
			conn_feed(f, f->reply[cmd], f->reply_len[cmd], cmd);
		}
	}
	return (OsIo){ .err = OS_IO_OK, .n = len };
}

static void
conn_close(Conn *c)
{
	++nconn_close;
	if (c->impl) {
		((FakeConn *)c->impl)->fd = -1;
		c->impl = NULL;
	}
	c->fd = -1;
}

static u8
conn_want(const Conn *c, bool write_pending)
{
	(void)c;
	return write_pending ? OS_WRITE : 0;
}

static i64
conn_next_ms(const Conn *c, i64 now)
{
	(void)c;
	(void)now;
	return -1;
}

static Str
conn_err(const Conn *c)
{
	FakeConn *f = c->impl;
	return f ? f->err : (Str){0};
}

static i64
os_now_ms(void)
{
	return loop_ms;
}

static int
os_poll(OsPoll *set, Size n, i64 timeout_ms)
{
	(void)n;
	++polls;
	if (n == 0) {
		loop_ms += (timeout_ms > 0) ? timeout_ms : 0;
		return 0;
	}
	for (Size i = 0; i < n; ++i) {
		if (set[i].fd == PASSFD) {
			set[i].rev = OS_READ;
			return 1;
		}
	}
	Size ready = 0;
	for (Size i = 0; i < n; ++i) {
		if (set[i].fd == WATCH_FD && watch_ready) {
			set[i].rev = OS_READ;
			++ready;
		} else if (set[i].fd >= FC_BASE && set[i].fd < FC_BASE + FC_SLOTS) {
			FakeConn *f = &fcons[set[i].fd - FC_BASE];
			if (f->sidx < f->slen || f->eof || (set[i].ev & OS_WRITE)) {
				set[i].rev = OS_READ | OS_WRITE;
				++ready;
			}
		}
	}
	poll_timeout = timeout_ms;
	// a broken loop must fail the test instead of spinning in it
	if (polls > POLL_GIVEUP || poll_err) {
		return OS_POLL_ERR;
	}
	if (poll_intr > 0) {
		--poll_intr;
		return OS_POLL_INTR;
	}
	for (Size i = 0; i < ndirty_polls; ++i) {
		if (dirty_polls[i] == polls && child_daemon) {
			child_daemon->dirty = true;
		}
	}
	for (Size i = 0; i < nscripts; ++i) {
		if (sig_poll[i] == polls) {
			sig_clear();
			for (Size k = 0; k < sig_nbytes[i]; ++k) {
				sig_push(sig_bytes[i][k]);
			}
			if (POLL_SIG < n) {
				set[POLL_SIG].rev = OS_READ;
				++ready;
			}
		}
	}
	for (Size i = 0; i < nev_sigs; ++i) {
		EvSig *e = &ev_sigs[i];
		if (!e->done && spawns >= e->spawns && waits >= e->waits) {
			e->done = true;
			sig_push(e->byte);
		}
	}
	if (sig_eof || sighead < siglen) {
		if (POLL_SIG < n) {
			set[POLL_SIG].rev = OS_READ;
			++ready;
		}
	}
	if (ready > 0) {
		return (int)ready;
	}
	loop_ms += (timeout_ms > 0) ? timeout_ms : 0;
	return 0;
}

static int
os_signal_init(void)
{
	return signal_fail ? -1 : SIGFD;
}

static OsCmd
os_cmd_build(Arena *a, Strs cmd)
{
	(void)a;
	OsCmd ret = {0};
	// the /bin/sh argv belongs to pass-test; this suite records daemon commands
	if (cmd.len == 3 && str_eq(cmd.data[0], S("/bin/sh")) &&
		str_eq(cmd.data[1], S("-c"))) {
		static Strs pass_cmd;
		pass_cmd = cmd;
		ret.argv = &pass_cmd;
		return ret;
	}
	ASSERT(nbuilt < SIZEOF(built));
	built[nbuilt++] = cmd;
	ret.argv = &built[nbuilt-1];
	return ret;
}

static OsSpawn
os_spawn(OsCmd cmd)
{
	spawn_at[spawns] = loop_ms;
	++spawns;
	if (!cmd.capture) {
		child_reaped = false;
	}
	if (spawn_fail) {
		return (OsSpawn){ .pid = -1, .fd = -1 };
	}
	return (OsSpawn){ .pid = cmd.capture ? PASS_PID : FAKE_PID,
		.fd = cmd.capture ? PASSFD : -1 };
}

static OsWait
os_wait(OsPid pid)
{
	OsWait ret = {0};
	++waits;
	if (pid == PASS_PID) {
		++pass_waits;
		ret.reaped = true;
		return ret;
	}
	if (reap_fails > 0) {
		--reap_fails;
		return ret;
	}
	if (!child_reap || child_reaped || waits > SIZEOF(statuses)) {
		return ret;
	}
	child_reaped = true;
	int status = nstatuses ? statuses[waits-1] : child_status;
	ret.reaped = true;
	if (WIFEXITED(status)) {
		ret.code = WEXITSTATUS(status);
	} else if (WIFSIGNALED(status)) {
		ret.signaled = true;
		ret.code = 128 + WTERMSIG(status);
	} else {
		ret.code = status;
	}
	return ret;
}

static TlsSlots
tls_init(Out *eout, Str ca_file, Arena *mem, Size n)
{
	(void)eout;
	(void)mem;
	tls_ca_seen = ca_file;
	TlsSlots r = {0};
	ASSERT(n <= FC_SLOTS);
	r.slots = fake_tls; // the real one hands out one distinct slot per mailbox
	r.ok = true;
	return r;
}

static void
os_kill(OsPid pid, OsSignal sig)
{
	if (pid == PASS_PID) {
		return; // the password child is pass-test's business
	}
	ASSERT(nkills < SIZEOF(kill_log));
	kill_log[nkills++] = (KillRec){ pid, sig };
}

// No app case opens a watcher: the local watch is inert behind its seam.
static OsWatchInit
os_watch_init(void)
{
	return (OsWatchInit){ .fd = -1, .err = S("watcher unavailable") };
}

static OsWatchAdd
os_watch_add(int fd, Str path, bool follow)
{
	(void)fd;
	(void)path;
	(void)follow;
	return (OsWatchAdd){ .wd = -1, .err = S("watcher unavailable") };
}

static void
os_watch_rm(int fd, int wd)
{
	(void)fd;
	(void)wd;
}

static Size
os_watch_read(int fd, OsWatchEvent *ev, Size max)
{
	(void)fd;
	(void)ev;
	(void)max;
	if (norder < SIZEOF(order)) {
		order[norder++] = 2;
	}
	return 0;
}

static void
os_watch_close(int fd)
{
	(void)fd;
}

static void
sig_clear(void)
{
	sighead = siglen = 0;
}

static void
sig_push(u8 b)
{
	ASSERT(siglen < SIZEOF(sigbuf));
	sigbuf[siglen++] = b;
}

static void
script_bytes(Size poll, const u8 *b, Size n)
{
	ASSERT(nscripts < NSCRIPTS && n <= 2);
	sig_poll[nscripts] = poll;
	sig_nbytes[nscripts] = n;
	memcpy(sig_bytes[nscripts], b, (size_t)n);
	++nscripts;
}

static void
script_sig(Size poll, u8 b)
{
	script_bytes(poll, &b, 1);
}

static void
script_sig_on(Size min_spawns, Size min_waits, u8 byte)
{
	ASSERT(nev_sigs < SIZEOF(ev_sigs));
	ev_sigs[nev_sigs++] = (EvSig){ min_spawns, min_waits, byte, false };
}

static void
script_dirty(Size poll)
{
	ASSERT(ndirty_polls < NDIRTY);
	dirty_polls[ndirty_polls++] = poll;
}

static bool tty;

static bool
os_isatty(int fd)
{
	(void)fd;
	return tty;
}

_Noreturn static void
os_exit(int status)
{
	for (int fd = 1; fd <= 2; ++fd) {
		FILE *f = (fd == 1) ? stdout : stderr;
		fwrite(cap[fd], 1, (size_t)caplen[fd], f);
	}
	fprintf(stderr, "\n^^^ captured output, exit %d\n", status);
	fflush(NULL);
	_exit(status);
}

////////////// canned config file

// the file every case reads unless it says otherwise: one key of each kind,
// everything else left to the defaults
#define OK_INI \
	"[target:t]\n" \
	"host = imap.example.com\n" \
	"user = u\n" \
	"password_file = /p\n" \
	"maildir = /m\n"

static Str       file_text;
static OsFileErr file_err;

static OsFile
os_read_file(Arena *a, Str path)
{
	(void)a;
	if (str_eq(path, S("/p"))) {
		return (OsFile){ .err = pass_err, .text = pass_text };
	}
	return (OsFile){ .err = file_err, .text = file_text };
}

static bool lock_fail;

static OsLock
os_lock_acquire(Arena scratch, Str dir, Str path, Str channel)
{
	(void)scratch;
	(void)dir;
	(void)path;
	(void)channel;
	if (lock_fail) {
		return (OsLock){ .fd = -1, .err = S("another shiba owns the channel") };
	}
	return (OsLock){ .fd = 3 };
}

static Str
cap_str(int fd)
{
	return (Str){ cap[fd], caplen[fd] };
}

static void
cap_reset(void)
{
	for (int fd = 0; fd <= 2; ++fd) {
		caplen[fd] = 0;
		cap[fd][0] = '\0';
	}
}

// every scripted global back to its default. The signal pipe is preloaded with
// one SIGTERM, so a case that reaches the loop still terminates.
static void
plat_reset(void)
{
	cap_reset();
	loop_ms = 0;
	polls = 0;
	poll_timeout = 0;
	poll_err = false;
	poll_intr = 0;
	sig_eof = false;
	signal_fail = false;
	write_fail = false;
	tty = false;
	sig_clear();
	sig_push(SIGTERM);
	nkills = spawns = waits = 0;
	nbuilt = 0;
	spawn_fail = false;
	child_reap = true;
	child_reaped = false;
	reap_fails = 0;
	child_status = 0;
	nstatuses = 0;
	nscripts = ndirty_polls = 0;
	nev_sigs = 0;
	child_daemon = NULL;
	pass_err = OS_FILE_OK;
	pass_text = S("s3cr3t\n");
	pass_pos = pass_waits = 0;
	file_text = str_from_cstr(OK_INI);
	file_err = OS_FILE_OK;
	tls_ca_seen = (Str){0};
	for (Size i = 0; i < FC_SLOTS; ++i) {
		fcons[i] = (FakeConn){0};
		conn_at[i] = 0;
		fake_tls[i] = (ConnTls *)&tls_tokens[i];
		conn_tls[i] = NULL;
	}
	ncon = 0;
	conn_fail_at = (Size)-1;
	nconn_close = 0;
	watch_ready = false;
	norder = 0;
}

////////////// cases

static const char USAGE_TEXT[] =
	"usage: shiba [OPTIONS] TARGET\n"
	"\n"
	"Options:\n"
	"  -C, --config PATH    configuration file path\n"
	"  -L, --lock-dir DIR   lock directory; overrides config `lock_dir`\n"
	"                       (default ${TMPDIR:-/tmp}/shiba if neither is set)\n"
	"      --log-lvl LVL    comma separated log levels: fatal, error, warn, info, debug, color, all\n"
	"  -h, --help           print this message and exit\n"
	"  -v, --version        print version and exit\n";

static const char VERSION_TEXT[] =
	"shiba v0.2.0\n"
	"Watch IMAP mailboxes and run mbsync when they change.\n"
	"License: public domain (Unlicense) <https://unlicense.org>\n";

#define ARGS(...) (Str []){ __VA_ARGS__ }, ARRLEN((Str []){ __VA_ARGS__ })

typedef struct {
	Str *args;        // command line arguments, without the program name
	Size nargs;
	int status;
	char *out;        // exact stdout
	char *err;        // substring of stderr, or NULL
	char *err_not;    // substring that must not appear, or NULL
} TCase;

static const TCase CASES[] = {
	{ ARGS(S("--help")), 0, (char *)USAGE_TEXT, NULL, NULL },
	{ ARGS(S("-h")), 0, (char *)USAGE_TEXT, NULL, NULL },
	{ ARGS(S("--version")), 0, (char *)VERSION_TEXT, NULL, NULL },
	{ ARGS(S("-v")), 0, (char *)VERSION_TEXT, NULL, NULL },
	{ ARGS(S("-C"), S("x"), S("--log-lvl"), S("-info"), S("t")),
		143, (char *)"", NULL, "config file" },
	{ ARGS(S("-C"), S("x"), S("--log-lvl"), S("debug"), S("t")),
		143, (char *)"", "config file: `x`", NULL },
	{ ARGS(S("--log-lvl"), S("all"), S("--bogus")),
		2, (char *)"", "unknown flag", NULL },
	// a usage error is an [ERROR]: `-error` silences it, and `-fatal` has nothing
	// to do with it
	{ ARGS(S("--log-lvl"), S("-error"), S("--bogus")),
		2, (char *)"", NULL, "unknown flag" },
	{ ARGS(S("--log-lvl"), S("-fatal"), S("--bogus")),
		2, (char *)"", "unknown flag", NULL },
	{ ARGS(S("--help=x")), 2, (char *)"", "doesn't accept any argument", NULL },
	{ ARGS(S("--config=")), 2, (char *)"", "config path cannot be empty", NULL },
	{ ARGS(S("--lock-dir=")), 2, (char *)"", "lock dir cannot be empty", NULL },
	{ ARGS(S("-C"), S("x"), S("-L"), S("/l"), S("t")),
		143, (char *)"", NULL, NULL },
	{ ARGS(S("-C"), S("x"), S("-L"), S("rel"), S("t")),
		2, (char *)"", "must be absolute", NULL },
	{ ARGS(S("-C"), S("x"), S("-L"), S("~x"), S("t")),
		2, (char *)"", "must be absolute", NULL },
	{ ARGS(S("--log-lvl"), S("bogus")), 2, (char *)"", "unknown log lvl", NULL },
	{ ARGS(S("--log-lvl=")), 2, (char *)"", "log lvl cannot be empty", NULL },
	{ ARGS(S("--log-lvl"), S("bogus"), S("--bogus")),
		2, (char *)"", "unknown log lvl", "unknown flag" },
	{ ARGS(S("--bogus")), 2, (char *)"", "option `--bogus`: unknown flag", NULL },
	{ NULL, 0, 2, (char *)"", "usage: shiba", NULL },
	{ ARGS(S("")), 2, (char *)"", "usage: shiba", NULL },
	{ ARGS(S("a"), S("b")), 2, (char *)"", "excess argument", NULL },
	{ ARGS(S("--config"), S("x")), 2, (char *)"", "usage: shiba", NULL },
	{ ARGS(S("t")), 143, (char *)"", NULL, NULL },
	{ ARGS(S("--log-lvl"), S("debug"), S("t")),
		143, (char *)"", "target: `t`", NULL },
	{ ARGS(S("--"), S("t")), 143, (char *)"", NULL, NULL },
};

static u8 mem[1 << 20];
static u8 sec[PASS_MAX];
static int cases, failures;

static bool
contains(Str hay, char *needle)
{
	return strstr((char *)hay.s, needle) != NULL;
}

static void
run_case(const TCase *c, int i)
{
	Str want_out = str_from_cstr(c->out);
	AppCtx ctx = {0};

	plat_reset();
	memset(mem, 0x55, sizeof(mem));
	ctx.mem = arena_create(mem, SIZEOF(mem));
	ctx.secure = (Str){ sec, SIZEOF(sec) };
	ctx.env.HOME = str_from_cstr("/h"); // a case that needs no config path

	int status = shiba_run(&ctx, c->args, c->nargs);
	Str out = cap_str(1), err = cap_str(2);
	++cases;

	if (status == c->status && str_eq(out, want_out) &&
	    (c->err == NULL || contains(err, c->err)) &&
	    (c->err_not == NULL || !contains(err, c->err_not))) {
		return;
	}
	++failures;
	fprintf(stderr, "FAIL case %d:", i);
	for (Size k = 0; k < c->nargs; ++k) {
		fprintf(stderr, " %.*s", (int)c->args[k].len, (char *)c->args[k].s);
	}
	fprintf(stderr,
		"\n  status %d want %d"
		"\n  stdout \"%.*s\" want \"%s\""
		"\n  stderr \"%.*s\" want \"%s\" not \"%s\"\n",
		status, c->status,
		(int)out.len, (char *)out.s, c->out,
		(int)err.len, (char *)err.s,
		c->err ? c->err : "", c->err_not ? c->err_not : "");
}

// a failed write must still yield a nonzero status
static void
run_write_failures(void)
{
	static const struct {
		Str  args[1];
		char *name;
		int  status; // 0 becomes 1, but a usage error stays 2
	} WRITE_CASES[] = {
		{ { SC("--help") },  "--help",  1 },
		{ { SC("--bogus") }, "--bogus", 2 },
	};

	for (int i = 0; i < ARRLEN(WRITE_CASES); ++i) {
		AppCtx ctx = {0};
		plat_reset();
		memset(mem, 0x55, sizeof(mem));
		ctx.mem = arena_create(mem, SIZEOF(mem));
		ctx.secure = (Str){ sec, SIZEOF(sec) };
		write_fail = true;
		int status = shiba_run(&ctx, (Str *)WRITE_CASES[i].args, 1);
		write_fail = false;
		++cases;

		if (status == WRITE_CASES[i].status) {
			continue;
		}
		fprintf(stderr, "FAIL write failure: `%s` status %d want %d\n",
			WRITE_CASES[i].name, status, WRITE_CASES[i].status);
		++failures;
	}
}

// the log is colorized only on a tty whose environment has no $NO_COLOR
static void
run_color_cases(void)
{
	static const struct {
		char *NO_COLOR; // NULL is an unset variable
		bool  want;
	} COLOR_CASES[] = {
		{ NULL, true },
		{ "",   true },
		{ "1",  false },
	};
	Str args[] = { SC("t") };

	for (int i = 0; i < ARRLEN(COLOR_CASES); ++i) {
		AppCtx ctx = {0};
		plat_reset();
		memset(mem, 0x55, sizeof(mem));
		ctx.mem = arena_create(mem, SIZEOF(mem));
		ctx.secure = (Str){ sec, SIZEOF(sec) };
		ctx.env.HOME = str_from_cstr("/h");
		ctx.env.NO_COLOR = str_from_cstr(COLOR_CASES[i].NO_COLOR);

		tty = true;
		int status = shiba_run(&ctx, args, ARRLEN(args));
		tty = false;
		++cases;

		bool color = contains(cap_str(2), "\033[1;"); // any colorized level
		if (status == 143 && color == COLOR_CASES[i].want) {
			continue;
		}
		fprintf(stderr, "FAIL color case %d: status %d, color %d want %d\n",
			i, status, color, COLOR_CASES[i].want);
		++failures;
	}
}

// `-C` wins, then $XDG_CONFIG_HOME, then $HOME; neither means no path at all
static void
run_path_cases(void)
{
	static const struct {
		Str   args[5];
		Size  nargs;
		char *xdg;  // NULL is an unset variable, "" a set and empty one
		char *home;
		char *want; // the expected path, or NULL for an error
		char *err;  // the expected error when want is NULL
	} PATH_CASES[] = {
		{ { SC("-C"), SC("x"), SC("t") }, 3,
			"/x", "/h", "x", NULL },
		{ { SC("--log-lvl"), SC("debug"), SC("t") }, 3,
			"/x", "/h", "/x/shiba/shiba.conf", NULL },
		{ { SC("--log-lvl"), SC("debug"), SC("t") }, 3,
			"", "/h", "/h/.config/shiba/shiba.conf", NULL },
		{ { SC("--log-lvl"), SC("debug"), SC("t") }, 3,
			"rel", "/h", NULL, "$XDG_CONFIG_HOME must be absolute" },
		{ { SC("-C"), SC("x"), SC("--log-lvl"), SC("debug"), SC("t") }, 5,
			"rel", "/h", "x", NULL },
		{ { SC("--log-lvl"), SC("debug"), SC("t") }, 3,
			NULL, "/h", "/h/.config/shiba/shiba.conf", NULL },
		{ { SC("--log-lvl"), SC("debug"), SC("t") }, 3,
			NULL, "", NULL, NULL },
		{ { SC("--log-lvl"), SC("debug"), SC("t") }, 3,
			NULL, NULL, NULL, NULL },
		{ { SC("-C"), SC("~/c"), SC("--log-lvl"), SC("debug"), SC("t") }, 5,
			"/x", "/h", "/h/c", NULL },
		{ { SC("-C"), SC("~/c"), SC("--log-lvl"), SC("debug"), SC("t") }, 5,
			"/x", NULL, NULL,
			"cannot expand `~/c`: $HOME is unset or not absolute" },
		{ { SC("-C"), SC("~/c"), SC("--log-lvl"), SC("debug"), SC("t") }, 5,
			"/x", "rel", NULL,
			"cannot expand `~/c`: $HOME is unset or not absolute" },
	};

	for (int i = 0; i < ARRLEN(PATH_CASES); ++i) {
		AppCtx ctx = {0};
		plat_reset();
		memset(mem, 0x55, sizeof(mem));
		ctx.mem = arena_create(mem, SIZEOF(mem));
		ctx.secure = (Str){ sec, SIZEOF(sec) };
		ctx.env.XDG_CONFIG_HOME = str_from_cstr(PATH_CASES[i].xdg);
		ctx.env.HOME = str_from_cstr(PATH_CASES[i].home);

		int status = shiba_run(&ctx, (Str *)PATH_CASES[i].args, PATH_CASES[i].nargs);
		++cases;

		Str err = cap_str(2);
		char buf[256];
		if (PATH_CASES[i].want) {
			snprintf(buf, sizeof(buf), "config file: `%s`", PATH_CASES[i].want);
			if (status == 143 && contains(err, buf)) {
				continue;
			}
		} else if (status == 2 && contains(err, PATH_CASES[i].err
				? PATH_CASES[i].err : "cannot find the config file")) {
			continue;
		}
		fprintf(stderr, "FAIL path case %d: status %d, stderr \"%.*s\"\n",
			i, status, (int)err.len, (char *)err.s);
		++failures;
	}
}

// the config file itself: a good one, one with a warning, a bad one, an empty
// one (so no target at all), and one the platform cannot read
static void
run_config_cases(void)
{
	static const struct {
		Str       ini;
		OsFileErr err;
		int       status;
		char     *has[2]; // substrings the log must hold
		char     *not;     // one it must not
	} CFG_CASES[] = {
		{ SC(OK_INI), OS_FILE_OK, 143, { "watching channel `t`" }, "/p" },
		{ SC("[target:t]\nhost = h\nuser = u\npassword_command = gpg -d "
		     "SECRET.gpg\nmaildir = /m\n"), OS_FILE_OK, 143,
			{ "password: command" }, "SECRET" },
		{ SC("[foo]\n" OK_INI), OS_FILE_OK, 143, {
			"x:1: ignoring section `[foo]`: unknown section type" }, NULL },
		{ SC("[general]\nbogus = 1\n"), OS_FILE_OK, 2, {
			"x:2: unknown key `bogus`" }, NULL },
		{ SC(""), OS_FILE_OK, 2, { "unknown target `t`" }, "x:0:" },
		{ SC(OK_INI), OS_FILE_OPEN, 2, {
			"cannot read config `x`" }, NULL },
	};
	Str args[] = { SC("-C"), SC("x"), SC("--log-lvl"), SC("debug"), SC("t") };

	for (int i = 0; i < ARRLEN(CFG_CASES); ++i) {
		AppCtx ctx = {0};
		plat_reset();
		memset(mem, 0x55, sizeof(mem));
		ctx.mem = arena_create(mem, SIZEOF(mem));
		ctx.secure = (Str){ sec, SIZEOF(sec) };
		ctx.env.HOME = str_from_cstr("/h");
		file_text = CFG_CASES[i].ini;
		file_err = CFG_CASES[i].err;

		int status = shiba_run(&ctx, args, ARRLEN(args));
		Str err = cap_str(2);
		++cases;

		bool ok = status == CFG_CASES[i].status;
		for (Size k = 0; ok && k < ARRLEN(CFG_CASES[i].has) &&
		                 CFG_CASES[i].has[k] != NULL; ++k) {
			ok = contains(err, CFG_CASES[i].has[k]);
		}
		if (ok && CFG_CASES[i].not != NULL) {
			ok = !contains(err, CFG_CASES[i].not);
		}
		file_text = str_from_cstr(OK_INI); // the valid one, for the rest
		file_err = OS_FILE_OK;
		if (ok) {
			continue;
		}
		fprintf(stderr, "FAIL config case %d: status %d want %d, stderr \"%.*s\"\n",
			i, status, CFG_CASES[i].status, (int)err.len, (char *)err.s);
		++failures;
	}
}

// a `~/` CA file reaches TLS expanded, like the other path-bearing keys
static void
run_ca_file_case(void)
{
	static const struct {
		char *home;
		int   status;
		char *want; // the path TLS sees, NULL when startup fails
	} CA_CASES[] = {
		{ "/h", 143, "/h/ca" },
		{ "rel", 2, NULL },
	};
	for (int i = 0; i < ARRLEN(CA_CASES); ++i) {
		AppCtx ctx = {0};
		plat_reset();
		memset(mem, 0x55, sizeof(mem));
		ctx.mem = arena_create(mem, SIZEOF(mem));
		ctx.secure = (Str){ sec, SIZEOF(sec) };
		ctx.env.HOME = str_from_cstr(CA_CASES[i].home);
		file_text = str_from_cstr(OK_INI "ca_file = ~/ca\n");

		Str args[] = { SC("-C"), SC("x"), SC("t") };
		int status = shiba_run(&ctx, args, ARRLEN(args));
		++cases;
		bool ok = status == CA_CASES[i].status &&
			(CA_CASES[i].want == NULL
				? contains(cap_str(2), "cannot expand `~/ca`")
				: str_eq(tls_ca_seen, str_from_cstr(CA_CASES[i].want)));
		if (ok) {
			continue;
		}
		fprintf(stderr, "FAIL ca file case %d: status %d, TLS CA \"%.*s\"\n",
			i, status, (int)tls_ca_seen.len, (char *)tls_ca_seen.s);
		++failures;
	}
}

// the lock directory: CLI, then config, then ${TMPDIR:-/tmp}/shiba, with `~/`
// expanded to $HOME
static void
run_lock_dir_cases(void)
{
	static const struct {
		char *cli, *cfg, *HOME, *TMPDIR, *want;
		bool ok;
	} LOCK_DIR_CASES[] = {
		{ "/cli", "/cfg", "/h", "/t", "/cli", true },
		{ NULL,    "/cfg", "/h", "/t", "/cfg", true },
		{ NULL,    NULL,   "/h", "/t", "/t/shiba", true },
		{ NULL,    NULL,   "/h", "rel", "/tmp/shiba", true },
		{ NULL,    NULL,   "/h", NULL,  "/tmp/shiba", true },
		{ "~/l",   NULL,   "/h", "/t", "/h/l", true },
		{ NULL,    "~/c",  "/h", "/t", "/h/c", true },
		{ "~/l",   NULL,   NULL, "/t", "~/l", false },
		{ "~/l",   NULL,   "rel", "/t", "~/l", false },
		{ "~x",    NULL,   "/h", "/t", "~x", true },
	};

	for (int i = 0; i < ARRLEN(LOCK_DIR_CASES); ++i) {
		AppCtx ctx = {0};
		Arena a;
		memset(mem, 0x55, sizeof(mem));
		a = arena_create(mem, SIZEOF(mem));
		ctx.env.HOME = LOCK_DIR_CASES[i].HOME
			? str_from_cstr(LOCK_DIR_CASES[i].HOME) : (Str){0};
		ctx.env.TMPDIR = LOCK_DIR_CASES[i].TMPDIR
			? str_from_cstr(LOCK_DIR_CASES[i].TMPDIR) : (Str){0};
		HomeExpand got = lock_dir_resolve(&a, &ctx,
			LOCK_DIR_CASES[i].cli
				? str_from_cstr(LOCK_DIR_CASES[i].cli) : (Str){0},
			LOCK_DIR_CASES[i].cfg
				? str_from_cstr(LOCK_DIR_CASES[i].cfg) : (Str){0});
		++cases;
		if (got.ok == LOCK_DIR_CASES[i].ok &&
		    str_eq(got.path, str_from_cstr(LOCK_DIR_CASES[i].want))) {
			continue;
		}
		fprintf(stderr, "FAIL lock dir case %d: ok %d \"%.*s\" want ok %d \"%s\"\n",
			i, (int)got.ok, (int)got.path.len, (char *)got.path.s,
			(int)LOCK_DIR_CASES[i].ok, LOCK_DIR_CASES[i].want);
		++failures;
	}
}

// a lock failure is exit 1, and it says why only while `fatal` is on: the level
// is the user's, and the status carries the news either way
static void
run_lock_failure(void)
{
	Str quiet[] = { SC("-C"), SC("x"), SC("--log-lvl"), SC("-fatal"), SC("t") };
	Str loud[]  = { SC("-C"), SC("x"), SC("t") };
	Str *argsv[] = { quiet, loud };
	Size nargsv[] = { ARRLEN(quiet), ARRLEN(loud) };
	const bool SAID[2] = { false, true };

	for (int i = 0; i < 2; ++i) {
		AppCtx ctx = {0};
		plat_reset();
		memset(mem, 0x55, sizeof(mem));
		ctx.mem = arena_create(mem, SIZEOF(mem));
		ctx.secure = (Str){ sec, SIZEOF(sec) };
		ctx.env.HOME = str_from_cstr("/h");
		file_text = str_from_cstr(OK_INI);
		file_err = OS_FILE_OK;

		lock_fail = true;
		int status = shiba_run(&ctx, argsv[i], nargsv[i]);
		lock_fail = false;
		++cases;
		Str err = cap_str(2);
		bool said = contains(err, "another shiba owns the channel");
		if (status == 1 && said == SAID[i]) {
			continue;
		}
		fprintf(stderr, "FAIL lock failure %d: status %d, stderr \"%.*s\"\n",
			i, status, (int)err.len, (char *)err.s);
		++failures;
	}
}

////////////// loop cases
// A fatal password load is exit 1; the reason is only said while `fatal` is on.
static void
run_pass_failure(void)
{
	Str loud[] = { SC("-C"), SC("x"), SC("t") };
	Str quiet[] = { SC("-C"), SC("x"), SC("--log-lvl"), SC("-fatal"), SC("t") };
	Str *argsv[] = { loud, quiet };
	Size nargsv[] = { ARRLEN(loud), ARRLEN(quiet) };
	const bool SAID[2] = { true, false };

	for (int i = 0; i < 2; ++i) {
		AppCtx ctx = {0};
		plat_reset();
		memset(mem, 0x55, sizeof(mem));
		ctx.mem = arena_create(mem, SIZEOF(mem));
		ctx.secure = (Str){ sec, SIZEOF(sec) };
		ctx.env.HOME = str_from_cstr("/h");
		file_text = str_from_cstr(OK_INI);
		file_err = OS_FILE_OK;
		pass_err = OS_FILE_OPEN;

		int status = shiba_run(&ctx, argsv[i], nargsv[i]);
		pass_err = OS_FILE_OK;
		++cases;
		Str err = cap_str(2);
		bool said = contains(err, "password file: cannot open");
		if (status == 1 && said == SAID[i] && !contains(err, "s3cr3t") &&
			!contains(err, "/p")) {
			continue;
		}
		fprintf(stderr, "FAIL password failure %d: status %d, stderr \"%.*s\"\n",
			i, status, (int)err.len, (char *)err.s);
		++failures;
	}
}

// A secure-page setup failure is fatal after CLI parsing, so the user's log
// level wins and neither the config nor the password source is read.
static void
run_secure_err(void)
{
	Str loud[] = { SC("-C"), SC("x"), SC("t") };
	Str quiet[] = { SC("-C"), SC("x"), SC("--log-lvl"), SC("-fatal"), SC("t") };
	Str *argsv[] = { loud, quiet };
	Size nargsv[] = { ARRLEN(loud), ARRLEN(quiet) };
	const bool SAID[2] = { true, false };

	for (int i = 0; i < 2; ++i) {
		AppCtx ctx = {0};
		plat_reset();
		memset(mem, 0x55, sizeof(mem));
		ctx.mem = arena_create(mem, SIZEOF(mem));
		ctx.secure = (Str){ sec, SIZEOF(sec) };
		ctx.secure_err = S("cannot lock password memory");
		ctx.env.HOME = str_from_cstr("/h");
		file_text = str_from_cstr(OK_INI);

		int status = shiba_run(&ctx, argsv[i], nargsv[i]);
		++cases;
		Str err = cap_str(2);
		bool said = contains(err, "password memory: cannot lock password memory");
		if (status == 1 && said == SAID[i] && !contains(err, "config file:")) {
			continue;
		}
		fprintf(stderr, "FAIL secure error %d: status %d, stderr \"%.*s\"\n",
			i, status, (int)err.len, (char *)err.s);
		++failures;
	}
}

// One scripted run of `shiba_run` that reaches the loop
typedef struct {
	u8    sigs[2];
	Size  nsigs;
	bool  poll_err, sig_eof, signal_fail;
	int   poll_intr;
	int   status;
	char *has[3];
	char *not;
} LoopCase;

static const LoopCase LOOP_CASES[] = {
	// a termination signal ends the loop with 128 + signo
	{ { SIGTERM }, 1, .status = 143, .has = { "signal 15: shutting down" } },
	{ { SIGINT },  1, .status = 130, .has = { "signal 2: shutting down" } },
	{ { SIGHUP },  1, .status = 129, .has = { "signal 1: shutting down" } },
	// two in one drain: the goodbye is skipped, not waited out
	{ { SIGTERM, SIGTERM }, 2, .status = 143,
		.has = { "signal 15: shutting down" }, .not = "grace period expired" },
	// an interrupted poll goes round and looks again
	{ { SIGTERM }, 1, .poll_intr = 1, .status = 143,
		.has = { "signal 15: shutting down" } },
	// a poll error is fatal: a descriptor fault returns immediately every time
	{ { SIGTERM }, 1, .poll_err = true, .status = 1, .has = { "poll failed" } },
	{ { SIGTERM }, 1, .sig_eof = true, .status = 1,
		.has = { "the signal pipe is closed" } },
	{ { SIGTERM }, 1, .signal_fail = true, .status = 1,
		.has = { "cannot create the signal pipe" }, .not = "watching channel" },
};

static void
run_loop_cases(void)
{
	Str args[] = { SC("-C"), SC("x"), SC("--log-lvl"), SC("debug"), SC("t") };

	for (int i = 0; i < ARRLEN(LOOP_CASES); ++i) {
		const LoopCase *c = &LOOP_CASES[i];
		AppCtx ctx = {0};
		plat_reset();
		memset(mem, 0x55, sizeof(mem));
		ctx.mem = arena_create(mem, SIZEOF(mem));
		ctx.secure = (Str){ sec, SIZEOF(sec) };
		ctx.env.HOME = str_from_cstr("/h");
		file_text = str_from_cstr(OK_INI);
		file_err = OS_FILE_OK;
		sig_clear();
		for (Size k = 0; k < c->nsigs; ++k) {
			sig_push(c->sigs[k]);
		}
		poll_err = c->poll_err;
		poll_intr = c->poll_intr;
		sig_eof = c->sig_eof;
		signal_fail = c->signal_fail;

		int status = shiba_run(&ctx, args, ARRLEN(args));
		Str err = cap_str(2);
		++cases;

		bool ok = (status == c->status);
		for (Size k = 0; ok && k < ARRLEN(c->has) && c->has[k]; ++k) {
			ok = contains(err, c->has[k]);
		}
		if (ok && c->not) {
			ok = !contains(err, c->not);
		}
		if (ok && c->status >= 128) {
			// the startup line comes once, on its own, before the signal
			char *start = strstr((char *)err.s, "watching channel `t`");
			char *sigline = strstr((char *)err.s, "shutting down");
			ok = start && sigline && start < sigline &&
				strstr(start + 1, "watching channel `t`") == NULL;
		}
		if (ok) {
			continue;
		}
		fprintf(stderr, "FAIL loop case %d: status %d want %d, stderr \"%.*s\"\n",
			i, status, c->status, (int)err.len, (char *)err.s);
		++failures;
	}
}

// A component that must be told goodbye: `nopen` is 1 and nothing lowers it, so
// the grace deadline is what ends these two runs.
static void
run_grace_cases(void)
{
	const int WANT[2] = { 143, 143 };
	const bool DOUBLE[2] = { false, true };

	for (int i = 0; i < 2; ++i) {
		AppCtx ctx = {0};
		plat_reset();
		memset(mem, 0x55, sizeof(mem));
		ctx.mem = arena_create(mem, SIZEOF(mem));
		ctx.secure = (Str){ sec, SIZEOF(sec) };
		Out *eout = out_create(&ctx.mem, 2, 1 << 10);
		eout->lvl = LOG_FATAL | LOG_ERROR | LOG_WARN | LOG_INFO;
		sig_clear();
		sig_push(SIGTERM);
		if (DOUBLE[i]) {
			sig_push(SIGTERM);
		}
		Daemon d = { .eout = eout, .sigfd = SIGFD, .tls = fake_tls,
			.tgt = &no_target, .nopen = 1 };

		int status = daemon_loop(&d, ctx.mem);
		Size npolls = polls;
		i64 timeout = poll_timeout;
		Str err = cap_str(2);
		++cases;

		bool ok = (status == WANT[i]) && contains(err, "signal 15: shutting down");
		if (DOUBLE[i]) {
			// the second byte skips the goodbye: one poll, no deadline
			ok = ok && npolls == 1 && timeout == -1 &&
				!contains(err, "grace period expired");
		} else {
			// the loop waits on the deadline, then force-closes
			ok = ok && npolls == 2 && timeout == GRACE_MS &&
				contains(err, "stopping: grace period expired");
		}
		if (ok) {
			continue;
		}
		fprintf(stderr,
			"FAIL grace case %d: status %d, polls %d, timeout %lld, stderr \"%.*s\"\n",
			i, status, (int)npolls, (long long)timeout,
			(int)err.len, (char *)err.s);
		++failures;
	}
}

typedef struct {
	bool spawn_fail, redirty;
	u8 inject[2];
	Size ninject, inject_poll;
	i64 timeout_ms, end_ms;
	int child_status;
	Size waits, nkills, reap_fails;
	OsSignal kills[3];
	char *has[2];
	char *not;
} ChildCase;

static const ChildCase CHILD_CASES[] = {
	{ .redirty = true, .inject = { SIGTERM }, .ninject = 1, .inject_poll = 2,
		.end_ms = KILL_GRACE_MS, .waits = 1,
		.nkills = 2, .kills = { OS_SIG_TERM, OS_SIG_KILL },
			.has = { "sync child: killed with status 0 after " } },
	{ .inject = { 0, SIGTERM }, .ninject = 2, .inject_poll = 2,
			.waits = 1, .has = { "sync child: exited with status 0 after " } },
	{ .spawn_fail = true, .inject = { SIGTERM }, .ninject = 1, .inject_poll = 2,
			.has = { "sync child: cannot start" } },
	{ .inject = { SIGTERM }, .ninject = 1, .inject_poll = 4,
		.timeout_ms = 50, .end_ms = 50 + KILL_GRACE_MS,
		.child_status = SIGTERM, .waits = 1,
		.nkills = 2, .kills = { OS_SIG_TERM, OS_SIG_KILL },
			.has = { "sync child: timed out", "sync child: killed with status 143 after " } },
	{ .inject = { SIGTERM }, .ninject = 1, .inject_poll = 5,
		.timeout_ms = 50, .end_ms = 50 + 2*KILL_GRACE_MS,
		.child_status = SIGTERM, .waits = 2, .reap_fails = 1,
		.nkills = 3, .kills = { OS_SIG_TERM, OS_SIG_KILL, OS_SIG_KILL },
			.has = { "sync child: timed out", "sync child: killed with status 143 after " } },
	{ .inject = { SIGTERM, 0 }, .ninject = 2, .inject_poll = 2,
		.timeout_ms = 1000, .child_status = SIGTERM,
		.waits = 1, .nkills = 1, .kills = { OS_SIG_TERM },
			.has = { "signal 15: shutting down" }, .not = "sync child: timed out" },
};

static void
run_child_cases(void)
{
	for (int i = 0; i < ARRLEN(CHILD_CASES); ++i) {
		const ChildCase *c = &CHILD_CASES[i];
		AppCtx ctx = {0};
		plat_reset();
		memset(mem, 0x55, sizeof(mem));
		ctx.mem = arena_create(mem, SIZEOF(mem));
		ctx.secure = (Str){ sec, SIZEOF(sec) };
		Out *eout = out_create(&ctx.mem, 2, 1 << 10);
		eout->lvl = LOG_FATAL | LOG_ERROR | LOG_WARN | LOG_INFO;
		sig_clear();
		spawn_fail = c->spawn_fail;
		child_status = c->child_status;
		reap_fails = c->reap_fails;
		script_bytes(c->inject_poll, c->inject, c->ninject);
		if (c->redirty) {
			script_dirty(c->inject_poll);
		}
		Daemon d = { .eout = eout, .sigfd = SIGFD, .tls = fake_tls,
			.tgt = &no_target,
			.cmds = { .sync = { .argv = built } },
			.child_timeout_ms = c->timeout_ms, .pending = true };
		child_daemon = &d;

		int status = daemon_loop(&d, ctx.mem);
		Str err = cap_str(2);
		++cases;

		bool ok = (status == 143) && spawns == 1 && waits == c->waits &&
			nkills == c->nkills && loop_ms == c->end_ms &&
			!d.dirty && d.child_pid == 0 && d.nopen == 0 &&
			(!c->spawn_fail || d.pending);
		for (Size k = 0; ok && k < ARRLEN(c->has) && c->has[k]; ++k) {
			ok = contains(err, c->has[k]);
		}
		if (ok && c->not) {
			ok = !contains(err, c->not);
		}
		for (Size k = 0; ok && k < c->nkills; ++k) {
			ok = kill_log[k].pid == FAKE_PID && kill_log[k].sig == c->kills[k];
		}
		if (ok) {
			continue;
		}
		fprintf(stderr,
			"FAIL child case %d: status %d, spawns %d, waits %d, kills %d, ms %lld, stderr \"%.*s\"\n",
			i, status, (int)spawns, (int)waits, (int)nkills,
			(long long)loop_ms, (int)err.len, (char *)err.s);
		++failures;
	}
}

////////////// orchestration policy cases

static void
policy_init(Daemon *d, Out *eout, i64 debounce, i64 max, i64 cooldown,
	i64 backoff, i64 safety, bool pending)
{
	*d = (Daemon){ .eout = eout, .sigfd = SIGFD, .tls = fake_tls,
		.tgt = &no_target,
		.cmds = { .sync = { .argv = built } },
		.child_timeout_ms = 100000,
		.debounce_ms = debounce, .debounce_max_ms = max,
		.cooldown_ms = cooldown, .backoff_base_ms = backoff,
		.backoff_ms = backoff, .safety_net_ms = safety };
	d->pending = pending;
	child_daemon = d;
}

static bool
policy_spawns(Size want, const i64 *at)
{
	if (spawns != want) {
		return false;
	}
	for (Size i = 0; i < want; ++i) {
		if (spawn_at[i] != at[i]) {
			return false;
		}
	}
	return true;
}

static void
policy_fail(int i, int status, Str err, Daemon *d)
{
	fprintf(stderr,
		"FAIL policy case %d: status %d, spawns %d at %lld,%lld,%lld, ms %lld, pending %d, dirty %d, cooldown %d, retry %lld, stderr \"%.*s\"\n",
		i, status, (int)spawns, (long long)spawn_at[0], (long long)spawn_at[1],
		(long long)spawn_at[2], (long long)loop_ms, (int)d->pending,
		(int)d->dirty, (int)d->timers[TIMER_COOLDOWN].armed,
		(long long)d->timers[TIMER_RETRY].due_ms,
		(int)err.len, (char *)err.s);
	++failures;
}

static void
run_policy_cases(void)
{
	AppCtx ctx = {0};
	memset(mem, 0x55, sizeof(mem));
	ctx.mem = arena_create(mem, SIZEOF(mem));
	ctx.secure = (Str){ sec, SIZEOF(sec) };
	Out *eout = out_create(&ctx.mem, 2, 1 << 10);
	eout->lvl = LOG_FATAL | LOG_ERROR | LOG_WARN;
	Daemon d;
	i64 want[8];
	Str err;
	int status;
	bool ok;

	// the first dirty event starts quiet, and only its expiry spawns
	plat_reset();
	sig_clear();
	policy_init(&d, eout, 10, 100, 5, 10, 100, false);
	d.dirty = true;
	script_sig_on(1, 0, 0);
	script_sig_on(0, 1, SIGTERM);
	status = daemon_loop(&d, ctx.mem);
	err = cap_str(2);
	want[0] = 10;
	ok = status == 143 && policy_spawns(1, want) && loop_ms == 10 &&
		err.len == 0;
	++cases;
	if (!ok) {
		policy_fail(0, status, err, &d);
	}

	// repeated events restart quiet; the max deadline still wins
	plat_reset();
	sig_clear();
	policy_init(&d, eout, 20, 25, 5, 10, 10, false);
	d.dirty = true;
	timer_arm(&d.timers[TIMER_SAFETY_NET], 0, d.safety_net_ms);
	script_sig(5, 0);
	script_sig(6, SIGTERM);
	status = daemon_loop(&d, ctx.mem);
	err = cap_str(2);
	want[0] = 35;
	ok = status == 143 && policy_spawns(1, want) && loop_ms == 35 &&
		err.len == 0;
	++cases;
	if (!ok) {
		policy_fail(1, status, err, &d);
	}

	// a dirty event during a run earns one cooldown rerun, without debounce
	plat_reset();
	sig_clear();
	policy_init(&d, eout, 10, 100, 50, 10, 100, false);
	d.dirty = true;
	d.safety_ms = 10;
	timer_arm(&d.timers[TIMER_SAFETY], 0, d.safety_ms);
	script_dirty(3);
	script_sig(4, 0);
	script_sig(10, 0);
	script_sig(11, SIGTERM);
	status = daemon_loop(&d, ctx.mem);
	err = cap_str(2);
	want[0] = 20;
	want[1] = 80;
	ok = status == 143 && policy_spawns(2, want) && loop_ms == 80 &&
		err.len == 0;
	++cases;
	if (!ok) {
		policy_fail(2, status, err, &d);
	}

	// a dirty event after a clean exit still waits out the full cooldown
	plat_reset();
	sig_clear();
	policy_init(&d, eout, 10, 100, 50, 10, 100000, true);
	d.safety_ms = 10;
	timer_arm(&d.timers[TIMER_SAFETY], 0, d.safety_ms);
	script_sig(2, 0);
	script_dirty(3);
	script_sig(8, 0);
	script_sig(9, SIGTERM);
	status = daemon_loop(&d, ctx.mem);
	err = cap_str(2);
	want[0] = 10;
	want[1] = 60;
	ok = status == 143 && policy_spawns(2, want) && loop_ms == 60 &&
		err.len == 0;
	++cases;
	if (!ok) {
		policy_fail(3, status, err, &d);
	}

	// failures double, cap at the safety net, and success resets the delay
	plat_reset();
	sig_clear();
	policy_init(&d, eout, 0, 0, 5, 10, 25, true);
	for (Size i = 0; i < 5; ++i) {
		statuses[i] = (i == 3) ? 0 : 1 << 8;
	}
	nstatuses = 5;
	script_sig_on(1, 0, 0);
	script_sig_on(2, 0, 0);
	script_sig_on(3, 0, 0);
	script_sig_on(4, 0, 0);
	script_dirty(9);
	script_sig_on(5, 0, 0);
	script_sig_on(0, 5, SIGTERM);
	status = daemon_loop(&d, ctx.mem);
	err = cap_str(2);
	want[0] = 0;
	want[1] = 10;
	want[2] = 30;
	want[3] = 55;
	want[4] = 60;
	ok = status == 143 && policy_spawns(5, want) && loop_ms == 60 &&
		d.failures == 1 && d.backoff_ms == 10 &&
		d.timers[TIMER_RETRY].armed && d.timers[TIMER_RETRY].due_ms == 70 &&
		contains(err, "sync child: exited with status 1 after ");
	++cases;
	if (!ok) {
		policy_fail(4, status, err, &d);
	}

	// the safety net is not held back by a retry armed by a failed run
	plat_reset();
	sig_clear();
	policy_init(&d, eout, 0, 0, 0, 1000, 10, true);
	timer_arm(&d.timers[TIMER_SAFETY_NET], 0, 10);
	d.safety_ms = 5;
	timer_arm(&d.timers[TIMER_SAFETY], 0, 5);
	daemon_child_begin(&d, 0);
	statuses[0] = 1 << 8;
	statuses[1] = 1 << 8;
	statuses[2] = 0;
	nstatuses = 3;
	script_sig(2, 0);
	script_sig(6, 0);
	script_bytes(9, (const u8[]){ 0, SIGTERM }, 2);
	status = daemon_loop(&d, ctx.mem);
	err = cap_str(2);
	want[0] = 0;
	want[1] = 10;
	want[2] = 20;
	ok = status == 143 && policy_spawns(3, want) && loop_ms == 20 &&
		!d.timers[TIMER_RETRY].armed;
	++cases;
	if (!ok) {
		policy_fail(5, status, err, &d);
	}

	// a cooldown deadline alone must not start a run before it expires
	plat_reset();
	sig_clear();
	policy_init(&d, eout, 0, 0, 0, 10, 100, true);
	timer_arm(&d.timers[TIMER_COOLDOWN], 0, 20);
	timer_arm(&d.timers[TIMER_SAFETY_NET], 0, 10);
	script_sig(2, SIGTERM);
	status = daemon_loop(&d, ctx.mem);
	err = cap_str(2);
	ok = status == 143 && spawns == 0 && loop_ms == 10;
	++cases;
	if (!ok) {
		policy_fail(6, status, err, &d);
	}
}

static u8 example_ini[1 << 14];

static bool
cmd_eq(Strs got, Str *want, Size n)
{
	if (got.len != n) {
		return false;
	}
	for (Size i = 0; i < n; ++i) {
		if (!str_eq(got.data[i], want[i])) {
			return false;
		}
	}
	return true;
}

static void
run_cmd_case(void)
{
	FILE *f = fopen("etc/example.ini", "rb");
	if (!f) {
		fprintf(stderr, "FAIL built commands: cannot open etc/example.ini\n");
		++failures;
		return;
	}
	Size n = (Size)fread(example_ini, 1, SIZEOF(example_ini), f);
	bool read_ok = n > 0 && !ferror(f);
	fclose(f);
	if (!read_ok) {
		fprintf(stderr, "FAIL built commands: cannot read etc/example.ini\n");
		++failures;
		return;
	}

	AppCtx ctx = {0};
	Str args[] = { SC("-C"), SC("x"), SC("primary") };
	plat_reset();
	memset(mem, 0x55, sizeof(mem));
	ctx.mem = arena_create(mem, SIZEOF(mem));
	ctx.secure = (Str){ sec, SIZEOF(sec) };
	file_text = (Str){ example_ini, n };
	file_err = OS_FILE_OK;

	int status = shiba_run(&ctx, args, ARRLEN(args));
	Str sync[] = { SC("mbsync"), SC("-q"), SC("-c"),
		SC("/home/user/.mbsyncrc"), SC("--"), SC("primary") };
	bool ok = status == 143 && nbuilt == 1 &&
		cmd_eq(built[0], sync, ARRLEN(sync));
	++cases;
	if (!ok) {
		fprintf(stderr, "FAIL built commands: status %d, %d built\n",
			status, (int)nbuilt);
		++failures;
	}

	// both `~/` paths expand from $HOME; without it, startup refuses them
	static char home_ini[] =
		"[target:primary]\nhost = h\nuser = u\npassword_file = /p\n"
		"maildir = ~/Mail\nmbsync_config = ~/.mbsyncrc\n";
	static char cfg_ini[] =
		"[target:primary]\nhost = h\nuser = u\npassword_file = /p\n"
		"maildir = /m\nmbsync_config = ~/.mbsyncrc\n";
	static const struct {
		char *ini, *home, *err;
	} HOME_CASES[] = {
		{ home_ini, "/h", NULL },
		{ home_ini, NULL, "cannot expand `~/Mail`: $HOME is unset or not absolute" },
		{ home_ini, "rel", "cannot expand `~/Mail`: $HOME is unset or not absolute" },
		{ cfg_ini, NULL, "cannot expand `~/.mbsyncrc`: $HOME is unset or not absolute" },
	};
	for (Size i = 0; i < ARRLEN(HOME_CASES); ++i) {
		AppCtx hc = {0};
		Str hargs[] = { SC("-C"), SC("x"), SC("--log-lvl"), SC("debug"),
			SC("primary") };
		plat_reset();
		memset(mem, 0x55, sizeof(mem));
		hc.mem = arena_create(mem, SIZEOF(mem));
		hc.secure = (Str){ sec, SIZEOF(sec) };
		hc.env.HOME = HOME_CASES[i].home
			? str_from_cstr(HOME_CASES[i].home) : (Str){0};
		file_text = str_from_cstr(HOME_CASES[i].ini);
		file_err = OS_FILE_OK;

		int hs = shiba_run(&hc, hargs, ARRLEN(hargs));
		Str err = cap_str(2);
		Str home_sync[] = { SC("mbsync"), SC("-q"), SC("-c"),
			SC("/h/.mbsyncrc"), SC("--"), SC("primary") };
		ok = HOME_CASES[i].err == NULL
			? hs == 143 && nbuilt == 1 &&
			  cmd_eq(built[0], home_sync, ARRLEN(home_sync)) &&
			  contains(err, "maildir: `/h/Mail`")
			: hs == 2 && contains(err, HOME_CASES[i].err);
		++cases;
		if (!ok) {
			fprintf(stderr, "FAIL home case %d: status %d, %d built, stderr \"%.*s\"\n",
				(int)i, hs, (int)nbuilt, (int)err.len, (char *)err.s);
			++failures;
		}
	}
	file_text = str_from_cstr(OK_INI);
}

// one connection per idle entry: the cap is what keeps the poll set, the fd
// budget and the memory table small enough to state
static void
run_cap_case(void)
{
	char ini[1 << 10];
	Size n = (Size)snprintf(ini, sizeof(ini),
		"[target:t]\nhost = h\nuser = u\npassword_file = /p\nmaildir = /m\nidle = ");
	for (int i = 0; i < MAX_CONS + 1; ++i) {
		n += (Size)snprintf(ini+n, sizeof(ini)-(size_t)n, "%sM%d",
			i ? "," : "", i);
	}

	AppCtx ctx = {0};
	Str args[] = { SC("-C"), SC("x"), SC("t") };
	plat_reset();
	memset(mem, 0x55, sizeof(mem));
	ctx.mem = arena_create(mem, SIZEOF(mem));
	ctx.secure = (Str){ sec, SIZEOF(sec) };
	ctx.env.HOME = str_from_cstr("/h");
	file_text = (Str){ (u8 *)ini, n };
	file_err = OS_FILE_OK;

	int status = shiba_run(&ctx, args, ARRLEN(args));
	Str err = cap_str(2);
	++cases;
	if (status == 2 && contains(err, "more than 32 idle mailboxes")) {
		return;
	}
	fprintf(stderr, "FAIL idle cap: status %d, stderr \"%.*s\"\n",
		status, (int)err.len, (char *)err.s);
	++failures;
}

////////////// connection cases

#define CONN_INI \
	"[target:t]\nhost = h\nuser = u\npassword_file = /p\nmaildir = /m\n" \
	"retry_backoff = 1\n"

typedef struct { Size poll; u8 byte; } ConnSig;

static AppCtx conn_ctx;

// Reset before scripting a case: plat_reset clears the canned replies too.
static void
conn_begin(void)
{
	plat_reset();
	sig_clear();
	memset(mem, 0x55, sizeof(mem));
	conn_ctx = (AppCtx){0};
	conn_ctx.mem = arena_create(mem, SIZEOF(mem));
	conn_ctx.secure = (Str){ sec, SIZEOF(sec) };
	conn_ctx.env.HOME = str_from_cstr("/h");
}

static int
conn_run(Str ini, const ConnSig *sigs, Size nsigs)
{
	Str args[] = { SC("-C"), SC("x"), SC("t") };
	file_text = ini;
	file_err = OS_FILE_OK;
	for (Size i = 0; i < nsigs; ++i) {
		script_sig(sigs[i].poll, sigs[i].byte);
	}
	conn_status = shiba_run(&conn_ctx, args, ARRLEN(args));
	conn_err_text = cap_str(2);
	return conn_status;
}

// Run the loop without watch_start: its startup sync would obscure which
// facts came from the connection under test.
static int
conn_daemon_run(const ConnSig *sigs, Size nsigs, i64 safety_net_ms, i64 backoff_ms)
{
	Out *eout = out_create(&conn_ctx.mem, 2, 1 << 10);
	eout->lvl = LOG_FATAL | LOG_ERROR | LOG_WARN | LOG_INFO | LOG_DEBUG;
	Str idle[] = { SC("INBOX") };
	Target tgt = { .idle = idle, .nidle = 1, .host = SC("h"),
		.user = SC("u"), .port = 993, .retry_backoff_ms = backoff_ms,
		.safety_net_ms = safety_net_ms, .debounce_ms = 1000,
		.debounce_max_ms = 10000, .cooldown_ms = 5000,
		.mbsync_timeout_ms = 600000 };
	ConnSlot cons[1] = {0};
	Size nopen = 0;
	Conn conn;
	ASSERT(conn_connect(&conn, tgt.host, tgt.port, conn_ctx.mem, fake_tls[0]));
	cons[0].backoff_ms = tgt.retry_backoff_ms;
	imap_con_start(&cons[0].con, conn, tgt.user, S("s3cr3t"),
		tgt.idle[0], eout, 0);
	cons[0].active = true;
	++nopen;
	Strs argv = {0};
	*vec_push(&argv, &conn_ctx.mem) = S("mbsync");
	*vec_push(&argv, &conn_ctx.mem) = S("-q");
	Cmds cmds = { .sync = os_cmd_build(&conn_ctx.mem, argv) };
	Daemon d = { .eout = eout, .sigfd = SIGFD, .tls = fake_tls,
		.tgt = &tgt, .pass = SC("s3cr3t"), .cons = cons, .ncons = 1,
		.nopen = nopen, .cmds = cmds, .debounce_ms = tgt.debounce_ms,
		.debounce_max_ms = tgt.debounce_max_ms,
		.cooldown_ms = tgt.cooldown_ms, .backoff_base_ms = backoff_ms,
		.backoff_ms = backoff_ms, .safety_net_ms = safety_net_ms,
		.child_timeout_ms = tgt.mbsync_timeout_ms };
	for (Size i = 0; i < nsigs; ++i) {
		script_sig(sigs[i].poll, sigs[i].byte);
	}
	conn_status = daemon_loop(&d, conn_ctx.mem);
	conn_err_text = cap_str(2);
	return conn_status;
}
static void
conn_idle_script(Size slot)
{
	conn_reply(slot, 0, S("* OK ready\r\n"));
	conn_reply(slot, 1, S("a1 OK LOGIN completed\r\n"));
	conn_reply(slot, 2, S("a2 OK [MESSAGES 0] SELECT completed\r\n"));
	conn_reply(slot, 3, S("+ idling\r\n"));
	conn_reply(slot, 4, S("a3 OK IDLE terminated\r\n"));
	conn_reply(slot, 5, S("+ idling again\r\n"));
}

static Size
conn_count(Str hay, Str needle)
{
	Size n = 0;
	for (Size i = 0; i + needle.len <= hay.len; ++i) {
		if (str_match(str_shave_head(hay, i), needle, STR_MATCH_PREFIX)) {
			++n;
		}
	}
	return n;
}

static Size
order_at(u8 what)
{
	for (Size i = 0; i < norder; ++i) {
		if (order[i] == what) {
			return i;
		}
	}
	return norder;
}

static bool
conn_clean(Str err)
{
	return !contains(err, "s3cr3t") && !contains(err, "LOGIN") &&
		!contains(err, "SELECT ") && !contains(err, "EXAMINE ");
}

static void
conn_check(bool ok, int i, char *what)
{
	++cases;
	if (ok) {
		return;
	}
	fprintf(stderr,
		"FAIL connection case %d: %s (status %d, polls %d, spawns %d, ncon %d)\n",
		i, what, conn_status, (int)polls, (int)spawns, (int)ncon);
	++failures;
}

static void
run_login_limit_case(void)
{
	static u8 quotes[PASS_MAX];
	memset(quotes, '"', SIZEOF(quotes));
	conn_begin();
	pass_text = (Str){ quotes, PASS_MAX };
	int status = conn_run(str_from_cstr(OK_INI), NULL, 0);
	Str err = cap_str(2);
	bool ok = status == 2 &&
		contains(err, "LOGIN command is too long") &&
		!contains(err, "watching channel `t`");
	++cases;
	if (ok) {
		return;
	}
	fprintf(stderr, "FAIL login limit: status %d, stderr \"%.*s\"\n",
		status, (int)err.len, (char *)err.s);
	++failures;
}

// two idle entries: two connections, each with its own mailbox
static void
run_conn_open_case(void)
{
	conn_begin();
	for (Size i = 0; i < 2; ++i) {
		conn_idle_script(i);
	}
	const ConnSig sigs[] = { { 5, SIGTERM } };
	Str ini = str_from_cstr(CONN_INI "idle = INBOX,Junk\n");
	int status = conn_run(ini, sigs, ARRLEN(sigs));
	Str err = cap_str(2);
	bool ok = status == 143 && ncon == 2 &&
		conn_tls[0] != NULL && conn_tls[1] != NULL &&
		conn_tls[0] != conn_tls[1] && // each connection gets its own TLS slot
		!contains(err, "grace period expired") &&
		conn_count(err, S("IMAP `INBOX`: connected")) == 1 &&
		conn_count(err, S("IMAP `Junk`: connected")) == 1 &&
		contains(conn_cli(0), "LOGIN \"u\" \"s3cr3t\"\r\n") &&
		contains(conn_cli(0), "EXAMINE \"INBOX\"\r\n") &&
		contains(conn_cli(0), "IDLE\r\n") &&
		contains(conn_cli(1), "EXAMINE \"Junk\"\r\n") &&
		contains(conn_cli(1), "IDLE\r\n") && conn_clean(err);
	conn_check(ok, 0, "two idle connections");
}

// a change while idling: one DONE, one debounced sync, then IDLE again
static void
run_conn_change_case(void)
{
	conn_begin();
	conn_idle_script(0);
	conn_extra(0, 3, S("* 4 EXISTS\r\n"));
	conn_reply(0, 6, S("a4 OK IDLE terminated\r\n"));
	const ConnSig sigs[] = { { 8, 0 }, { 9, 0 }, { 10, SIGTERM } };
	int status = conn_daemon_run(sigs, ARRLEN(sigs), 1200000, 1000);
	Str err = cap_str(2);
	bool ok = status == 143 && spawns == 1 && spawn_at[0] == 1000 &&
		contains(err, "sync child: exited with status 0 after ") &&
		conn_count(conn_cli(0), S("DONE\r\n")) == 2 &&
		conn_count(conn_cli(0), S("IDLE\r\n")) == 2 &&
		conn_count(err, S("IMAP `INBOX`: connected")) == 1 &&
		conn_clean(err);
	conn_check(ok, 1, "change fact while IDLE");
}

// SELECT's EXISTS after a reconnect is a change; a quiet or failed one is not
static void
run_conn_catchup_case(void)
{
	conn_begin();
	conn_reply(0, 0, S("* OK ready\r\n"));
	conn_eof_after(0, 0);
	conn_idle_script(1);
	conn_reply(1, 2, S("* 1 EXISTS\r\na2 OK SELECT completed\r\n"));
	const ConnSig sigs[] = { { 9, 0 }, { 10, SIGTERM } };
	int status = conn_daemon_run(sigs, ARRLEN(sigs), 1200000, 1000);
	Str err = cap_str(2);
	bool ok = status == 143 && spawns == 1 &&
		contains(err, "sync child: exited with status 0 after ") &&
		contains(err, "connection closed") &&
		conn_count(err, S("IMAP `INBOX`: connected")) == 1 &&
		conn_clean(err);
	conn_check(ok, 2, "SELECT EXISTS on reconnect");

	conn_begin();
	conn_reply(0, 0, S("* OK ready\r\n"));
	conn_eof_after(0, 0);
	conn_idle_script(1);
	const ConnSig quiet[] = { { 8, SIGTERM } };
	status = conn_daemon_run(quiet, ARRLEN(quiet), 1200000, 1000);
	err = cap_str(2);
	ok = status == 143 && spawns == 0 && ncon == 2 &&
		!contains(err, "sync child") && conn_clean(err);
	conn_check(ok, 3, "quiet reconnect");

	conn_begin();
	conn_reply(0, 0, S("* OK ready\r\n"));
	conn_eof_after(0, 0);
	conn_fail_on(1);
	const ConnSig failed[] = { { 4, SIGTERM } };
	status = conn_daemon_run(failed, ARRLEN(failed), 1200000, 1000);
	err = cap_str(2);
	ok = status == 143 && spawns == 0 && ncon >= 2 &&
		contains(err, "cannot start TLS connection") && conn_clean(err);
	conn_check(ok, 4, "failed reconnect");
}

// a successful reconnect is announced like the first connection
static void
run_conn_reconnect_log_case(void)
{
	conn_begin();
	conn_idle_script(0);
	conn_eof_after(0, 4);
	conn_idle_script(1);
	const ConnSig sigs[] = { { 12, SIGTERM } };
	int status = conn_daemon_run(sigs, ARRLEN(sigs), 1200000, 1000);
	Str err = cap_str(2);
	bool ok = status == 143 && ncon == 2 &&
		conn_count(err, S("connection closed")) == 1 &&
		conn_count(err, S("IMAP `INBOX`: connected")) == 2 &&
		conn_clean(err);
	conn_check(ok, 15, "connected log on reconnect");
}

// EOF doubles the delay up to the safety net; a past-SELECT state resets it
static void
run_conn_backoff_case(void)
{
	conn_begin();
	conn_reply(0, 0, S("* OK ready\r\n"));
	conn_eof_after(0, 0);
	conn_reply(1, 0, S("* OK ready\r\n"));
	conn_eof_after(1, 0);
	conn_idle_script(2);
	conn_eof_after(2, 3);
	conn_reply(3, 0, S("* OK ready\r\n"));
	const ConnSig sigs[] = { { 13, SIGTERM } };
	Str ini = str_from_cstr(CONN_INI "safety_net_interval = 2\n");
	int status = conn_daemon_run(sigs, ARRLEN(sigs), 2000, 1000);
	Str err = cap_str(2);
	bool ok = status == 143 && ncon == 4 && conn_at[0] == 0 &&
		conn_at[1] == 1000 && conn_at[2] == 3000 && conn_at[3] == 5000 &&
		conn_clean(err);
	conn_check(ok, 5, "capped backoff and reset");
}

// a rejected LOGIN is permanent: no retry, and the signal still exits 143
static void
run_conn_permanent_case(void)
{
	conn_begin();
	conn_reply(0, 0, S("* OK ready\r\n"));
	conn_reply(0, 1, S("a1 NO login rejected\r\n"));
	const ConnSig sigs[] = { { 4, SIGTERM } };
	int status = conn_run(str_from_cstr(CONN_INI), sigs, ARRLEN(sigs));
	Str err = cap_str(2);
	bool ok = status == 143 && ncon == 1 &&
		contains(err, "login rejected") && conn_clean(err);
	conn_check(ok, 6, "permanent LOGIN rejection");
}

// a tagged temporary refusal retries: only a plain NO is permanent
static void
run_conn_temp_case(void)
{
	conn_begin();
	conn_reply(0, 0, S("* OK ready\r\n"));
	conn_reply(0, 1, S("a1 NO [UNAVAILABLE] try later\r\n"));
	conn_reply(1, 0, S("* OK ready\r\n"));
	const ConnSig sigs[] = { { 4, SIGTERM } };
	int status = conn_run(str_from_cstr(CONN_INI), sigs, ARRLEN(sigs));
	Str err = cap_str(2);
	bool ok = status == 143 && ncon == 2 &&
		contains(err, "login rejected") && conn_clean(err);
	conn_check(ok, 13, "temporary LOGIN rejection");
}

// backoff resets only after a connection stays in IDLE for the full window
static void
run_conn_stable_case(void)
{
	conn_begin();
	conn_idle_script(0);
	conn_idle_script(1);
	Out *eout = out_create(&conn_ctx.mem, 2, 1 << 10);
	eout->lvl = LOG_FATAL | LOG_ERROR | LOG_WARN | LOG_INFO;
	Str idle[] = { SC("INBOX") };
	Target tgt = { .idle = idle, .nidle = 1, .host = SC("h"),
		.user = SC("u"), .port = 993, .retry_backoff_ms = 1000,
		.safety_net_ms = 1200000 };
	ConnSlot cons[2] = {0};
	Size nopen = 0;
	for (Size i = 0; i < 2; ++i) {
		Conn conn;
		ASSERT(conn_connect(&conn, tgt.host, tgt.port, conn_ctx.mem, fake_tls[i]));
		cons[i].backoff_ms = tgt.retry_backoff_ms;
		imap_con_start(&cons[i].con, conn, tgt.user, S("s3cr3t"),
			tgt.idle[0], eout, 0);
		cons[i].active = true;
		++nopen;
		for (int k = 0; k < 4; ++k) {
			imap_con_ready(&cons[i].con, 0);
		}
		ASSERT(cons[i].con.state == IMAP_CON_IDLE);
	}
	Daemon d = { .eout = eout, .sigfd = SIGFD, .tls = fake_tls,
		.tgt = &tgt, .pass = SC("s3cr3t"), .cons = cons, .ncons = 2,
		.nopen = nopen, .safety_net_ms = tgt.safety_net_ms,
		.backoff_base_ms = tgt.retry_backoff_ms };
	daemon_conn_harvest(&d, 0, 0);
	daemon_conn_harvest(&d, 1, 0);
	bool ok = cons[0].stable_armed && cons[1].stable_armed &&
		cons[0].stable_ms == CONN_STABLE_MS &&
		cons[1].stable_ms == CONN_STABLE_MS;
	cons[0].backoff_ms = 4000;
	cons[0].con.state = IMAP_CON_FAILED;
	daemon_conn_harvest(&d, 0, CONN_STABLE_MS - 1);
	ok = ok && !cons[0].active && cons[0].backoff_ms == 8000 &&
		cons[0].retry_armed;
	cons[1].backoff_ms = 4000;
	daemon_conn_harvest(&d, 1, cons[1].stable_ms);
	ok = ok && cons[1].active && !cons[1].stable_armed &&
		cons[1].backoff_ms == tgt.retry_backoff_ms;
	conn_status = 0;
	conn_err_text = cap_str(2);
	conn_check(ok, 14, "stable IDLE resets backoff");
}

// shutdown: DONE within the grace period, or a second signal / grace expiry
static void
run_conn_shutdown_case(void)
{
	const ConnSig once[] = { { 5, SIGTERM } };
	const ConnSig twice[] = { { 5, SIGTERM }, { 6, SIGTERM } };
	conn_begin();
	conn_idle_script(0);
	int status = conn_run(str_from_cstr(CONN_INI), once, ARRLEN(once));
	Str err = cap_str(2);
	bool ok = status == 143 && nconn_close == 1 &&
		conn_count(conn_cli(0), S("DONE\r\n")) == 1 &&
		!contains(err, "grace period expired") && conn_clean(err);
	conn_check(ok, 7, "graceful DONE");

	conn_begin();
	conn_idle_script(0);
	status = conn_run(str_from_cstr(CONN_INI), twice, ARRLEN(twice));
	err = cap_str(2);
	ok = status == 143 && nconn_close == 1 &&
		!contains(err, "grace period expired") && conn_clean(err);
	conn_check(ok, 8, "second signal force-close");

	conn_begin();
	conn_idle_script(0);
	fcons[0].reply_len[4] = 0;
	status = conn_run(str_from_cstr(CONN_INI), once, ARRLEN(once));
	err = cap_str(2);
	ok = status == 143 && nconn_close == 1 &&
		contains(err, "grace period expired") && conn_clean(err);
	conn_check(ok, 9, "grace expiry force-close");
}

// signal, watcher and connection fds are dispatched in that order
static void
run_conn_order_case(void)
{
	conn_begin();
	script_sig(1, SIGTERM);
	watch_ready = true;
	conn_idle_script(0);
	Out *eout = out_create(&conn_ctx.mem, 2, 1 << 10);
	eout->lvl = LOG_FATAL | LOG_ERROR | LOG_WARN | LOG_INFO;

	Conn conn;
	ASSERT(conn_connect(&conn, S("h"), 993, conn_ctx.mem, fake_tls[0]));
	ConnSlot cons[1] = {0};
	cons[0].backoff_ms = 1000;
	imap_con_start(&cons[0].con, conn, S("u"), S("s3cr3t"),
		S("INBOX"), eout, 0);
	for (int i = 0; i < 4; ++i) {
		imap_con_ready(&cons[0].con, 0);
	}
	ASSERT(cons[0].con.state == IMAP_CON_IDLE);
	imap_con_leave_idle(&cons[0].con, 0);
	cons[0].goodbye = true;
	cons[0].active = true;
	norder = 0;

	static Watch watch;
	watch.fd = WATCH_FD;
	watch.eout = eout;
	Str idle[] = { SC("INBOX") };
	Target tgt = { .idle = idle, .nidle = 1, .host = SC("h"),
		.user = SC("u"), .port = 993, .retry_backoff_ms = 1000 };
	Daemon d = { .eout = eout, .sigfd = SIGFD, .tls = fake_tls,
		.tgt = &tgt, .pass = SC("s3cr3t"), .watch = &watch,
		.cons = cons, .ncons = 1, .nopen = 1,
		.safety_net_ms = 1200000 };
	int status = daemon_loop(&d, conn_ctx.mem);
	Str err = cap_str(2);
	bool ok = status == 143 && order_at(1) < order_at(2) &&
		order_at(2) < order_at(3) &&
		conn_count(conn_cli(0), S("DONE\r\n")) == 1 &&
		!contains(err, "grace period expired") && conn_clean(err);
	conn_status = status;
	conn_err_text = err;
	conn_check(ok, 10, "fixed dispatch order");
}

// a base delay above the safety net is capped on the first retry too
static void
run_conn_cap_backoff_case(void)
{
	conn_begin();
	conn_reply(0, 0, S("* OK ready\r\n"));
	conn_eof_after(0, 0);
	conn_reply(1, 0, S("* OK ready\r\n"));
	conn_eof_after(1, 0);
	const ConnSig sigs[] = { { 5, SIGTERM } };
	int status = conn_daemon_run(sigs, ARRLEN(sigs), 500, 5000);
	Str err = cap_str(2);
	bool ok = status == 143 && ncon >= 2 &&
		conn_at[0] == 0 && conn_at[1] == 500 && conn_clean(err);
	conn_check(ok, 11, "backoff capped on first retry");
}

// a renewal due on the shutdown pass must not close the DONE it just queued
static void
run_conn_renew_stop_case(void)
{
	conn_begin();
	conn_idle_script(0);
	Out *eout = out_create(&conn_ctx.mem, 2, 1 << 10);
	eout->lvl = LOG_FATAL | LOG_ERROR | LOG_WARN | LOG_INFO;
	Conn conn;
	ASSERT(conn_connect(&conn, S("h"), 993, conn_ctx.mem, fake_tls[0]));
	ConnSlot cons[1] = {0};
	cons[0].backoff_ms = 1000;
	imap_con_start(&cons[0].con, conn, S("u"), S("s3cr3t"),
		S("INBOX"), eout, 0);
	cons[0].active = true;
	for (int i = 0; i < 4; ++i) {
		imap_con_ready(&cons[0].con, 0);
	}
	ASSERT(cons[0].con.state == IMAP_CON_IDLE);
	cons[0].con.renew_armed = true;
	cons[0].con.renew_ms = 0;
	Str idle[] = { SC("INBOX") };
	Target tgt = { .idle = idle, .nidle = 1, .host = SC("h"),
		.user = SC("u"), .port = 993, .retry_backoff_ms = 1000 };
	Daemon d = { .eout = eout, .sigfd = SIGFD, .tls = fake_tls,
		.tgt = &tgt, .pass = SC("s3cr3t"), .cons = cons, .ncons = 1,
		.nopen = 1, .safety_net_ms = 1200000 };
	script_sig(1, SIGTERM);
	int status = daemon_loop(&d, conn_ctx.mem);
	Str err = cap_str(2);
	bool ok = status == 143 && nconn_close == 1 &&
		conn_count(conn_cli(0), S("DONE\r\n")) == 1 &&
		!contains(err, "grace period expired") && conn_clean(err);
	conn_check(ok, 12, "renewal waits for DONE on shutdown");
}

static void
run_conn_cases(void)
{
	run_conn_open_case();
	run_conn_change_case();
	run_conn_catchup_case();
	run_conn_backoff_case();
	run_conn_permanent_case();
	run_conn_temp_case();
	run_conn_stable_case();
	run_conn_shutdown_case();
	run_conn_order_case();
	run_conn_cap_backoff_case();
	run_conn_renew_stop_case();
	run_conn_reconnect_log_case();
}

int
main(void)
{
	file_text = str_from_cstr(OK_INI);
	for (int i = 0; i < ARRLEN(CASES); ++i) {
		run_case(&CASES[i], i);
	}
	run_write_failures();
	run_color_cases();
	run_path_cases();
	run_config_cases();
	run_ca_file_case();
	run_lock_dir_cases();
	run_lock_failure();
	run_pass_failure();
	run_login_limit_case();
	run_secure_err();
	run_loop_cases();
	run_grace_cases();
	run_child_cases();
	run_policy_cases();
	run_cap_case();
	run_cmd_case();
	run_conn_cases();

	if (failures) {
		fprintf(stderr, "%d tests, %d failed\n", cases, failures);
		return 1;
	}
	return 0;
}
