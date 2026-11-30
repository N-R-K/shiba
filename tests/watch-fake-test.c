#define _GNU_SOURCE
// Fake-seam unit tests for the cases a real inotify queue cannot force. Only
// core.c and watch.c are included: the watcher's platform API is scripted.
#include "../core.c"
#include "../watch.c"

#include <stdio.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>

static int checks, failures;

static void
check(bool ok, char *what)
{
	++checks;
	if (!ok) {
		++failures;
		fprintf(stderr, "FAIL %s\n", what);
	}
}
////////////// platform stubs

static u8 outbuf[1 << 12];
static Out memout;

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
	if (fd < 0) {
		return (OsIo){ .err = OS_IO_ERR };
	}
	fwrite(buf, 1, (size_t)len, stderr);
	return (OsIo){ .err = OS_IO_OK, .n = len };
}

static OsIo
os_read(int fd, u8 *buf, Size len)
{
	(void)fd;
	(void)buf;
	(void)len;
	return (OsIo){ .err = OS_IO_AGAIN };
}

static void
os_close(int fd)
{
	(void)fd;
}

static i64
os_now_ms(void)
{
	return 0;
}

static int
os_poll(OsPoll *set, Size n, i64 timeout_ms)
{
	(void)set;
	(void)n;
	(void)timeout_ms;
	return 0;
}

static int
os_signal_init(void)
{
	return -1;
}

static bool
os_isatty(int fd)
{
	(void)fd;
	return false;
}

static OsFile
os_read_file(Arena *a, Str path)
{
	(void)a;
	(void)path;
	return (OsFile){ .err = OS_FILE_OPEN };
}

static OsLock
os_lock_acquire(Arena scratch, Str dir, Str path, Str channel)
{
	(void)scratch;
	(void)dir;
	(void)path;
	(void)channel;
	return (OsLock){ .fd = -1 };
}

static OsIo
os_conn_read(OsConn *c, u8 *buf, Size len)
{
	return os_read(c->fd, buf, len);
}

static OsIo
os_conn_write(OsConn *c, u8 *buf, Size len)
{
	return os_write(c->fd, buf, len, OS_WRITE_NONBLOCK);
}

static void
os_conn_close(OsConn *c)
{
	os_close(c->fd);
	c->fd = -1;
}

static u8
os_conn_want(const OsConn *c, bool write_pending)
{
	(void)c;
	return write_pending ? OS_WRITE : OS_READ;
}

static Str
os_conn_err(const OsConn *c)
{
	(void)c;
	return (Str){0};
}

static OsConn
os_conn_open(int fd)
{
	return (OsConn){ .fd = fd, .kind = OS_CONN_PLAIN };
}

static bool
os_conn_connect(OsConn *c, Str host, u16 port, Arena scratch, OsConnTls *slot)
{
	(void)c;
	(void)host;
	(void)port;
	(void)scratch;
	(void)slot;
	return false;
}

_Noreturn static void
os_exit(int status)
{
	fprintf(stderr, "FAIL out of memory, exit %d\n", status);
	_exit(status);
}

////////////// fake watch backend

enum { NEVENTS = 16 };
typedef struct { int wd; OsWatchOp op; bool dir; char name[48]; } FakeEvent;
static FakeEvent queue[NEVENTS];
static Size qhead, qtail, reads, ninit, nrm, last_rm;
static bool read_fail;
static int fake_fd = 77, next_wd = 1;

static void
qpush(int wd, OsWatchOp op, bool dir, char *name)
{
	ASSERT(qtail < NEVENTS);
	queue[qtail] = (FakeEvent){ .wd = wd, .op = op, .dir = dir };
	snprintf(queue[qtail].name, sizeof queue[0].name, "%s", name);
	++qtail;
}

static void
fake_reset(void)
{
	qhead = qtail = reads = ninit = nrm = last_rm = 0;
	next_wd = 1;
	read_fail = false;
}

static int
os_watch_init(void)
{
	++ninit;
	return fake_fd;
}

static int
os_watch_add(int fd, Str path, bool follow)
{
	(void)fd;
	(void)path;
	(void)follow;
	return next_wd++;
}

static void
os_watch_rm(int fd, int wd)
{
	(void)fd;
	last_rm = (Size)wd;
	++nrm;
}

// One event per call: a three-event script is split across three reads.
static Size
os_watch_read(int fd, OsWatchEvent *ev, Size max)
{
	(void)fd;
	ASSERT(max > 0);
	++reads;
	if (read_fail) {
		return (Size)-1;
	}
	if (qhead == qtail) {
		return 0;
	}
	FakeEvent *f = &queue[qhead++];
	*ev = (OsWatchEvent){
		.wd = f->wd, .op = f->op, .dir = f->dir,
		.name = str_from_cstr(f->name),
	};
	return 1;
}

static void
os_watch_close(int fd)
{
	(void)fd;
}

static Str
os_watch_err(void)
{
	return S("fake watcher failure");
}

static const char root_tmpl[] = "/tmp/shiba-fake-XXXXXX";
static char root[PATH_MAX];
static Watch *w;
static bool dirty;

static Str
pathf(char *dst, Str dir, char *name)
{
	int n = snprintf(dst, PATH_MAX, "%.*s/%s", (int)dir.len, (char *)dir.s, name);
	ASSERT(n > 0 && n < PATH_MAX);
	return str_from_cstr(dst);
}

static void
makedir(char *dst, Str dir, char *name)
{
	Str p = pathf(dst, dir, name);
	ASSERT(mkdir((char *)p.s, 0700) == 0);
}

static void
remove_tree(Str path)
{
	int fd = open((char *)path.s, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (fd < 0) {
		unlink((char *)path.s);
		return;
	}
	DIR *dir = fdopendir(fd);
	ASSERT(dir != NULL);
	for (;;) {
		struct dirent *de = readdir(dir);
		if (!de) {
			break;
		}
		Str name = str_from_cstr(de->d_name);
		if (str_eq(name, S(".")) || str_eq(name, S(".."))) {
			continue;
		}
		struct stat st;
		if (fstatat(fd, de->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
			continue;
		}
		char sub[PATH_MAX];
		Str child = pathf(sub, path, de->d_name);
		if (S_ISDIR(st.st_mode)) {
			remove_tree(child);
		} else {
			ASSERT(unlinkat(fd, de->d_name, 0) == 0);
		}
	}
	closedir(dir);
	ASSERT(unlinkat(AT_FDCWD, (char *)path.s, AT_REMOVEDIR) == 0);
}

static void
setup(void)
{
	fake_reset();
	snprintf(root, sizeof root, "%s", root_tmpl);
	ASSERT(mkdtemp(root) != NULL);
	char b[PATH_MAX];
	Str base = str_from_cstr(root);
	makedir(b, base, "new");
	makedir(b, base, "cur");
	makedir(b, base, "tmp");
	makedir(b, base, "aaa-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
	makedir(b, base, "bbb-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
	makedir(b, base, "ccc-cccccccccccccccccccccccccccccccccccccccc");
	w = malloc(sizeof *w);
	ASSERT(w != NULL);
	watch_init(w, &memout, base, &dirty);
}

static void
teardown(void)
{
	if (w) {
		watch_close(w);
		free(w);
		w = NULL;
	}
	remove_tree(str_from_cstr(root));
}

static Size
find_idx(Str path)
{
	for (Size i = 0; i < MAX_WATCH; ++i) {
		WatchSlot *s = &w->slots[i];
		if (s->wd >= 0 && !s->removing &&
		    str_eq(watch_slot_path(w, s), path)) {
			return i;
		}
	}
	return MAX_WATCH;
}

static int
find_wd(Str path)
{
	Size i = find_idx(path);
	return (i == MAX_WATCH) ? -1 : w->slots[i].wd;
}

static int
entry_wd(void)
{
	char b[PATH_MAX];
	return find_wd(pathf(b, str_from_cstr(root), "new"));
}

static void
test_overflow(void)
{
	setup();
	watch_start(w);
	Size base = ninit;
	int wd = entry_wd();
	check(wd > 0, "the fake new has an entry watch");
	dirty = false;
	qpush(wd, OS_WATCH_CREATE, false, "a");
	qpush(0, OS_WATCH_OVERFLOW, false, "");
	qpush(wd, OS_WATCH_CREATE, false, "b");
	watch_drain(w);

	check(dirty, "a change before the overflow was kept");
	check(ninit == base + 1, "an overflow causes exactly one rebuild");
	check(qhead + 1 == qtail, "the drain stops at the overflow");
}

static void
test_unknown_wd(void)
{
	setup();
	watch_start(w);
	Size base = ninit;
	dirty = false;
	qpush(9999, OS_WATCH_DELETE, false, "gone");
	watch_drain(w);
	check(ninit == base + 1, "an unknown watch descriptor rebuilds once");
	check(dirty, "the rebuild marks the channel dirty");
}

static void
test_ignored(void)
{
	setup();
	watch_start(w);
	Size base = ninit;
	char b[PATH_MAX];
	Str path = pathf(b, str_from_cstr(root), "cur");
	Size idx = find_idx(path);
	Size before = (Size)w->n;
	int wd = (idx == MAX_WATCH) ? -1 : w->slots[idx].wd;
	check(wd > 0, "the removed directory was watched");
	watch_remove(w, idx);
	check(last_rm == (Size)wd, "os_watch_rm saw the descriptor");
	dirty = false;
	qpush(wd, OS_WATCH_IGNORED, false, "");
	watch_drain(w);

	check((Size)w->n == before - 1, "its IGNORED frees the slot");
	check(find_wd(path) < 0, "the slot is gone");
	check(ninit == base, "an expected IGNORED does not rebuild");
	check(!dirty, "an expected IGNORED is not a change");
}

static void
test_split_events(void)
{
	setup();
	watch_start(w);
	Size base = ninit;
	int wd = entry_wd();
	check(wd > 0, "new is watched");
	dirty = false;
	qpush(wd, OS_WATCH_CREATE, false, "a");
	qpush(wd, OS_WATCH_MOVE_OUT, false, "a");
	qpush(wd, OS_WATCH_MOVE_IN, false, "a:2,S");
	watch_drain(w);

	check(qhead == qtail, "every scripted event was consumed");
	check(ninit == base, "no rebuild for ordinary events");
	check(dirty, "an entry event dirties the channel");
}

static void
test_pool_exact_fit(void)
{
	Watch *p = malloc(sizeof *p);
	ASSERT(p != NULL);
	watch_init(p, &memout, S(""), &dirty);
	Str got = {0};
	bool overflow = false;

	p->pool = WATCH_PATH_POOL - 7; // 6 bytes plus the terminator
	check(watch_path(p, S(""), S("abcdef"), &got, &overflow),
		"an exact fit succeeds");
	check(got.len == 6 && got.s[6] == 0 && p->pool == WATCH_PATH_POOL,
		"the NUL lands at the pool's last byte");

	p->pool = WATCH_PATH_POOL - 6;
	overflow = false;
	check(!watch_path(p, S(""), S("abcdef"), &got, &overflow),
		"one byte short fails");
	check(overflow && p->pool == WATCH_PATH_POOL - 6,
		"the failed path leaves the tail reusable");

	overflow = false;
	p->pool = WATCH_PATH_POOL - 7;
	check(watch_path(p, S(""), S("abcdef"), &got, &overflow),
		"the tail is reusable after a failure");
	check(got.s[6] == 0, "the reused tail is still NUL terminated");
	free(p);
}

static void
test_pool_exhaustion(void)
{
	setup();
	watch_start(w);
	Size base = ninit;
	int wd = find_wd(str_from_cstr(root));
	check(wd > 0, "the root is watched");
	w->cap = 2; // the rebuild cannot make every Maildir watch fit

	// Deterministic equivalent of a scan of many long paths: fill the pool with
	// them, then let a rescan need one more. Real inotify cannot do this cheaply.
	Str filler = {0};
	bool overflow = false;
	while (WATCH_PATH_POOL - w->pool > 80) {
		watch_path(w, S(""), S("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
			&filler, &overflow);
	}
	while (WATCH_PATH_POOL - w->pool > 16) {
		watch_path(w, S(""), S("0123456789"), &filler, &overflow);
	}
	check(w->pool >= WATCH_PATH_POOL - 27, "the path pool is full");
	dirty = false;
	qpush(wd, OS_WATCH_CREATE, true, "never-reached");
	watch_drain(w);

	check(qhead == qtail, "events after the failed rescan are drained");
	check(w->degraded, "the rebuilt watcher stays degraded under a low cap");
	Size after = ninit;
	w->retry = true;
	watch_tick(w);
	check(ninit == after, "the safety-net tick does not rebuild again");
}

static void
test_watch_loss(void)
{
	setup();
	watch_start(w);
	Size base = ninit;
	int wd = entry_wd();
	check(wd > 0, "the entry watch exists");
	dirty = false;
	qpush(wd, OS_WATCH_IGNORED, false, "");
	watch_drain(w);
	check(ninit == base + 1, "an unexpected IGNORED rebuilds");
	check(dirty, "the rebuild marks the channel dirty");
	teardown();

	setup();
	watch_start(w);
	base = ninit;
	wd = entry_wd();
	dirty = false;
	qpush(wd, OS_WATCH_SELF_MOVE, false, "");
	watch_drain(w);
	check(ninit == base + 1, "a self-move rebuilds");
	check(dirty, "a self-move marks the channel dirty");
	teardown();

	setup();
	watch_start(w);
	base = ninit;
	wd = entry_wd();
	dirty = false;
	qpush(wd, OS_WATCH_UNMOUNT, false, "");
	watch_drain(w);
	check(ninit == base + 1, "an unmount rebuilds");
	check(dirty, "an unmount marks the channel dirty");
	teardown();
}

static void
test_maildir_tmp_recreated(void)
{
	setup();
	watch_start(w);
	Size idx = find_idx(str_from_cstr(root));
	check(idx != MAX_WATCH && w->slots[idx].maildir, "the root is a Maildir");
	Size before = (Size)w->n;
	bool overflow = false;
	watch_rescan(w, &w->slots[idx], S("tmp"), &overflow);
	check((Size)w->n == before, "a Maildir's recreated tmp is not watched");
	teardown();
}

static void
test_read_error(void)
{
	setup();
	watch_start(w);
	Size base = ninit;
	dirty = false;
	read_fail = true;
	watch_drain(w);
	read_fail = false;
	check(ninit == base + 1, "a hard read failure rebuilds the descriptor");
	check(dirty, "a hard read failure marks the channel dirty");
	check(!w->degraded, "the rebuilt watcher is usable again");
}

int
main(void)
{
	memout = out_mem_create(outbuf, sizeof outbuf);
	memout.lvl = 0;

	test_overflow();
	teardown();
	test_unknown_wd();
	teardown();
	test_ignored();
	teardown();
	test_split_events();
	teardown();
	test_pool_exact_fit();
	test_pool_exhaustion();
	teardown();
	test_watch_loss();
	test_maildir_tmp_recreated();
	test_read_error();
	teardown();

	if (failures) {
		fprintf(stderr, "%d fake watch check(s) failed\n", failures);
		return 1;
	}
	return 0;
}
