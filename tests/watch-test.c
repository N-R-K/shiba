#define _DEFAULT_SOURCE
// Real inotify integration for the local watcher. The POSIX layer is the real
// one; only the Maildir trees under /tmp are test fixtures.
#define main shiba_test_main
#include "../main_posix.c"
#undef main
#include <limits.h>

#include <stdio.h>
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

enum { NROOTS = 16, WAIT_MS = 1000, QUIET_MS = 100 };
static char roots[NROOTS][PATH_MAX];
static const char root_tmpl[] = "/tmp/shiba-watch-XXXXXX";
static int nroots;
static Watch *opened[NROOTS];
static int nopened;
static u8 logbuf[1 << 12];
static Out memout;

static Str
new_root(void)
{
	ASSERT(nroots < NROOTS);
	char *p = roots[nroots];
	snprintf(p, PATH_MAX, "%s", root_tmpl);
	ASSERT(mkdtemp(p) != NULL);
	++nroots;
	return str_from_cstr(p);
}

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
makefile(char *dst, Str dir, char *name)
{
	Str p = pathf(dst, dir, name);
	int fd = open((char *)p.s, O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0600);
	ASSERT(fd >= 0);
	ASSERT(write(fd, "x", 1) == 1);
	close(fd);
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
		errno = 0;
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

static WatchKind
watch_kind(Watch *w, Str path)
{
	for (Size i = 0; i < MAX_WATCH; ++i) {
		WatchSlot *s = &w->slots[i];
		if (s->wd >= 0 && !s->removing &&
		    str_eq(watch_slot_path(w, s), path)) {
			return s->kind;
		}
	}
	return WATCH_NONE;
}

static Watch *
watch_open(Str root, bool *dirty)
{
	ASSERT(nopened < NROOTS);
	Watch *w = malloc(sizeof *w);
	ASSERT(w != NULL);
	static u8 wmem[1 << 20];
	static Arena warena;
	if (!warena.beg) {
		warena = arena_create(wmem, (Size)sizeof wmem);
	}
	watch_init(w, &warena, &memout, root, dirty);
	watch_start(w);
	opened[nopened++] = w;
	return w;
}

// Clear the flag, then drain until a change is seen or the deadline passes. A
// negative result is the deterministic "nothing reported" answer.
static bool
collect(Watch *w, bool *dirty, i64 ms)
{
	*dirty = false;
	i64 until = os_now_ms() + ms;
	for (;;) {
		OsPoll p = { .fd = w->fd, .ev = OS_READ };
		int r = (w->fd >= 0) ? os_poll(&p, 1, 20) : 0;
		if (r > 0) {
			watch_drain(w);
		}
		if (*dirty) {
			return true;
		}
		if (os_now_ms() >= until) {
			return false;
		}
	}
}

static void
make_maildir(char *dst, Str parent, char *name)
{
	char b[PATH_MAX];
	Str mail = pathf(dst, parent, name);
	ASSERT(mkdir((char *)mail.s, 0700) == 0);
	makedir(b, mail, "new");
	makedir(b, mail, "cur");
	makedir(b, mail, "tmp");
}

static void
test_flat(void)
{
	bool dirty = false;
	Str root = new_root();
	char b[PATH_MAX], nc[PATH_MAX], cc[PATH_MAX], tc[PATH_MAX];
	makedir(b, root, "new");
	makedir(b, root, "cur");
	makedir(b, root, "tmp");
	Watch *w = watch_open(root, &dirty);

	check(dirty, "startup marks the channel dirty");
	check(w->nmaildirs == 1, "a flat Maildir root is one Maildir");
	check(watch_kind(w, root) == WATCH_GENERIC, "the root is watched");
	check(watch_kind(w, pathf(nc, root, "new")) == WATCH_ENTRY,
		"new is an entry watch");
	check(watch_kind(w, pathf(cc, root, "cur")) == WATCH_ENTRY,
		"cur is an entry watch");
	check(watch_kind(w, pathf(tc, root, "tmp")) == WATCH_NONE,
		"tmp is not watched");
}

static void
test_nested(void)
{
	bool dirty = false;
	Str root = new_root();
	char b[PATH_MAX], c[PATH_MAX], mb[PATH_MAX], nb[PATH_MAX], cb[PATH_MAX];
	makedir(b, root, ".foo");
	Str foo = pathf(b, root, ".foo");
	makedir(c, foo, "bar");
	Str bar = pathf(mb, root, ".foo/bar");
	makedir(b, bar, "new");
	makedir(b, bar, "cur");
	makedir(b, bar, "tmp");
	Watch *w = watch_open(root, &dirty);

	check(w->nmaildirs == 1, "a nested Maildir++ layout is found");
	check(watch_kind(w, pathf(nb, bar, "new")) == WATCH_ENTRY,
		"the nested new is watched");
	check(watch_kind(w, pathf(cb, bar, "cur")) == WATCH_ENTRY,
		"the nested cur is watched");
	check(watch_kind(w, bar) == WATCH_GENERIC,
		"the Maildir root keeps its generic watch");
}

static void
test_maildir_root_children(void)
{
	bool dirty = false;
	Str root = new_root();
	char b[PATH_MAX], c[PATH_MAX], d[PATH_MAX], n[PATH_MAX];
	makedir(b, root, "new");
	makedir(b, root, "cur");
	makedir(b, root, "tmp");
	make_maildir(c, root, ".Sent");
	Str sent = pathf(b, root, ".Sent");
	Str sentnew = pathf(n, sent, "new");
	Watch *w = watch_open(root, &dirty);

	check(w->nmaildirs == 2, "the root and its nested folder are Maildirs");
	check(watch_kind(w, sentnew) == WATCH_ENTRY,
		"a folder below a Maildir root is watched");
	makefile(d, sentnew, "a");
	check(collect(w, &dirty, WAIT_MS),
		"a change in a folder below a Maildir root reports dirty");
}

static void
test_events(void)
{
	bool dirty = false;
	Str root = new_root();
	char bn[PATH_MAX], bc[PATH_MAX], bt[PATH_MAX];
	char b[PATH_MAX], c[PATH_MAX], d[PATH_MAX], e[PATH_MAX];
	makedir(b, root, "new");
	makedir(b, root, "cur");
	makedir(b, root, "tmp");
	Str nw = pathf(bn, root, "new");
	Str cu = pathf(bc, root, "cur");
	Str tm = pathf(bt, root, "tmp");
	Watch *w = watch_open(root, &dirty);

	makefile(b, nw, "a");
	check(collect(w, &dirty, WAIT_MS), "a create in new reports a change");
	Str src = pathf(b, nw, "a");
	Str dst = pathf(c, cu, "a:2,S");
	check(rename((char *)src.s, (char *)dst.s) == 0, "move new to cur");
	check(collect(w, &dirty, WAIT_MS), "a move from new to cur reports a change");
	check(unlink((char *)dst.s) == 0, "delete in cur");
	check(collect(w, &dirty, WAIT_MS), "a delete in cur reports a change");
	makefile(b, cu, "b");
	src = pathf(b, cu, "b");
	dst = pathf(c, cu, "b:2,T");
	check(rename((char *)src.s, (char *)dst.s) == 0, "rename within cur");
	check(collect(w, &dirty, WAIT_MS), "a flag rename within cur reports a change");

	makefile(b, tm, "t");
	Str t = pathf(d, tm, "t");
	int fd = open((char *)t.s, O_WRONLY | O_CLOEXEC);
	check(fd >= 0, "open a tmp file for writing");
	if (fd >= 0) {
		check(write(fd, "x", 1) == 1, "write in tmp");
		close(fd);
	}
	Str t2 = pathf(e, tm, "t2");
	check(rename((char *)t.s, (char *)t2.s) == 0, "rename within tmp");
	check(!collect(w, &dirty, QUIET_MS), "creates, writes and renames in tmp are ignored");
	Str into = pathf(c, nw, "t2");
	check(rename((char *)t2.s, (char *)into.s) == 0, "move tmp to new");
	check(collect(w, &dirty, WAIT_MS), "the final move into new reports once");
}

static void
test_plain_dir(void)
{
	bool dirty = false;
	Str root = new_root();
	char b[PATH_MAX], nb[PATH_MAX], cb[PATH_MAX];
	makedir(b, root, "new");
	makedir(b, root, "cur");
	makefile(b, root, "note");
	Str nw = pathf(nb, root, "new");
	Str cu = pathf(cb, root, "cur");
	makefile(b, nw, "queued");
	makefile(b, cu, "seen");
	Watch *w = watch_open(root, &dirty);

	check(w->nmaildirs == 0, "a new/cur subset is not a Maildir");
	makefile(b, nw, "later");
	check(!collect(w, &dirty, QUIET_MS), "plain directory files do not report changes");
}

static void
test_late_maildir(void)
{
	bool dirty = false;
	Str root = new_root();
	char a[PATH_MAX], b[PATH_MAX], t[PATH_MAX], n[PATH_MAX], c[PATH_MAX];
	Watch *w = watch_open(root, &dirty);

	makedir(a, root, "a");
	check(!collect(w, &dirty, QUIET_MS), "a plain directory does not report");
	Str dir = str_from_cstr(a);
	makedir(b, dir, "new");
	check(!collect(w, &dirty, QUIET_MS), "the first Maildir directory does not report");
	makedir(b, dir, "cur");
	check(!collect(w, &dirty, QUIET_MS), "the second Maildir directory does not report");
	makedir(b, dir, "tmp");
	Str tmpdir = pathf(t, dir, "tmp");
	check(collect(w, &dirty, WAIT_MS), "the third directory completes the Maildir");
	check(watch_kind(w, tmpdir) == WATCH_NONE, "tmp is no longer watched");
	check(watch_kind(w, pathf(n, dir, "new")) == WATCH_ENTRY,
		"new becomes an entry watch");
	check(watch_kind(w, pathf(c, dir, "cur")) == WATCH_ENTRY,
		"cur becomes an entry watch");
	check(w->nmaildirs == 1, "the late Maildir is counted once");
}

static void
test_renamed_maildir(void)
{
	bool dirty = false;
	Str outside = new_root();
	Str root = new_root();
	char m[PATH_MAX], b[PATH_MAX];
	make_maildir(m, outside, "mail");
	Watch *w = watch_open(root, &dirty);
	check(w->nmaildirs == 0, "the watched root starts empty");

	Str src = str_from_cstr(m);
	Str dst = pathf(b, root, "mail");
	check(rename((char *)src.s, (char *)dst.s) == 0, "rename a complete Maildir in");
	check(collect(w, &dirty, WAIT_MS), "a renamed Maildir reports via the parent rescan");
	check(w->nmaildirs == 1, "the renamed Maildir is counted");
}

static void
test_symlinks(void)
{
	bool real_dirty = false, plain_dirty = false, sym_dirty = false;
	Str realroot = new_root();
	Str linkroot = new_root();
	Str outside = new_root();
	Str root = new_root();
	Str root2 = new_root();
	char b[PATH_MAX], c[PATH_MAX], l1[PATH_MAX], l2[PATH_MAX], l3[PATH_MAX];

	makedir(b, realroot, "new");
	makedir(b, realroot, "cur");
	makedir(b, realroot, "tmp");
	Str link = pathf(l1, linkroot, "link");
	check(symlink((char *)realroot.s, (char *)link.s) == 0, "symlink the root");
	Watch *followed = watch_open(link, &real_dirty);
	check(followed->nmaildirs == 1, "a symlinked root is followed once");

	Str slink = pathf(l2, root, "linked");
	check(symlink((char *)outside.s, (char *)slink.s) == 0, "symlink a subdirectory");
	Watch *plain = watch_open(root, &plain_dirty);
	check(watch_kind(plain, slink) == WATCH_NONE, "a symlinked subdirectory is not watched");
	makedir(b, outside, "unseen");
	check(!collect(plain, &plain_dirty, 100), "changes behind a symlink are invisible");
	check(plain->n == 1, "only the plain root is watched");

	makedir(b, root2, "new");
	makedir(b, root2, "cur");
	Str tlink = pathf(l3, root2, "tmp");
	check(symlink((char *)outside.s, (char *)tlink.s) == 0, "symlink tmp");
	Watch *sym = watch_open(root2, &sym_dirty);
	check(sym->nmaildirs == 0, "a symlinked tmp does not make a Maildir");
	Str nw = pathf(c, root2, "new");
	makefile(b, nw, "f");
	check(!collect(sym, &sym_dirty, 100), "an unqualified new is not an entry watch");
}

static void
test_watch_loss(void)
{
	bool dirty = false;
	Str root = new_root();
	char b[PATH_MAX], c[PATH_MAX];
	makedir(b, root, "new");
	makedir(b, root, "cur");
	makedir(b, root, "tmp");
	Str cu = pathf(c, root, "cur");
	Watch *w = watch_open(root, &dirty);

	check(rmdir((char *)cu.s) == 0, "remove a watched directory");
	check(mkdir((char *)cu.s, 0700) == 0, "replace a watched directory");
	check(collect(w, &dirty, WAIT_MS), "watch loss rebuild reports a change");
	check(watch_kind(w, cu) != WATCH_NONE, "the rebuild restores the watch");
	check(!w->degraded, "the rebuilt watcher is not degraded");
}

static void
test_root_recovery(void)
{
	bool dirty = false;
	Str root = new_root();
	char b[PATH_MAX];
	makedir(b, root, "new");
	makedir(b, root, "cur");
	makedir(b, root, "tmp");
	Watch *w = watch_open(root, &dirty);

	remove_tree(root);
	check(collect(w, &dirty, WAIT_MS), "losing the root reports a change");
	check(w->retry && !w->rootfd.state, "a missing root stays on the retry path");
	ASSERT(mkdir((char *)root.s, 0700) == 0);
	makedir(b, root, "new");
	makedir(b, root, "cur");
	makedir(b, root, "tmp");
	watch_tick(w);
	check(dirty, "a recovered root reports a change");
	check(w->rootfd.state && w->nmaildirs == 1, "the recovery scan finds the Maildir");
	check(!w->retry, "the retry is cleared after recovery");
}

static void
test_budget_and_slots(void)
{
	bool dirty = false;
	Str root = new_root();
	char b[PATH_MAX], c[PATH_MAX];
	makedir(b, root, "new");
	makedir(b, root, "cur");
	makedir(b, root, "tmp");
	makedir(b, root, "x");
	makedir(b, root, "y");

	u8 *mem = malloc(1 << 16);
	ASSERT(mem != NULL);
	Arena a = arena_create(mem, 1 << 16);
	Watch *w = malloc(sizeof *w);
	ASSERT(w != NULL);
	watch_init(w, &a, &memout, root, &dirty);
	u8 *frozen = a.beg;
	w->cap = 2;
	watch_start(w);
	check(w->degraded && w->n <= 4, "a lowered watch budget degrades without failing");

	Str nw = pathf(c, root, "new");
	check(rmdir((char *)nw.s) == 0, "remove a watched directory under a low cap");
	check(mkdir((char *)nw.s, 0700) == 0, "replace it");
	check(collect(w, &dirty, WAIT_MS), "the rebuild still reports under a low cap");
	check(a.beg == frozen, "the watcher and its rebuild do not move the arena head");
	makefile(b, nw, "m");
	check(collect(w, &dirty, WAIT_MS), "watched entries still report under a low cap");

	Target tgt = {0};
	Daemon d = { .eout = &memout, .sigfd = -1, .watch = w, .tgt = &tgt };
	OsPoll set[MAX_POLL];
	Size n = daemon_pollset(&d, set);
	check(n == 2 && set[POLL_WATCH].fd == w->fd, "the watch fd takes one poll slot");
	i64 beg = os_now_ms();
	int r = os_poll(set, n, 50);
	i64 elapsed = os_now_ms() - beg;
	check(r >= 0 && elapsed < 1000, "a short poll with no events returns promptly");
	d.watch = NULL;
	check(daemon_pollset(&d, set) == 2 && set[POLL_WATCH].fd == -1,
		"without a watcher its slot stays fixed and empty");

	watch_close(w);
	free(w);
	free(mem);
}

int
main(void)
{
	memout = out_mem_create(logbuf, sizeof logbuf);
	memout.lvl = 0; // a silent Out: these checks are about dirty, not log text

	test_flat();
	test_nested();
	test_maildir_root_children();
	test_events();
	test_plain_dir();
	test_late_maildir();
	test_renamed_maildir();
	test_symlinks();
	test_watch_loss();
	test_root_recovery();
	test_budget_and_slots();

	for (int i = 0; i < nopened; ++i) {
		watch_close(opened[i]);
		free(opened[i]);
	}
	for (int i = 0; i < nroots; ++i) {
		remove_tree(str_from_cstr(roots[i]));
	}
	if (failures) {
		fprintf(stderr, "%d watch check(s) failed\n", failures);
		return 1;
	}
	return 0;
}
