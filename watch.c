// Local watcher: the portable walk, watch table and event handling.
// Included by shiba.c after the platform seam is declared.

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

enum { MAX_WATCH = 4096, WATCH_PATH_POOL = 1 << 19 };

typedef enum { WATCH_NONE, WATCH_GENERIC, WATCH_ENTRY } WatchKind;
typedef struct {
	int wd;
	Size off, len;
	WatchKind kind;
	bool removing, maildir;
} WatchSlot;
typedef struct Watch {
	Out *eout;
	int fd, rootfd;
	Str root;
	bool *dirty;
	WatchSlot slots[MAX_WATCH];
	u8 paths[WATCH_PATH_POOL];
	Size pool, n, nmaildirs, cap;
	bool degraded, retry, pool_rebuilt, overflow;
} Watch;

static void
watch_init(Watch *w, Out *eout, Str root, bool *dirty)
{
	w->eout = eout;
	w->fd = w->rootfd = -1;
	w->root = root;
	w->dirty = dirty;
	w->overflow = false;
	w->cap = MAX_WATCH;
	for (Size i = 0; i < MAX_WATCH; ++i) {
		w->slots[i].wd = -1;
	}
}

static Str
watch_errno(int err)
{
	switch (err) {
	case ENOENT:       return S("no such file or directory");
	case ENOTDIR:      return S("not a directory");
	case EACCES:       return S("permission denied");
	case ELOOP:        return S("too many levels of symbolic links");
	case ENAMETOOLONG: return S("file name too long");
	case EMFILE:       return S("too many open files");
	case ENFILE:       return S("too many open files in system");
	default:           return S("directory access failed");
	}
}

static void
watch_log_info(Watch *w)
{
	u8 nd[24], nw[24];
	log(w->eout, LOG_INFO, S("local watcher: "),
		str_from_i64(nd, SIZEOF(nd), w->nmaildirs), S(" Maildir(s), "),
		str_from_i64(nw, SIZEOF(nw), w->n), S(" watch(es), degraded: "),
		w->degraded ? S("yes") : S("no"));
}

typedef struct {
	Str  path;
	bool ok;
} WatchPath;

// Build a NUL terminated path in the pool's free tail; the returned length
// excludes the NUL. On overflow the tail is left untouched and reused.
static WatchPath
watch_path(Watch *w, Str dir, Str name)
{
	WatchPath ret = {0};
	if (w->pool >= WATCH_PATH_POOL) {
		w->degraded = true;
		if (!w->pool_rebuilt) {
			log(w->eout, LOG_WARN, S("local watcher: path does not fit the pool: `"),
				dir, S("`"));
		}
		w->overflow = true;
		return ret;
	}
	Out mem = out_mem_create(w->paths + w->pool, WATCH_PATH_POOL - w->pool);
	out_str(&mem, dir);
	if (dir.len > 0 && !str_match(dir, S("/"), STR_MATCH_SUFFIX) &&
	    name.len > 0 && !str_match(name, S("/"), STR_MATCH_PREFIX)) {
		out_str(&mem, S("/"));
	}
	out_str(&mem, name);
	Str path = out_mem_finalize(&mem);
	out_str(&mem, S("\0"));
	if (mem.err) {
		w->degraded = true;
		if (!w->pool_rebuilt) {
			log(w->eout, LOG_WARN, S("local watcher: path does not fit the pool: `"),
				dir, S("`"));
		}
		w->overflow = true;
		return ret;
	}
	w->pool += path.len + 1;
	ret.path = path;
	ret.ok = true;
	return ret;
}

static Str
watch_slot_path(Watch *w, WatchSlot *s)
{
	return (Str){ w->paths + s->off, s->len };
}

static Size
watch_slot_find(Watch *w, int wd)
{
	for (Size i = 0; i < MAX_WATCH; ++i) {
		if (w->slots[i].wd == wd) {
			return i;
		}
	}
	return MAX_WATCH;
}

static Size
watch_slot_find_path(Watch *w, Str path)
{
	for (Size i = 0; i < MAX_WATCH; ++i) {
		WatchSlot *s = &w->slots[i];
		if (s->wd >= 0 && !s->removing && str_eq(watch_slot_path(w, s), path)) {
			return i;
		}
	}
	return MAX_WATCH;
}

static bool
watch_add(Watch *w, Str path, WatchKind kind, bool follow)
{
	Size found = watch_slot_find_path(w, path);
	if (found != MAX_WATCH) {
		WatchSlot *s = &w->slots[found];
		if (s->kind < kind) {
			s->kind = kind; // an existing watch becomes an entry watch
		}
		return true;
	}
	if (w->n >= w->cap || w->fd < 0) {
		if (!w->degraded) {
			if (w->fd < 0) {
				log(w->eout, LOG_WARN, S("local watcher: no watch descriptor"));
			} else {
				u8 nb[24];
				log(w->eout, LOG_WARN, S("local watcher: watch budget of "),
					str_from_i64(nb, SIZEOF(nb), w->cap), S(" reached"));
			}
		}
		w->degraded = true;
		return false;
	}
	OsWatchAdd a = os_watch_add(w->fd, path, follow);
	int wd = a.wd;
	if (wd < 0) {
		if (!w->degraded) {
			log(w->eout, LOG_WARN, S("local watcher: cannot watch `"), path,
				S("`: "), a.err);
		}
		w->degraded = true;
		return false;
	}
	Size i = 0;
	while (w->slots[i].wd >= 0) {
		++i;
	}
	ASSERT(i < MAX_WATCH);
	w->slots[i] = (WatchSlot){
		.wd = wd, .off = path.s - w->paths, .len = path.len, .kind = kind,
	};
	++w->n;
	log(w->eout, LOG_DEBUG, S("local watcher: watching `"), path, S("`"));
	return true;
}

static void
watch_remove(Watch *w, Size i)
{
	WatchSlot *s = &w->slots[i];
	os_watch_rm(w->fd, s->wd);
	s->removing = true; // its IN_IGNORED is what frees the slot
	log(w->eout, LOG_DEBUG, S("local watcher: unwatching `"),
		watch_slot_path(w, s), S("`"));
}

static void
watch_remove_subtree(Watch *w, Str prefix)
{
	for (Size i = 0; i < MAX_WATCH; ++i) {
		WatchSlot *s = &w->slots[i];
		if (s->wd < 0 || s->removing) {
			continue;
		}
		Str path = watch_slot_path(w, s);
		if (str_match(path, prefix, STR_MATCH_PREFIX) &&
		    (path.len == prefix.len ||
		     str_match(str_shave_head(path, prefix.len), S("/"), STR_MATCH_PREFIX))) {
			watch_remove(w, i);
		}
	}
}

static bool
watch_is_dir(int fd, Str name)
{
	struct stat st;
	return fstatat(fd, (const char *)name.s, &st, AT_SYMLINK_NOFOLLOW) == 0 &&
	       S_ISDIR(st.st_mode);
}

static bool
watch_maildir(Watch *w, int fd, Str path, bool report)
{
	if (w->overflow) {
		return false;
	}
	Size slot = watch_slot_find_path(w, path);
	if (slot == MAX_WATCH || w->slots[slot].maildir ||
	    !watch_is_dir(fd, S("new")) || !watch_is_dir(fd, S("cur")) ||
	    !watch_is_dir(fd, S("tmp"))) {
		return false;
	}
	w->slots[slot].maildir = true;
	++w->nmaildirs;
	WatchPath p = watch_path(w, path, S("new"));
	if (p.ok) {
		watch_add(w, p.path, WATCH_ENTRY, false);
	}
	if (!w->overflow) {
		p = watch_path(w, path, S("cur"));
		if (p.ok) {
			watch_add(w, p.path, WATCH_ENTRY, false);
		}
	}
	if (!w->overflow) {
		p = watch_path(w, path, S("tmp"));
		if (p.ok) {
			watch_remove_subtree(w, p.path);
		}
	}
	if (report) {
		*w->dirty = true;
	}
	return true;
}

// `fd` is already watched. Detect a Maildir before reading entries, then walk
// the other real subdirectories; a Maildir's new/, cur/ and tmp/ are special.
static void
watch_walk(Watch *w, int fd, Str path, bool report)
{
	if (w->overflow) {
		return;
	}
	watch_maildir(w, fd, path, report);
	Size slot = watch_slot_find_path(w, path);
	bool maildir = slot != MAX_WATCH && w->slots[slot].maildir;
	int dfd = dup(fd);
	DIR *dir = (dfd < 0) ? NULL : fdopendir(dfd);
	if (!dir) {
		if (dfd >= 0) {
			close(dfd);
		}
		if (!w->degraded) {
			log(w->eout, LOG_WARN, S("local watcher: cannot read `"), path,
				S("`: "), watch_errno(errno));
		}
		w->degraded = true;
		return;
	}
	for (;;) {
		errno = 0;
		struct dirent *de = readdir(dir);
		if (!de) {
			if (errno != 0 && !w->degraded) {
				log(w->eout, LOG_WARN, S("local watcher: cannot read `"), path,
					S("`: "), watch_errno(errno));
			}
			if (errno != 0) {
				w->degraded = true;
			}
			break;
		}
		Str name = str_from_cstr(de->d_name);
		if (str_eq(name, S(".")) || str_eq(name, S("..")) ||
		    !watch_is_dir(fd, name) ||
		    (maildir && (str_eq(name, S("new")) ||
		                 str_eq(name, S("cur")) ||
		                 str_eq(name, S("tmp"))))) {
			continue;
		}
		int cfd = openat(fd, de->d_name,
			O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
		if (cfd < 0) {
			if (!w->degraded) {
				log(w->eout, LOG_WARN, S("local watcher: cannot open `"), path,
					S("/"), name, S("`: "), watch_errno(errno));
			}
			w->degraded = true;
			continue;
		}
		WatchPath child = watch_path(w, path, name);
		if (child.ok && watch_add(w, child.path, WATCH_GENERIC, false)) {
			watch_walk(w, cfd, child.path, report);
		}
		close(cfd);
		if (w->overflow) {
			break;
		}
	}
	closedir(dir);
}

// Reset and walk from the root descriptor. False means the root could not be
// opened; the watcher stays degraded and retries on a safety-net tick.
static bool
watch_scan(Watch *w, bool report)
{
	w->overflow = false;
	for (Size i = 0; i < MAX_WATCH; ++i) {
		w->slots[i] = (WatchSlot){ .wd = -1 };
	}
	w->n = w->nmaildirs = w->pool = 0;
	WatchPath root = watch_path(w, S(""), w->root);
	if (!root.ok) {
		return false;
	}
	if (w->rootfd >= 0) {
		close(w->rootfd);
		w->rootfd = -1;
	}
	w->rootfd = open((char *)root.path.s, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	struct stat st;
	if (w->rootfd < 0 || fstat(w->rootfd, &st) != 0 || !S_ISDIR(st.st_mode)) {
		int err = errno;
		if (w->rootfd >= 0) {
			close(w->rootfd);
			w->rootfd = -1;
		}
		if (!w->degraded) {
			log(w->eout, LOG_WARN, S("local watcher: cannot open root `"),
				w->root, S("`: "), watch_errno(err));
		}
		w->degraded = true;
		w->retry = true;
		*w->dirty = true;
		return false;
	}
	watch_add(w, root.path, WATCH_GENERIC, true);
	watch_walk(w, w->rootfd, root.path, report);
	return true;
}

static void
watch_rebuild(Watch *w, Str reason)
{
	log(w->eout, LOG_WARN, S("local watcher: rebuild after "), reason);
	w->pool_rebuilt = str_eq(reason, S("the path pool filled"));
	w->degraded = false;
	if (w->fd >= 0) {
		os_watch_close(w->fd);
		w->fd = -1;
	}
	OsWatchInit wi = os_watch_init();
	w->fd = wi.fd;
	if (w->fd < 0) {
		if (!w->degraded) {
			log(w->eout, LOG_WARN, S("local watcher: cannot start: "),
				wi.err);
		}
		w->degraded = true;
		w->retry = true;
	}
	watch_scan(w, false);
	*w->dirty = true;
	watch_log_info(w);
}

static void
watch_start(Watch *w)
{
	*w->dirty = true; // startup goes through the normal debounce path
	w->degraded = false;
	w->retry = false;
	w->pool_rebuilt = false;
	OsWatchInit wi = os_watch_init();
	w->fd = wi.fd;
	if (w->fd < 0) {
		if (!w->degraded) {
			log(w->eout, LOG_WARN, S("local watcher: cannot start: "),
				wi.err);
		}
		w->degraded = true;
		w->retry = true;
		watch_log_info(w);
		return;
	}
	bool was_rebuilt = w->pool_rebuilt;
	watch_scan(w, false);
	if (w->overflow && !was_rebuilt) {
		watch_rebuild(w, S("the path pool filled"));
	}
	watch_log_info(w);
}

static void
watch_rescan(Watch *w, WatchSlot *slot, Str name)
{
	if (slot->maildir && str_eq(name, S("tmp"))) {
		return;
	}
	Str parent = watch_slot_path(w, slot);
	WatchPath child = watch_path(w, parent, name);
	if (!child.ok) {
		return;
	}
	int pfd = open((char *)parent.s, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (pfd < 0) {
		if (!w->degraded) {
			log(w->eout, LOG_WARN, S("local watcher: cannot open `"), parent,
				S("`: "), watch_errno(errno));
		}
		return; // gone again: its own watch reports the loss
	}
	int cfd = openat(pfd, (char *)name.s,
		O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (cfd < 0) {
		int err = errno;
		close(pfd);
		if (!w->degraded) {
			log(w->eout, LOG_WARN, S("local watcher: cannot open `"), child.path,
				S("`: "), watch_errno(err));
		}
		return; // a symlink or a directory that vanished before the rescan
	}
	log(w->eout, LOG_DEBUG, S("local watcher: rescanning `"), child.path, S("`"));
	if (watch_add(w, child.path, WATCH_GENERIC, false)) {
		watch_walk(w, cfd, child.path, true);
	}
	close(cfd);
	watch_maildir(w, pfd, parent, true);
	close(pfd);
}

static void
watch_drain(Watch *w)
{
	if (w->fd < 0) {
		return;
	}
	OsWatchEvent evs[1024];
	bool rebuild = false;
	w->overflow = false;
	bool was_rebuilt = w->pool_rebuilt;
	Str reason = {0};
	for (;;) {
		Size n = os_watch_read(w->fd, evs, ARRLEN(evs));
		if (n == (Size)-1) {
			if (!w->degraded) {
				log(w->eout, LOG_WARN, S("local watcher: cannot read events"));
			}
			watch_rebuild(w, S("an event read failure"));
			break;
		}
		if (n == 0) {
			break;
		}
		for (Size i = 0; i < n; ++i) {
			OsWatchEvent *ev = &evs[i];
			if (ev->op == OS_WATCH_OVERFLOW) {
				rebuild = true;
				reason = S("queue overflow");
				break;
			}
			Size idx = watch_slot_find(w, ev->wd);
			if (idx == MAX_WATCH) {
				rebuild = true;
				reason = S("an unknown watch descriptor");
				break;
			}
			WatchSlot *slot = &w->slots[idx];
			switch (ev->op) {
			case OS_WATCH_IGNORED:
				if (slot->removing) {
					slot->wd = -1;
					slot->removing = false;
					--w->n;
					continue;
				}
				rebuild = true;
				reason = S("an unexpected watch removal");
				break;
			case OS_WATCH_UNMOUNT:
				rebuild = true;
				reason = S("an unmount");
				break;
			case OS_WATCH_SELF_DELETE:
				rebuild = true;
				reason = S("a watched directory was deleted");
				break;
			case OS_WATCH_SELF_MOVE:
				rebuild = true;
				reason = S("a watched directory was moved");
				break;
			default:
				break;
			}
			if (rebuild) {
				break;
			}
			if (slot->removing) {
				continue;
			}
			if (slot->kind == WATCH_ENTRY) {
				if (ev->op == OS_WATCH_CREATE || ev->op == OS_WATCH_MOVE_IN ||
				    ev->op == OS_WATCH_MOVE_OUT || ev->op == OS_WATCH_DELETE) {
					*w->dirty = true;
				}
			} else if (ev->dir && ev->name.len > 0 &&
			           (ev->op == OS_WATCH_CREATE || ev->op == OS_WATCH_MOVE_IN)) {
				watch_rescan(w, slot, ev->name);
			}
		}
		if (rebuild) {
			break;
		}
	}
	if (rebuild) {
		watch_rebuild(w, reason);
	} else if (w->overflow && !was_rebuilt) {
		watch_rebuild(w, S("the path pool filled"));
	}
}

static void
watch_tick(Watch *w)
{
	if (!w->retry) {
		return;
	}
	w->retry = false;
	w->degraded = false;
	if (w->fd < 0) {
		OsWatchInit wi = os_watch_init();
		w->fd = wi.fd;
		if (w->fd < 0) {
			if (!w->degraded) {
				log(w->eout, LOG_WARN, S("local watcher: cannot start: "),
					wi.err);
			}
			w->degraded = true;
			w->retry = true;
			return;
		}
	}
	bool was_rebuilt = w->pool_rebuilt;
	bool ok = watch_scan(w, false);
	if (w->overflow && !was_rebuilt) {
		watch_rebuild(w, S("the path pool filled"));
	}
	if (!ok) {
		return; // the failed scan already set retry and degraded
	}
	*w->dirty = true;
	watch_log_info(w);
}

static void
watch_close(Watch *w)
{
	if (w->rootfd >= 0) {
		close(w->rootfd);
		w->rootfd = -1;
	}
	if (w->fd >= 0) {
		os_watch_close(w->fd);
		w->fd = -1;
	}
}
