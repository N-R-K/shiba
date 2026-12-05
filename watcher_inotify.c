// inotify backend for the portable os_watch_* seam. Included by main_posix.c.

#include <errno.h>
#include <sys/inotify.h>

struct OsWatchState {
	Size off, len;
	_Alignas(max_align_t) u8 raw[];
};

_Static_assert(OS_WATCH_STATE_SIZE >=
	(Size)offsetof(struct OsWatchState, raw),
	"OS_WATCH_STATE_SIZE must cover OsWatchState");
static Str
oswatch_reason(int err)
{
	switch (err) {
	case ENOENT:       return S("no such file or directory");
	case ENOTDIR:      return S("not a directory");
	case EACCES:       return S("permission denied");
	case ELOOP:        return S("too many levels of symbolic links");
	case ENAMETOOLONG: return S("file name too long");
	case ENOSPC:       return S("no space left on device");
	case EMFILE:       return S("too many open files");
	case ENFILE:       return S("too many open files in system");
	default:           return S("inotify failed");
	}
}

static OsWatchInit
os_watch_init(struct OsWatchState *state)
{
	state->off = state->len = 0;
	int fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
	return (OsWatchInit){ .fd = fd,
		.err = (fd < 0) ? oswatch_reason(errno) : (Str){0} };
}

static OsWatchAdd
os_watch_add(int fd, Str path, bool follow)
{
	u32 mask = IN_CREATE | IN_MOVED_TO | IN_MOVED_FROM | IN_DELETE |
	           IN_DELETE_SELF | IN_MOVE_SELF | IN_ONLYDIR;
	if (!follow) {
		mask |= IN_DONT_FOLLOW;
	}
	int wd = inotify_add_watch(fd, (char *)path.s, mask);
	return (OsWatchAdd){ .wd = wd,
		.err = (wd < 0) ? oswatch_reason(errno) : (Str){0} };
}

static void
os_watch_rm(int fd, int wd)
{
	inotify_rm_watch(fd, wd); // errors are not actionable here
}

static Size
os_watch_read(int fd, OsWatchEvent *ev, struct OsWatchState *state)
{
	Size cap = (Size)OS_WATCH_STATE_SIZE - (state->raw - (u8 *)state);
	for (;;) {
		if (state->off >= state->len) {
			ssize_t n;
			do {
				n = read(fd, state->raw, (size_t)cap);
			} while (n < 0 && errno == EINTR);
			if (n < 0) {
				if (errno == EAGAIN || errno == EWOULDBLOCK) {
					return 0;
				}
				return (Size)-1;
			}
			if (n == 0) {
				return 0;
			}
			state->off = 0;
			state->len = (Size)n;
		}
		Size left = state->len - state->off;
		if (left < (Size)sizeof(struct inotify_event)) {
			return (Size)-1;
		}
		struct inotify_event *e =
			(struct inotify_event *)(state->raw + state->off);
		Size sz = (Size)sizeof(*e) + (Size)e->len;
		if (sz > left) {
			return (Size)-1;
		}
		state->off += sz;
		u32 mask = e->mask;
		OsWatchOp op;
		if (mask & IN_Q_OVERFLOW) {
			op = OS_WATCH_OVERFLOW;
		} else if (mask & IN_IGNORED) {
			op = OS_WATCH_IGNORED;
		} else if (mask & IN_UNMOUNT) {
			op = OS_WATCH_UNMOUNT;
		} else if (mask & IN_DELETE_SELF) {
			op = OS_WATCH_SELF_DELETE;
		} else if (mask & IN_MOVE_SELF) {
			op = OS_WATCH_SELF_MOVE;
		} else if (mask & IN_CREATE) {
			op = OS_WATCH_CREATE;
		} else if (mask & IN_MOVED_TO) {
			op = OS_WATCH_MOVE_IN;
		} else if (mask & IN_MOVED_FROM) {
			op = OS_WATCH_MOVE_OUT;
		} else if (mask & IN_DELETE) {
			op = OS_WATCH_DELETE;
		} else {
			continue; // never requested: modify, close, attribute, open, access
		}
		Str name = (e->len > 0) ? str_from_cstr((char *)e->name) : S("");
		*ev = (OsWatchEvent){
			.wd = e->wd, .op = op,
			.dir = (mask & IN_ISDIR) != 0, .name = name,
		};
		return 1;
	}
}

static void
os_watch_close(int fd)
{
	close(fd); // never retried: on Linux the fd is gone either way
}
