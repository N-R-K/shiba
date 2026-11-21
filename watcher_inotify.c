// inotify backend for the portable os_watch_* seam. Included by main_posix.c.

#include <errno.h>
#include <sys/inotify.h>

static Str oswatch_err = {0};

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

static int
os_watch_init(void)
{
	int fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
	if (fd < 0) {
		oswatch_err = oswatch_reason(errno);
	}
	return fd;
}

static int
os_watch_add(int fd, Str path, bool follow)
{
	u32 mask = IN_CREATE | IN_MOVED_TO | IN_MOVED_FROM | IN_DELETE |
	           IN_DELETE_SELF | IN_MOVE_SELF | IN_ONLYDIR;
	if (!follow) {
		mask |= IN_DONT_FOLLOW;
	}
	int wd = inotify_add_watch(fd, (char *)path.s, mask);
	if (wd < 0) {
		oswatch_err = oswatch_reason(errno);
	}
	return wd;
}

static void
os_watch_rm(int fd, int wd)
{
	inotify_rm_watch(fd, wd); // errors are not actionable here
}

static Size
os_watch_read(int fd, OsWatchEvent *ev, Size max)
{
	ASSERT(max > 0);
	// event names borrow this buffer, so it outlives the call and is aligned
	static union { struct inotify_event align; u8 buf[16 * 1024]; } rawbuf;
	for (;;) {
		ssize_t n = read(fd, rawbuf.buf, sizeof rawbuf.buf);
		if (n < 0) {
			if (errno == EINTR) {
				continue;
			}
			if (errno == EAGAIN || errno == EWOULDBLOCK) {
				return 0;
			}
			return (Size)-1;
		}
		if (n == 0) {
			return 0;
		}
		Size off = 0, cnt = 0;
		while (cnt < max && off + SIZEOF(struct inotify_event) <= (Size)n) {
			struct inotify_event *raw = (struct inotify_event *)(rawbuf.buf + off);
			Size sz = SIZEOF(*raw) + (Size)raw->len;
			if (sz > (Size)n - off) {
				break;
			}
			off += sz;
			u32 mask = raw->mask;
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
			// the kernel's len includes padding after its NUL terminator
			static const u8 noname[] = { 0 };
			Str name = (raw->len > 0)
				? str_from_cstr((char *)raw->name)
				: (Str){ (u8 *)noname, 0 };
			ev[cnt++] = (OsWatchEvent){
				.wd = raw->wd, .op = op,
				.dir = (mask & IN_ISDIR) != 0, .name = name,
			};
		}
		return cnt;
	}
}

static void
os_watch_close(int fd)
{
	close(fd); // never retried: on Linux the fd is gone either way
}

static Str
os_watch_err(void)
{
	return oswatch_err;
}
