// POSIX platform layer for shiba

#define _GNU_SOURCE // pipe2, and the POSIX declarations strict C11 hides

#include "shiba.c"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdlib.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "tls.c"
#include "watcher_inotify.c"

extern char **environ;

static OsIo
os_write(int fd, u8 *buf, Size len, u32 flags)
{
	ASSERT((flags == OS_WRITE_ALL) != (flags == OS_WRITE_NONBLOCK));
	if (flags == OS_WRITE_ALL) {
		for (Size cur = 0; cur < len;) {
			ssize_t w = write(fd, buf+cur, (size_t)(len-cur));
			if (w < 0) {
				if (errno == EINTR) {
					continue;
				}
				return (OsIo){ .err = OS_IO_ERR, .n = cur };
			}
			cur += w;
		}
		return (OsIo){ .err = OS_IO_OK, .n = len };
	}
	ssize_t w;
	do {
		w = write(fd, buf, (size_t)len);
	} while (w < 0 && errno == EINTR); // a signal is not "would block"
	if (w >= 0) {
		return (OsIo){ .err = OS_IO_OK, .n = (Size)w };
	}
	return (OsIo){ .err = (errno == EAGAIN || errno == EWOULDBLOCK)
		? OS_IO_AGAIN : OS_IO_ERR };
}

static OsIo
os_read(int fd, u8 *buf, Size len)
{
	for (;;) {
		ssize_t n = read(fd, buf, (size_t)len);
		if (n >= 0) {
			return (OsIo){ .n = (Size)n,
				.err = (n > 0) ? OS_IO_OK : OS_IO_EOF };
		}
		if (errno != EINTR) {
			return (OsIo){ .err = (errno == EAGAIN || errno == EWOULDBLOCK)
				? OS_IO_AGAIN : OS_IO_ERR };
		}
	}
}

static void
os_close(int fd)
{
	close(fd); // never retried: on Linux the fd is gone either way
}

static i64
os_now_ms(void)
{
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
		return 0; // cannot fail on a system that has CLOCK_MONOTONIC
	}
	return ((i64)ts.tv_sec * 1000) + ((i64)ts.tv_nsec / 1000000);
}

static Str
os_log_stamp(u8 *buf, Size cap)
{
	ASSERT(cap >= LOG_STAMP_LEN);
	struct timespec ts = {0};
	struct tm t = {0};
	if (clock_gettime(CLOCK_REALTIME, &ts) == 0) {
		(void)localtime_r(&ts.tv_sec, &t);
	}
	int ms = (int)(ts.tv_nsec / 1000000);
	buf[0] = (u8)('0' + (t.tm_hour / 10) % 10);
	buf[1] = (u8)('0' + t.tm_hour % 10);
	buf[2] = ':';
	buf[3] = (u8)('0' + (t.tm_min / 10) % 10);
	buf[4] = (u8)('0' + t.tm_min % 10);
	buf[5] = ':';
	buf[6] = (u8)('0' + (t.tm_sec / 10) % 10);
	buf[7] = (u8)('0' + t.tm_sec % 10);
	buf[8] = '.';
	buf[9] = (u8)('0' + ms / 100);
	buf[10] = (u8)('0' + (ms / 10) % 10);
	buf[11] = (u8)('0' + ms % 10);
	return (Str){ buf, LOG_STAMP_LEN };
}

static int
os_poll(OsPoll *set, Size n, i64 timeout_ms)
{
	ASSERT(n <= MAX_POLL);
	struct pollfd pfd[MAX_POLL];
	for (Size i = 0; i < n; ++i) {
		// OS_READ and OS_WRITE are the loop's bits, not poll's: POLLIN is also
		// 1, but POLLPRI is 2 and POLLOUT is 4, so the set has to be translated
		// in both directions or a caller waits for a bit nobody ever sets
		short ev = 0;
		if (set[i].ev & OS_READ)  ev |= POLLIN;
		if (set[i].ev & OS_WRITE) ev |= POLLOUT;
		pfd[i].fd      = set[i].fd;
		pfd[i].events  = ev;
		pfd[i].revents = 0;
	}
	int timeout = (timeout_ms < 0) ? -1 : (int)MIN(timeout_ms, INT_MAX);
	int r = poll(pfd, (nfds_t)n, timeout);
	if (r < 0) {
		return (errno == EINTR) ? OS_POLL_INTR : OS_POLL_ERR;
	}
	for (Size i = 0; i < n; ++i) {
		short rev = pfd[i].revents;
		u8 out = 0;
		// a hangup, an invalid fd or an error is a read that returns EOF or
		// fails, and reporting it as anything else spins the loop
		if (rev & (POLLIN | POLLERR | POLLHUP | POLLNVAL)) out |= OS_READ;
		if (rev & POLLOUT) out |= OS_WRITE;
		set[i].rev = out;
	}
	return r;
}

// The self-pipe the handler writes one byte to
static int sigpipe[2] = { -1, -1 };

// async-signal-safe: save errno, write one byte, restore errno. The byte is the
// signal number, except SIGCHLD which writes 0, so a second termination signal
// is still tellable apart from a child being reaped.
static void
sighandler(int signo)
{
	int err = errno;
	u8 b = (u8)((signo == SIGCHLD) ? 0 : signo);
	ssize_t w = write(sigpipe[1], &b, 1);
	(void)w;
	errno = err;
}

static int
os_signal_init(void)
{
	int fds[2] = { -1, -1 };
	// pipe2 is everywhere we care about, Darwin's libSystem included, so there
	// is no pipe() plus fcntl() fallback to keep in step
	if (pipe2(fds, O_CLOEXEC | O_NONBLOCK) != 0) {
		return -1;
	}
	sigpipe[0] = fds[0];
	sigpipe[1] = fds[1];

	struct sigaction sa = {0};
	sigemptyset(&sa.sa_mask);
	sa.sa_flags = SA_RESTART | SA_NOCLDSTOP;
	sa.sa_handler = sighandler;
	// one handler for all, each holding the others off while it runs: the bytes
	// then reach the pipe in the order the signals arrived, so the first one is
	// the one whose status is reported
	static const int SIGS[] = { SIGINT, SIGTERM, SIGHUP, SIGCHLD };
	for (Size i = 0; i < ARRLEN(SIGS); ++i) {
		sigaddset(&sa.sa_mask, SIGS[i]);
	}
	for (Size i = 0; i < ARRLEN(SIGS); ++i) {
		if (sigaction(SIGS[i], &sa, NULL) != 0) {
			close(fds[0]);
			close(fds[1]);
			sigpipe[0] = sigpipe[1] = -1;
			return -1;
		}
	}
	return sigpipe[0];
}

static OsCmd
os_cmd_build(Arena *a, Strs cmd)
{
	OsCmd ret = {0};
	if (cmd.len == 0) {
		return ret;
	}
	char **argv = arena_array(a, char *, cmd.len + 1);
	for (Size i = 0; i < cmd.len; ++i) {
		argv[i] = str_to_cstr(cmd.data[i], a);
	}
	argv[cmd.len] = NULL;
	ret.argv = argv;
	return ret;
}

static OsSpawn
os_spawn(OsCmd cmd)
{
	OsSpawn ret = { .pid = -1, .fd = -1 };
	char **argv = cmd.argv;
	if (!argv || !argv[0]) {
		return ret;
	}

	posix_spawnattr_t attr;
	if (posix_spawnattr_init(&attr) != 0) {
		return ret;
	}
	sigset_t def;
	int rc = sigfillset(&def);
	if (rc == 0) {
		rc = sigdelset(&def, SIGKILL);
	}
	if (rc == 0) {
		rc = sigdelset(&def, SIGSTOP);
	}
	if (rc == 0) {
		rc = posix_spawnattr_setsigdefault(&attr, &def);
	}
	if (rc == 0) {
		rc = posix_spawnattr_setflags(&attr,
			POSIX_SPAWN_SETSIGDEF | POSIX_SPAWN_SETSID);
	}

	// only the reader has O_NONBLOCK; the child's fd 1 is a blocking dup of
	// the write end, and both pipe ends are closed on exec except that dup
	int pfd[2] = { -1, -1 };
	posix_spawn_file_actions_t fa;
	bool have_fa = false;
	if (rc == 0 && cmd.capture) {
		if (pipe2(pfd, O_CLOEXEC) != 0) {
			rc = -1;
		} else {
			int flags = fcntl(pfd[0], F_GETFL);
			if (flags < 0 || fcntl(pfd[0], F_SETFL, flags | O_NONBLOCK) != 0) {
				rc = -1;
			}
		}
	}
	if (rc == 0 && posix_spawn_file_actions_init(&fa) != 0) {
		rc = -1;
	} else if (rc == 0) {
		have_fa = true;
		rc = posix_spawn_file_actions_addopen(&fa, 0, "/dev/null", O_RDONLY, 0);
		if (rc == 0 && cmd.capture) {
			rc = posix_spawn_file_actions_adddup2(&fa, pfd[1], 1);
		}
	}

	pid_t pid = -1;
	if (rc == 0) {
		ASSERT(have_fa);
		rc = posix_spawnp(&pid, argv[0], &fa, &attr, argv, environ);
	}
	if (have_fa) {
		posix_spawn_file_actions_destroy(&fa);
	}
	posix_spawnattr_destroy(&attr);
	if (pfd[1] >= 0) {
		close(pfd[1]); // EOF reaches the reader when the child exits
	}
	if (rc != 0) {
		if (pfd[0] >= 0) {
			close(pfd[0]);
		}
		return ret;
	}
	ret.pid = (OsPid)pid;
	ret.fd = pfd[0]; // -1 for an inherited stdio spawn
	return ret;
}

static bool
os_wait(OsPid pid, int *status)
{
	int st = 0;
	if (waitpid((pid_t)pid, &st, WNOHANG) != (pid_t)pid) {
		return false;
	}
	*status = st;
	return true;
}

static int
os_status_code(int status)
{
	if (WIFEXITED(status)) {
		return WEXITSTATUS(status);
	}
	if (WIFSIGNALED(status)) {
		return 128 + WTERMSIG(status);
	}
	return status;
}

static void
os_kill(OsPid pid, OsSignal sig)
{
	int signo = (sig == OS_SIG_TERM) ? SIGTERM : SIGKILL;
	(void)kill(-(pid_t)pid, signo);
}

static bool
os_isatty(int fd)
{
	return isatty(fd);
}

static OsFile
os_read_file(Arena *a, Str path)
{
	OsFile ret = {0};
	// the platform is the only place that builds a NUL terminated string; a
	// by-value copy of the arena holds that scratch, so it is dropped with the
	// copy. Nothing allocates from `a` until after the last use of `cpath`,
	// which is why the scratch cannot be handed out twice.
	Arena scratch = *a;
	char *cpath = str_to_cstr(path, &scratch);
	// O_NONBLOCK so that opening the FIFO of some other program cannot block
	// us; a regular file ignores it
	int fd = open(cpath, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
	if (fd < 0) {
		ret.err = OS_FILE_OPEN;
		return ret;
	}

	struct stat st;
	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
		close(fd);
		ret.err = OS_FILE_OPEN; // a FIFO or a device must not block us
		return ret;
	}
	if (st.st_size < 0 || (u64)st.st_size > (u64)(a->end - a->beg)) {
		close(fd); // the arena's free space is the only size limit
		ret.err = OS_FILE_BIG;
		return ret;
	}

	Size size = (Size)st.st_size;
	u8 *buf = arena_array(a, u8, size);
	Size cur = 0;
	while (cur < size) {
		ssize_t n = read(fd, buf+cur, (size_t)(size-cur));
		if (n < 0 && errno == EINTR) {
			continue;
		}
		if (n <= 0) {
			ret.err = OS_FILE_READ; // an error, or a file that shrank
			break;
		}
		cur += n;
	}
	close(fd);
	if (ret.err != OS_FILE_OK) {
		return ret;
	}
	ret.text = (Str){ buf, cur };
	return ret;
}

static OsLock
os_lock_acquire(Arena scratch, Str dir, Str path, Str channel)
{
	OsLock ret = { .fd = -1 };
	// the lock file and its directory outlive this call, the NUL terminated
	// paths used to reach them do not
	char *cdir = str_to_cstr(dir, &scratch);
	if (mkdir(cdir, 0700) == 0) {
		chmod(cdir, 0700); // a restrictive umask can drop the owner bits
	} else if (errno != EEXIST) {
		ret.err = S("cannot create the lock directory");
		return ret;
	}
	// lstat, not stat: a symlinked lock directory is not the directory we own
	struct stat st;
	if (lstat(cdir, &st) != 0 || !S_ISDIR(st.st_mode)) {
		ret.err = S("the lock directory is not a directory");
		return ret;
	}
	if (st.st_uid != geteuid()) {
		ret.err = S("the lock directory is owned by another user");
		return ret;
	}
	if (st.st_mode & (S_IWGRP | S_IWOTH)) {
		ret.err = S("the lock directory is group or world writable");
		return ret;
	}

	char *cpath = str_to_cstr(path, &scratch);
	int fd = open(cpath, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
	if (fd < 0) {
		ret.err = S("cannot open the lock file");
		return ret;
	}
	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != geteuid()) {
		close(fd);
		ret.err = S("the lock file is not a regular file of ours");
		return ret;
	}
	if (fchmod(fd, 0600) != 0) {
		close(fd);
		ret.err = S("cannot restrict the lock file to 0600");
		return ret;
	}
	if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
		close(fd);
		ret.err = (errno == EWOULDBLOCK)
			? S("another shiba owns the channel")
			: S("cannot lock the lock file");
		return ret;
	}
	// the channel is only a label for a human; a failed write keeps the lock
	int _ = ftruncate(fd, 0);
	(void)_;
	os_write(fd, channel.s, channel.len, OS_WRITE_ALL);
	ret.fd = fd;
	return ret;
}

_Noreturn static void
os_exit(int status)
{
	_exit(status);
}

// the platform is the only place that sees a NUL terminated string
static Str
env_str(char *name)
{
	return str_from_cstr(getenv(name));
}

// Platform-only, like the arena: one anonymous page, locked so it cannot be
// swapped and excluded from core dumps. A setup failure is recorded here and
// reported by shiba_run once the log level is known. Nothing wipes or frees
// this page: it holds one password for one process and the kernel reclaims it.
static void
secure_init(AppCtx *ctx)
{
	void *page = mmap(NULL, (size_t)PASS_MAX, PROT_READ | PROT_WRITE,
		MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (page == MAP_FAILED) {
		ctx->secure_err = S("cannot reserve password memory");
		return;
	}
	if (mlock(page, (size_t)PASS_MAX) != 0) {
		ctx->secure_err = S("cannot lock password memory");
		return;
	}
	(void)madvise(page, (size_t)PASS_MAX, MADV_DONTDUMP);
	ctx->secure = (Str){ page, PASS_MAX };
}

int
main(int argc, char **argv)
{
	// a closed log pipe must fail the write, not kill the process
	if (signal(SIGPIPE, SIG_IGN) == SIG_ERR) {
		Str s = S("[shiba][FATAL] failed to ignore SIGPIPE\n"); // always: no level yet
		os_write(2, s.s, s.len, OS_WRITE_ALL);
		return 1;
	}

	AppCtx ctx = {0};
	ctx.mem = arena_create(malloc(1 << 22), 1 << 22);
	ctx.env.NO_COLOR = env_str("NO_COLOR");
	ctx.env.XDG_CONFIG_HOME = env_str("XDG_CONFIG_HOME");
	ctx.env.HOME = env_str("HOME");
	ctx.env.TMPDIR = env_str("TMPDIR");
	secure_init(&ctx);
#if DEBUG
	u8 *base = ctx.mem.beg; // the arena head moves as it is used, the base does not
#endif

	// the boundary: the core never sees a NUL terminated string
	Size nargs = (argc > 0) ? argc - 1 : 0;
	Str *args = arena_array(&ctx.mem, Str, nargs);
	for (Size i = 0; i < nargs; ++i) {
		args[i] = str_from_cstr(argv[i + 1]);
	}

	int status = shiba_run(&ctx, args, nargs);
#if DEBUG
	free(base); // let the leak checker check the process-lifetime arena
#endif
	return status;
}
