// Integration test for the real POSIX poll loop primitives: the clock, the poll
// timeout, the non-blocking read/write pair and the signal self-pipe. It
// includes main_posix.c, so `main` is renamed and none of this is a fake.
#define main shiba_test_main
#include "../main_posix.c"
#undef main

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>

static int failures;

static void
check(bool ok, char *what)
{
	if (!ok) {
		fprintf(stderr, "FAIL %s\n", what);
		++failures;
	}
}

// The clock is monotonic and does move: a deadline computed from it cannot be
// wrong in the way a wall clock can.
static void
check_clock(void)
{
	i64 t0 = os_now_ms();
	i64 t1 = os_now_ms();
	check(t1 >= t0, "os_now_ms does not go backwards");

	usleep(5000);
	i64 t2 = os_now_ms();
	// loose bounds: this is a test, not a benchmark
	check(t2 > t1, "os_now_ms moves forward across usleep(5000)");
}

// A timeout of 50 ms on a pipe nobody writes: 0 ready, and about 50 ms gone.
static void
check_poll_timeout(void)
{
	int p[2];
	check(pipe(p) == 0, "pipe");
	if (p[0] < 0) {
		return;
	}
	OsPoll set[1] = { { .fd = p[0], .ev = OS_READ } };
	i64 beg = os_now_ms();
	int r = os_poll(set, 1, 50);
	i64 elapsed = os_now_ms() - beg;
	check(r == 0 && set[0].rev == 0, "os_poll times out with nothing ready");
	check(elapsed >= 30 && elapsed <= 5000, "os_poll waits about its timeout");
	os_close(p[0]);
	os_close(p[1]);
}

// One socketpair carries every case of the read and write contract: a partial
// write path, would-block, EOF, and the error a closed peer gives instead of a
// signal (main ignores SIGPIPE, and so does this).
static void
check_socketpair(void)
{
	int sv[2];
	check(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0, "socketpair");
	if (sv[0] < 0) {
		return;
	}
	// os_read and OS_WRITE_NONBLOCK are one attempt each: the fd, not they, is
	// what has to be non-blocking
	fcntl(sv[0], F_SETFL, O_NONBLOCK);
	fcntl(sv[1], F_SETFL, O_NONBLOCK);
	u8 msg[] = "hello";
	OsIo w = os_write(sv[0], msg, SIZEOF(msg) - 1, OS_WRITE_NONBLOCK);
	check(w.err == OS_IO_OK && w.n == SIZEOF(msg) - 1,
		"OS_WRITE_NONBLOCK writes and reports the count");

	u8 buf[16];
	OsIo r = os_read(sv[1], buf, SIZEOF(buf));
	check(r.err == OS_IO_OK && r.n == SIZEOF(msg) - 1 &&
		memcmp(buf, msg, (size_t)r.n) == 0, "os_read reads the bytes back");

	r = os_read(sv[1], buf, SIZEOF(buf));
	check(r.err == OS_IO_AGAIN, "an empty non-blocking read is would-block");

	os_close(sv[0]);
	r = os_read(sv[1], buf, SIZEOF(buf));
	check(r.err == OS_IO_EOF, "a closed peer reads as EOF");
	// the closed fd stays readable, which is the spin OS_IO_EOF exists to break
	OsPoll set[1] = { { .fd = sv[1], .ev = OS_READ } };
	int ready = os_poll(set, 1, 0);
	check(ready == 1 && (set[0].rev & OS_READ),
		"a closed peer polls readable");

	w = os_write(sv[1], msg, SIZEOF(msg) - 1, OS_WRITE_NONBLOCK);
	check(w.err == OS_IO_ERR, "a write to a closed peer is an error");
	os_close(sv[1]);
}

// OS_WRITE_ALL is the log path: the bytes all arrive, however many writes and
// partial writes that takes. A child that reads and counts is what proves it.
static void
check_write_all(Arena a)
{
	enum { BULK = 4 << 20 };
	int p[2];
	check(pipe(p) == 0, "bulk pipe");
	if (p[0] < 0) {
		return;
	}
	pid_t pid = fork();
	check(pid >= 0, "fork");
	if (pid == 0) {
		os_close(p[1]);
		u8 b[1 << 12];
		Size got = 0;
		for (;;) {
			OsIo r = os_read(p[0], b, SIZEOF(b));
			if (r.err == OS_IO_EOF) {
				break;
			}
			if (r.err != OS_IO_OK) {
				_exit(2); // _exit: the leak checker must not run twice
			}
			got += r.n;
		}
		_exit(got == BULK ? 0 : 3);
	}
	if (pid < 0) {
		os_close(p[0]);
		os_close(p[1]);
		return;
	}

	os_close(p[0]);
	u8 *bulk = arena_array(&a, u8, BULK);
	memset(bulk, 0x5a, (size_t)BULK);
	OsIo w = os_write(p[1], bulk, BULK, OS_WRITE_ALL);
	os_close(p[1]);

	int st = 0;
	waitpid(pid, &st, 0);
	check(w.err == OS_IO_OK && w.n == BULK, "OS_WRITE_ALL writes all of it");
	check(WIFEXITED(st) && WEXITSTATUS(st) == 0, "the reader counted every byte");
}

// The self-pipe: a raised signal is a byte that poll reports and read returns,
// and a signal that arrives while poll is blocked wakes it.
static void
check_self_pipe(void)
{
	int sigfd = os_signal_init();
	check(sigfd >= 0, "os_signal_init returns a usable fd");
	if (sigfd < 0) {
		return;
	}
	OsPoll set[1] = { { .fd = sigfd, .ev = OS_READ } };
	u8 b = 0;

	check(raise(SIGTERM) == 0, "raise(SIGTERM)");
	int ready = os_poll(set, 1, 0);
	check(ready == 1 && (set[0].rev & OS_READ),
		"the self-pipe is readable after a signal");
	OsIo r = os_read(sigfd, &b, 1);
	check(r.err == OS_IO_OK && r.n == 1 && b == SIGTERM,
		"the byte carries the signal number");

	check(raise(SIGINT) == 0, "raise(SIGINT)");
	r = os_read(sigfd, &b, 1);
	check(r.err == OS_IO_OK && b == SIGINT, "a second signal is its own byte");
	r = os_read(sigfd, &b, 1);
	check(r.err == OS_IO_AGAIN, "the self-pipe is empty again");

	pid_t kid = fork();
	check(kid >= 0, "fork the signal sender");
	if (kid == 0) {
		usleep(20000);
		kill(getppid(), SIGTERM);
		_exit(0);
	}
	if (kid > 0) {
		i64 beg = os_now_ms();
		int wr = os_poll(set, 1, 2000);
		i64 elapsed = os_now_ms() - beg;
		if (wr == OS_POLL_INTR) {
			wr = os_poll(set, 1, 2000); // the loop's own pattern
		}
		check(wr == 1 && (set[0].rev & OS_READ),
			"a blocked poll is woken by the signal");
		check(elapsed >= 10, "the poll really blocked until then");
		r = os_read(sigfd, &b, 1);
		check(r.err == OS_IO_OK && b == SIGTERM,
			"the woken poll reads the signal");
		int st = 0;
		waitpid(kid, &st, 0);
	}
	os_close(sigfd);
}

static bool
child_byte(int sigfd, OsPoll *set)
{
	for (int i = 0; i < 8; ++i) {
		int r = os_poll(set, 1, 500);
		if (r == OS_POLL_INTR) {
			continue;
		}
		if (r != 1 || !(set[0].rev & OS_READ)) {
			continue;
		}
		u8 b = 0xff;
		OsIo rd = os_read(sigfd, &b, 1);
		if (rd.err == OS_IO_OK && b == 0) {
			return true;
		}
	}
	return false;
}

static void
check_child(void)
{
	int sigfd = os_signal_init();
	check(sigfd >= 0, "os_signal_init for the child test");
	if (sigfd < 0) {
		return;
	}
	OsPoll set[1] = { { .fd = sigfd, .ev = OS_READ } };
	u8 b = 0;
	for (;;) {
		OsIo stale = os_read(sigfd, &b, 1);
		if (stale.err == OS_IO_AGAIN) {
			break;
		}
		if (stale.err != OS_IO_OK) {
			check(false, "the child signal pipe is readable");
			break;
		}
	}

	char logpath[] = "/tmp/shiba-mbsync-XXXXXX";
	int logfd = mkstemp(logpath);
	check(logfd >= 0, "a fresh mbsync log");
	if (logfd < 0) {
		os_close(sigfd);
		return;
	}
	const char *old_path = getenv("PATH");
	char *saved_path = old_path ? strdup(old_path) : NULL;
	const char *old_log = getenv("SHIBA_TEST_MBSYNC_LOG");
	char *saved_log = old_log ? strdup(old_log) : NULL;
	char pathbuf[4096];
	if (old_path &&
	    snprintf(pathbuf, sizeof(pathbuf), "tests:%s", old_path) <
	    (int)sizeof(pathbuf)) {
		setenv("PATH", pathbuf, 1);
	} else {
		setenv("PATH", "tests", 1);
	}
	setenv("SHIBA_TEST_MBSYNC_LOG", logpath, 1);

	u8 cmdmem[1 << 10];
	Arena a = arena_create(cmdmem, SIZEOF(cmdmem));
	Strs quick = {0};
	*vec_push(&quick, &a) = S("mbsync");
	*vec_push(&quick, &a) = S("-q");
	*vec_push(&quick, &a) = S("-c");
	*vec_push(&quick, &a) = S("cfg");
	*vec_push(&quick, &a) = S("quick");
	OsPid pid = os_spawn(os_cmd_build(&a, quick)).pid;
	check(pid > 0, "os_spawn starts the fake mbsync");
	if (pid > 0) {
		check(child_byte(sigfd, set), "the quick child writes byte 0");
		int st = -1;
		check(os_wait(pid, &st) && WIFEXITED(st) && WEXITSTATUS(st) == 0,
			"os_wait reaps exit 0");
	}

	char logbuf[512];
	size_t nread = (size_t)pread(logfd, logbuf, sizeof(logbuf) - 1, 0);
	logbuf[nread] = '\0';
	check(strcmp(logbuf, "-q\n-c\ncfg\nquick\n--\n") == 0,
		"the fake mbsync logs its argv");

	Strs hang = {0};
	*vec_push(&hang, &a) = S("mbsync");
	*vec_push(&hang, &a) = S("-q");
	*vec_push(&hang, &a) = S("-c");
	*vec_push(&hang, &a) = S("cfg");
	*vec_push(&hang, &a) = S("hang");
	pid = os_spawn(os_cmd_build(&a, hang)).pid;
	check(pid > 0, "os_spawn starts the hanging fake mbsync");
	if (pid > 0) {
		os_kill(pid, OS_SIG_TERM);
		check(child_byte(sigfd, set), "the killed child writes byte 0");
		int st = -1;
		check(os_wait(pid, &st) && WIFSIGNALED(st) && WTERMSIG(st) == SIGTERM,
			"os_wait reports the signaled status");
	}

	if (saved_path) {
		setenv("PATH", saved_path, 1);
		free(saved_path);
	} else {
		unsetenv("PATH");
	}
	if (saved_log) {
		setenv("SHIBA_TEST_MBSYNC_LOG", saved_log, 1);
		free(saved_log);
	} else {
		unsetenv("SHIBA_TEST_MBSYNC_LOG");
	}
	os_close(logfd);
	unlink(logpath);
	os_close(sigfd);
}

int
main(void)
{
	// as in main: a closed peer must fail the write, not kill the process
	check(signal(SIGPIPE, SIG_IGN) != SIG_ERR, "ignore SIGPIPE");

	Arena a = arena_create(malloc(1 << 23), 1 << 23);
	u8 *base_mem = a.beg;

	check_clock();
	check_poll_timeout();
	check_socketpair();
	check_write_all(a);
	check_self_pipe();
	check_child();

	free(base_mem);
	if (failures) {
		fprintf(stderr, "%d loop check(s) failed\n", failures);
		return 1;
	}
	return 0;
}
