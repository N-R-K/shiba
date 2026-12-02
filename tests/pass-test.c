// Password loader with a stub platform: scripted files, child output, clock,
// wait status and kills. Nothing here reaches a real filesystem or process.
#include "../core.c"
#include "../config.c"
#include "../pass.c"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>

enum { LOGSIZE = 1 << 16, PASSFD = 7, FAKE_PID = 4242 };
static u8 logbuf[LOGSIZE], logarena[1 << 12], mem[1 << 16], sec[PASS_MAX];
static i64 now_ms;
static Size loglen, polls, spawns, waits, nkills, ncmds, ncloses;
static OsSignal kills[8];
static Strs cmds[4];
static i64 jump_ms;
static bool capture_seen, spawn_fail, read_err, poll_err, reap_now;
static Size reap_after;
static int child_status;
static OsFileErr file_err;
static Size read_again_left;
static char longpath[PASS_MAX + 2];
static Str file_text, file_seen;
static u8 outdata[PASS_MAX + 1], big[PASS_MAX + 1], big_nl[PASS_MAX];
static Size outlen, outpos, chunk, ready_after;
static int checks, failures;

static void
check(bool ok, char *what)
{
	++checks;
	if (!ok) {
		fprintf(stderr, "FAIL %s\n", what);
	}
}
static bool
has(char *needle)
{
	return needle && strstr((char *)logbuf, needle) != NULL;
}

static Size
nhas(char *needle)
{
	Size n = 0;
	char *p = (char *)logbuf;
	while ((p = strstr(p, needle)) != NULL) {
		++n;
		++p;
	}
	return n;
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
	(void)fd;
	(void)flags;
	if (loglen + len + 1 >= SIZEOF(logbuf)) {
		return (OsIo){ .err = OS_IO_ERR };
	}
	memcpy(logbuf + loglen, buf, (size_t)len);
	loglen += len;
	logbuf[loglen] = '\0';
	return (OsIo){ .err = OS_IO_OK, .n = len };
}

static _Noreturn void
os_exit(int status)
{
	(void)status;
	fprintf(stderr, "FAIL unexpected os_exit\n");
	++failures;
	exit(1);
}

static OsFile
os_read_file(Arena *a, Str path)
{
	file_seen = path;
	if (file_err != OS_FILE_OK) {
		return (OsFile){ .err = file_err };
	}
	if (file_text.len > a->end - a->beg) {
		return (OsFile){ .err = OS_FILE_BIG };
	}
	u8 *buf = arena_array(a, u8, file_text.len);
	for (Size i = 0; i < file_text.len; ++i) {
		buf[i] = file_text.s[i];
	}
	return (OsFile){ .err = OS_FILE_OK,
		.text = { buf, file_text.len } };
}

static i64
os_now_ms(void)
{
	return now_ms;
}

static int
os_poll(OsPoll *set, Size n, i64 timeout_ms)
{
	++polls;
	if (poll_err) {
		return OS_POLL_ERR;
	}
	if (jump_ms > 0) {
		now_ms += jump_ms;
		jump_ms = 0;
		return 0;
	}
	if (n == 0 || polls < ready_after) {
		// a real poll only waits when nothing is ready
		if (timeout_ms > 0) {
			now_ms += timeout_ms;
		}
		return 0;
	}
	ASSERT(n == 1);
	set[0].rev = OS_READ;
	return 1;
}

static OsIo
os_read(int fd, u8 *buf, Size len)
{
	(void)len;
	ASSERT(fd == PASSFD);
	if (read_err) {
		return (OsIo){ .err = OS_IO_ERR };
	}
	if (read_again_left > 0) {
		--read_again_left;
		return (OsIo){ .err = OS_IO_AGAIN };
	}
	if (outpos >= outlen) {
		return (OsIo){ .err = OS_IO_EOF };
	}
	Size n = MIN(chunk, outlen - outpos);
	for (Size i = 0; i < n; ++i) {
		buf[i] = outdata[outpos + i];
	}
	outpos += n;
	return (OsIo){ .err = OS_IO_OK, .n = n };
}

static void
os_close(int fd)
{
	ASSERT(fd == PASSFD);
	++ncloses;
}

static OsCmd
os_cmd_build(Arena *a, Strs cmd)
{
	(void)a;
	ASSERT(ncmds < SIZEOF(cmds));
	cmds[ncmds] = cmd;
	OsCmd ret = { .argv = &cmds[ncmds++] };
	return ret;
}

static OsSpawn
os_spawn(OsCmd cmd)
{
	++spawns;
	ASSERT(cmd.argv != NULL);
	Strs got = *(Strs *)cmd.argv;
	capture_seen = cmd.capture && got.len == 3 &&
		str_eq(got.data[0], S("/bin/sh")) && str_eq(got.data[1], S("-c"));
	if (spawn_fail) {
		return (OsSpawn){ .pid = -1, .fd = -1 };
	}
	return (OsSpawn){ .pid = FAKE_PID, .fd = PASSFD };
}

static OsWait
os_wait(OsPid pid)
{
	OsWait ret = {0};
	ASSERT(pid == FAKE_PID);
	++waits;
	if (!reap_now || waits < reap_after) {
		return ret;
	}
	ret.reaped = true;
	if (WIFEXITED(child_status)) {
		ret.code = WEXITSTATUS(child_status);
	} else if (WIFSIGNALED(child_status)) {
		ret.signaled = true;
		ret.code = 128 + WTERMSIG(child_status);
	} else {
		ret.code = child_status;
	}
	return ret;
}

static void
os_kill(OsPid pid, OsSignal sig)
{
	ASSERT(pid == FAKE_PID && nkills < SIZEOF(kills));
	kills[nkills++] = sig;
}

static void
reset(void)
{
	logbuf[0] = '\0';
	loglen = now_ms = polls = spawns = waits = nkills = ncmds = ncloses = 0;
	memset(kills, 0, sizeof(kills));
	memset(cmds, 0, sizeof(cmds));
	capture_seen = spawn_fail = read_err = poll_err = false;
	reap_now = true;
	reap_after = 0;
	child_status = 0;
	file_err = OS_FILE_OK;
	file_text = (Str){0};
	file_seen = (Str){0};
	outlen = outpos = chunk = 0;
	ready_after = 1;
	jump_ms = 0;
	read_again_left = 0;
}
static Arena
fresh_arena(void)
{
	UNPOISON(mem, SIZEOF(mem));
	memset(mem, 0x55, sizeof(mem));
	return arena_create(mem, SIZEOF(mem));
}

static PassLoad
run(Target *t, char *home, u8 **head)
{
	AppCtx ctx = {0};
	ctx.mem = fresh_arena();
	ctx.secure = (Str){ sec, SIZEOF(sec) };
	ctx.env.HOME = home ? str_from_cstr(home) : (Str){0};
	*head = ctx.mem.beg;
	Arena scratch = arena_create(logarena, SIZEOF(logarena));
	Out *log = out_create(&scratch, 2, 1 << 10);
	log->lvl = LOG_FATAL | LOG_WARN | LOG_INFO;
	return pass_load(&ctx, log, t, ctx.secure);
}

static void
expect_log(bool ok, bool want_ok, char *what, char *has_str, char *not_str)
{
	check(ok == want_ok, what);
	if (has_str) {
		check(has(has_str), what);
	}
	if (not_str) {
		check(!has(not_str), what);
	}
	// neither of these may reach a log: not the bytes, the path or the command
	check(!has("s3cr3t") && !has("SECRET") && !has("/p"), "no secret in the log");
}

static void
test_file(void)
{
	static const struct {
		char *name;
		char *path, *home;
		Str   text;
		OsFileErr err;
		bool  ok;
		char *has_str;
	} CASES[] = {
		{ "absolute file", "/p", "/h", SC("s3cr3t\n"), OS_FILE_OK, true, NULL },
		{ "tilde file", "~/p", "/h", SC("s3cr3t"), OS_FILE_OK, true, NULL },
		{ "unset HOME", "~/p", NULL, SC("s3cr3t"), OS_FILE_OK, false,
			"password file: cannot expand `~/` without an absolute $HOME" },
		{ "relative HOME", "~/p", "rel", SC("s3cr3t"), OS_FILE_OK, false,
			"password file: cannot expand `~/` without an absolute $HOME" },
		{ "relative path", "p", "/h", SC("s3cr3t"), OS_FILE_OK, false,
			"password file: path must be absolute" },
		{ "open failure", "/p", "/h", SC("s3cr3t"), OS_FILE_OPEN, false,
			"password file: cannot open" },
		{ "read failure", "/p", "/h", SC("s3cr3t"), OS_FILE_READ, false,
			"password file: cannot read" },
		{ "empty file", "/p", "/h", SC(""), OS_FILE_OK, false,
			"password file: empty password" },
		{ "two lines", "/p", "/h", SC("a\nb\n"), OS_FILE_OK, false,
			"password file: invalid password" },
		{ "NUL byte", "/p", "/h", (Str){ (u8 *)"a\0b", 3 }, OS_FILE_OK, false,
			"password file: invalid password" },
		{ "CR byte", "/p", "/h", SC("a\rb"), OS_FILE_OK, false,
			"password file: invalid password" },
		{ "tab byte", "/p", "/h", SC("a\tb"), OS_FILE_OK, false,
			"password file: invalid password" },
		{ "non-ASCII password", "/p", "/h", SC("p\xc3\xa4ss"), OS_FILE_OK, false,
			"password file: non-ASCII password" },
		{ "4096 bytes", "/p", "/h", { big, PASS_MAX }, OS_FILE_OK, true, NULL },
		{ "4095 bytes and newline", "/p", "/h", { big_nl, PASS_MAX },
			OS_FILE_OK, true, NULL },
		{ "4097 bytes", "/p", "/h", { big, PASS_MAX + 1 }, OS_FILE_OK, false,
			"password file: too large" },
		{ "long path", longpath, "/h", SC("s3cr3t"), OS_FILE_OK, false,
			"password file: path is too long" },
	};
	for (Size i = 0; i < ARRLEN(CASES); ++i) {
		reset();
		file_err = CASES[i].err;
		file_text = CASES[i].text;
		Target t = {0};
		t.password_file = str_from_cstr(CASES[i].path);
		u8 *head;
		PassLoad got = run(&t, CASES[i].home, &head);
		expect_log(got.ok, CASES[i].ok, CASES[i].name, CASES[i].has_str, NULL);
		check(head == mem, "file: process arena head unchanged");
		if (CASES[i].has_str && strstr(CASES[i].has_str, "non-ASCII")) {
			check(!has("p\xc3\xa4ss"),
				"non-ASCII password bytes do not reach the log");
		}
		check(spawns == 0 && nkills == 0 && ncloses == 0, "file: no child");
		if (CASES[i].home != NULL && CASES[i].home[0] == '/' &&
		    CASES[i].path[0] == '~') {
			check(str_eq(file_seen, S("/h/p")), "tilde path expands to $HOME");
		}
		if (got.ok) {
			check(got.pass.s >= sec && got.pass.s + got.pass.len <= sec + SIZEOF(sec),
				"file: password is a view into the secure page");
			check(got.pass.len == CASES[i].text.len -
				(CASES[i].text.len > 0 && CASES[i].text.s[CASES[i].text.len - 1] == '\n'),
				"file: the final newline is not part of the password");
		}
	}
}

typedef struct {
	char *name;
	Str   data;
	Size  chunk, ready_after, reap_after;
	int   status;
	bool  spawn_fail, read_err, poll_err, ok;
	char *has_str, *not_str;
	bool  again;
	i64   jump;
} CmdCase;

static void
test_command(void)
{
	static const CmdCase CASES[] = {
		{ "empty output", SC(""), 0, 1, 0, 0, false, false, false, false,
			"password command: empty password", NULL, false, 0 },
		{ "one line", SC("s3cr3t"), 0, 1, 0, 0, false, false, false, true,
			NULL, "[WARN]", false, 0 },
		{ "one line with newline", SC("s3cr3t\n"), 0, 1, 0, 0,
			false, false, false, true, NULL, "[WARN]", false, 0 },
		{ "4096 bytes", { big, PASS_MAX }, PASS_MAX, 1, 0, 0,
			false, false, false, true, NULL, NULL, false, 0 },
		{ "4097 bytes", { big, PASS_MAX + 1 }, PASS_MAX, 1, 0, 0,
			false, false, false, false,
			"password command: output is too large", NULL, false, 0 },
		{ "extra lines", SC("a\nb\n"), 0, 1, 0, 0, false, false, false, false,
			"password command: invalid password", NULL, false, 0 },
		{ "NUL byte", (Str){ (u8 *)"a\0b", 3 }, 0, 1, 0, 0,
			false, false, false, false, "password command: invalid password", NULL, false, 0 },
		{ "CR byte", SC("a\rb"), 0, 1, 0, 0, false, false, false, false,
			"password command: invalid password", NULL, false, 0 },
		{ "tab byte", SC("a\tb"), 0, 1, 0, 0, false, false, false, false,
			"password command: invalid password", NULL, false, 0 },
		{ "non-ASCII password", SC("p\xc3\xa4ss"), 0, 1, 0, 0,
			false, false, false, false,
			"password command: non-ASCII password", NULL, false, 0 },
		{ "nonzero exit", SC("s3cr3t"), 0, 1, 0, 3 << 8, false, false, false, false,
			"password command: failed", NULL, false, 0 },
		{ "signal death", SC("s3cr3t"), 0, 1, 0, 15, false, false, false, false,
			"password command: died", NULL, false, 0 },
		{ "spawn failure", SC("s3cr3t"), 0, 1, 0, 0, true, false, false, false,
			"password command: cannot start", NULL, false, 0 },
		{ "read error", SC("s3cr3t"), 0, 1, 0, 0, false, true, false, false,
			"password command: cannot read output", NULL, false, 0 },
		{ "poll error", SC("s3cr3t"), 0, 1, 0, 0, false, false, true, false,
			"password command: cannot read output", NULL, false, 0 },
		{ "timeout", SC(""), 0, 1 << 20, 0, 0, false, false, false, false,
			"password command: timed out", "60s elapsed", false, 0 },
		{ "kill escalation", SC(""), 0, 1 << 20, 200, 0, false, false, false, false,
			"password command: timed out", NULL, false, 0 },
		{ "read would block", SC("s3cr3t"), 0, 1, 0, 0, false, false, false, true,
			NULL, NULL, .again = true },
		{ "clock jump", SC(""), 0, 1 << 20, 0, 0, false, false, false, false,
			"password command: timed out", "10s elapsed",
			.jump = 35000 },
	};
	for (Size i = 0; i < ARRLEN(CASES); ++i) {
		const CmdCase *c = &CASES[i];
		reset();
		for (Size k = 0; k < c->data.len; ++k) {
			outdata[k] = c->data.s[k];
		}
		outlen = c->data.len;
		chunk = c->chunk ? c->chunk : (outlen ? outlen : 1);
		ready_after = c->ready_after;
		reap_after = c->reap_after;
		child_status = c->status;
		spawn_fail = c->spawn_fail;
		read_err = c->read_err;
		poll_err = c->poll_err;
		jump_ms = c->jump;
		read_again_left = c->again ? 1 : 0;
		Target t = {0};
		t.password_command = S("gpg SECRET --decrypt");
		u8 *head;
		PassLoad got = run(&t, NULL, &head);
		bool kill = c->has_str && (strstr(c->has_str, "too large") ||
			strstr(c->has_str, "cannot read") || strstr(c->has_str, "timed out"));
		expect_log(got.ok, c->ok, c->name, c->has_str, c->not_str);
		if (c->has_str && strstr(c->has_str, "non-ASCII")) {
			check(!has("p\xc3\xa4ss"),
				"non-ASCII password bytes do not reach the log");
		}
		if (c->jump > 0) {
			check(has("35s elapsed") && !has("20s elapsed") &&
				!has("30s elapsed"),
				"a late wake warns once with the real elapsed time");
		}
		check(head == mem, "command: process arena head unchanged");
		check(ncmds == 1 && capture_seen && str_eq(cmds[0].data[2], t.password_command),
			"command: one captured /bin/sh -c argv");
		check(ncloses == (c->spawn_fail ? 0 : 1), "command: the pipe read end is closed");
		if (c->ok) {
			check(got.pass.s == sec && got.pass.len == c->data.len -
				(c->data.len > 0 && c->data.s[c->data.len - 1] == '\n'),
				"command: password is in the secure page, without a final newline");
			check(nkills == 0 && waits == 1, "command: successful child is reaped");
			check(!has("[WARN]"), "command: no warning before ten seconds");
		} else if (c->spawn_fail || !kill) {
			check(nkills == 0 && waits == (c->spawn_fail ? 0 : 1),
				"command: child is reaped without a kill");
		} else {
			check(nkills >= 1 && kills[0] == OS_SIG_TERM && waits >= 1,
				"command: failed child is terminated and reaped");
		}
		if (c->reap_after > 0) {
			check(nkills == 2 && kills[1] == OS_SIG_KILL,
				"command: the child is killed after the grace period");
		}
		if (c->ready_after > 100 && c->jump == 0) {
			check(nhas("10s elapsed") == 1 && nhas("20s elapsed") == 1 &&
				nhas("30s elapsed") == 1 && nhas("40s elapsed") == 1 &&
				nhas("50s elapsed") == 1,
				"warnings at 10, 20, 30, 40 and 50 seconds only");
		}
	}
}

int
main(void)
{
	for (Size i = 0; i < SIZEOF(big); ++i) {
		big[i] = 'a';
	}
	for (Size i = 0; i < PASS_MAX; ++i) {
		big_nl[i] = (i == PASS_MAX - 1) ? '\n' : 'a';
	}
	longpath[0] = '/';
	for (Size i = 1; i < PASS_MAX; ++i) {
		longpath[i] = 'a';
	}
	longpath[PASS_MAX] = '\0';
	test_file();
	test_command();
	if (failures) {
		fprintf(stderr, "%d checks, %d failed\n", checks, failures);
		return 1;
	}
	return 0;
}
