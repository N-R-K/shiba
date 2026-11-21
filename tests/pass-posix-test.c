// Real POSIX password loading: secure_init, a temp file and /bin/sh commands.
#define _DEFAULT_SOURCE
#define main shiba_test_main
#include "../main_posix.c"
#undef main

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

static Str
cs(char *s)
{
	return str_from_cstr(s);
}

static Out
log_new(u8 *buf, Size n)
{
	buf[0] = '\0';
	Out out = out_mem_create(buf, n);
	out.lvl = LOG_FATAL | LOG_WARN;
	return out;
}

static bool
log_has(u8 *buf, char *needle)
{
	return strstr((char *)buf, needle) != NULL;
}

static PassLoad
load(AppCtx *ctx, u8 *logbuf, Target *t)
{
	Out log = log_new(logbuf, 1 << 12);
	return pass_load(ctx, &log, t, ctx->secure);
}

int
main(void)
{
	u8 *base = malloc(1 << 16);
	Arena a = arena_create(base, 1 << 16);
	u8 *head = a.beg;
	AppCtx ctx = {0};
	ctx.mem = a;
	secure_init(&ctx);
	check(ctx.secure_err.len == 0 && ctx.secure.len >= PASS_MAX,
		"secure_init reserves and locks the page");
	if (ctx.secure_err.len) {
		fprintf(stderr, "FAIL secure_init: %.*s\n", (int)ctx.secure_err.len,
			(char *)ctx.secure_err.s);
		free(base);
		return 1;
	}

	char dir[] = "/tmp/shiba-pass-posix-XXXXXX";
	if (mkdtemp(dir) == NULL) {
		perror("mkdtemp");
		free(base);
		return 1;
	}
	char pathbuf[256], missingbuf[256];
	snprintf(pathbuf, sizeof(pathbuf), "%s/password", dir);
	snprintf(missingbuf, sizeof(missingbuf), "%s/missing", dir);

	int fd = open(pathbuf, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
	check(fd >= 0, "temp password file");
	if (fd >= 0) {
		Str bytes = S("from file\n");
		OsIo w = os_write(fd, bytes.s, bytes.len, OS_WRITE_ALL);
		check(w.err == OS_IO_OK && w.n == bytes.len, "write the password file");
		close(fd);
	}

	u8 logbuf[1 << 12];
	Target t = {0};
	t.password_file = cs(pathbuf);
	PassLoad p = load(&ctx, logbuf, &t);
	check(p.ok && str_eq(p.pass, S("from file")), "file password, no final newline");
	check(p.ok && p.pass.s >= ctx.secure.s &&
		p.pass.s + p.pass.len <= ctx.secure.s + ctx.secure.len,
		"the file password is a view into the secure page");
	check(!log_has(logbuf, "from file") && !log_has(logbuf, "password"),
		"the file loader says nothing");

	t.password_file = cs(missingbuf);
	p = load(&ctx, logbuf, &t);
	check(!p.ok && log_has(logbuf, "password file: cannot open"),
		"a missing file is fatal");
	check(!log_has(logbuf, missingbuf) && !log_has(logbuf, "/tmp/"),
		"the path never reaches the log");

	t.password_file = (Str){0};
	t.password_command = S("printf 'from shell\\n'");
	p = load(&ctx, logbuf, &t);
	check(p.ok && str_eq(p.pass, S("from shell")), "captured one-line command");
	check(p.ok && p.pass.s >= ctx.secure.s &&
		p.pass.s + p.pass.len <= ctx.secure.s + ctx.secure.len,
		"the command password is a view into the secure page");
	check(!log_has(logbuf, "from shell"), "the command output never reaches the log");

	t.password_command = S("printf from-shell");
	p = load(&ctx, logbuf, &t);
	check(p.ok && str_eq(p.pass, S("from-shell")), "command without a newline");

	t.password_command = S("printf 'a\\nb'");
	p = load(&ctx, logbuf, &t);
	check(!p.ok && log_has(logbuf, "password command: invalid password"),
		"a second line is refused");

	t.password_command = S("exit 3");
	p = load(&ctx, logbuf, &t);
	check(!p.ok && log_has(logbuf, "password command: failed"),
		"a nonzero exit is fatal");
	check(!log_has(logbuf, "exit 3"), "the command text never reaches the log");

	check(a.beg == head, "the process arena head does not move");
	unlink(pathbuf);
	rmdir(dir);
	free(base);
	if (failures) {
		fprintf(stderr, "%d checks, %d failed\n", checks, failures);
		return 1;
	}
	return 0;
}
