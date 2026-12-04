// Load the one target's password once, before any connection or sync. The
// locked page is the only long-lived copy; scratch arenas never hold it. LOGIN
// transiently copies it into ImapCon.wbuf, wiped on completion or close.

typedef struct { bool ok; Str pass; } PassLoad;

enum { PASS_KILL_GRACE_MS = 1000, PASS_WARN_SLOTS = PASS_DEADLINE_MS / PASS_WARN_MS - 1 };

static PassLoad
pass_fail(Out *eout, Str channel, Str reason)
{
	log(eout, LOG_FATAL, S("password "), channel, S(": "), reason);
	return (PassLoad){0};
}

// 1..4096 printable ASCII bytes, with at most one final newline. The returned
// length leaves out that newline: the password is just the line.
static bool
pass_valid(Str s, Size *len)
{
	if (s.len < 1 || s.len > PASS_MAX) {
		return false;
	}
	Size n = s.len;
	if (str_match(s, S("\n"), STR_SUFFIX)) {
		--n;
	}
	if (n == 0) {
		return false;
	}
	for (Size i = 0; i < n; ++i) {
		u8 ch = s.s[i];
		if (ch == '\n' || ch < 0x20 || ch == 0x7f || ch >= 0x80) {
			return false;
		}
	}
	*len = n;
	return true;
}

static Str
pass_bad_reason(Str s)
{
	if (s.len == 0) {
		return S("empty password");
	}
	for (Size i = 0; i < s.len; ++i) {
		if (s.s[i] >= 0x80) {
			return S("non-ASCII password");
		}
	}
	return S("invalid password");
}

static PassLoad
pass_file(AppCtx *ctx, Out *eout, Str path, Str secure)
{
	Arena scratch = ctx->mem;
	HomeExpand hm = home_expand(&scratch, ctx, path);
	if (!hm.ok) {
		return pass_fail(eout, S("file"),
			S("cannot expand `~/` without an absolute $HOME"));
	}
	Str resolved = hm.path;
	if (!str_match(resolved, S("/"), STR_PREFIX)) {
		return pass_fail(eout, S("file"), S("path must be absolute"));
	}
	if (resolved.len >= secure.len) {
		return pass_fail(eout, S("file"), S("path is too long"));
	}
	// The arena's scratch copy builds the NUL path; the file bytes land over it.
	Arena fa = arena_create(secure.s, secure.len);
	// The locked page is one 4 KiB page, so a final newline shares the cap.
	OsFile f = os_read_file(&fa, resolved);
	if (f.err != OS_FILE_OK) {
		Str reason = (f.err == OS_FILE_OPEN) ? S("cannot open") :
			(f.err == OS_FILE_READ) ? S("cannot read") :
			S("too large");
		return pass_fail(eout, S("file"), reason);
	}
	Size len;
	if (!pass_valid(f.text, &len)) {
		return pass_fail(eout, S("file"), pass_bad_reason(f.text));
	}
	return (PassLoad){ .ok = true, .pass = str_grab(f.text, len, STR_HEAD) };
}

static OsWait
pass_reap(OsPid pid, i64 until)
{
	for (;;) {
		OsWait w = os_wait(pid);
		if (w.reaped) {
			return w;
		}
		i64 now = os_now_ms();
		if (now >= until) {
			return w;
		}
		os_poll(NULL, 0, MIN(10, until - now));
	}
}

// Terminate the child's process group, escalating only if it does not go away.
static void
pass_stop(OsPid pid)
{
	i64 now = os_now_ms();
	os_kill(pid, OS_SIG_TERM);
	if (!pass_reap(pid, now + PASS_KILL_GRACE_MS).reaped) {
		os_kill(pid, OS_SIG_KILL);
		(void)pass_reap(pid, os_now_ms() + PASS_KILL_GRACE_MS);
	}
}

static PassLoad
pass_command(AppCtx *ctx, Out *eout, Str command, Str secure)
{
	// argv, its NUL strings and the byte vectors are all scratch: the process
	// arena head does not move, and no password byte ever reaches it.
	Arena scratch = ctx->mem;
	Strs args = {0};
	*vec_push(&args, &scratch) = S("/bin/sh");
	*vec_push(&args, &scratch) = S("-c");
	*vec_push(&args, &scratch) = command;
	OsCmd cmd = os_cmd_build(&scratch, args);
	cmd.capture = true;
	OsSpawn spawned = os_spawn(cmd);
	if (spawned.pid < 0 || spawned.fd < 0) {
		return pass_fail(eout, S("command"), S("cannot start"));
	}

	i64 start = os_now_ms();
	i64 deadline = start + PASS_DEADLINE_MS;
	Size warned = 0, got = 0;
	bool done = false, oversize = false, failed = false, timedout = false;
	u8 num[24];
	while (!done && !oversize && !failed && !timedout) {
		i64 now = os_now_ms();
		if (now >= deadline) {
			timedout = true;
			break;
		}
		// A delayed wake can skip marks: report the elapsed time once, not one
		// warning per missed mark with a number that is no longer true.
		Size marks = (Size)((now - start) / PASS_WARN_MS);
		if (marks > warned && warned < PASS_WARN_SLOTS) {
			log(eout, LOG_WARN, S("password command: "),
				str_from_i64(num, SIZEOF(num), (now - start) / 1000),
				S("s elapsed"));
			warned = MIN(marks, PASS_WARN_SLOTS);
		}
		i64 wake = deadline;
		if (warned < PASS_WARN_SLOTS) {
			wake = MIN(wake, start + (i64)(warned + 1) * PASS_WARN_MS);
		}
		OsPoll set = { .fd = spawned.fd, .ev = OS_READ };
		int r = os_poll(&set, 1, MAX(0, wake - now));
		if (r == OS_POLL_ERR) {
			failed = true;
			break;
		} else if (r == OS_POLL_INTR || !(set.rev & OS_READ)) {
			continue;
		}
		Size room = PASS_MAX - got;
		// At the cap a one-byte read into the last slot tells EOF from extra
		// output without keeping a secret byte outside the secure page.
		OsIo io = os_read(spawned.fd, secure.s + (room ? got : PASS_MAX - 1),
			room ? room : 1);
		if (io.err == OS_IO_OK) {
			if (room == 0) {
				oversize = true;
			} else {
				got += io.n;
			}
		} else if (io.err == OS_IO_EOF) {
			done = true;
		} else if (io.err == OS_IO_AGAIN) {
			continue;
		} else {
			failed = true;
		}
	}
	os_close(spawned.fd);
	if (timedout || oversize || failed) {
		pass_stop(spawned.pid);
		return pass_fail(eout, S("command"), timedout ?
			S("timed out") : oversize ?
			S("output is too large") :
			S("cannot read output"));
	}

	OsWait w = pass_reap(spawned.pid, deadline);
	if (!w.reaped) {
		pass_stop(spawned.pid);
		return pass_fail(eout, S("command"), S("timed out"));
	}
	if (w.signaled) {
		return pass_fail(eout, S("command"), S("died"));
	}
	if (w.code != 0) {
		return pass_fail(eout, S("command"), S("failed"));
	}
	Str pass = { secure.s, got };
	Size len;
	if (!pass_valid(pass, &len)) {
		return pass_fail(eout, S("command"), pass_bad_reason(pass));
	}
	POISON(secure.s + len, (size_t)(secure.len - len));
	return (PassLoad){ .ok = true, .pass = str_grab(pass, len, STR_HEAD) };
}

static PassLoad
pass_load(AppCtx *ctx, Out *eout, Target *t, Str secure)
{
	ASSERT(secure.len >= PASS_MAX);
	// Both loaders need the page writable; each re-poisons what it does not use.
	UNPOISON(secure.s, (size_t)secure.len);
	if (t->password_file.s != NULL) {
		return pass_file(ctx, eout, t->password_file, secure);
	}
	return pass_command(ctx, eout, t->password_command, secure);
}
