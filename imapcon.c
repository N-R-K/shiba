// shiba IMAP session state machine. Included by shiba.c after imap.c, never
// compiled on its own. It drives one already connected, non-blocking OsConn
// through LOGIN, SELECT and IDLE, feeding the classifier and acting on the
// facts it reports. Fixed state only: no allocation, no stdio, no libc I/O.
// Time is always the caller's `now`; this module never reads a clock.

typedef enum {
	IMAP_CON_GREETING,   // waiting for * OK or * PREAUTH
	IMAP_CON_LOGIN_SENT, // LOGIN sent, waiting for its tagged completion
	IMAP_CON_SELECT_SENT,// SELECT sent, waiting for its tagged completion
	IMAP_CON_IDLE_SENT,  // IDLE sent, waiting for the '+' continuation
	IMAP_CON_IDLE,       // idling, no command outstanding
	IMAP_CON_DONE_SENT,  // DONE sent, waiting for the IDLE tag's completion
	IMAP_CON_NO_IDLE,    // the server will not IDLE: permanent, no connection
	IMAP_CON_FAILED,     // terminal: transient or permanent, see `permanent`
} ImapConState;

enum {
	IMAP_READ_TIMEOUT_MS = 5 * 60 * 1000,
	IMAP_RENEW_MS        = 29 * 60 * 1000,
	IMAP_CMD_MAX         = 12288, // enough for the largest escaped LOGIN we accept
	IMAP_LINE_MAX        = 8000,  // RFC 2683 §3.2.1.5: a server accepts at least this
	IMAP_LITERAL_WARN_MS = 60 * 1000,
	IMAP_MAX_READS       = 16, // a flooding peer must yield the loop
};

typedef struct ImapCon {
	OsConn        conn;
	ImapClass     cls;
	Out          *log;      // never NULL; a zero-level Out is silent
	Str           user, pass, mailbox; // borrowed
	u8            rbuf[4096];
	u8            wbuf[IMAP_CMD_MAX];
	Size          wlen, woff;
	u8            tag[24];
	u64           ncmd;     // the number in the current/last tag
	ImapConState  state;
	bool          dirty;    // a change arrived; survives a later failure
	bool          permanent;// auth, select or IDLE-unavailable failure
	bool          deadline_armed;
	i64           deadline_ms;
	bool          renew_armed;
	i64           renew_ms;
	i64           literal_warn_ms;
	u8            errtxt[256]; // a copy of `err`, so it outlives a close
	Str           err;      // why the connection ended, when it did
} ImapCon;

static Size
imap_escaped_len(Str s)
{
	Size n = 2; // the surrounding quotes
	for (Size i = 0; i < s.len; ++i) {
		u8 ch = s.s[i];
		n += (ch == '"' || ch == '\\') ? 2 : 1;
	}
	return n;
}

static bool
imap_login_fits(Str user, Str pass)
{
	// the tag, one space and CRLF fit in the remaining 24 bytes
	return imap_escaped_len(user) + imap_escaped_len(pass)
		+ SIZEOF(" LOGIN ") + 24 <= IMAP_LINE_MAX;
}

static void
imap_con_wipe(ImapCon *c)
{
	for (Size i = 0; i < c->wlen; ++i) {
		c->wbuf[i] = 0;
	}
	c->wlen = c->woff = 0;
}

static void
imap_con_arm_deadline(ImapCon *c, i64 now)
{
	c->deadline_armed = true;
	c->deadline_ms = (now > INT64_MAX - IMAP_READ_TIMEOUT_MS)
		? INT64_MAX : now + IMAP_READ_TIMEOUT_MS;
}

static void
imap_con_arm_renew(ImapCon *c, i64 now)
{
	c->renew_armed = true;
	c->renew_ms = (now > INT64_MAX - IMAP_RENEW_MS)
		? INT64_MAX : now + IMAP_RENEW_MS;
}

static void
imap_con_close(ImapCon *c)
{
	imap_con_wipe(c);
	c->deadline_armed = false;
	c->renew_armed = false;
	if (c->conn.fd >= 0 || c->conn.impl != NULL) {
		os_conn_close(&c->conn);
	}
}

// Keep the reason: it may live in the connection or a classifier buffer that
// is about to be closed or reused, so the head of it is copied out first.
static void
imap_con_keep_err(ImapCon *c, Str why)
{
	Size n = MIN(why.len, SIZEOF(c->errtxt));
	for (Size i = 0; i < n; ++i) {
		c->errtxt[i] = why.s[i];
	}
	c->err = (Str){ c->errtxt, n };
}

static void
imap_con_fail(ImapCon *c, bool permanent, Str why)
{
	if (c->state == IMAP_CON_FAILED || c->state == IMAP_CON_NO_IDLE) {
		return;
	}
	c->permanent = permanent;
	imap_con_keep_err(c, why);
	c->state = IMAP_CON_FAILED;
	imap_con_close(c);
	log(c->log, permanent ? LOG_ERROR : LOG_WARN,
		S("IMAP `"), c->mailbox, S("`: "), c->err);
}

// A tagged refusal is permanent unless the server says it is temporary.
static bool
imap_con_reject(ImapCon *c, unsigned ev, Str why)
{
	imap_con_fail(c, (ev & IMAP_EV_TEMP) == 0, why);
	return false;
}

// IDLE was refused: permanent, but not a broken connection to retry.
static void
imap_con_no_idle(ImapCon *c)
{
	c->permanent = true;
	c->err = S("IDLE unavailable");
	c->state = IMAP_CON_NO_IDLE;
	imap_con_close(c);
	log(c->log, LOG_ERROR,
		S("IMAP `"), c->mailbox, S("`: IDLE unavailable"));
}

static void
imap_con_alert(ImapCon *c)
{
	// Logs go to a terminal: replace control bytes in server text so a
	// hostile server cannot drive it.
	u8 clean[SIZEOF(c->cls.prefix) + 1];
	Size n = 0;
	for (Str s = c->cls.line; s.len > 0; s = str_shave_head(s, 1)) {
		u8 ch = str_grab_head(s, 1).s[0];
		clean[n++] = (ch >= 0x20 && ch < 0x7f) ? ch : '?';
	}
	log(c->log, LOG_WARN,
		S("IMAP `"), c->mailbox, S("`: "), (Str){ clean, n });
}

// A new tag, built in place: a1, a2, ... The classifier borrows these bytes,
// so it is updated at a line boundary and never re-initialized.
static void
imap_con_tag(ImapCon *c)
{
	++c->ncmd;
	Out o = out_mem_create(c->tag, SIZEOF(c->tag));
	out_str(&o, S("a"));
	out_i64(&o, (i64)c->ncmd);
	c->cls.tag = out_mem_finalize(&o);
}

// Quote an IMAP astring. CR, LF, NUL and non-ASCII cannot be quoted, so the
// command fails instead of reaching the server with a different meaning.
static bool
imap_con_astring(ImapCon *c, Out *o, Str s)
{
	out_str(o, S("\""));
	for (Size i = 0; i < s.len; ++i) {
		Str ch = str_grab_head(str_shave_head(s, i), 1);
		if (ch.s[0] >= 0x80) {
			o->err = 1;
			c->err = S("non-ASCII in command");
			return false;
		}
		if (ch.s[0] == '\r' || ch.s[0] == '\n' || ch.s[0] == '\0') {
			o->err = 1;
			c->err = S("control byte in command");
			return false;
		}
		if (ch.s[0] == '"' || ch.s[0] == '\\') {
			out_str(o, S("\\"));
		}
		out_str(o, ch);
	}
	out_str(o, S("\""));
	if (o->err) {
		c->err = S("command too long");
		return false;
	}
	return true;
}

// Build one tagged command whole, or not at all. A pending command, an overflow
// or an unquotable byte fails instead of truncating what reaches the server.
static bool
imap_con_cmd(ImapCon *c, Str name, Str *args, Size nargs)
{
	if (c->woff < c->wlen) {
		c->err = S("command still pending");
		return false;
	}
	Out o = out_mem_create(c->wbuf, SIZEOF(c->wbuf));
	imap_con_tag(c);
	out_strv(&o, c->cls.tag, S(" "), name);
	for (Size i = 0; i < nargs; ++i) {
		out_str(&o, S(" "));
		if (!imap_con_astring(c, &o, args[i])) {
			return false;
		}
	}
	out_str(&o, S("\r\n"));
	if (o.err) {
		c->err = S("command too long");
		return false;
	}
	c->wlen = out_mem_finalize(&o).len;
	c->woff = 0;
	return true;
}

static bool
imap_con_done(ImapCon *c)
{
	if (c->woff < c->wlen) {
		c->err = S("command still pending");
		return false;
	}
	Out o = out_mem_create(c->wbuf, SIZEOF(c->wbuf));
	out_str(&o, S("DONE\r\n"));
	if (o.err) {
		c->err = S("command too long");
		return false;
	}
	c->wlen = out_mem_finalize(&o).len;
	c->woff = 0;
	return true;
}

static bool
imap_con_login(ImapCon *c, i64 now)
{
	Str args[2] = { c->user, c->pass };
	// LOGIN's unlocked astring is a transient copy in wbuf, wiped on send or close.
	if (!imap_con_cmd(c, S("LOGIN"), args, 2)) {
		imap_con_fail(c, true, c->err);
		return false;
	}
	c->state = IMAP_CON_LOGIN_SENT;
	imap_con_arm_deadline(c, now);
	return true;
}

static bool
imap_con_select(ImapCon *c, i64 now)
{
	Str args[1] = { c->mailbox };
	if (!imap_con_cmd(c, S("EXAMINE"), args, 1)) {
		imap_con_fail(c, true, c->err);
		return false;
	}
	c->state = IMAP_CON_SELECT_SENT;
	imap_con_arm_deadline(c, now);
	return true;
}

static bool
imap_con_idle(ImapCon *c, i64 now)
{
	if (!imap_con_cmd(c, S("IDLE"), NULL, 0)) {
		imap_con_fail(c, false, c->err);
		return false;
	}
	c->state = IMAP_CON_IDLE_SENT;
	imap_con_arm_deadline(c, now);
	return true;
}

// Leave IDLE: DONE is the only command allowed while idling.
static void
imap_con_leave_idle(ImapCon *c, i64 now)
{
	if (!imap_con_done(c)) {
		imap_con_fail(c, false, c->err);
		return;
	}
	c->state = IMAP_CON_DONE_SENT;
	c->renew_armed = false;
	imap_con_arm_deadline(c, now);
}

// Handle one classifed line. false: the connection is now terminal.
static bool
imap_con_event(ImapCon *c, unsigned ev, ImapStatus st, i64 now)
{
	if (ev & IMAP_EV_CHANGE) {
		switch (c->state) {
		case IMAP_CON_IDLE:
			c->dirty = true;
			imap_con_leave_idle(c, now);
			return c->state != IMAP_CON_FAILED;
		case IMAP_CON_SELECT_SENT:
			// SELECT's own EXISTS is the catch-up cue after a reconnect:
			// run mbsync even if the mailbox then stays quiet.
			c->dirty = true;
			break;
		case IMAP_CON_IDLE_SENT:
		case IMAP_CON_DONE_SENT:
			c->dirty = true; // remembered, never a second DONE
			break;
		default:
			break;
		}
	}
	switch (c->state) {
	case IMAP_CON_GREETING:
		if (ev & IMAP_EV_PREAUTH) {
			return imap_con_select(c, now);
		}
		if (ev & IMAP_EV_OK) {
			return imap_con_login(c, now);
		}
		return true;
	case IMAP_CON_LOGIN_SENT:
		if (ev & IMAP_EV_TAG) {
			if (st == IMAP_TAG_OK) {
				return imap_con_select(c, now);
			}
			return imap_con_reject(c, ev, S("login rejected"));
		}
		return true;
	case IMAP_CON_SELECT_SENT:
		if (ev & IMAP_EV_TAG) {
			if (st == IMAP_TAG_OK) {
				return imap_con_idle(c, now);
			}
			return imap_con_reject(c, ev, S("select rejected"));
		}
		return true;
	case IMAP_CON_IDLE_SENT:
		if (ev & IMAP_EV_CONT) {
			c->state = IMAP_CON_IDLE;
			c->deadline_armed = false;
			imap_con_arm_renew(c, now);
			return true;
		}
		if (ev & IMAP_EV_TAG) {
			if (ev & IMAP_EV_TEMP) {
				imap_con_fail(c, false, S("IDLE temporarily unavailable"));
				return false;
			}
			imap_con_no_idle(c);
			return false;
		}
		return true; // untagged lines before the continuation are skipped
	case IMAP_CON_IDLE:
		if (ev & IMAP_EV_TAG) {
			imap_con_fail(c, false, S("unexpected completion"));
			return false;
		}
		return true; // untagged OK and continuations are ignored
	case IMAP_CON_DONE_SENT:
		if (ev & IMAP_EV_TAG) {
			if (st == IMAP_TAG_OK) {
				return imap_con_idle(c, now);
			}
			imap_con_fail(c, false, S("IDLE failed"));
			return false;
		}
		return true;
	case IMAP_CON_NO_IDLE:
	case IMAP_CON_FAILED:
		return false;
	}
	return false;
}

// Drain the classifier, acting on each completed line. false: stop reading.
static bool
imap_con_drain(ImapCon *c, i64 now)
{
	while (imap_class_next(&c->cls)) {
		unsigned ev = c->cls.ev;
		ImapStatus st = c->cls.status;
		if ((ev & IMAP_EV_BIG_LIT) && now >= c->literal_warn_ms) {
			log(c->log, LOG_WARN,
				S("IMAP `"), c->mailbox, S("`: literal larger than 64 KiB discarded"));
			c->literal_warn_ms = (now > INT64_MAX - IMAP_LITERAL_WARN_MS)
				? INT64_MAX : now + IMAP_LITERAL_WARN_MS;
		}
		if (ev & IMAP_EV_ALERT) {
			imap_con_alert(c);
		}
		if (ev & IMAP_EV_BYE) {
			imap_con_fail(c, false, S("server said BYE"));
			return false;
		}
		if (!imap_con_event(c, ev, st, now)) {
			return false;
		}
	}
	if (c->cls.err.len > 0) {
		imap_con_fail(c, false, c->cls.err);
		return false;
	}
	return true;
}

static void
imap_con_start(ImapCon *c, OsConn conn, Str user, Str pass, Str mailbox,
	Out *log, i64 now)
{
	*c = (ImapCon){
		.conn = conn,
		.user = user,
		.pass = pass,
		.mailbox = mailbox,
		.log = log,
		.state = IMAP_CON_GREETING,
		.literal_warn_ms = now - IMAP_LITERAL_WARN_MS,
	};
	imap_class_init(&c->cls, (Str){0});
	imap_con_arm_deadline(c, now);
}

static void
imap_con_poll(const ImapCon *c, OsPoll *p)
{
	*p = (OsPoll){ .fd = -1 };
	if (c->state == IMAP_CON_FAILED || c->state == IMAP_CON_NO_IDLE
	    || c->conn.fd < 0) {
		return;
	}
	p->fd = c->conn.fd;
	p->ev = OS_READ | os_conn_want(&c->conn, c->woff < c->wlen);
}

static void
imap_con_ready(ImapCon *c, u8 rev, i64 now)
{
	if (c->conn.fd < 0 || c->state == IMAP_CON_FAILED
	    || c->state == IMAP_CON_NO_IDLE) {
		return;
	}
	// A pending write is retried on any wakeup: poll only wakes for the
	// directions someone wants, and returning OS_IO_AGAIN without progress is
	// cheap. The read then always runs too, because SSL may already hold
	// plaintext buffered from an earlier call.
	if (c->woff < c->wlen) {
		OsIo w = os_conn_write(&c->conn, c->wbuf + c->woff,
			c->wlen - c->woff);
		if (w.err == OS_IO_OK) {
			c->woff += w.n;
			if (c->woff >= c->wlen) {
				if (c->state == IMAP_CON_LOGIN_SENT) {
					imap_con_wipe(c);
				} else {
					c->woff = c->wlen = 0;
				}
				// The deadline runs from the later of the send and
				// the last byte, and a partial write may finish late.
				if (c->deadline_armed) {
					imap_con_arm_deadline(c, now);
				}
			}
		} else if (w.err != OS_IO_AGAIN) {
			Str why = os_conn_err(&c->conn);
			imap_con_fail(c, false, why.len > 0 ? why : S("write failed"));
			return;
		}
	}
	for (int i = 0; i < IMAP_MAX_READS; ++i) {
		OsIo r = os_conn_read(&c->conn, c->rbuf, SIZEOF(c->rbuf));
		if (r.err == OS_IO_AGAIN) {
			return;
		}
		if (r.err != OS_IO_OK) {
			Str why = os_conn_err(&c->conn);
			if (why.len == 0) {
				why = (r.err == OS_IO_EOF)
					? S("connection closed") : S("read failed");
			}
			imap_con_fail(c, false, why);
			return;
		}
		// The deadline runs from the later of the send and the last byte.
		if (c->deadline_armed) {
			imap_con_arm_deadline(c, now);
		}
		imap_class_feed(&c->cls, c->rbuf, r.n);
		if (!imap_con_drain(c, now)) {
			return;
		}
	}
}

static void
imap_con_tick(ImapCon *c, i64 now)
{
	if (c->state == IMAP_CON_FAILED || c->state == IMAP_CON_NO_IDLE) {
		return;
	}
	if (os_conn_next_ms(&c->conn, now) == 0) {
		imap_con_fail(c, false, S("connect timeout"));
		return;
	}
	if (c->deadline_armed && now >= c->deadline_ms) {
		c->deadline_armed = false;
		imap_con_fail(c, false, S("read timeout"));
		return;
	}
	if (c->state == IMAP_CON_IDLE && c->renew_armed && now >= c->renew_ms) {
		c->renew_armed = false;
		imap_con_leave_idle(c, now);
	}
}

static i64
imap_con_next_ms(const ImapCon *c, i64 now)
{
	if (c->state == IMAP_CON_FAILED || c->state == IMAP_CON_NO_IDLE) {
		return -1;
	}
	i64 next = os_conn_next_ms(&c->conn, now);
	if (c->deadline_armed) {
		i64 ms = (c->deadline_ms > now) ? c->deadline_ms - now : 0;
		if (next < 0 || ms < next) {
			next = ms;
		}
	}
	if (c->renew_armed) {
		i64 ms = (c->renew_ms > now) ? c->renew_ms - now : 0;
		if (next < 0 || ms < next) {
			next = ms;
		}
	}
	return next;
}

// Release the connection. The caller must stop polling and ticking it: the
// state is left as it was, and only `conn.fd` marks it closed.
static void
imap_con_stop(ImapCon *c)
{
	imap_con_close(c);
}
