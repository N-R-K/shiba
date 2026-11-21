// Scripted-server tests for the IMAP session state machine. The real POSIX layer
// supplies os_read/os_write/os_close and the plain OsConn, a socketpair is the
// transport, and a fake `now` drives the deadlines: no TLS, DNS, or sleeping.
#define main shiba_test_main
#include "../main_posix.c"
#undef main

#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int failures;

static void
check(bool ok, char *what)
{
	if (!ok) {
		fprintf(stderr, "FAIL %s\n", what);
		++failures;
	}
}

typedef struct {
	int     sv[2];
	ImapCon con;
	Out     nolog;
	i64     now;
} Server;

static bool
server_open_log(Server *s, Str user, Str pass, Str mailbox, Out *log)
{
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, s->sv) != 0) {
		return false;
	}
	fcntl(s->sv[0], F_SETFL, O_NONBLOCK);
	s->now = 0;
	s->nolog = out_mem_create(NULL, 0);
	imap_con_start(&s->con, os_conn_open(s->sv[0]), user, pass, mailbox,
		log, s->now);
	return true;
}

static bool
server_open(Server *s, Str user, Str pass, Str mailbox)
{
	return server_open_log(s, user, pass, mailbox, &s->nolog);
}

static void
server_close(Server *s)
{
	imap_con_stop(&s->con);
	if (s->sv[1] >= 0) {
		os_close(s->sv[1]);
		s->sv[1] = -1;
	}
}

static void
send_str(int fd, Str s)
{
	if (s.len > 0) {
		ssize_t n = write(fd, s.s, (size_t)s.len);
		check(n == (ssize_t)s.len, "server write");
	}
}

static bool
server_readable(int fd)
{
	if (fd < 0) {
		return false;
	}
	struct pollfd p = { .fd = fd, .events = POLLIN };
	return poll(&p, 1, 0) > 0;
}

// Read exactly `want` from the server side, failing rather than hanging. Each
// read is capped so a pipelined command cannot hide in this comparison.
static void
expect(int fd, Str want)
{
	u8 got[16384];
	Size n = 0;
	i64 beg = os_now_ms();
	while (n < want.len) {
		i64 left = 5000 - (os_now_ms() - beg);
		if (left <= 0) {
			break;
		}
		struct pollfd p = { .fd = fd, .events = POLLIN };
		if (poll(&p, 1, (int)left) <= 0) {
			break;
		}
		Size room = MIN(SIZEOF(got) - n, want.len - n);
		ssize_t m = read(fd, got + n, (size_t)room);
		if (m <= 0) {
			break;
		}
		n += (Size)m;
	}
	bool ok = (n == want.len)
		&& (want.len == 0 || memcmp(got, want.s, (size_t)want.len) == 0);
	check(ok, "command bytes");
	if (!ok) {
		fprintf(stderr, "  got \"%.*s\" want \"%.*s\"\n",
			(int)n, got, (int)want.len, want.s);
	}
}

static bool
contains(Str hay, Str needle)
{
	for (Size i = 0; i + needle.len <= hay.len; ++i) {
		if (str_match_start(str_shave_head(hay, i), needle, false)) {
			return true;
		}
	}
	return false;
}

static bool
wiped(const ImapCon *c)
{
	for (Size i = 0; i < SIZEOF(c->wbuf); ++i) {
		if (c->wbuf[i] != 0) {
			return false;
		}
	}
	return true;
}

static Size
read_log(int fd, u8 *buf, Size cap)
{
	Size n = 0;
	i64 beg = os_now_ms();
	while (n < cap) {
		i64 left = 1000 - (os_now_ms() - beg);
		if (left <= 0) {
			break;
		}
		struct pollfd p = { .fd = fd, .events = POLLIN };
		if (poll(&p, 1, (int)left) <= 0) {
			break;
		}
		ssize_t m = read(fd, buf + n, (size_t)(cap - n));
		if (m <= 0) {
			break;
		}
		n += (Size)m;
		break; // one log line is one write
	}
	return n;
}

// Poll, then let the session act on whatever poll reports. Its timeout is zero,
// so a missing command is a failed check, never a hang.
static void
pump(Server *s)
{
	for (int i = 0; i < 64; ++i) {
		OsPoll p;
		imap_con_poll(&s->con, &p);
		if (p.fd < 0) {
			return;
		}
		if (os_poll(&p, 1, 0) <= 0) {
			return;
		}
		imap_con_ready(&s->con, p.rev, s->now);
	}
}

// Greeting, LOGIN, SELECT, IDLE: stop with the IDLE command outstanding.
static void
to_idle_sent(Server *s)
{
	send_str(s->sv[1], S("* OK hi\r\n"));
	pump(s);
	expect(s->sv[1], S("a1 LOGIN \"u\" \"p\"\r\n"));

	send_str(s->sv[1], S("a1 OK ok\r\n"));
	pump(s);
	expect(s->sv[1], S("a2 EXAMINE \"INBOX\"\r\n"));

	send_str(s->sv[1], S("a2 OK ok\r\n"));
	pump(s);
	expect(s->sv[1], S("a3 IDLE\r\n"));
}

static void
to_idle(Server *s)
{
	to_idle_sent(s);
	send_str(s->sv[1], S("+ idling\r\n"));
	pump(s);
	check(s->con.state == IMAP_CON_IDLE, "in IDLE after the continuation");
}

static void
test_full(void)
{
	Server s;
	if (!server_open(&s, S("u"), S("p"), S("INBOX"))) {
		check(false, "socketpair");
		return;
	}
	send_str(s.sv[1], S("* OK ready\r\n"));
	pump(&s);
	expect(s.sv[1], S("a1 LOGIN \"u\" \"p\"\r\n"));
	check(s.con.state == IMAP_CON_LOGIN_SENT, "LOGIN is outstanding");

	send_str(s.sv[1], S("a1 OK logged in\r\n"));
	pump(&s);
	expect(s.sv[1], S("a2 EXAMINE \"INBOX\"\r\n"));
	check(s.con.state == IMAP_CON_SELECT_SENT, "SELECT is outstanding");

	send_str(s.sv[1], S("a2 OK selected\r\n"));
	pump(&s);
	expect(s.sv[1], S("a3 IDLE\r\n"));
	check(s.con.state == IMAP_CON_IDLE_SENT, "IDLE is outstanding");

	send_str(s.sv[1], S("+ idling\r\n"));
	pump(&s);
	check(s.con.state == IMAP_CON_IDLE, "the continuation enters IDLE");

	send_str(s.sv[1], S("* 1 EXISTS\r\n"));
	pump(&s);
	expect(s.sv[1], S("DONE\r\n"));
	check(s.con.state == IMAP_CON_DONE_SENT, "a change sends DONE");
	check(s.con.dirty, "the change marks the channel dirty");

	send_str(s.sv[1], S("a3 OK done\r\n"));
	pump(&s);
	expect(s.sv[1], S("a4 IDLE\r\n"));
	check(s.con.state == IMAP_CON_IDLE_SENT, "re-enters IDLE with a new tag");

	send_str(s.sv[1], S("+ idling\r\n"));
	pump(&s);
	check(s.con.state == IMAP_CON_IDLE, "the second continuation enters IDLE");
	check(imap_con_next_ms(&s.con, s.now) == 29 * 60 * 1000,
		"the renewal is 29 minutes out");

	// renewal: nothing before 29 minutes, DONE exactly at it
	i64 renew = s.now + 29 * 60 * 1000;
	check(imap_con_next_ms(&s.con, renew - 1) == 1,
		"next_ms counts down to the renewal");
	imap_con_tick(&s.con, renew - 1);
	check(s.con.state == IMAP_CON_IDLE, "no renewal before 29 minutes");
	check(!server_readable(s.sv[1]), "no DONE before the renewal");
	imap_con_tick(&s.con, renew);
	check(s.con.state == IMAP_CON_DONE_SENT, "the renewal sends DONE");
	check(imap_con_next_ms(&s.con, renew) == 5 * 60 * 1000,
		"DONE arms the read deadline");
	pump(&s);
	expect(s.sv[1], S("DONE\r\n"));

	send_str(s.sv[1], S("a4 OK done\r\n"));
	pump(&s);
	expect(s.sv[1], S("a5 IDLE\r\n"));
	check(s.con.state == IMAP_CON_IDLE_SENT, "the renewal re-enters IDLE");

	send_str(s.sv[1], S("+ idling\r\n"));
	pump(&s);
	check(s.con.state == IMAP_CON_IDLE, "back in IDLE after the renewal");
	server_close(&s);
}

static void
test_fragmented(void)
{
	Server s;
	if (!server_open(&s, S("u"), S("p"), S("INBOX"))) {
		check(false, "socketpair");
		return;
	}
	Str greet = S("* OK ready\r\n");
	for (Size i = 0; i < greet.len; ++i) {
		send_str(s.sv[1], str_grab_head(str_shave_head(greet, i), 1));
		pump(&s);
		if (i + 1 < greet.len) {
			check(!server_readable(s.sv[1]),
				"no LOGIN before the greeting ends");
		}
	}
	expect(s.sv[1], S("a1 LOGIN \"u\" \"p\"\r\n"));
	server_close(&s);
}

static void
test_preauth(void)
{
	Server s;
	if (!server_open(&s, S("u"), S("p"), S("INBOX"))) {
		check(false, "socketpair");
		return;
	}
	send_str(s.sv[1], S("* PREAUTH hi\r\n"));
	pump(&s);
	expect(s.sv[1], S("a1 EXAMINE \"INBOX\"\r\n"));
	check(s.con.state == IMAP_CON_SELECT_SENT, "PREAUTH skips LOGIN");
	server_close(&s);
}

static void
test_login_rejected(void)
{
	Server s;
	if (!server_open(&s, S("u"), S("p"), S("INBOX"))) {
		check(false, "socketpair");
		return;
	}
	send_str(s.sv[1], S("* OK hi\r\n"));
	pump(&s);
	expect(s.sv[1], S("a1 LOGIN \"u\" \"p\"\r\n"));

	send_str(s.sv[1], S("a1 NO bad\r\n"));
	pump(&s);
	check(s.con.state == IMAP_CON_FAILED, "login rejection fails the connection");
	check(s.con.permanent, "login rejection is permanent");
	check(str_eq(s.con.err, S("login rejected")), "login rejection is named");
	OsPoll p;
	imap_con_poll(&s.con, &p);
	check(p.fd < 0 && p.ev == 0, "a failed connection is not polled");
	server_close(&s);
}

static void
test_no_idle(void)
{
	Server s;
	if (!server_open(&s, S("u"), S("p"), S("INBOX"))) {
		check(false, "socketpair");
		return;
	}
	to_idle_sent(&s);
	send_str(s.sv[1], S("a3 BAD no idle\r\n"));
	pump(&s);
	check(s.con.state == IMAP_CON_NO_IDLE, "a refused IDLE is NO_IDLE");
	check(s.con.permanent, "a refused IDLE is permanent");
	OsPoll p;
	imap_con_poll(&s.con, &p);
	check(p.fd < 0 && p.ev == 0, "NO_IDLE opens no polling connection");
	server_close(&s);
}

static void
test_eof(void)
{
	Server s;
	if (!server_open(&s, S("u"), S("p"), S("INBOX"))) {
		check(false, "socketpair");
		return;
	}
	to_idle(&s);
	os_close(s.sv[1]);
	s.sv[1] = -1;
	pump(&s);
	check(s.con.state == IMAP_CON_FAILED, "closing the peer fails the connection");
	check(!s.con.permanent, "a closed peer is transient");
	server_close(&s);
}

static void
test_timeout(void)
{
	Server s;
	if (!server_open(&s, S("u"), S("p"), S("INBOX"))) {
		check(false, "socketpair");
		return;
	}
	send_str(s.sv[1], S("* OK hi\r\n"));
	pump(&s);
	expect(s.sv[1], S("a1 LOGIN \"u\" \"p\"\r\n"));
	check(imap_con_next_ms(&s.con, s.now) == 5 * 60 * 1000,
		"the read deadline is 5 minutes");

	i64 due = s.now + 5 * 60 * 1000;
	imap_con_tick(&s.con, due - 1);
	check(s.con.state == IMAP_CON_LOGIN_SENT, "alive just before 5 minutes");
	check(!s.con.permanent, "a pending command is not permanent");
	imap_con_tick(&s.con, due);
	check(s.con.state == IMAP_CON_FAILED, "a silent command times out");
	check(!s.con.permanent, "a read timeout is transient");
	check(str_eq(s.con.err, S("read timeout")), "the timeout is named");
	check(imap_con_next_ms(&s.con, due) == -1,
		"a terminal connection has no timer");
	server_close(&s);
}

static void
test_astring(void)
{
	Server s;
	if (!server_open(&s, S("u"), S("p"), S("A\"B"))) {
		check(false, "socketpair");
		return;
	}
	send_str(s.sv[1], S("* PREAUTH hi\r\n"));
	pump(&s);
	expect(s.sv[1], S("a1 EXAMINE \"A\\\"B\"\r\n"));
	server_close(&s);
}

static void
test_control_byte(void)
{
	Server s;
	if (!server_open(&s, S("u"), S("p"), S("A\rB"))) {
		check(false, "socketpair");
		return;
	}
	send_str(s.sv[1], S("* PREAUTH hi\r\n"));
	pump(&s);
	check(s.con.state == IMAP_CON_FAILED, "a CR in a mailbox fails the connection");
	u8 b;
	check(read(s.sv[1], &b, 1) == 0, "no command is sent with a control byte");
	server_close(&s);
}

static void
test_select_catchup(void)
{
	Server s;
	if (!server_open(&s, S("u"), S("p"), S("INBOX"))) {
		check(false, "socketpair");
		return;
	}
	send_str(s.sv[1], S("* OK hi\r\n"));
	pump(&s);
	expect(s.sv[1], S("a1 LOGIN \"u\" \"p\"\r\n"));
	send_str(s.sv[1], S("a1 OK ok\r\n"));
	pump(&s);
	expect(s.sv[1], S("a2 EXAMINE \"INBOX\"\r\n"));
	send_str(s.sv[1], S("* 5 EXISTS\r\na2 OK selected\r\n"));
	pump(&s);
	expect(s.sv[1], S("a3 IDLE\r\n"));
	check(s.con.state == IMAP_CON_IDLE_SENT, "SELECT's completion sends IDLE");
	check(s.con.dirty, "SELECT's EXISTS is a catch-up cue");
	server_close(&s);
}

static void
test_select_rejected(void)
{
	Server s;
	if (!server_open(&s, S("u"), S("p"), S("INBOX"))) {
		check(false, "socketpair");
		return;
	}
	send_str(s.sv[1], S("* OK hi\r\n"));
	pump(&s);
	expect(s.sv[1], S("a1 LOGIN \"u\" \"p\"\r\n"));
	send_str(s.sv[1], S("a1 OK ok\r\n"));
	pump(&s);
	expect(s.sv[1], S("a2 EXAMINE \"INBOX\"\r\n"));
	send_str(s.sv[1], S("a2 NO no such mailbox\r\n"));
	pump(&s);
	check(s.con.state == IMAP_CON_FAILED, "SELECT rejection fails the connection");
	check(s.con.permanent, "SELECT rejection is permanent");
	check(str_eq(s.con.err, S("select rejected")), "SELECT rejection is named");
	OsPoll p;
	imap_con_poll(&s.con, &p);
	check(p.fd < 0 && p.ev == 0, "a rejected SELECT is not polled");
	server_close(&s);
}

static void
test_one_done(void)
{
	Server s;
	if (!server_open(&s, S("u"), S("p"), S("INBOX"))) {
		check(false, "socketpair");
		return;
	}
	to_idle(&s);
	send_str(s.sv[1], S("* 1 EXISTS\r\n* 2 EXISTS\r\n"));
	pump(&s);
	expect(s.sv[1], S("DONE\r\n"));
	check(s.con.state == IMAP_CON_DONE_SENT, "two changes leave DONE outstanding");
	check(s.con.dirty, "two changes mark the channel dirty");
	pump(&s);
	check(!server_readable(s.sv[1]), "two changes send only one DONE");
	server_close(&s);
}

static void
test_bye_keeps_dirty(void)
{
	Server s;
	if (!server_open(&s, S("u"), S("p"), S("INBOX"))) {
		check(false, "socketpair");
		return;
	}
	to_idle(&s);
	send_str(s.sv[1], S("* 1 EXISTS\r\n"));
	pump(&s);
	expect(s.sv[1], S("DONE\r\n"));
	check(s.con.dirty, "the change marks the channel dirty");
	send_str(s.sv[1], S("* BYE going down\r\n"));
	pump(&s);
	check(s.con.state == IMAP_CON_FAILED, "BYE fails the connection");
	check(!s.con.permanent, "BYE is transient");
	check(s.con.dirty, "a change survives a later failure");
	check(str_eq(s.con.err, S("server said BYE")), "BYE is named");
	server_close(&s);
}

static void
test_deadline_refresh(void)
{
	Server s;
	if (!server_open(&s, S("u"), S("p"), S("INBOX"))) {
		check(false, "socketpair");
		return;
	}
	send_str(s.sv[1], S("* OK hi\r\n"));
	pump(&s);
	expect(s.sv[1], S("a1 LOGIN \"u\" \"p\"\r\n"));
	s.now = 100 * 1000;
	send_str(s.sv[1], S("* OK partial"));
	pump(&s);
	check(s.con.state == IMAP_CON_LOGIN_SENT, "a partial line is not a reply");
	check(imap_con_next_ms(&s.con, s.now) == 5 * 60 * 1000,
		"a partial line refreshes the deadline");
	i64 due = s.now + 5 * 60 * 1000;
	imap_con_tick(&s.con, due - 1);
	check(s.con.state == IMAP_CON_LOGIN_SENT,
		"alive before the refreshed deadline");
	imap_con_tick(&s.con, due);
	check(s.con.state == IMAP_CON_FAILED, "the refreshed deadline fires");
	server_close(&s);
}

static void
test_long_mailbox(void)
{
	u8 mb[13000];
	for (Size i = 0; i < SIZEOF(mb); ++i) {
		mb[i] = 'x';
	}
	Server s;
	if (!server_open(&s, S("u"), S("p"), (Str){ mb, SIZEOF(mb) })) {
		check(false, "socketpair");
		return;
	}
	send_str(s.sv[1], S("* PREAUTH hi\r\n"));
	pump(&s);
	check(s.con.state == IMAP_CON_FAILED, "an oversized command fails");
	check(s.con.permanent, "an oversized command is permanent");
	check(str_eq(s.con.err, S("command too long")), "the overflow is named");
	u8 b;
	check(read(s.sv[1], &b, 1) == 0, "no truncated command is sent");
	server_close(&s);
}

static void
test_alert_log(void)
{
	int lp[2];
	if (pipe(lp) != 0) {
		check(false, "pipe");
		return;
	}
	static u8 mem[1 << 16];
	Arena a = arena_create(mem, SIZEOF(mem));
	Out *log = out_create(&a, lp[1], 4096);
	log->lvl = LOG_WARN;
	Server s;
	if (!server_open_log(&s, S("u"), S("p"), S("INBOX"), log)) {
		check(false, "socketpair");
		os_close(lp[0]);
		os_close(lp[1]);
		return;
	}
	send_str(s.sv[1], S("* OK [ALERT] \x1b]0;title\r\n"));
	pump(&s);
	u8 buf[512];
	Size n = read_log(lp[0], buf, SIZEOF(buf));
	Str got = { buf, n };
	check(contains(got, S("[ALERT]")), "the alert line is logged");
	check(!contains(got, S("\x1b")), "control bytes are sanitized");
	check(contains(got, S("?]0;title")), "the alert text is kept");
	server_close(&s);
	os_close(lp[0]);
	os_close(lp[1]);
}

static void
test_renewal_race(void)
{
	Server s;
	if (!server_open(&s, S("u"), S("p"), S("INBOX"))) {
		check(false, "socketpair");
		return;
	}
	to_idle(&s);
	i64 renew = s.now + 29 * 60 * 1000;
	s.now = renew;
	send_str(s.sv[1], S("* 1 EXISTS\r\n"));
	pump(&s);
	expect(s.sv[1], S("DONE\r\n"));
	check(s.con.state == IMAP_CON_DONE_SENT, "the change sends DONE");
	check(imap_con_next_ms(&s.con, s.now) == 5 * 60 * 1000,
		"the change clears the renewal");
	imap_con_tick(&s.con, renew);
	check(s.con.state == IMAP_CON_DONE_SENT, "no renewal DONE after the change");
	pump(&s);
	check(!server_readable(s.sv[1]), "the renewal adds no second DONE");
	server_close(&s);
}

static void
test_write_rewarms_deadline(void)
{
	Server s;
	if (!server_open(&s, S("u"), S("p"), S("INBOX"))) {
		check(false, "socketpair");
		return;
	}
	send_str(s.sv[1], S("* OK hi\r\n"));
	imap_con_ready(&s.con, OS_READ, s.now);
	check(s.con.state == IMAP_CON_LOGIN_SENT, "the greeting queues LOGIN");
	check(s.con.woff < s.con.wlen, "LOGIN is still pending");

	s.now = 100 * 1000;
	imap_con_ready(&s.con, OS_WRITE, s.now);
	check(s.con.woff == 0 && s.con.wlen == 0, "the write completes");
	check(wiped(&s.con), "the LOGIN buffer is wiped after the write");
	check(imap_con_next_ms(&s.con, s.now) == 5 * 60 * 1000,
		"the write completion re-arms the deadline");
	expect(s.sv[1], S("a1 LOGIN \"u\" \"p\"\r\n"));
	server_close(&s);
}

static void
test_login_temporary(void)
{
	Server s;
	if (!server_open(&s, S("u"), S("p"), S("INBOX"))) {
		check(false, "socketpair");
		return;
	}
	send_str(s.sv[1], S("* OK hi\r\n"));
	pump(&s);
	expect(s.sv[1], S("a1 LOGIN \"u\" \"p\"\r\n"));

	send_str(s.sv[1], S("a1 BAD [SERVERBUG] later\r\n"));
	pump(&s);
	check(s.con.state == IMAP_CON_FAILED,
		"a temporary LOGIN refusal fails the connection");
	check(!s.con.permanent, "a temporary LOGIN refusal is retried");
	check(str_eq(s.con.err, S("login rejected")),
		"a temporary LOGIN refusal is named");
	server_close(&s);
}

static void
test_select_temporary(void)
{
	Server s;
	if (!server_open(&s, S("u"), S("p"), S("INBOX"))) {
		check(false, "socketpair");
		return;
	}
	send_str(s.sv[1], S("* OK hi\r\n"));
	pump(&s);
	expect(s.sv[1], S("a1 LOGIN \"u\" \"p\"\r\n"));
	send_str(s.sv[1], S("a1 OK ok\r\n"));
	pump(&s);
	expect(s.sv[1], S("a2 EXAMINE \"INBOX\"\r\n"));

	send_str(s.sv[1], S("a2 NO [LIMIT] later\r\n"));
	pump(&s);
	check(s.con.state == IMAP_CON_FAILED,
		"a temporary EXAMINE refusal fails the connection");
	check(!s.con.permanent, "a temporary EXAMINE refusal is retried");
	check(str_eq(s.con.err, S("select rejected")),
		"a temporary EXAMINE refusal is named");
	server_close(&s);
}

static void
test_idle_temporary(void)
{
	Server s;
	if (!server_open(&s, S("u"), S("p"), S("INBOX"))) {
		check(false, "socketpair");
		return;
	}
	to_idle_sent(&s);

	send_str(s.sv[1], S("a3 NO [UNAVAILABLE] later\r\n"));
	pump(&s);
	check(s.con.state == IMAP_CON_FAILED, "a temporary IDLE refusal fails");
	check(s.con.state != IMAP_CON_NO_IDLE, "a temporary IDLE refusal is not NO_IDLE");
	check(!s.con.permanent, "a temporary IDLE refusal is retried");
	check(str_eq(s.con.err, S("IDLE temporarily unavailable")),
		"a temporary IDLE refusal is named");
	server_close(&s);
}

static void
test_non_ascii(void)
{
	u8 pass[] = { 'p', 0xc3, 0xa4, 's', 's' };
	Server s;
	if (!server_open(&s, S("u"), (Str){ pass, SIZEOF(pass) }, S("INBOX"))) {
		check(false, "socketpair");
		return;
	}
	send_str(s.sv[1], S("* OK hi\r\n"));
	pump(&s);
	check(s.con.state == IMAP_CON_FAILED, "a non-ASCII password fails the connection");
	check(str_eq(s.con.err, S("non-ASCII in command")),
		"the non-ASCII byte is named");
	u8 b;
	check(read(s.sv[1], &b, 1) == 0, "no command is sent with a non-ASCII byte");
	server_close(&s);
}

static void
test_max_password(void)
{
	u8 pass[4096];
	u8 want[16384];
	for (Size i = 0; i < SIZEOF(pass); ++i) {
		pass[i] = (i & 1) ? '"' : '\\';
	}
	Size n = 0;
	Str head = S("a1 LOGIN \"u\" \"");
	memcpy(want + n, head.s, (size_t)head.len);
	n += head.len;
	for (Size i = 0; i < SIZEOF(pass); ++i) {
		want[n++] = '\\';
		want[n++] = pass[i];
	}
	want[n++] = '"';
	want[n++] = '\r';
	want[n++] = '\n';

	Server s;
	if (!server_open(&s, S("u"), (Str){ pass, SIZEOF(pass) }, S("INBOX"))) {
		check(false, "socketpair");
		return;
	}
	send_str(s.sv[1], S("* OK hi\r\n"));
	pump(&s);
	expect(s.sv[1], (Str){ want, n });
	check(s.con.state == IMAP_CON_LOGIN_SENT, "the largest LOGIN is sent");
	check(wiped(&s.con), "the long LOGIN is wiped after the write");
	server_close(&s);
}

static void
test_close_wipes(void)
{
	Server s;
	if (!server_open(&s, S("u"), S("p"), S("INBOX"))) {
		check(false, "socketpair");
		return;
	}
	send_str(s.sv[1], S("* OK hi\r\n"));
	imap_con_ready(&s.con, OS_READ, s.now);
	check(s.con.woff < s.con.wlen, "LOGIN is pending before the close");
	check(!wiped(&s.con), "the pending LOGIN is in the write buffer");
	server_close(&s);
	check(wiped(&s.con), "closing the connection wipes the write buffer");
}

static void
test_connect_timeout(void)
{
	OsConnTls *t = calloc(1, sizeof *t);
	check(t != NULL, "connect timeout alloc");
	if (!t) {
		return;
	}
	t->fd = -1;
	t->connect_deadline = 0;
	OsConn c = { .fd = -1, .kind = OS_CONN_TLS, .impl = t };
	Out log = {0};
	ImapCon con;
	imap_con_start(&con, c, S("u"), S("p"), S("INBOX"), &log, 0);
	check(imap_con_next_ms(&con, 0) == 0, "the transport deadline is the minimum");
	imap_con_tick(&con, 0);
	check(con.state == IMAP_CON_FAILED, "an expired connect deadline fails");
	check(str_eq(con.err, S("connect timeout")), "the connect timeout is named");
}

int
main(void)
{
	check(signal(SIGPIPE, SIG_IGN) != SIG_ERR, "ignore SIGPIPE");

	test_full();
	test_fragmented();
	test_preauth();
	test_login_rejected();
	test_no_idle();
	test_eof();
	test_timeout();
	test_astring();
	test_control_byte();
	test_select_catchup();
	test_select_rejected();
	test_one_done();
	test_bye_keeps_dirty();
	test_deadline_refresh();
	test_long_mailbox();
	test_alert_log();
	test_renewal_race();
	test_write_rewarms_deadline();
	test_login_temporary();
	test_select_temporary();
	test_idle_temporary();
	test_non_ascii();
	test_max_password();
	test_close_wipes();
	test_connect_timeout();

	if (failures) {
		fprintf(stderr, "%d imapcon check(s) failed\n", failures);
		return 1;
	}
	return 0;
}
