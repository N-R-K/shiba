// unit tests for the shiba IMAP response classifier
#include "../core.c"
#include "../imap.c"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

////////////// test platform

enum { CAPSIZE = 1 << 16 };
static u8 cap[3][CAPSIZE];
static Size caplen[3];

static Str
os_log_stamp(u8 *buf, Size n)
{
	(void)buf; (void)n;
	return S("00:00:00.000");
}

static OsIo
os_write(int fd, u8 *buf, Size len, u32 flags)
{
	(void)flags;
	if (caplen[fd]+len > CAPSIZE) {
		return (OsIo){ .err = OS_IO_ERR };
	}
	memcpy(cap[fd]+caplen[fd], buf, (size_t)len);
	caplen[fd] += len;
	return (OsIo){ .err = OS_IO_OK, .n = len };
}

_Noreturn static void
os_exit(int status)
{
	for (int fd = 1; fd <= 2; ++fd) {
		FILE *f = (fd == 1) ? stdout : stderr;
		fwrite(cap[fd], 1, (size_t)caplen[fd], f);
	}
	fprintf(stderr, "\n^^^ captured output, exit %d\n", status);
	fflush(NULL);
	_exit(status);
}

////////////// test harness

static int checks, failures;

static void
check_(bool ok, char *cond, int line)
{
	++checks;
	if (!ok) {
		++failures;
		fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, line, cond);
	}
}
#define CHECK(COND) check_(!!(COND), #COND, __LINE__)

static void
check_str(Str got, Str want)
{
	++checks;
	if (!str_eq(got, want)) {
		++failures;
		fprintf(stderr, "FAIL got \"%.*s\" want \"%.*s\"\n",
			(int)got.len, (char *)got.s, (int)want.len, (char *)want.s);
	}
}

////////////// classifier helpers

enum { MAX_EVENTS = 32 };
typedef struct { unsigned ev; ImapStatus status; } Event;
typedef struct { Event e[MAX_EVENTS]; int n; } Events;

static void
drain(ImapClass *c, Events *es)
{
	while (imap_class_next(c)) {
		if (es->n < MAX_EVENTS) {
			es->e[es->n] = (Event){ c->ev, c->status };
		}
		++es->n;
	}
}

static void
check_events(Events *got, const Event *want, int nwant, Str in)
{
	bool ok = (got->n == nwant);
	for (int i = 0; ok && i < nwant; ++i) {
		if (got->e[i].ev != want[i].ev) {
			ok = false;
		} else if ((want[i].ev & IMAP_EV_TAG)
		    && got->e[i].status != want[i].status) {
			ok = false;
		}
	}
	++checks;
	if (!ok) {
		++failures;
		fprintf(stderr, "FAIL events for \"%.*s\": got",
			(int)in.len, (char *)in.s);
		for (int i = 0; i < got->n && i < MAX_EVENTS; ++i) {
			fprintf(stderr, " %#x/%d", got->e[i].ev,
				(int)got->e[i].status);
		}
		fprintf(stderr, ", want");
		for (int i = 0; i < nwant; ++i) {
			fprintf(stderr, " %#x/%d", want[i].ev,
				(int)want[i].status);
		}
		fprintf(stderr, "\n");
	}
}

static void
run_whole(Str in, Str tag, Events *es, Str *err)
{
	ImapClass c;
	imap_class_init(&c, tag);
	imap_class_feed(&c, in.s, in.len);
	drain(&c, es);
	*err = c.err;
}

static void
run_split(Str in, Str tag, Size k, Events *es, Str *err)
{
	ImapClass c;
	imap_class_init(&c, tag);
	imap_class_feed(&c, in.s, k);
	drain(&c, es);
	imap_class_feed(&c, in.s + k, in.len - k);
	drain(&c, es);
	*err = c.err;
}

// Every case is fed whole and split at every byte boundary in two, so a marker,
// digit, '+', '}', CR or LF at the end of a refill is exercised.
static void
case_all(Str in, Str tag, const Event *want, int nwant)
{
	Events es = {0};
	Str err = {0};
	run_whole(in, tag, &es, &err);
	check_events(&es, want, nwant, in);
	check_str(err, (Str){0});
	for (Size k = 0; k <= in.len; ++k) {
		Events e2 = {0};
		Str err2 = {0};
		run_split(in, tag, k, &e2, &err2);
		check_events(&e2, want, nwant, in);
		check_str(err2, (Str){0});
	}
}

static void
case_one(Str in, Str tag, unsigned ev, ImapStatus st)
{
	Event w = { ev, st };
	case_all(in, tag, &w, 1);
}

static void
case_none(Str in, Str tag)
{
	case_all(in, tag, NULL, 0);
}

// Feed an expected protocol error whole and split at every byte boundary. The
// caller stops feeding once err is set, so a split after the failing CRLF
// leaves the rest unread, as imapcon does when it drops the connection.
static void
case_err_all(Str in, Str tag, Str want)
{
	for (Size k = 0; k <= in.len; ++k) {
		ImapClass c;
		Events es = {0};
		imap_class_init(&c, tag);
		imap_class_feed(&c, in.s, k);
		drain(&c, &es);
		if (c.err.len == 0) {
			imap_class_feed(&c, in.s + k, in.len - k);
			drain(&c, &es);
		}
		check_events(&es, NULL, 0, in);
		check_str(c.err, want);
	}
}

////////////// events

static void
test_events(void)
{
	Str t = S("a1");
	case_one(S("* OK\r\n"), t, IMAP_EV_OK, IMAP_TAG_OK);
	case_one(S("* PREAUTH\r\n"), t, IMAP_EV_PREAUTH, IMAP_TAG_OK);
	case_one(S("* BYE\r\n"), t, IMAP_EV_BYE, IMAP_TAG_OK);
	case_one(S("a1 OK done\r\n"), t, IMAP_EV_TAG, IMAP_TAG_OK);
	case_one(S("a1 NO bad\r\n"), t, IMAP_EV_TAG, IMAP_TAG_NO);
	case_one(S("a1 BAD bad\r\n"), t, IMAP_EV_TAG, IMAP_TAG_BAD);
	case_one(S("A1 ok done\r\n"), t, IMAP_EV_TAG, IMAP_TAG_OK);
	case_none(S("b2 OK done\r\n"), t);
	case_none(S("a1 OKAY\r\n"), t);
	case_none(S("a1OK done\r\n"), t);
	case_one(S("+\r\n"), t, IMAP_EV_CONT, IMAP_TAG_OK);
	case_one(S("+ idling\r\n"), t, IMAP_EV_CONT, IMAP_TAG_OK);
	case_one(S("+ text\r\n"), t, IMAP_EV_CONT, IMAP_TAG_OK);
	case_none(S("+idling\r\n"), t);
	case_one(S("* 3 EXISTS\r\n"), t, IMAP_EV_CHANGE, IMAP_TAG_OK);
	case_one(S("* 4 EXPUNGE\r\n"), t, IMAP_EV_CHANGE, IMAP_TAG_OK);
	case_one(S("* 1 FETCH (FLAGS ())\r\n"), t, IMAP_EV_CHANGE, IMAP_TAG_OK);
	case_one(S("* 1234567890 EXISTS\r\n"), t, IMAP_EV_CHANGE, IMAP_TAG_OK);
	case_none(S("* 3 EXPUNGED\r\n"), t);
	case_none(S("* BYEBYE\r\n"), t);
	case_one(S("* OK [ALERT] hi\r\n"), t,
		IMAP_EV_OK | IMAP_EV_ALERT, IMAP_TAG_OK);
	case_one(S("* NO [alert] hi\r\n"), t, IMAP_EV_ALERT, IMAP_TAG_OK);
	case_one(S("* BAD [AlErT] hi\r\n"), t, IMAP_EV_ALERT, IMAP_TAG_OK);
	case_one(S("a1 OK [ALERT] done\r\n"), t,
		IMAP_EV_TAG | IMAP_EV_ALERT, IMAP_TAG_OK);
	case_one(S("a1 NO [Alert] done\r\n"), t,
		IMAP_EV_TAG | IMAP_EV_ALERT, IMAP_TAG_NO);
	case_one(S("a1 NO [UNAVAILABLE] gone\r\n"), t,
		IMAP_EV_TAG | IMAP_EV_TEMP, IMAP_TAG_NO);
	case_one(S("a1 NO [LIMIT] gone\r\n"), t,
		IMAP_EV_TAG | IMAP_EV_TEMP, IMAP_TAG_NO);
	case_one(S("a1 BAD [SERVERBUG] gone\r\n"), t,
		IMAP_EV_TAG | IMAP_EV_TEMP, IMAP_TAG_BAD);
	case_one(S("a1 NO rejected\r\n"), t, IMAP_EV_TAG, IMAP_TAG_NO);
	case_one(S("a1 OK [UNAVAILABLE] done\r\n"), t, IMAP_EV_TAG, IMAP_TAG_OK);
	case_one(S("a1 NO text [UNAVAILABLE]\r\n"), t, IMAP_EV_TAG, IMAP_TAG_NO);
	case_one(S("* 1 FETCH (BODY \"EXISTS BYE\")\r\n"), t,
		IMAP_EV_CHANGE, IMAP_TAG_OK);
	case_none(S("* SEARCH 1 2 EXISTS\r\n"), t);
	case_one(S("* OK EXISTS\r\n"), t, IMAP_EV_OK, IMAP_TAG_OK);
	case_one(S("* BYE [ALERT] bye\r\n"), t,
		IMAP_EV_BYE | IMAP_EV_ALERT, IMAP_TAG_OK);
	case_one(S("* PREAUTH [ALERT] hi\r\n"), t,
		IMAP_EV_PREAUTH | IMAP_EV_ALERT, IMAP_TAG_OK);
	case_one(S("* OK [ALERTED] hi\r\n"), t, IMAP_EV_OK, IMAP_TAG_OK);
	case_one(S("* OK [ALERTX] hi\r\n"), t, IMAP_EV_OK, IMAP_TAG_OK);
	case_none(S("a10 OK done\r\n"), t);
	case_none(S("* BYE\rX\r\n"), t);
	case_one(S("a1 OK BYE\r\n"), t, IMAP_EV_TAG, IMAP_TAG_OK);
	case_none(S("random line\r\n"), t);
	case_none(S("\r\n"), t);
}

////////////// partial refills

static void
test_refills(void)
{
	ImapClass c;
	Events es = {0};
	Str line = S("* BYE");
	imap_class_init(&c, S("a1"));

	imap_class_feed(&c, line.s, line.len);
	drain(&c, &es);
	CHECK(es.n == 0);
	CHECK(c.err.len == 0);

	imap_class_feed(&c, (const u8 *)"\r", 1);
	drain(&c, &es);
	CHECK(es.n == 0);

	imap_class_feed(&c, (const u8 *)"\n", 1);
	drain(&c, &es);
	CHECK(es.n == 1);
	CHECK(es.e[0].ev == IMAP_EV_BYE);

	// an empty refill is not an event
	Events e2 = {0};
	imap_class_feed(&c, NULL, 0);
	drain(&c, &e2);
	CHECK(e2.n == 0);
}

////////////// literals

static void
test_literals(void)
{
	Str t = S("a1");

	// literal mid-line whose payload contains CRLF
	case_one(S("* 1 FETCH {5}\r\na\r\nbc\r\n"), t,
		IMAP_EV_CHANGE, IMAP_TAG_OK);
	// a {n} inside a quoted string is not immediately before CRLF
	case_one(S("* 1 FETCH (BODY \"x{3}\")\r\n"), t,
		IMAP_EV_CHANGE, IMAP_TAG_OK);
	// a {n} followed by more text is not a literal
	{
		Event w[] = {
			{ IMAP_EV_CHANGE, IMAP_TAG_OK },
			{ IMAP_EV_BYE, IMAP_TAG_OK },
		};
		case_all(S("* 1 FETCH {3} x\r\n* BYE\r\n"), t, w, 2);
	}
	// ~{n} and {n+} are detected through the `{`
	case_one(S("* 1 FETCH ~{3}\r\nabc\r\n"), t,
		IMAP_EV_CHANGE, IMAP_TAG_OK);
	case_one(S("* 1 FETCH {3+}\r\nabc\r\n"), t,
		IMAP_EV_CHANGE, IMAP_TAG_OK);
	// two literals on one logical line, the second after the first payload
	case_one(S("* 1 FETCH {3}\r\nabc{2}\r\nde\r\n"), t,
		IMAP_EV_CHANGE, IMAP_TAG_OK);
	// zero-length literal: the CRLF is the marker, the line continues
	case_one(S("* 1 FETCH {0}\r\nX\r\n"), t,
		IMAP_EV_CHANGE, IMAP_TAG_OK);
	case_one(S("* 1 FETCH {0}\r\n\r\n"), t,
		IMAP_EV_CHANGE, IMAP_TAG_OK);
	// phantom-literal guard: the marker state is reset when a literal starts, so
	// the payload's CRLF is not mistaken for another marker
	{
		Event w[] = {
			{ IMAP_EV_CHANGE, IMAP_TAG_OK },
			{ IMAP_EV_BYE, IMAP_TAG_OK },
		};
		case_all(S("* 1 FETCH {3}\r\nabc\r\n* BYE\r\n"), t, w, 2);
	}
	// a zero-length literal still announces one: the bytes after its CRLF are
	// part of the same logical line, so "* BYE" here is text, not a response
	case_one(S("* 1 FETCH {0}\r\n* BYE\r\n"), t, IMAP_EV_CHANGE, IMAP_TAG_OK);
	// the count is the value the digits name; leading zeros are just padding
	case_one(S("* 1 FETCH {0000000003}\r\nabc\r\n"), t,
		IMAP_EV_CHANGE, IMAP_TAG_OK);
	{
		Event w[] = {
			{ IMAP_EV_CHANGE, IMAP_TAG_OK },
			{ IMAP_EV_BYE, IMAP_TAG_OK },
		};
		case_all(S("* 1 FETCH {00000000003}\r\nabc\r\n* BYE\r\n"), t, w, 2);
	}
	case_one(S("* 1 FETCH {0000000000000}\r\n* BYE\r\n"), t,
		IMAP_EV_CHANGE, IMAP_TAG_OK);
	// padding longer than any window is still a marker: the count arrives as it
	// is read, and "* BYE" here is its payload, not a response
	case_one(S("* 1 FETCH {0000000000000000005}\r\n* BYE\r\n"), t,
		IMAP_EV_CHANGE, IMAP_TAG_OK);
	// malformed shapes are text, not markers, so the next line is a response
	{
		Str bad[] = {
			S("* 1 FETCH {}\r\n* BYE\r\n"),
			S("* 1 FETCH {+}\r\n* BYE\r\n"),
			S("* 1 FETCH {1+2}\r\n* BYE\r\n"),
			S("* 1 FETCH {1++}\r\n* BYE\r\n"),
			S("* 1 FETCH {1+}x\r\n* BYE\r\n"),
			S("* 1 FETCH {1}2}\r\n* BYE\r\n"),
		};
		Event w[] = {
			{ IMAP_EV_CHANGE, IMAP_TAG_OK },
			{ IMAP_EV_BYE, IMAP_TAG_OK },
		};
		for (Size i = 0; i < (Size)(SIZEOF(bad) / SIZEOF(bad[0])); ++i) {
			case_all(bad[i], t, w, 2);
		}
	}
}

////////////// large literals

enum { BIG_BODY_MAX = 70000 };
static u8 big_body[BIG_BODY_MAX];

// Feed a big literal in small refills: case_all would re-feed its whole payload
// at every byte boundary. `split` breaks the marker across two refills.
static void
case_big_lit(Str head, Size split, Size body, unsigned want_ev, ImapStatus st)
{
	ImapClass c;
	Events es = {0};
	imap_class_init(&c, S("a1"));

	memset(big_body, 'z', SIZEOF(big_body));
	imap_class_feed(&c, head.s, split);
	drain(&c, &es);
	imap_class_feed(&c, head.s + split, head.len - split);
	drain(&c, &es);
	CHECK(es.n == 0);
	CHECK(c.err.len == 0);
	for (Size off = 0; off < body; off += 1000) {
		Size n = MIN((Size)1000, body - off);
		imap_class_feed(&c, big_body, n);
		drain(&c, &es);
		CHECK(es.n == 0);
	}
	imap_class_feed(&c, (const u8 *)"\r\n", 2);
	drain(&c, &es);
	Event w = { want_ev, st };
	check_events(&es, &w, 1, head);
	CHECK(c.err.len == 0);
}

static void
test_big_literal(void)
{
	Str t = S("a1");
	// {70000} is over the threshold; the event also carries the line's fact
	case_big_lit(S("* 1 FETCH {70000}\r\n"), 10, 70000,
		IMAP_EV_CHANGE | IMAP_EV_BIG_LIT, IMAP_TAG_OK);
	// 64 KiB itself is not over the threshold
	case_big_lit(S("* 1 FETCH {65536}\r\n"), 10, 65536,
		IMAP_EV_CHANGE, IMAP_TAG_OK);
	// the marker split inside its digits is still recognized
	case_big_lit(S("* 1 FETCH {70000}\r\n"), 13, 70000,
		IMAP_EV_CHANGE | IMAP_EV_BIG_LIT, IMAP_TAG_OK);
	// a marker shape inside a quoted string is text
	case_one(S("* 1 FETCH (BODY \"{70000}\")\r\n"), t,
		IMAP_EV_CHANGE, IMAP_TAG_OK);
}

static void
test_status_literals(void)
{
	Str t = S("a1");
	Event tag_ok_bye[] = {
		{ IMAP_EV_TAG, IMAP_TAG_OK },
		{ IMAP_EV_BYE, IMAP_TAG_OK },
	};
	case_all(S("a1 OK done {3}\r\n* BYE\r\n"), t, tag_ok_bye, 2);
	case_one(S("a1 OK {70000}\r\n"), t, IMAP_EV_TAG, IMAP_TAG_OK);
	{
		Str in = S("a1 OK done {3}\r\n* BYE\r\n");
		Events es = {0};
		Str err = {0};
		run_split(in, t, 12, &es, &err);
		check_events(&es, tag_ok_bye, 2, in);
		check_str(err, (Str){0});
	}
	{
		Event w[] = {
			{ IMAP_EV_CONT, IMAP_TAG_OK },
			{ IMAP_EV_BYE, IMAP_TAG_OK },
		};
		case_all(S("+ {3}\r\n* BYE\r\n"), t, w, 2);
	}
	{
		Event w[] = {
			{ IMAP_EV_OK, IMAP_TAG_OK },
			{ IMAP_EV_BYE, IMAP_TAG_OK },
		};
		case_all(S("* OK {3}\r\n* BYE\r\n"), t, w, 2);
	}
	{
		Event w[] = {
			{ IMAP_EV_PREAUTH, IMAP_TAG_OK },
			{ IMAP_EV_BYE, IMAP_TAG_OK },
		};
		case_all(S("* PREAUTH {3}\r\n* BYE\r\n"), t, w, 2);
	}
	{
		Event w[] = {
			{ IMAP_EV_BYE, IMAP_TAG_OK },
			{ IMAP_EV_OK, IMAP_TAG_OK },
		};
		case_all(S("* BYE {3}\r\n* OK\r\n"), t, w, 2);
	}
	{
		Event w[] = {
			{ IMAP_EV_ALERT, IMAP_TAG_OK },
			{ IMAP_EV_BYE, IMAP_TAG_OK },
		};
		case_all(S("* NO [ALERT] {3}\r\n* BYE\r\n"), t, w, 2);
		case_all(S("* BAD [ALERT] {3}\r\n* BYE\r\n"), t, w, 2);
	}
	{
		Event w[] = {
			{ IMAP_EV_TAG, IMAP_TAG_NO },
			{ IMAP_EV_BYE, IMAP_TAG_OK },
		};
		case_all(S("a1 NO {3}\r\n* BYE\r\n"), t, w, 2);
	}
	{
		Event w[] = {
			{ IMAP_EV_TAG, IMAP_TAG_BAD },
			{ IMAP_EV_BYE, IMAP_TAG_OK },
		};
		case_all(S("a1 BAD {3}\r\n* BYE\r\n"), t, w, 2);
	}
	case_all(S("a1 OK {99999999999}\r\n* BYE\r\n"), t, tag_ok_bye, 2);
}

// INT32_MAX is a legal literal: accepted, then discarded by count with no
// allocation and no event until the line ends.
static void
test_huge_literal(void)
{
	ImapClass c;
	Events es = {0};
	Str line = S("* 1 FETCH {2147483647}\r\n");
	imap_class_init(&c, S("a1"));
	imap_class_feed(&c, line.s, line.len);
	drain(&c, &es);
	CHECK(es.n == 0);
	CHECK(c.err.len == 0);
	CHECK(c.state == IMAP_LITERAL);
	CHECK(c.lit_left == (i64)INT32_MAX);

	u8 chunk[4096];
	memset(chunk, 'x', sizeof(chunk));
	for (int i = 0; i < 16; ++i) {
		imap_class_feed(&c, chunk, SIZEOF(chunk));
		drain(&c, &es);
		CHECK(es.n == 0);
		CHECK(c.err.len == 0);
	}
	CHECK(c.state == IMAP_LITERAL);
	CHECK(c.lit_left == (i64)INT32_MAX - 16 * (i64)SIZEOF(chunk));

	// a large but drainable literal ends its line with one event
	enum { BODY = 100000 };
	static u8 big[64 + BODY + 2];
	Str head = S("* 1 FETCH {100000}\r\n");
	Size n = 0;
	memcpy(big, head.s, (size_t)head.len);
	n += head.len;
	memset(big + n, 'z', BODY);
	n += BODY;
	big[n++] = '\r';
	big[n++] = '\n';

	ImapClass c2;
	Events e2 = {0};
	imap_class_init(&c2, S("a1"));
	for (Size off = 0; off < n; off += 1000) {
		Size m = MIN((Size)1000, n - off);
		imap_class_feed(&c2, big + off, m);
		drain(&c2, &e2);
		if (off + m < n) {
			CHECK(e2.n == 0);
		}
	}
	CHECK(e2.n == 1);
	CHECK(e2.e[0].ev == (IMAP_EV_CHANGE | IMAP_EV_BIG_LIT));
}

////////////// protocol error

static void
test_overflow(void)
{
	Str tag = S("a1");
	Str want = S("literal count exceeds INT32_MAX");

	case_err_all(S("* 1 FETCH {9999999999}\r\n* BYE\r\n"), tag, want);
	// the boundary itself is still legal, and opens a literal
	case_none(S("* 1 FETCH {2147483647}\r\n"), tag);
	// more than ten digits, and digit runs longer than any buffer, fail closed
	case_err_all(S("* 1 FETCH {12345678901}\r\n* BYE\r\n"), tag, want);
	case_err_all(S("* 1 FETCH {12345678901234567890}\r\n* BYE\r\n"), tag, want);
	case_err_all(S("* 1 FETCH {0000000012345678901}\r\n* BYE\r\n"), tag, want);
}

int
main(void)
{
	test_events();
	test_refills();
	test_literals();
	test_big_literal();
	test_status_literals();
	test_huge_literal();
	test_overflow();

	if (failures) {
		fprintf(stderr, "%d tests, %d failed\n", checks, failures);
		return 1;
	}
	return 0;
}
