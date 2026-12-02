// shiba IMAP response classifier. Included by shiba.c after core.c, never
// compiled on its own. It reads bytes, not a session: the caller feeds each
// socket refill and drains the events reported, so nothing read from the server
// outlives the refill and no allocation is needed.
//
// A response is lines ending in CRLF, except that a literal ({n}, ~{n}, or
// {n+}) immediately before the CRLF is followed by exactly n raw bytes in which
// CR and LF are data. Mis-detecting one desynchronizes the stream (CVE-2021-3657),
// so a marker is only accepted as the exact tail of a line at its CRLF, never by
// searching the line or a quoted string.

typedef enum { IMAP_TAG_OK, IMAP_TAG_NO, IMAP_TAG_BAD } ImapStatus;

// One bit per fact. A line can set more than one (a tagged completion that also
// carries [ALERT]).
enum {
	IMAP_EV_CONT    = 1 << 0, // "+" continuation
	IMAP_EV_TAG     = 1 << 1, // expected tag's OK/NO/BAD completion
	IMAP_EV_CHANGE  = 1 << 2, // * n EXISTS|EXPUNGE|FETCH
	IMAP_EV_BYE     = 1 << 3, // * BYE
	IMAP_EV_PREAUTH = 1 << 4, // * PREAUTH greeting
	IMAP_EV_ALERT   = 1 << 5, // [ALERT] response code
	IMAP_EV_OK      = 1 << 6, // untagged * OK (a greeting, or unsolicited)
	IMAP_EV_TEMP    = 1 << 7, // tagged NO/BAD with a temporary response code
	IMAP_EV_BIG_LIT = 1 << 8, // a literal larger than 64 KiB was announced
};

// The literal marker's shape, advanced one byte at a time so it survives
// refills without keeping any of the line: '{' 1*DIGIT ['+'] '}'.
typedef enum {
	IMAP_LIT_NONE,   // no candidate
	IMAP_LIT_START,  // just after '{', no digit yet
	IMAP_LIT_OPEN,   // in the digit run
	IMAP_LIT_PLUS,   // after '+', only '}' may follow
	IMAP_LIT_CLOSED, // '}' closed it; a CRLF right after makes it a marker
} ImapLitState;

typedef struct {
	Str          tag;         // borrowed; must outlive the classifier
	u8           prefix[64];  // first text bytes of the current logical line
	Size         prefix_len;
	ImapLitState lit_state;   // marker shape, tracked across refills
	u64          lit_count;   // the count so far, saturating above INT32_MAX
	bool         saw_cr;      // a CR is pending across refills
	bool         big_lit;     // a big literal was announced on this line
	enum { IMAP_LINE, IMAP_LITERAL } state;
	i64          lit_left;
	const u8     *p;          // the current refill
	Size         n, off;
	unsigned     ev;          // the last line's facts
	ImapStatus   status;      // meaningful when ev has IMAP_EV_TAG
	Str          line;        // the completed line's prefix, until the next call
	Str          err;         // non-empty on a protocol error; drop the connection
} ImapClass;

static void imap_class_init(ImapClass *c, Str tag);
// The previous refill must be fully drained: off == n.
static void imap_class_feed(ImapClass *c, const u8 *p, Size n);
// Advance the current refill. true: a line completed, with ev (a bitmask) and
// status set. false: the refill is drained with nothing to report, or err is
// non-empty on a protocol error, in which case the caller must drop the
// connection. An empty refill returns false at once.
static bool imap_class_next(ImapClass *c);

static void
imap_push(ImapClass *c, u8 ch)
{
	if (c->prefix_len < SIZEOF(c->prefix)) {
		c->prefix[c->prefix_len++] = ch;
	}
}

// The count of the only shape that can announce a literal, '{' 1*DIGIT ['+']
// '}', is accumulated as its digits arrive: no part of the line is kept, it
// survives refills, and leading zeros cost nothing. It saturates one past
// INT32_MAX, which the line end then treats as a protocol error.
static void
imap_cand(ImapClass *c, u8 ch)
{
	if (ch == '{') {
		c->lit_state = IMAP_LIT_START;
		c->lit_count = 0;
		return;
	}
	if (ascii_isdigit(ch)
	    && (c->lit_state == IMAP_LIT_START || c->lit_state == IMAP_LIT_OPEN)) {
		u64 n = c->lit_count * 10 + (u64)(ch - '0');
		c->lit_count = MIN(n, (u64)INT32_MAX + 1);
		c->lit_state = IMAP_LIT_OPEN;
		return;
	}
	if (c->lit_state == IMAP_LIT_OPEN && ch == '+') {
		c->lit_state = IMAP_LIT_PLUS;
		return;
	}
	if ((c->lit_state == IMAP_LIT_OPEN || c->lit_state == IMAP_LIT_PLUS)
	    && ch == '}') {
		c->lit_state = IMAP_LIT_CLOSED;
		return;
	}
	c->lit_state = IMAP_LIT_NONE;
}

// A status or PREAUTH token may be followed by a response code; [ALERT] is the
// only one shiba reports.
static bool
imap_alert(Str after)
{
	return str_match(after, S(" [ALERT]"), STR_MATCH_PREFIX | STR_MATCH_NOCASE);
}

// A temporary code means the caller should retry, not give up on the mailbox.
static bool
imap_temp(Str after)
{
	return str_match(after, S(" [UNAVAILABLE]"), STR_MATCH_PREFIX | STR_MATCH_NOCASE)
		|| str_match(after, S(" [LIMIT]"), STR_MATCH_PREFIX | STR_MATCH_NOCASE)
		|| str_match(after, S(" [SERVERBUG]"), STR_MATCH_PREFIX | STR_MATCH_NOCASE);
}

static bool
imap_status_of(Str s, ImapStatus *st, Str *after)
{
	Str kw;
	ImapStatus v;
	if (str_match_tok(s, S("OK"), STR_MATCH_NOCASE)) {
		kw = S("OK");
		v = IMAP_TAG_OK;
	} else if (str_match_tok(s, S("NO"), STR_MATCH_NOCASE)) {
		kw = S("NO");
		v = IMAP_TAG_NO;
	} else if (str_match_tok(s, S("BAD"), STR_MATCH_NOCASE)) {
		kw = S("BAD");
		v = IMAP_TAG_BAD;
	} else {
		return false;
	}
	*st = v;
	*after = str_shave_head(s, kw.len);
	return true;
}

static bool
imap_tagged_status(Str line, Str tag, ImapStatus *st, Str *after)
{
	if (tag.len <= 0 || !str_match(line, tag, STR_MATCH_PREFIX | STR_MATCH_NOCASE)) {
		return false;
	}
	Str rest = str_shave_head(line, tag.len);
	if (!str_match(rest, S(" "), STR_MATCH_PREFIX)) {
		return false;
	}
	return imap_status_of(str_shave_head(rest, 1), st, after);
}

static bool
imap_untagged(Str line, Str *rest)
{
	if (!str_match(line, S("* "), STR_MATCH_PREFIX)) {
		return false;
	}
	*rest = str_shave_head(line, 2);
	return true;
}

static void
imap_tagged(ImapClass *c, Str line)
{
	ImapStatus st;
	Str after;
	if (!imap_tagged_status(line, c->tag, &st, &after)) {
		return;
	}
	c->ev |= IMAP_EV_TAG;
	c->status = st;
	if (imap_alert(after)) {
		c->ev |= IMAP_EV_ALERT;
	}
	if ((st == IMAP_TAG_NO || st == IMAP_TAG_BAD) && imap_temp(after)) {
		c->ev |= IMAP_EV_TEMP;
	}
}

static void
imap_classify(ImapClass *c)
{
	Str line = { c->prefix, c->prefix_len };
	if (str_match_tok(line, S("+"), 0)) {
		c->ev |= IMAP_EV_CONT;
		return;
	}
	Str rest;
	if (!imap_untagged(line, &rest)) {
		imap_tagged(c, line);
		return;
	}
	if (str_match_tok(rest, S("BYE"), STR_MATCH_NOCASE)) {
		c->ev |= IMAP_EV_BYE;
		if (imap_alert(str_shave_head(rest, 3))) {
			c->ev |= IMAP_EV_ALERT;
		}
		return;
	}
	if (str_match_tok(rest, S("PREAUTH"), STR_MATCH_NOCASE)) {
		c->ev |= IMAP_EV_PREAUTH;
		if (imap_alert(str_shave_head(rest, 7))) {
			c->ev |= IMAP_EV_ALERT;
		}
		return;
	}
	StrPair num = str_chop(rest, ' ');
	if (num.found && str_is_digits(num.head)
	    && (str_match_tok(num.tail, S("EXISTS"), STR_MATCH_NOCASE)
	        || str_match_tok(num.tail, S("EXPUNGE"), STR_MATCH_NOCASE)
	        || str_match_tok(num.tail, S("FETCH"), STR_MATCH_NOCASE))) {
		c->ev |= IMAP_EV_CHANGE;
		return;
	}
	ImapStatus st;
	Str after;
	if (imap_status_of(rest, &st, &after)) {
		if (st == IMAP_TAG_OK) {
			c->ev |= IMAP_EV_OK;
		}
		if (imap_alert(after)) {
			c->ev |= IMAP_EV_ALERT;
		}
	}
}

static bool
imap_no_literal(Str line, Str tag)
{
	Str rest;
	ImapStatus st;
	Str after;
	if (str_match_tok(line, S("+"), 0)) {
		return true;
	}
	if (imap_untagged(line, &rest)) {
		return str_match_tok(rest, S("BYE"), STR_MATCH_NOCASE)
			|| str_match_tok(rest, S("PREAUTH"), STR_MATCH_NOCASE)
			|| imap_status_of(rest, &st, &after);
	}
	return imap_tagged_status(line, tag, &st, &after);
}

static void
imap_class_init(ImapClass *c, Str tag)
{
	*c = (ImapClass){ .tag = tag, .state = IMAP_LINE, .status = IMAP_TAG_OK };
}

static void
imap_class_feed(ImapClass *c, const u8 *p, Size n)
{
	ASSERT(c->off == c->n);
	c->p = p;
	c->n = n;
	c->off = 0;
}

static bool
imap_class_next(ImapClass *c)
{
	c->ev = 0;
	if (c->err.len > 0) {
		return false;
	}
	while (c->off < c->n) {
		u8 ch = c->p[c->off++];
		if (c->state == IMAP_LITERAL) {
			--c->lit_left;
			if (c->lit_left == 0) {
				c->state = IMAP_LINE;
			}
			continue;
		}
		if (c->saw_cr && ch == '\n') {
			c->saw_cr = false;
			if (c->lit_state == IMAP_LIT_CLOSED
			    && !imap_no_literal((Str){ c->prefix, c->prefix_len }, c->tag)) {
				c->lit_state = IMAP_LIT_NONE;
				if (c->lit_count > (u64)INT32_MAX) {
					c->err = S("literal count exceeds INT32_MAX");
					return false;
				}
				if (c->lit_count > (u64)(64 * 1024)) {
					c->big_lit = true;
				}
				if (c->lit_count == 0) {
					continue; // zero-length literal: same line goes on
				}
				c->state = IMAP_LITERAL;
				c->lit_left = (i64)c->lit_count;
				continue;
			}
			imap_classify(c);
			if (c->big_lit) {
				c->ev |= IMAP_EV_BIG_LIT;
				c->big_lit = false;
			}
			c->line = (Str){ c->prefix, c->prefix_len };
			c->prefix_len = 0;
			c->lit_state = IMAP_LIT_NONE;
			if (c->ev != 0) {
				return true;
			}
			continue;
		}
		if (c->saw_cr) {
			// the CR was text, not the start of CRLF: a candidate ending in
			// '}' is no longer immediately before CRLF
			c->saw_cr = false;
			imap_cand(c, '\r');
			imap_push(c, '\r');
		}
		if (ch == '\r') {
			c->saw_cr = true;
			continue;
		}
		imap_cand(c, ch);
		imap_push(c, ch);
	}
	return false;
}
