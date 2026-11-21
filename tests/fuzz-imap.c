// AFL++ entry point for the IMAP response classifier:
// `make -f etc/dev.mk fuzz-imap`. The same bytes are run twice, once as one
// refill and once one byte per refill, and the facts reported must be identical:
// a refill boundary must not change what the stream means. The one-byte pass is
// the worst case for state that has to survive a read (a split CRLF, a split
// literal marker, a split payload).
#include "../core.c"
#include "../imap.c"

#include <assert.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h> // the fallback read() in __AFL_FUZZ_TESTCASE_LEN

static Str
os_log_stamp(u8 *buf, Size n)
{
	(void)buf; (void)n;
	return S("00:00:00.000");
}

// the classifier never logs, but core.c still needs the platform's calls
static OsIo
os_write(int fd, u8 *buf, Size len, u32 flags)
{
	(void)fd; (void)buf; (void)len; (void)flags;
	return (OsIo){ .err = OS_IO_ERR };
}

_Noreturn static void
os_exit(int status)
{
	(void)status;
	abort();
}

enum {
	EV_ALL = IMAP_EV_CONT | IMAP_EV_TAG | IMAP_EV_CHANGE
	       | IMAP_EV_BYE | IMAP_EV_PREAUTH | IMAP_EV_ALERT | IMAP_EV_OK
	       | IMAP_EV_TEMP | IMAP_EV_BIG_LIT,
	MAX_IN = 1 << 16,
};

// One word per completed line: the fact bits, with the tagged status above them.
static u16 seq[2][MAX_IN];

// true: a line completed, so bytes left in the refill must not hide it. false:
// the refill is drained or the stream is rejected, never a stalled classifier.
static void
drain(ImapClass *c, Size size, u16 *out, Size *nout)
{
	while (imap_class_next(c)) {
		assert(c->ev != 0 && (c->ev & ~(unsigned)EV_ALL) == 0);
		if (c->ev & IMAP_EV_TAG) {
			assert(c->status >= IMAP_TAG_OK && c->status <= IMAP_TAG_BAD);
		}
		assert(*nout < MAX_IN && *nout < size);
		out[(*nout)++] = (u16)(c->ev | (unsigned)c->status << 8);
	}
	assert(c->off == c->n || c->err.len > 0);
	assert(c->err.len == 0 || str_eq(c->err, S("literal count exceeds INT32_MAX")));
	if (c->err.len > 0) {
		// a rejected stream is final: the caller drops the connection
		Size off = c->off;
		assert(!imap_class_next(c));
		assert(c->off == off);
	}
}

static Size
run(const u8 *data, Size size, Size chunk, u16 *out)
{
	ImapClass c;
	imap_class_init(&c, S("a1"));
	Size got = 0;
	Size off = 0;
	while (off < size && c.err.len == 0) {
		Size n = MIN(chunk, size - off);
		imap_class_feed(&c, data + off, n);
		off += n;
		drain(&c, size, out, &got);
	}
	return got;
}

static void
fuzz_one(const u8 *data, size_t size)
{
	Size len = (Size)size;
	Size whole = run(data, len, len ? len : 1, seq[0]);
	Size split = run(data, len, 1, seq[1]);
	assert(whole == split);
	assert(memcmp(seq[0], seq[1], (size_t)whole * sizeof(seq[0][0])) == 0);
}

// Persistent mode: the same process takes every test case, and `fuzz_one`
// leaves nothing behind but its two static event buffers.
__AFL_FUZZ_INIT();

int
main(void)
{
#ifdef __AFL_HAVE_MANUAL_CONTROL
	__AFL_INIT(); // the forkserver starts here, once the runtime is up
#endif
	u8 *buf = __AFL_FUZZ_TESTCASE_BUF;

	while (__AFL_LOOP(10000)) {
		size_t len = (size_t)__AFL_FUZZ_TESTCASE_LEN;
		if (len > (size_t)MAX_IN) {
			continue; // more than `-G` should ever hand over
		}
		fuzz_one(buf, len);
	}
	return 0;
}
