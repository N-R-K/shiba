// unit tests for the shiba core building blocks
#include "../core.c"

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

static Str
cap_str(int fd)
{
	return (Str){ cap[fd], caplen[fd] };
}

static void
cap_reset(void)
{
	caplen[0] = caplen[1] = caplen[2] = 0;
	memset(cap, 0x55, sizeof(cap));
}

static u8 mem[1 << 16];
static Arena
fresh_arena(void)
{
	UNPOISON(mem, SIZEOF(mem));
	memset(mem, 0x55, sizeof(mem)); // reads of untouched memory are visible
	return arena_create(mem, SIZEOF(mem));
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

#define OPT(...) opt_new((Str []){ __VA_ARGS__ }, ARRLEN((Str []){ __VA_ARGS__ }))

static OptCtx *
opt_new(Str *args, Size nargs)
{
	static OptCtx o;
	o = (OptCtx){ .args = args, .nargs = nargs };
	return &o;
}

////////////// arena

static void
test_arena(void)
{
	Arena a = fresh_arena();

	u8 *b = arena_array(&a, u8, 1); // force a misaligned arena head
	CHECK(*b == 0x55);
	u64 *w = arena_item(&a, u64); // padded to 8 and zeroed
	CHECK((uintptr_t)w % _Alignof(u64) == 0);
	CHECK(*w == 0);
	CHECK((u8 *)w == b + 8);

	u32 *z = arena_array_zero(&a, u32, 3);
	CHECK((uintptr_t)z % _Alignof(u32) == 0);
	CHECK(z[0] == 0 && z[1] == 0 && z[2] == 0);

	u32 *u = arena_array(&a, u32, 2); // not zeroed
	CHECK(u[0] == 0x55555555 && u[1] == 0x55555555);

	Arena *item = arena_item(&a, Arena);
	CHECK(item->beg == NULL && item->end == NULL);

	Arena zz = arena_create(NULL, 1 << 20); // zero arena, no pointer arithmetic
	CHECK(zz.beg == zz.end && zz.beg != NULL);

	u8 *pmem = malloc(1 << 10);
	Arena p = arena_create(pmem, 1 << 10);
	CHECK(p.beg != NULL && p.end-p.beg == (1 << 10));
	free(pmem);

	// a full arena: ARENA_SOFTFAIL reports overflow instead of calling oom()
	Arena full = fresh_arena();
	CHECK(arena_alloc(&full, SIZEOF(mem), 1, 1, 0) != NULL);
	CHECK(arena_alloc(&full, 1, 1, 1, ARENA_SOFTFAIL) == NULL);
	CHECK(arena_item_soft(&full, u64) == NULL);
}

////////////// strings

static void
test_str_shave_grab(void)
{
	static const Str s = SC("hello");

	Str h = str_shave(s, 2, STR_HEAD);
	CHECK(h.len == 3 && h.s == s.s+2);
	CHECK(s.len == 5 && s.s[0] == 'h'); // borrows, never mutates
	CHECK(str_shave(s, 0, STR_HEAD).s == s.s);

	Str sp = str_from_span(s.s+1, s.s+3);
	CHECK(sp.len == 2 && sp.s == s.s+1);
	check_str(str_from_span(s.s, s.s), (Str){0});
	check_str(str_from_cstr("hi"), S("hi"));

	Str t = str_shave(s, 2, STR_TAIL);
	CHECK(t.len == 3 && t.s == s.s);

	Str gh = str_grab(s, 2, STR_HEAD);
	CHECK(gh.len == 2 && gh.s == s.s);
	CHECK(str_grab(s, 0, STR_HEAD).len == 0);

	Str gt = str_grab(s, 2, STR_TAIL);
	CHECK(gt.len == 2 && gt.s == s.s+3);
	CHECK(str_grab(s, 0, STR_TAIL).len == 0);
}

static void
test_str_eq_cmp(void)
{
	CHECK(str_eq(S(""), S("")));
	CHECK(str_eq(S("abc"), S("abc")));
	CHECK(!str_eq(S("abc"), S("abd")));
	CHECK(!str_eq(S("abc"), S("ab")));
	CHECK(!str_eq(S("abc"), S("abcd")));

	CHECK(str_match(S("AbC"), S("aBc"), STR_NOCASE));
	CHECK(!str_match(S("abc"), S("abd"), STR_NOCASE));
	CHECK(!str_match(S("ab"), S("abc"), STR_NOCASE));

	CHECK(str_cmp(S("abc"), S("abc")) == 0);
	CHECK(str_cmp(S("abc"), S("abd")) == -1);
	CHECK(str_cmp(S("abd"), S("abc")) == 1);
	CHECK(str_cmp(S("ab"), S("abc")) == -1);
	CHECK(str_cmp(S("abc"), S("ab")) == 1);
	CHECK(str_cmp(S(""), S("")) == 0);
	CHECK(str_cmp(S("A"), S("a")) == -1);
}

static void
test_str_match(void)
{
	CHECK(str_match(S("hello world"), S("hello"), STR_PREFIX));
	CHECK(!str_match(S("hello world"), S("HELLO"), STR_PREFIX));
	CHECK(str_match(S("hello world"), S("HELLO"), STR_PREFIX | STR_NOCASE));
	CHECK(str_match(S(""), S(""), STR_PREFIX));
	CHECK(!str_match(S("hi"), S("hiho"), STR_PREFIX));

	CHECK(str_match(S("hello world"), S("world"), STR_SUFFIX));
	CHECK(!str_match(S("hello world"), S("WORLD"), STR_SUFFIX));
	CHECK(str_match(S("hello world"), S("WORLD"), STR_SUFFIX | STR_NOCASE));
	CHECK(str_match(S("hello world"), S(""), STR_SUFFIX));
	CHECK(!str_match(S("hi"), S("hiho"), STR_SUFFIX));

	CHECK(str_match(S("hello"), S("hello"), 0x0));
	CHECK(!str_match(S("hello"), S("HELLO"), 0x0));
	CHECK(str_match(S("hello"), S("HELLO"), STR_NOCASE));
	CHECK(!str_match(S("hello world"), S("hello"), 0x0));
	CHECK(!str_match(S("hello world"), S("world"), 0x0));
}

static void
test_str_index(void)
{
	CHECK(str_index(S("abcabc"), 'b', 0x0) == 1);
	CHECK(str_index(S("abc"), 'z', 0x0) == -1);
	CHECK(str_index(S(""), 'a', 0x0) == -1);
	CHECK(str_index(S("abcabc"), 'b', STR_REVERSE) == 4);
	CHECK(str_index(S("abc"), 'z', STR_REVERSE) == -1);

	CHECK(str_index(S("abcabc"), 'b', STR_ENDEX) == 1);
	CHECK(str_index(S("abc"), 'z', STR_ENDEX) == 3); // not found is the length
	CHECK(str_index_set(S("abc"), S("xby"), 0x0) == 1);
	CHECK(str_index_set(S("abc"), S("xyz"), 0x0) == -1);
	CHECK(str_index_set(S("abcabc"), S("b"), STR_REVERSE) == 4);
	CHECK(str_index_set(S("abc"), S("xyz"), STR_REVERSE) == -1);
	CHECK(str_index_set(S("abc"), S("xby"), STR_ENDEX) == 1);
	CHECK(str_index_set(S("abc"), S("xyz"), STR_ENDEX) == 3);
}

static void
test_str_chop(void)
{
	StrPair c = str_chop(S("a=b"), '=', 0x0);
	CHECK(c.found);
	check_str(c.head, S("a"));
	check_str(c.tail, S("b"));

	c = str_chop(S("ab"), '=', 0x0); // not found
	CHECK(!c.found);
	check_str(c.head, S("ab"));
	CHECK(c.tail.len == 0 && c.tail.s == S("ab").s+2);

	c = str_chop(S("=b"), '=', 0x0);
	CHECK(c.found && c.head.len == 0);
	check_str(c.tail, S("b"));

	c = str_chop(S("a=b=c"), '=', STR_REVERSE);
	CHECK(c.found);
	check_str(c.head, S("a=b"));
	check_str(c.tail, S("c"));

	c = str_chop(S("abc"), '=', STR_REVERSE); // not found
	CHECK(!c.found && c.head.len == 0);
	check_str(c.tail, S("abc"));

	c = str_chop_set(S("a,b|c"), S(",|"), 0x0);
	CHECK(c.found);
	check_str(c.head, S("a"));
	check_str(c.tail, S("b|c"));

	c = str_chop_set(S("ab"), S(",|"), 0x0); // not found
	CHECK(!c.found);
	check_str(c.head, S("ab"));
	CHECK(c.tail.len == 0);

	c = str_chop_set(S("a,b|c"), S(",|"), STR_REVERSE);
	CHECK(c.found);
	check_str(c.head, S("a,b"));
	check_str(c.tail, S("c"));

	c = str_chop_set(S("abc"), S(",|"), STR_REVERSE); // not found
	CHECK(!c.found && c.head.len == 0);
	check_str(c.tail, S("abc"));

	StrPair t = str_tokenize(S("  a, b ,c"), S(", "));
	check_str(t.head, S("a"));
	check_str(t.tail, S("b ,c")); // only leading delimiters are trimmed

	t = str_tokenize(S("   "), S(" "));
	CHECK(t.head.len == 0 && t.tail.len == 0);
}

static void
test_str_trim(void)
{
	static const Str ws = SC(" \t\n");
	check_str(str_trim(S("\t x \n"), ws, STR_HEAD | STR_TAIL), S("x"));
	check_str(str_trim(S("x"), ws, STR_HEAD | STR_TAIL), S("x"));
	check_str(str_trim(S(""), ws, STR_HEAD | STR_TAIL), S(""));
	check_str(str_trim(S("   "), ws, STR_HEAD | STR_TAIL), S(""));
	check_str(str_trim(S(" x "), ws, STR_HEAD), S("x "));
	check_str(str_trim(S(" x "), ws, STR_TAIL), S(" x"));
}

static void
test_str_arena(void)
{
	Arena a = fresh_arena();

	Str d = str_dup(&a, S("abc"));
	CHECK(d.len == 3 && d.s == mem);
	CHECK(memcmp(d.s, "abc", 3) == 0);

	Str c = str_cat(&a, d, S("def")); // head is at the arena head: no copy
	CHECK(c.s == d.s && c.len == 6);
	CHECK(memcmp(c.s, "abcdef", 6) == 0);

	Str c2 = str_cat(&a, S("xy"), S("z")); // head is borrowed: copied
	CHECK(c2.len == 3 && memcmp(c2.s, "xyz", 3) == 0);

	Str e = str_dup(&a, (Str){0});
	CHECK(e.len == 0);

	char *cs = str_to_cstr(S("hi"), &a);
	CHECK(strcmp(cs, "hi") == 0);
	CHECK(cs[2] == '\0');

	CHECK(str_hash(S("a")) != str_hash(S("b")));
	CHECK(str_hash(S("")) != str_hash(S("a")));
	CHECK(str_hash(S("abc")) == str_hash(S("abc")));
}

// `str_to_i64` reads a signed decimal; every use here is a positive port or
// duration, so INT64_MIN, which its overflow guard rejects, does not matter
static void
test_str_to_i64(void)
{
	I64Read r = str_to_i64(S("42"));
	CHECK(r.ok && r.n == 42);
	r = str_to_i64(S("+2"));
	CHECK(r.ok && r.n == 2);
	r = str_to_i64(S("0"));
	CHECK(r.ok && r.n == 0);
	r = str_to_i64(S("-1"));
	CHECK(r.ok && r.n == -1);
	r = str_to_i64(S("9223372036854775807")); // INT64_MAX
	CHECK(r.ok && r.n == INT64_MAX);

	CHECK(!str_to_i64(S("9223372036854775808")).ok); // one past it
	CHECK(!str_to_i64(S("-9223372036854775808")).ok);
	CHECK(!str_to_i64(S("")).ok);
	CHECK(!str_to_i64(S("-")).ok);
	CHECK(!str_to_i64(S(" 1")).ok);
	CHECK(!str_to_i64(S("1 ")).ok);
	CHECK(!str_to_i64(S("1234x")).ok);
	CHECK(!str_to_i64(S("1e3")).ok);
}

////////////// output

static void
test_out_mem(void)
{
	u8 buf[64];
	Out o = out_mem_create(buf, SIZEOF(buf));
	out_str(&o, S("hi "));
	out_i64(&o, -42);
	out_strv(&o, S(" "), S("x"));
	out_str(&o, S(""));
	CHECK(o.err == 0);
	check_str(out_mem_finalize(&o), S("hi -42 x"));

	o = out_mem_create(buf, SIZEOF(buf));
	out_i64(&o, INT64_MIN);
	out_i64(&o, INT64_MAX);
	check_str(out_mem_finalize(&o), S("-92233720368547758089223372036854775807"));

	o = out_mem_create(buf, SIZEOF(buf));
	out_i64(&o, 0);
	check_str(out_mem_finalize(&o), S("0"));

	// a full buffer keeps its prefix, so the reason is readable downstream
	o = out_mem_create(buf, 4);
	out_str(&o, S("hi -42"));
	CHECK(o.err != 0);
	check_str(out_mem_finalize(&o), S("hi -"));
}

static void
test_out_fd(void)
{
	Arena a = fresh_arena();
	cap_reset();
	Out *o = out_create(&a, 2, 8); // small buffer, forces flushes
	out_str(o, S("0123456789"));
	out_str(o, S("ab"));
	out_flush(o);
	CHECK(o->err == 0);
	check_str(cap_str(2), S("0123456789ab"));

	Out *bad = out_create(&a, -1, 8); // fd < 0 is a sticky error
	out_str(bad, S("0123456789"));
	out_flush(bad);
	CHECK(bad->err != 0);
	out_str(bad, S("more"));
	CHECK(bad->err != 0);
	check_str(cap_str(2), S("0123456789ab")); // nothing new was written
}

////////////// logging

static void
test_log(void)
{
	Arena a = fresh_arena();
	cap_reset();

	Out *o = out_create(&a, 2, 1 << 10);
	o->lvl = LOG_ERROR;
	log(o, LOG_WARN, S("hidden"));
	check_str(cap_str(2), (Str){0}); // filtered before any write
	log(o, LOG_ERROR, S("boom"));
	check_str(cap_str(2), S("[00:00:00.000][shiba][ERROR] boom\n"));

	cap_reset();
	o->lvl = LOG_ERROR | LOG_WARN | LOG_INFO | LOG_DEBUG | LOG_FATAL;
	log(o, LOG_DEBUG, S("d"));
	log(o, LOG_INFO, S("i"));
	log(o, LOG_WARN, S("w"));
	log(o, LOG_ERROR, S("e"));
	log(o, LOG_FATAL, S("f"));
	check_str(cap_str(2), S(
		"[00:00:00.000][shiba][DEBUG] d\n"
		"[00:00:00.000][shiba][INFO]  i\n"
		"[00:00:00.000][shiba][WARN]  w\n"
		"[00:00:00.000][shiba][ERROR] e\n"
		"[00:00:00.000][shiba][FATAL] f\n"
	));

	cap_reset();
	o->lvl |= LOG_COLOR;
	log(o, LOG_ERROR, S("e"));
	check_str(cap_str(2), S("\033[32m[00:00:00.000]\033[0m\033[1;31m[shiba][ERROR] \033[0;31me\n\033[0m"));

	cap_reset();
	LOG_BLOCK(o, LOG_INFO) {
		out_str(o, S("block"));
		CHECK(o->lvl & LOG_INFO);
	}
	check_str(cap_str(2), S("\033[32m[00:00:00.000]\033[0m\033[1;34m[shiba][INFO]  \033[0;34mblock\n\033[0m"));

	cap_reset();
	Out *o2 = out_create(&a, 2, 1 << 10);
	o2->lvl = LOG_WARN;
	LOG_BLOCK(o2, LOG_ERROR) {
		fprintf(stderr, "FAIL LOG_BLOCK ran for a filtered level\n");
		++failures;
	}
	LOG_BLOCK(o2, LOG_WARN) {
		out_str(o2, S("ran"));
	}
	check_str(cap_str(2), S("[00:00:00.000][shiba][WARN]  ran\n"));
}

////////////// CLI parser

static void
test_opt(void)
{
	OptCtx *o;
	Str v = {0};

	o = OPT(S("--long=v")); // --long=v
	CHECK(opt_next(o) != 0 && opt(o, 0, S("long")) == 1);
	CHECK(opt_arg(o, &v) == 1);
	check_str(v, S("v"));
	CHECK(opt_next(o) == 0 && o->err == 0);

	o = OPT(S("--long"), S("v")); // --long v
	CHECK(opt_next(o) != 0 && opt(o, 0, S("long")) == 1);
	CHECK(opt_arg(o, &v) == 1);
	check_str(v, S("v"));
	CHECK(opt_next(o) == 0 && o->err == 0);

	o = OPT(S("--long=")); // empty argument
	CHECK(opt_next(o) != 0 && opt(o, 0, S("long")) == 1);
	CHECK(opt_arg(o, &v) == 1);
	CHECK(v.len == 0);
	CHECK(opt_next(o) == 0 && o->err == 0);

	o = OPT(S("-s"), S("v")); // -s v
	CHECK(opt_next(o) != 0 && opt(o, 's', S("")) == 1);
	CHECK(opt_arg(o, &v) == 1);
	check_str(v, S("v"));
	CHECK(opt_next(o) == 0 && o->err == 0);

	o = OPT(S("-sv")); // -sv
	CHECK(opt_next(o) != 0 && opt(o, 's', S("")) == 1);
	CHECK(opt_arg(o, &v) == 1);
	check_str(v, S("v"));
	CHECK(opt_next(o) == 0 && o->err == 0);

	o = OPT(S("-ab")); // chained shorts
	CHECK(opt_next(o) != 0 && opt(o, 'a', S("")) == 1);
	CHECK(opt_next(o) != 0 && opt(o, 'b', S("")) == 1);
	CHECK(opt_next(o) == 0 && o->err == 0);

	o = OPT(S("--bogus")); // unknown long flag
	CHECK(opt_next(o) != 0);
	CHECK(opt(o, 0, S("other")) == 0); // a non-match leaves the state alone
	check_str(o->flag, S("--bogus"));
	CHECK(opt_next(o) == 0); // reported once the flag is not accepted
	CHECK(o->err == OptErrUnknown);

	o = OPT(S("-x")); // unknown short flag
	CHECK(opt_next(o) != 0 && opt(o, 'b', S("")) == 0);
	check_str(o->flag, S("-x"));
	CHECK(opt_next(o) == 0 && o->err == OptErrUnknown);

	o = OPT(S("-s")); // missing argument
	CHECK(opt_next(o) != 0 && opt(o, 's', S("")) == 1);
	CHECK(opt_arg(o, &v) == 0);
	CHECK(o->err == OptErrNotEnough);
	CHECK(opt_next(o) == 0); // the error is sticky

	o = OPT(S("--flag=a")); // a flag that takes no argument
	CHECK(opt_next(o) != 0 && opt(o, 0, S("flag")) == 1);
	CHECK(opt_next(o) == 0); // the leftover "=a" is rejected
	CHECK(o->err == OptErrTooMany);
	check_str(o->flag, S("--flag"));

	o = OPT(S("--"), S("-x")); // "--" stops and is consumed
	CHECK(opt_next(o) == 0);
	CHECK(o->err == 0);
	CHECK(o->nargs == 1);
	check_str(o->args[0], S("-x"));

	o = OPT(S("cmd"), S("-x")); // the first positional stops
	CHECK(opt_next(o) == 0);
	CHECK(o->err == 0);
	CHECK(o->nargs == 2);
	check_str(o->args[0], S("cmd"));
	check_str(o->args[1], S("-x"));

	o = OPT(S("-")); // a bare "-" is not a flag
	CHECK(opt_next(o) == 0 && o->err == 0);
	CHECK(o->nargs == 1);
	check_str(o->args[0], S("-"));

	check_str(OPT_ERR[OptErrUnknown], S("unknown flag"));
	check_str(OPT_ERR[OptErrTooMany], S("doesn't accept any argument"));
	check_str(OPT_ERR[OptErrNotEnough], S("requires an argument"));
}

int
main(void)
{
	test_arena();
	test_str_shave_grab();
	test_str_eq_cmp();
	test_str_match();
	test_str_index();
	test_str_chop();
	test_str_trim();
	test_str_arena();
	test_str_to_i64();
	test_out_mem();
	test_out_fd();
	test_log();
	test_opt();

	if (failures) {
		fprintf(stderr, "%d tests, %d failed\n", checks, failures);
		return 1;
	}
	return 0;
}
