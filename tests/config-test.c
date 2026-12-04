// parser tests for the shiba configuration layer
#include "../core.c"
#include "../config.c"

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

// the parsing tests need room for a decoded 64 KiB value and its source
enum { ARENA_SIZE = 1 << 20 };
static u8 mem[ARENA_SIZE];

static Arena
fresh_arena(void)
{
	UNPOISON(mem, SIZEOF(mem));
	memset(mem, 0x55, sizeof(mem)); // reads of untouched memory are visible
	return arena_create(mem, SIZEOF(mem));
}

static CfgIni *
ini_new(Str text)
{
	static CfgIni in;
	in = (CfgIni){ .text = text };
	return &in;
}
#define INI(LIT) ini_new(S(LIT))

////////////// splitting

static void
test_split(void)
{
	// the last line needs no newline, and DONE consumes nothing
	CfgIni *in = INI("k = v");
	CHECK(cfg_ini_next(in) == CFG_INI_KV);
	CHECK(in->lineno == 1);
	check_str(in->key, S("k"));
	check_str(in->val, S("v"));
	CHECK(cfg_ini_next(in) == CFG_INI_DONE);
	CHECK(in->lineno == 1);
	CHECK(in->key.s == NULL && in->val.s == NULL); // cleared on entry
	CHECK(cfg_ini_next(in) == CFG_INI_DONE);

	// blank, indented and commented lines are skipped, and all of them count
	CHECK(cfg_ini_next(INI("")) == CFG_INI_DONE);
	CHECK(ini_new(S(""))->lineno == 0);
	in = INI("\n  \n\t\n ; semi\n\t# hash\n\tk = v  \n");
	CHECK(cfg_ini_next(in) == CFG_INI_KV);
	CHECK(in->lineno == 6);
	check_str(in->key, S("k"));
	check_str(in->val, S("v"));

	// a NUL, a `\r` and a tab inside a value are data, not errors
	static const char raw[] = "a\0b\r";
	in = INI("k = a\0b\r\nj = x\ty\n");
	CHECK(cfg_ini_next(in) == CFG_INI_KV);
	CHECK(in->lineno == 1);
	check_str(in->val, (Str){ (u8 *)raw, SIZEOF(raw)-1 });
	CHECK(cfg_ini_next(in) == CFG_INI_KV);
	CHECK(in->lineno == 2);
	check_str(in->key, S("j"));
	check_str(in->val, S("x\ty")); // a tab inside a value stays
	CHECK(cfg_ini_next(in) == CFG_INI_DONE);

	// a comment marker is a comment only as the first non-blank character
	in = INI("k = # not a comment\n");
	CHECK(cfg_ini_next(in) == CFG_INI_KV);
	check_str(in->val, S("# not a comment"));
}

////////////// sections

static void
test_sections(void)
{
	CfgIni *in = INI("[general]\nk = v\n");
	CHECK(cfg_ini_next(in) == CFG_INI_SEC);
	check_str(in->section, S("general"));
	CHECK(cfg_ini_next(in) == CFG_INI_KV);
	check_str(in->section, S("general")); // persists across calls
	CHECK(cfg_ini_next(in) == CFG_INI_DONE);

	// the name is used verbatim: no trimming, and `:` is not special
	in = INI("[ target:x ]\n");
	CHECK(cfg_ini_next(in) == CFG_INI_SEC);
	check_str(in->section, S(" target:x "));
	in = INI("[target:]\n");
	CHECK(cfg_ini_next(in) == CFG_INI_SEC);
	check_str(in->section, S("target:"));
	static const char nul[] = "a\0b";
	in = ini_new((Str){ (u8 *)"[a\0b]\n", 6 });
	CHECK(cfg_ini_next(in) == CFG_INI_SEC);
	check_str(in->section, (Str){ (u8 *)nul, SIZEOF(nul)-1 });

	// a second identical header must be visible to the caller
	in = INI("[x]\n[x]\n");
	CHECK(cfg_ini_next(in) == CFG_INI_SEC);
	CHECK(cfg_ini_next(in) == CFG_INI_SEC);
	check_str(in->section, S("x"));

	// a key before any section leaves `section` null, which no valid
	// section can be
	in = INI("k = v\n");
	CHECK(cfg_ini_next(in) == CFG_INI_KV);
	CHECK(in->section.s == NULL && in->section.len == 0);
	CHECK(in->lineno == 1);

	// malformed headers
	in = INI("[]\n");
	CHECK(cfg_ini_next(in) == CFG_INI_ERR);
	CHECK(in->lineno == 1);
	check_str(in->err_line, S("[]"));
	CHECK(in->section.s == NULL);
	in = INI("[x\n");
	CHECK(cfg_ini_next(in) == CFG_INI_ERR);
	check_str(in->err_line, S("[x"));
	in = INI("[x] junk\n");
	CHECK(cfg_ini_next(in) == CFG_INI_ERR);
	check_str(in->err_line, S("[x] junk"));
	in = INI("  [x]  \n"); // the blank around it is not part of the line
	CHECK(cfg_ini_next(in) == CFG_INI_SEC);
	check_str(in->section, S("x"));
}

////////////// keys and values

static void
test_kv(void)
{
	CfgIni *in = INI("k = v\n");
	CHECK(cfg_ini_next(in) == CFG_INI_KV);
	check_str(in->key, S("k"));
	check_str(in->val, S("v"));

	in = INI("k: v\n");
	CHECK(cfg_ini_next(in) == CFG_INI_KV);
	check_str(in->key, S("k"));
	check_str(in->val, S("v"));

	in = INI("k   =   v\n"); // the key is right trimmed, the value left trimmed
	CHECK(cfg_ini_next(in) == CFG_INI_KV);
	check_str(in->key, S("k"));
	check_str(in->val, S("v"));
	in = INI("\tk\t:\tv\t\n");
	CHECK(cfg_ini_next(in) == CFG_INI_KV);
	check_str(in->key, S("k"));
	check_str(in->val, S("v"));

	// an empty value is a value, not an absent key
	in = INI("k =\n");
	CHECK(cfg_ini_next(in) == CFG_INI_KV);
	check_str(in->key, S("k"));
	CHECK(in->val.s != NULL && in->val.len == 0);
	CHECK(cfg_ini_next(in) == CFG_INI_DONE);

	// the first separator wins, so the value keeps `=` and `:`
	in = INI("a:b = c\n");
	CHECK(cfg_ini_next(in) == CFG_INI_KV);
	check_str(in->key, S("a"));
	check_str(in->val, S("b = c"));
	in = INI("k = a = b: c d\n");
	CHECK(cfg_ini_next(in) == CFG_INI_KV);
	check_str(in->val, S("a = b: c d"));

	// no separator, or an empty key
	in = INI("bare word\n");
	CHECK(cfg_ini_next(in) == CFG_INI_ERR);
	check_str(in->err_line, S("bare word"));
	in = INI("= x\n");
	CHECK(cfg_ini_next(in) == CFG_INI_ERR);
	check_str(in->err_line, S("= x"));
	in = INI("   : x\n");
	CHECK(cfg_ini_next(in) == CFG_INI_ERR);
	CHECK(in->lineno == 1);
	in = INI("k = v\n= x\n"); // a bad line does not stop the earlier ones
	CHECK(cfg_ini_next(in) == CFG_INI_KV);
	CHECK(cfg_ini_next(in) == CFG_INI_ERR);
	CHECK(in->lineno == 2);
}

////////////// quoting

static void
test_quoting(void)
{
	struct { char *text; Str val; } cases[] = {
		{ "k = \"a b\"\n", SC("a b") },
		{ "k = \"\"\n",    SC("") },
		{ "k = \"\n",      SC("\"") },     // one quote is not a pair
		{ "k = \"a\n",     SC("\"a") },
		{ "k = a\"b\"\n",  SC("a\"b\"") }, // and neither is an inner one
		{ "k = \"a\"b\"\n", SC("a\"b") },  // only the outer two are removed
		{ "k = \" a \"\n", SC(" a ") },    // the blanks inside are kept
	};
	for (Size i = 0; i < ARRLEN(cases); ++i) {
		CfgIni *in = ini_new(str_from_cstr(cases[i].text));
		CHECK(cfg_ini_next(in) == CFG_INI_KV);
		check_str(in->val, cases[i].val);
	}

	// blanks outside the quotes are the line's, and are trimmed
	CfgIni *in = INI("k =   \" a \"   \n");
	CHECK(cfg_ini_next(in) == CFG_INI_KV);
	check_str(in->val, S(" a "));

	in = INI("k = \"a b\n"); // no closing quote, so no unquoting
	CHECK(cfg_ini_next(in) == CFG_INI_KV);
	check_str(in->val, S("\"a b"));
}

////////////// escapes

// 64 KiB of decoded `\n`, as a literal: the doubling macros keep the source
// short, and prove the decode has no fixed buffer of its own.
#define ESC8   "\\n\\n\\n\\n\\n\\n\\n\\n"
#define ESC64  ESC8 ESC8 ESC8 ESC8 ESC8 ESC8 ESC8 ESC8
#define ESC512 ESC64 ESC64 ESC64 ESC64 ESC64 ESC64 ESC64 ESC64
#define ESC4K  ESC512 ESC512 ESC512 ESC512 ESC512 ESC512 ESC512 ESC512
#define ESC64K ESC4K ESC4K ESC4K ESC4K ESC4K ESC4K ESC4K ESC4K \
	ESC4K ESC4K ESC4K ESC4K ESC4K ESC4K ESC4K ESC4K
enum { LONG_DECODED = 1 << 16 };

static void
test_escapes(void)
{
	// the parser hands escapes over untouched
	CfgIni *in = INI("k = a\\nb\n");
	CHECK(cfg_ini_next(in) == CFG_INI_KV);
	check_str(in->val, S("a\\nb"));
	in = INI("k = a\\\\b\n");
	CHECK(cfg_ini_next(in) == CFG_INI_KV);
	check_str(in->val, S("a\\\\b"));
	in = INI("k = a\\\"b\n");
	CHECK(cfg_ini_next(in) == CFG_INI_KV);
	check_str(in->val, S("a\\\"b"));
	in = INI("k = \"a\\nb\"\n"); // unquoting does not decode either
	CHECK(cfg_ini_next(in) == CFG_INI_KV);
	check_str(in->val, S("a\\nb"));

	Arena a = fresh_arena();
	static const struct { Str in, want; } DECODES[] = {
		{ SC("a\\nb"),   SC("a\nb") },
		{ SC("a\\tb"),   SC("a\tb") },
		{ SC("a\\\\b"),  SC("a\\b") },
		{ SC("a\\\"b"),  SC("a\"b") },
		{ SC("a\\qb"),   SC("aqb") },   // an unknown escape keeps the byte
		{ SC("trail\\"), SC("trail\\") },
		{ SC(""),        SC("") },
	};
	for (Size i = 0; i < ARRLEN(DECODES); ++i) {
		Str got = cfg_decode(&a, DECODES[i].in);
		check_str(got, DECODES[i].want);
		if (DECODES[i].in.s != NULL) { // never grows
			CHECK(got.len <= DECODES[i].in.len);
		}
	}

	// no backslash: the very same span comes back, no copy
	Str plain = S("no escapes here");
	CHECK(cfg_decode(&a, plain).s == plain.s);
	CHECK(cfg_decode(&a, plain).len == plain.len);

	// long values, from a literal and built at runtime
	static u8 nls[LONG_DECODED];
	memset(nls, '\n', sizeof(nls));
	Str lit = S(ESC64K);
	CHECK(lit.len == 2 * LONG_DECODED);
	Str d = cfg_decode(&a, lit);
	CHECK(d.len == LONG_DECODED && d.s != lit.s);
	CHECK(memcmp(d.s, nls, LONG_DECODED) == 0);

	u8 *src = arena_array(&a, u8, 2 * LONG_DECODED);
	for (Size i = 0; i < LONG_DECODED; ++i) {
		src[2*i] = '\\';
		src[2*i+1] = 'n';
	}
	Str rt = cfg_decode(&a, (Str){ src, 2 * LONG_DECODED });
	CHECK(rt.len == LONG_DECODED);
	CHECK(memcmp(rt.s, nls, LONG_DECODED) == 0);
}

////////////// no mutation

static void
test_no_mutation(void)
{
	static char src[] =
		"# comment\n[target:x]\n\nk = \"a\\nb\"\nj: v\nlast = no newline";
	static char copy[SIZEOF(src)];
	memcpy(copy, src, SIZEOF(src));

	Arena a = fresh_arena();
	CfgIni in = { .text = { (u8 *)src, SIZEOF(src)-1 } };
	int nkv = 0;
	for (CfgIniType t = cfg_ini_next(&in); t != CFG_INI_DONE; t = cfg_ini_next(&in)) {
		CHECK(t != CFG_INI_ERR);
		if (t != CFG_INI_KV) {
			continue;
		}
		++nkv;
		(void)cfg_decode(&a, in.val); // decoding must not write back
	}
	CHECK(nkv == 3);
	CHECK(memcmp(copy, src, SIZEOF(src)) == 0);

	// ... and the value it is given stays untouched too
	static char val[] = "a\\nb\\";
	static char val_copy[SIZEOF(val)];
	memcpy(val_copy, val, SIZEOF(val));
	Str got = cfg_decode(&a, (Str){ (u8 *)val, SIZEOF(val)-1 });
	CHECK(got.s != (u8 *)val);
	check_str(got, S("a\nb\\"));
	CHECK(memcmp(val_copy, val, SIZEOF(val)) == 0);
}

////////////// line numbers

static void
test_lineno(void)
{
	// blank and comment lines count, so lineno is the file's line number
	CfgIni *in = INI("# one\n\n[general]\n\n; two\nk = v\n");
	CHECK(cfg_ini_next(in) == CFG_INI_SEC);
	CHECK(in->lineno == 3);
	check_str(in->section, S("general"));
	CHECK(cfg_ini_next(in) == CFG_INI_KV);
	CHECK(in->lineno == 6);
	CHECK(cfg_ini_next(in) == CFG_INI_DONE);
	CHECK(in->lineno == 6);

	// an error on a late line reports that line, trimmed
	in = INI("a = b\nk = v\n  \n# c\n\n\tjunk here\t\n");
	CHECK(cfg_ini_next(in) == CFG_INI_KV && in->lineno == 1);
	CHECK(cfg_ini_next(in) == CFG_INI_KV && in->lineno == 2);
	CHECK(cfg_ini_next(in) == CFG_INI_ERR);
	CHECK(in->lineno == 6);
	check_str(in->err_line, S("junk here"));
}

////////////// schema: helpers

// a target that loads: the three required keys and one password source
#define GOOD "[target:primary]\nhost = h\nuser = u\npassword_file = /p\nmaildir = /m\n"

// one byte past the astring limit, for the length checks below
static char long_astring[CFG_ASTRING_MAX + 2];

// Load the literal `text` for the target `want` from the path every case uses.
#define CLOAD(A, E, TEXT, WANT) cfg_load((A), (E), S("config.ini"), S(TEXT), S(WANT))

// A fresh arena with an error sink that captures what the loader logs on fd 2.
static Out *
eout_new(Arena *a)
{
	caplen[2] = 0;
	Out *o = out_create(a, 2, 1 << 9);
	// what the loader logs: its warnings, and the error that failed the load
	o->lvl = LOG_WARN | LOG_ERROR;
	return o;
}

// True when the captured stderr holds `needle` at least once.
static bool
cap_has(Str needle)
{
	for (Size i = 0; i + needle.len <= caplen[2]; ++i) {
		if (memcmp(cap[2] + i, needle.s, (size_t)needle.len) == 0) {
			return true;
		}
	}
	return false;
}

// A load of `text` for `want` that must fail, logging `msg` as it words it: the
// whole `config.ini:line: ...` line, or the bare message when `line` is 0, since
// that problem is about the file as a whole.
static void
check_bad(char *text, char *want, Size line, char *msg)
{
	Arena a = fresh_arena();
	Out *eout = eout_new(&a);
	CfgLoad got = cfg_load(&a, eout, S("config.ini"),
		str_from_cstr(text), str_from_cstr(want));
	CHECK(!got.ok);
	CHECK(cap_has(S("config.ini:")) == (line > 0)); // prefixed, or file-level
	CHECK(cap_has(str_from_cstr(msg)));
}
#define BAD(TEXT, LINE, MSG) check_bad((TEXT), "primary", (LINE), (MSG))

// A load of `text` for `primary` that must succeed, with the cooldown it
// resolved to: the shared key the precedence cases turn on.
static void
check_ok(char *text, i64 cooldown_ms)
{
	Arena a = fresh_arena();
	Out *eout = eout_new(&a);
	CfgLoad got = cfg_load(&a, eout, S("config.ini"),
		str_from_cstr(text), S("primary"));
	CHECK(got.ok);
	CHECK(got.tgt.cooldown_ms == cooldown_ms);
	CHECK(caplen[2] == 0); // nothing was skipped, so nothing was warned about
}

// A load of `text` that must succeed, with the `safety_net_interval` it
// resolved to: the one duration no other key's value constrains.
static void
check_dur(char *text, i64 want_ms)
{
	Arena a = fresh_arena();
	Out *eout = eout_new(&a);
	CfgLoad got = cfg_load(&a, eout, S("config.ini"),
		str_from_cstr(text), S("primary"));
	CHECK(got.ok);
	CHECK(got.tgt.safety_net_ms == want_ms);
}

////////////// schema: the shipped example

static void
test_load_example(void)
{
	static char text[1 << 16];
	FILE *f = fopen("etc/example.ini", "r");
	CHECK(f != NULL);
	if (!f) {
		return;
	}
	size_t n = fread(text, 1, sizeof(text), f);
	CHECK(!ferror(f));
	fclose(f);

	Arena a = fresh_arena();
	Out *eout = eout_new(&a);
	CfgLoad got = cfg_load(&a, eout, S("etc/example.ini"),
		(Str){ (u8 *)text, (Size)n }, S("primary"));
	CHECK(got.ok);
	CHECK(caplen[2] == 0); // the shipped example warns about nothing
	if (!got.ok) {
		return;
	}
	Target t = got.tgt;
	check_str(t.name, S("primary"));
	CHECK(t.line == 23); // its `[target:primary]` header
	check_str(t.host, S("imap.example.com"));
	check_str(t.user, S("you@example.com"));
	check_str(t.password_command,
		S("gpg -q --for-your-eyes-only --no-tty -d /home/user/.config/shiba/password.gpg"));
	CHECK(t.password_file.s == NULL); // exactly one source, the command
	CHECK(t.port == 993);
	check_str(t.mbsync_channel, S("primary"));
	check_str(t.maildir, S("/home/user/Mail/primary"));
	check_str(t.mbsync_config, S("/home/user/.mbsyncrc"));
	CHECK(t.nidle == 3);
	if (t.nidle == 3) {
		check_str(t.idle[0], S("INBOX"));
		check_str(t.idle[1], S("Junk"));
		check_str(t.idle[2], S("Lists:Announcements"));
	}
	CHECK(t.cooldown_ms == 10 * 1000); // the target's, over [general]'s 90s
	CHECK(t.safety_net_ms == 20 * 60 * 1000);
	CHECK(t.debounce_ms == 4 * 1000);
	CHECK(t.debounce_max_ms == 24 * 1000);
	CHECK(t.mbsync_timeout_ms == 10 * 60 * 1000);
	CHECK(t.retry_backoff_ms == 30 * 1000);
}

////////////// schema: one case per rule of the validation table

static void
test_load_rules(void)
{
	// a key that is not in the table
	BAD(GOOD "hostt = h\n", 6, "config.ini:6: unknown key `hostt`");
	// a target-only key in [general]
	BAD("[general]\nhost = h\n" GOOD, 2,
		"config.ini:2: `host` is only allowed in a [target:...] section");
	BAD("[general]\nca_file = /ca\n" GOOD, 2,
		"config.ini:2: `ca_file` is only allowed in a [target:...] section");
	// no section for `want`
	check_bad(GOOD, "other", 0, "unknown target `other`");
	check_bad("", "primary", 0, "unknown target `primary`"); // an empty file
	// a key before any section
	BAD("host = h\n", 1, "config.ini:1: key `host` outside any section");

	// a value written empty, for a shared, a required and an optional key
	BAD("[general]\ncooldown =\n" GOOD, 2, "config.ini:2: `cooldown` cannot be empty");
	BAD(GOOD "cooldown =\n", 6, "config.ini:6: `cooldown` cannot be empty");
	BAD(GOOD "host =\n", 6, "config.ini:6: `host` cannot be empty");
	BAD(GOOD "mbsync_config =\n", 6, "config.ini:6: `mbsync_config` cannot be empty");

	// a missing required key, always pointed at the target's own header
	BAD("[target:primary]\n\nuser = u\npassword_file = /p\nmaildir = /m\n", 1,
		"config.ini:1: target `primary`: `host` is required");
	BAD("[target:primary]\nhost = h\npassword_file = /p\nmaildir = /m\n", 1,
		"config.ini:1: target `primary`: `user` is required");
	BAD("[target:primary]\nhost = h\nuser = u\npassword_file = /p\n", 1,
		"config.ini:1: target `primary`: `maildir` is required");

	// both password sources, and neither
	BAD(GOOD "password_command = c\n", 1, "config.ini:1: target `primary`:"
		" set exactly one of `password_file` and `password_command`");
	BAD("[target:primary]\nhost = h\nuser = u\nmaildir = /m\n", 1,
		"config.ini:1: target `primary`:"
		" set exactly one of `password_file` and `password_command`");

	// a relative maildir, and a `~/` one the parser leaves to startup
	BAD(GOOD "maildir = rel\n", 6,
		"config.ini:6: target `primary`: `maildir` must be absolute or start with `~/`");
	Arena ha = fresh_arena();
	Out *he = eout_new(&ha);
	CfgLoad h = cfg_load(&ha, he, S("config.ini"),
		str_from_cstr(GOOD "maildir = ~/Mail\n"), S("primary"));
	CHECK(h.ok);
	if (h.ok) {
		check_str(h.tgt.maildir, S("~/Mail"));
	}

	// the other path-bearing keys follow the same rule, with `~/` left to startup
	BAD(GOOD "password_file = p\n", 6,
		"config.ini:6: target `primary`: `password_file` must be absolute or start with `~/`");
	BAD(GOOD "mbsync_config = c\n", 6,
		"config.ini:6: target `primary`: `mbsync_config` must be absolute or start with `~/`");
	BAD(GOOD "ca_file = ca\n", 6,
		"config.ini:6: target `primary`: `ca_file` must be absolute or start with `~/`");
	Arena pa = fresh_arena();
	Out *pe = eout_new(&pa);
	CfgLoad paths = cfg_load(&pa, pe, S("config.ini"),
		str_from_cstr(GOOD "password_file = ~/p\n"
			"mbsync_config = ~/c\nca_file = ~/ca\n"), S("primary"));
	CHECK(paths.ok);
	if (paths.ok) {
		check_str(paths.tgt.password_file, S("~/p"));
		check_str(paths.tgt.mbsync_config, S("~/c"));
		check_str(paths.tgt.ca_file, S("~/ca"));
	}

	// a control byte in a value: CR, a decoded tab, and a NUL
	BAD(GOOD "host = a\rb\n", 6, "config.ini:6: control character in `host`");
	BAD(GOOD "host = a\\tb\n", 6, "config.ini:6: control character in `host`");
	static char nul[] = "[target:primary]\nhost = a\0b\n";
	Arena a = fresh_arena();
	Out *eout = eout_new(&a);
	CfgLoad got = cfg_load(&a, eout, S("config.ini"),
		(Str){ (u8 *)nul, SIZEOF(nul) - 1 }, S("primary"));
	CHECK(!got.ok);
	CHECK(cap_has(S("[ERROR] config.ini:2: control character in `host`\n")));

	// a control byte in the target's own name
	check_bad("[target:a\tb]\nhost = h\n", "a\tb", 1,
		"config.ini:1: target `a\tb`: control character in its name");

	// a port that is not in 1..65535
	BAD(GOOD "port = 0\n", 6, "config.ini:6: target `primary`: bad port `0`");
	BAD(GOOD "port = 70000\n", 6, "config.ini:6: target `primary`: bad port `70000`");
	BAD(GOOD "port = 65536\n", 6, "config.ini:6: target `primary`: bad port `65536`");
	BAD(GOOD "port = 99a\n", 6, "config.ini:6: target `primary`: bad port `99a`");

	// a duration that is malformed, or not positive
	BAD(GOOD "debounce = 0\n", 6, "config.ini:6: target `primary`: bad duration `0`");
	BAD(GOOD "debounce = -1\n", 6, "config.ini:6: target `primary`: bad duration `-1`");
	BAD(GOOD "debounce = 5x\n", 6, "config.ini:6: target `primary`: bad duration `5x`");
	BAD(GOOD "debounce = 1e3\n", 6, "config.ini:6: target `primary`: bad duration `1e3`");
	BAD(GOOD "retry_backoff = s\n", 6,
		"config.ini:6: target `primary`: bad duration `s`");
	BAD(GOOD "retry_backoff = ms\n", 6,
		"config.ini:6: target `primary`: bad duration `ms`");
	// ... and one whose multiply would overflow
	BAD(GOOD "debounce = 9999999999999999s\n", 6, "config.ini:6: target `primary`:"
		" duration `9999999999999999s` is too large");
	BAD(GOOD "safety_net_interval = 9223372036854775807h\n", 6,
		"config.ini:6: target `primary`:"
		" duration `9223372036854775807h` is too large");
	// ... and one whose multiply fits, but whose milliseconds leave no room for
	// the clock reading a deadline adds to them
	BAD(GOOD "safety_net_interval = 9223372036854775s\n", 6,
		"config.ini:6: target `primary`:"
		" duration `9223372036854775s` is too large");

	// debounce_max below debounce, pointed at whichever of the two was written
	BAD(GOOD "debounce = 1m\n", 6, "config.ini:6: target `primary`:"
		" `debounce_max` is below `debounce`");
	BAD(GOOD "debounce_max = 1s\n", 6, "config.ini:6: target `primary`:"
		" `debounce_max` is below `debounce`");
	BAD(GOOD "debounce_max = 1s\ndebounce = 5s\n", 6, "config.ini:6: target `primary`:"
		" `debounce_max` is below `debounce`");
	BAD("[general]\ndebounce = 1m\n" GOOD, 2, "config.ini:2: target `primary`:"
		" `debounce_max` is below `debounce`");
	// an overlong or non-ASCII user is rejected before any connection is made
	static char text[2048];
	snprintf(text, sizeof(text), GOOD "user = %s\n", long_astring);
	check_bad(text, "primary", 6,
		"config.ini:6: target `primary`: `user` is too long");
	BAD(GOOD "user = u\xc3\xa4\n", 6,
		"config.ini:6: target `primary`: non-ASCII byte in `user`");

	// a leading `-` is kept verbatim, written or taken from the target's name
	a = fresh_arena();
	eout = eout_new(&a);
	got = cfg_load(&a, eout, S("config.ini"),
		S(GOOD "mbsync_channel = -D\n"), S("primary"));
	CHECK(got.ok);
	check_str(got.tgt.mbsync_channel, S("-D"));
	a = fresh_arena();
	eout = eout_new(&a);
	got = cfg_load(&a, eout, S("config.ini"),
		S("[target:-bad]\nhost = h\nuser = u\npassword_file = /p\nmaildir = /m\n"),
		S("-bad"));
	CHECK(got.ok);
	check_str(got.tgt.mbsync_channel, S("-bad"));
	check_ok(GOOD "debounce_max = 10m\n", 90 * 1000); // and above is fine
}

////////////// schema: skipped sections

static void
test_load_warnings(void)
{
	// an unknown section type is skipped with a warning, not rejected
	Arena a = fresh_arena();
	Out *eout = eout_new(&a);
	CfgLoad got = CLOAD(&a, eout, "[foo]\n" GOOD, "primary");
	CHECK(got.ok);
	CHECK(cap_has(S("[WARN]  config.ini:1:"
		" ignoring section `[foo]`: unknown section type\n")));

	// the name is verbatim, so `[ general ]` is not `[general]`
	a = fresh_arena();
	eout = eout_new(&a);
	got = CLOAD(&a, eout, "[ general ]\n" GOOD, "primary");
	CHECK(got.ok);
	CHECK(cap_has(S("config.ini:1: ignoring section `[ general ]`: unknown section type\n")));

	// a target that can never be selected
	a = fresh_arena();
	eout = eout_new(&a);
	got = CLOAD(&a, eout, "[target:]\n" GOOD, "primary");
	CHECK(got.ok);
	CHECK(cap_has(S("config.ini:1: ignoring section `[target:]`: empty target name\n")));

	a = fresh_arena();
	eout = eout_new(&a);
	got = CLOAD(&a, eout, "[target:a/b]\n" GOOD, "primary");
	CHECK(got.ok);
	CHECK(cap_has(S("config.ini:1: ignoring section `[target:a/b]`:"
		" target name cannot contain `/`\n")));

	// the warning names the line it was found on
	a = fresh_arena();
	eout = eout_new(&a);
	got = CLOAD(&a, eout, "# a comment\n\n[foo]\n" GOOD, "primary");
	CHECK(got.ok);
	CHECK(cap_has(S("config.ini:3: ignoring section `[foo]`: unknown section type\n")));
}

static void
test_load_skips(void)
{
	// another target is skipped silently, so its keys are never validated:
	// nonsense keys, empty values and bad values are all fine there
	check_ok("[target:other]\nhostt = 1\nhost =\nport = 0\nidle =\n"
		"debounce = 5x\n" GOOD, 90 * 1000);
	// ... and, being invisible, it may repeat as often as it likes
	check_ok("[target:other]\nhost = a\n[target:other]\nhost = b\n" GOOD, 90 * 1000);

	// a key in a foreign target does not reach ours
	Arena a = fresh_arena();
	Out *eout = eout_new(&a);
	CfgLoad got = CLOAD(&a, eout, "[target:other]\nhost = other\nhost = other2\n"
		GOOD, "primary");
	CHECK(got.ok);
	check_str(got.tgt.host, S("h"));
	CHECK(caplen[2] == 0);

	// a nameless `[]`, a header with text after it and a bare word are
	// malformed, and the message names the line by number and nothing else:
	// the line can hold a mistyped password source
	BAD("[]\n", 1, "config.ini:1: cannot parse this line\n");
	BAD("[x\n", 1, "config.ini:1: cannot parse this line\n");
	BAD("[x] junk\n", 1, "config.ini:1: cannot parse this line\n");
	BAD("bare word\n", 1, "config.ini:1: cannot parse this line\n");
	BAD(GOOD "= x\n", 6, "config.ini:6: cannot parse this line\n");
	BAD("password_command gpg -d SECRET.gpg\n", 1,
		"config.ini:1: cannot parse this line\n");
	CHECK(!cap_has(S("SECRET")));
}

////////////// schema: precedence and repeats

static void
test_load_precedence(void)
{
	// general only, target only, target over general, and general after the
	// target: the target's own slot always wins
	check_ok("[general]\ncooldown = 7s\n" GOOD, 7 * 1000);
	check_ok(GOOD "cooldown = 7s\n", 7 * 1000);
	check_ok("[general]\ncooldown = 7s\n" GOOD "cooldown = 9s\n", 9 * 1000);
	check_ok(GOOD "cooldown = 9s\n[general]\ncooldown = 7s\n", 9 * 1000);

	// a repeated key wins; a second matching header starts a new section and
	// inherits nothing from the first
	check_ok(GOOD "cooldown = 3s\ncooldown = 7s\n", 7 * 1000);
	BAD(GOOD "[target:primary]\nhost = other\n", 6,
		"config.ini:6: target `primary`: `user` is required");
	BAD(GOOD "[target:primary]\nhost = other\nuser = u\nmaildir = /m\n", 6,
		"config.ini:6: target `primary`:"
		" set exactly one of `password_file` and `password_command`");
	static char TWICE[] =
		"[target:primary]\nhost = first\nuser = u\n"
		"password_file = /p\nmaildir = /m\ncooldown = 3s\n"
		"[target:primary]\nhost = last\nuser = u\n"
		"password_file = /q\nmaildir = /m\ncooldown = 7s\n";
	check_ok(TWICE, 7 * 1000);
	{
		Arena a = fresh_arena();
		Out *eout = eout_new(&a);
		CfgLoad got = CLOAD(&a, eout, TWICE, "primary");
		CHECK(got.ok);
		check_str(got.tgt.host, S("last"));
		check_str(got.tgt.password_file, S("/q"));
	}
	check_ok("[general]\ncooldown = 3s\n[general]\ncooldown = 7s\n" GOOD, 7 * 1000);
	// a value the target overrides is not kept, so it is not validated either
	check_ok("[general]\ncooldown =\n" GOOD "cooldown = 7s\n", 7 * 1000);
	check_ok("[general]\ncooldown = 5x\n" GOOD "cooldown = 7s\n", 7 * 1000);
	// ... and it is the line of the winner that an error points at
	BAD(GOOD "cooldown = 3s\ncooldown = 7x\n", 7,
		"config.ini:7: target `primary`: bad duration `7x`");

	// the section keyword is case-insensitive, the key names too
	check_ok("[GENERAL]\ncooldown = 7s\n" GOOD, 7 * 1000);
	check_ok("[general]\nCooldown = 7s\n" GOOD, 7 * 1000);
	check_ok("[general]\nCOOLDOWN = 7s\n" GOOD, 7 * 1000);

	// defaults when neither section writes anything: the configured default
	// duration values in milliseconds, set rather than parsed, which is what
	// these constants pin
	Arena a = fresh_arena();
	Out *eout = eout_new(&a);
	CfgLoad got = CLOAD(&a, eout, GOOD, "primary");
	CHECK(got.ok);
	CHECK(got.tgt.safety_net_ms == 20 * 60 * 1000);
	CHECK(got.tgt.debounce_ms == 4 * 1000);
	CHECK(got.tgt.debounce_max_ms == 24 * 1000);
	CHECK(got.tgt.cooldown_ms == 90 * 1000);
	CHECK(got.tgt.mbsync_timeout_ms == 10 * 60 * 1000);
	CHECK(got.tgt.retry_backoff_ms == 30 * 1000);
	CHECK(got.tgt.port == 993);
	CHECK(got.tgt.nidle == 1);
	if (got.tgt.nidle == 1) {
		check_str(got.tgt.idle[0], S("INBOX"));
	}
	check_str(got.tgt.mbsync_channel, S("primary")); // the target's own name
	CHECK(got.tgt.mbsync_config.s == NULL);         // no -c
	CHECK(got.tgt.ca_file.s == NULL);               // empty means the system roots
	CHECK(got.tgt.password_command.s == NULL);
	CHECK(got.tgt.lock_dir.s == NULL);              // the caller builds the default
}

////////////// schema: names

static void
test_load_names(void)
{
	// a name is exact, unlike a keyword: `Disroot` is found by `Disroot` only
	static char DISROOT[] =
		"[target:Disroot]\nhost = h\nuser = u\npassword_file = /p\nmaildir = /m\n";
	Arena a = fresh_arena();
	Out *eout = eout_new(&a);
	CfgLoad got = cfg_load(&a, eout, S("config.ini"), S(DISROOT), S("Disroot"));
	CHECK(got.ok);
	check_str(got.tgt.name, S("Disroot"));
	check_str(got.tgt.mbsync_channel, S("Disroot")); // as written, for mbsync
	check_bad(DISROOT, "disroot", 0, "unknown target `disroot`");

	// the `target:` keyword itself is case-insensitive
	a = fresh_arena();
	eout = eout_new(&a);
	got = cfg_load(&a, eout, S("config.ini"), S("[TARGET:x]\nhost = h\nuser = u\n"
		"password_file = /p\nmaildir = /m\n"), S("x"));
	CHECK(got.ok);
	check_str(got.tgt.name, S("x"));

	// but the name after it is not
	check_bad("[target:x]\nhost = h\nuser = u\npassword_file = /p\nmaildir = /m\n",
		"X", 0, "unknown target `X`");
	// an empty name cannot be selected either
	check_bad(GOOD, "", 0, "unknown target ``");
}

////////////// schema: values

static void
test_load_values(void)
{
	// a key name is a keyword, so its case does not matter
	Arena a = fresh_arena();
	Out *eout = eout_new(&a);
	CfgLoad got = CLOAD(&a, eout, "[target:primary]\nHOST = h\nUser = u\n"
		"PASSWORD_file = /p\nMaildir = /m\n", "primary");
	CHECK(got.ok);
	check_str(got.tgt.host, S("h"));
	check_str(got.tgt.user, S("u"));
	check_str(got.tgt.password_file, S("/p"));
	check_str(got.tgt.maildir, S("/m"));

	// ca_file is target-only; an empty value keeps the system roots
	a = fresh_arena();
	eout = eout_new(&a);
	got = CLOAD(&a, eout, GOOD "ca_file = /ca/bundle.pem\n", "primary");
	CHECK(got.ok);
	check_str(got.tgt.ca_file, S("/ca/bundle.pem"));
	a = fresh_arena();
	eout = eout_new(&a);
	got = CLOAD(&a, eout, GOOD "ca_file =\n", "primary");
	CHECK(got.ok);
	check_str(got.tgt.ca_file, S(""));

	// quoting and escapes reach the target decoded, and a value with no
	// backslash is the span the parser found, with no copy at all
	static char text[] = "[target:primary]\nhost = h\nuser = u\n"
		"password_command = a\\\"b\\\\c\nmaildir = /m\n";
	a = fresh_arena();
	eout = eout_new(&a);
	got = cfg_load(&a, eout, S("config.ini"), S(text), S("primary"));
	CHECK(got.ok);
	check_str(got.tgt.password_command, S("a\"b\\c"));
	CHECK(got.tgt.password_command.s != (u8 *)text);
	CHECK(got.tgt.host.s == (u8 *)(strstr(text, "host = h") + 7));

	// the quotes around a value are the parser's, the blanks inside are kept
	a = fresh_arena();
	eout = eout_new(&a);
	got = CLOAD(&a, eout, GOOD "host = \"a b\"\n", "primary");
	CHECK(got.ok);
	check_str(got.tgt.host, S("a b"));
	a = fresh_arena();
	eout = eout_new(&a);
	got = CLOAD(&a, eout, GOOD "host = a\"b\n", "primary");
	CHECK(got.ok);
	check_str(got.tgt.host, S("a\"b"));
	// ... and an escaped quote inside a quoted value decodes to one quote
	a = fresh_arena();
	eout = eout_new(&a);
	got = CLOAD(&a, eout, GOOD "host = \"a\\\"b\"\n", "primary");
	CHECK(got.ok);
	check_str(got.tgt.host, S("a\"b"));

	// lock_dir is shared, so the target wins over [general]
	a = fresh_arena();
	eout = eout_new(&a);
	got = CLOAD(&a, eout, "[general]\nlock_dir = /g\n" GOOD "lock_dir = /t\n",
		"primary");
	CHECK(got.ok);
	check_str(got.tgt.lock_dir, S("/t"));
	a = fresh_arena();
	eout = eout_new(&a);
	got = CLOAD(&a, eout, "[general]\nlock_dir = /g\n" GOOD, "primary");
	CHECK(got.ok);
	check_str(got.tgt.lock_dir, S("/g"));

	// a relative lock_dir is rejected, but `~/` is kept for later expansion
	BAD(GOOD "lock_dir = rel\n", 6, "config.ini:6: target `primary`: "
		"`lock_dir` must be absolute or start with `~/`");
	a = fresh_arena();
	eout = eout_new(&a);
	got = CLOAD(&a, eout, GOOD "lock_dir = ~/x\n", "primary");
	CHECK(got.ok);
	check_str(got.tgt.lock_dir, S("~/x"));

	// a decoded `\t` is a control byte, and so is a decoded `\n`
	BAD(GOOD "host = a\\tb\n", 6, "config.ini:6: control character in `host`");
	BAD(GOOD "user = a\\nb\n", 6, "config.ini:6: control character in `user`");

	// an empty value is rejected for every key but `ca_file`
	BAD(GOOD "port =\n", 6, "config.ini:6: `port` cannot be empty");
	BAD(GOOD "idle =\n", 6, "config.ini:6: `idle` cannot be empty");
	BAD(GOOD "user =\n", 6, "config.ini:6: `user` cannot be empty");
	BAD(GOOD "maildir =\n", 6, "config.ini:6: `maildir` cannot be empty");
	BAD(GOOD "password_command =\n", 6, "config.ini:6: `password_command` cannot be empty");
	BAD(GOOD "mbsync_channel =\n", 6, "config.ini:6: `mbsync_channel` cannot be empty");
	BAD(GOOD "lock_dir =\n", 6, "config.ini:6: `lock_dir` cannot be empty");
	BAD(GOOD "host = \"\"\n", 6, "config.ini:6: `host` cannot be empty");
}

////////////// schema: durations

static void
test_load_durations(void)
{
	// a plain integer is seconds, and the suffix is case-insensitive
	check_dur(GOOD "safety_net_interval = 2\n", 2 * 1000);
	check_dur(GOOD "safety_net_interval = 2s\n", 2 * 1000);
	check_dur(GOOD "safety_net_interval = 2S\n", 2 * 1000);
	check_dur(GOOD "safety_net_interval = 2m\n", 2 * 60 * 1000);
	check_dur(GOOD "safety_net_interval = 2M\n", 2 * 60 * 1000);
	check_dur(GOOD "safety_net_interval = 2h\n", 2 * 60 * 60 * 1000);
	check_dur(GOOD "safety_net_interval = 2H\n", 2 * 60 * 60 * 1000);
	check_dur(GOOD "safety_net_interval = +2\n", 2 * 1000); // str_to_i64's sign
	check_dur(GOOD "safety_net_interval = 250ms\n", 250);
	check_dur(GOOD "safety_net_interval = 2MS\n", 2);
	check_dur(GOOD "safety_net_interval = +2ms\n", 2);
	// each of the six shared keys is one
	Arena a = fresh_arena();
	Out *eout = eout_new(&a);
	CfgLoad got = CLOAD(&a, eout, GOOD "safety_net_interval = 7h\n"
		"debounce = 5\ndebounce_max = 6\ncooldown = 7m\n"
		"mbsync_timeout = 8h\nretry_backoff = 9s\n", "primary");
	CHECK(got.ok);
	CHECK(got.tgt.safety_net_ms == 7 * 60 * 60 * 1000);
	CHECK(got.tgt.debounce_ms == 5 * 1000);
	CHECK(got.tgt.debounce_max_ms == 6 * 1000);
	CHECK(got.tgt.cooldown_ms == 7 * 60 * 1000);
	CHECK(got.tgt.mbsync_timeout_ms == 8 * 60 * 60 * 1000);
	CHECK(got.tgt.retry_backoff_ms == 9 * 1000);
}

////////////// schema: idle

static void
test_load_idle(void)
{
	// each entry is trimmed, and a colon is part of a mailbox name
	Arena a = fresh_arena();
	Out *eout = eout_new(&a);
	CfgLoad got = CLOAD(&a, eout, GOOD "idle = INBOX , Junk , Lists:Announcements \n",
		"primary");
	CHECK(got.ok);
	CHECK(got.tgt.nidle == 3);
	if (got.ok && got.tgt.nidle == 3) {
		check_str(got.tgt.idle[0], S("INBOX"));
		check_str(got.tgt.idle[1], S("Junk"));
		check_str(got.tgt.idle[2], S("Lists:Announcements"));
	}

	// a comma cannot be escaped, so `a\,b` is two mailboxes
	a = fresh_arena();
	eout = eout_new(&a);
	got = CLOAD(&a, eout, GOOD "idle = a\\,b\n", "primary");
	CHECK(got.ok);
	CHECK(got.tgt.nidle == 2);
	if (got.ok && got.tgt.nidle == 2) {
		check_str(got.tgt.idle[0], S("a"));
		check_str(got.tgt.idle[1], S("b"));
	}

	// mbsync and the server agree on a mailbox name, so `inbox` is not `INBOX`
	a = fresh_arena();
	eout = eout_new(&a);
	got = CLOAD(&a, eout, GOOD "idle = inbox,INBOX\n", "primary");
	CHECK(got.ok);
	CHECK(got.tgt.nidle == 2);

	// an empty entry, wherever it is, and a repeated mailbox
	BAD(GOOD "idle = INBOX,\n", 6, "config.ini:6: target `primary`: empty `idle` entry");
	BAD(GOOD "idle = ,INBOX\n", 6, "config.ini:6: target `primary`: empty `idle` entry");
	BAD(GOOD "idle = INBOX,,Junk\n", 6,
		"config.ini:6: target `primary`: empty `idle` entry");
	BAD(GOOD "idle = ,\n", 6, "config.ini:6: target `primary`: empty `idle` entry");
	BAD(GOOD "idle = \" \"\n", 6, "config.ini:6: target `primary`: empty `idle` entry");
	BAD(GOOD "idle = INBOX,INBOX\n", 6,
		"config.ini:6: target `primary`: duplicate mailbox `INBOX`");
	BAD(GOOD "idle = Junk,a,Junk\n", 6,
		"config.ini:6: target `primary`: duplicate mailbox `Junk`");

	// each entry has the same astring limits as `user`
	static char text[2048];
	snprintf(text, sizeof(text), GOOD "idle = %s\n", long_astring);
	check_bad(text, "primary", 6,
		"config.ini:6: target `primary`: `idle` entry is too long");
	BAD(GOOD "idle = INBOX,\xc3\xa4\n", 6,
		"config.ini:6: target `primary`: non-ASCII byte in `idle`");
}

////////////// schema: what an error is logged as

static void
test_load_msg(void)
{
	// the prefix is the path, the line and the `: ` that closes it, and the
	// message follows it on the same log line
	Arena a = fresh_arena();
	Out *eout = eout_new(&a);
	CfgLoad got = cfg_load(&a, eout, S("/etc/shiba.ini"),
		S(GOOD "hostt = h\n"), S("primary"));
	CHECK(!got.ok);
	CHECK(cap_has(S("[ERROR] /etc/shiba.ini:6: unknown key `hostt`\n")));

	// a message of several pieces is one piece of text
	a = fresh_arena();
	eout = eout_new(&a);
	got = CLOAD(&a, eout, GOOD "port = 0\n", "primary");
	CHECK(!got.ok);
	CHECK(cap_has(S("[ERROR] config.ini:6: target `primary`: bad port `0`\n")));

	// a line of 0 is about the file as a whole, so it has no prefix at all
	a = fresh_arena();
	eout = eout_new(&a);
	got = CLOAD(&a, eout, GOOD, "other");
	CHECK(!got.ok);
	CHECK(cap_has(S("[ERROR] unknown target `other`\n")));
	CHECK(!cap_has(S("config.ini:")));

	// the log level is the user's: a failed load is [ERROR], and with that level
	// off the message is not written at all
	a = fresh_arena();
	eout = eout_new(&a);
	eout->lvl = LOG_WARN;
	got = CLOAD(&a, eout, GOOD "hostt = h\n", "primary");
	CHECK(!got.ok);
	CHECK(caplen[2] == 0);
	CHECK(eout->lvl == LOG_WARN);

	// and a warning is the same text at its own level
	a = fresh_arena();
	eout = eout_new(&a);
	got = CLOAD(&a, eout, "[foo]\n" GOOD, "primary");
	CHECK(got.ok);
	CHECK(cap_has(S("[WARN]  config.ini:1: ignoring section `[foo]`:"
		" unknown section type\n")));
}

////////////// schema: line numbers of the errors

static void
test_load_lines(void)
{
	// the line is the file's, comments and blanks included, and a missing key
	// points at the target's own header
	check_bad("\n# a comment\n[target:x]\n", "x", 3,
		"config.ini:3: target `x`: `host` is required");
	check_bad("\n# a comment\n[target:x]\nhost = h\n", "x", 3,
		"config.ini:3: target `x`: `user` is required");
	// a bad value points at its own line
	check_bad("[target:x]\nhost = h\nuser = u\npassword_file = /p\nmaildir = /m\n"
		"port = 0\n", "x", 6, "config.ini:6: target `x`: bad port `0`");
	// ... even when the value came from [general]
	BAD(GOOD "[general]\ndebounce = 5x\n", 7,
		"config.ini:7: target `primary`: bad duration `5x`");

	// a load that succeeds still records the header line it came from
	Arena a = fresh_arena();
	Out *eout = eout_new(&a);
	CfgLoad got = CLOAD(&a, eout, "\n" GOOD, "primary");
	CHECK(got.ok);
	CHECK(got.tgt.line == 2);
}

int
main(void)
{
	memset(long_astring, 'a', CFG_ASTRING_MAX + 1);
	long_astring[CFG_ASTRING_MAX + 1] = '\0';
	test_split();
	test_sections();
	test_kv();
	test_quoting();
	test_escapes();
	test_no_mutation();
	test_lineno();
	test_load_example();
	test_load_rules();
	test_load_warnings();
	test_load_skips();
	test_load_precedence();
	test_load_names();
	test_load_values();
	test_load_durations();
	test_load_idle();
	test_load_msg();
	test_load_lines();

	if (failures) {
		fprintf(stderr, "%d tests, %d failed\n", checks, failures);
		return 1;
	}
	return 0;
}
