// AFL++ entry point for the config parser and schema:
// `make -f etc/dev.mk fuzz`, which builds this with afl-clang-fast and runs it
// in persistent mode, so `main` at the bottom is a loop over the test cases
// rather than a one-shot driver.
#include "../core.c"
#include "../config.c"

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

// the fuzzer calls the platform, and oom() is on the arena's path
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

// The schema allocates from its text: at worst one `Str` per `idle` comma, and
// one message per section it warns about, so the arena has to hold several
// times the largest input. The Makefile's `-G` must not ask for more than
// `MAX_IN`, since the loop drops anything longer.
enum { ARENA_SIZE = 1 << 23, MAX_IN = 1 << 16 };
static u8 mem[ARENA_SIZE];
static u8 copy[MAX_IN];

// every span the parser hands out must lie inside the text it was given, and no
// span may be longer than that text
static void
check_span(u8 *beg, Size len, Str s)
{
	assert(s.len >= 0 && s.len <= len);
	assert(s.s == NULL || (s.s >= beg && (s.s - beg) + s.len <= len));
}

// Everything a loaded target must hold, whatever the bytes were. The defaults
// are set, not parsed, so every one of them is here too.
static void
check_target(CfgLoad got)
{
	assert(got.tgt.host.s != NULL && got.tgt.host.len > 0);
	assert(got.tgt.user.s != NULL);
	assert(got.tgt.maildir.s != NULL && got.tgt.maildir.len > 0);
	assert(got.tgt.mbsync_channel.s != NULL);
	assert((got.tgt.password_file.s != NULL) != (got.tgt.password_command.s != NULL));
	assert(got.tgt.port != 0 && got.tgt.port <= 65535);
	assert(got.tgt.nidle > 0 && got.tgt.idle != NULL);
	for (Size i = 0; i < got.tgt.nidle; ++i) {
		assert(got.tgt.idle[i].len > 0);
	}
	assert(got.tgt.safety_net_ms > 0 && got.tgt.cooldown_ms > 0);
	assert(got.tgt.debounce_ms > 0 && got.tgt.debounce_max_ms >= got.tgt.debounce_ms);
	assert(got.tgt.mbsync_timeout_ms > 0 && got.tgt.retry_backoff_ms > 0);
}

static void
fuzz_one(const u8 *data, size_t size)
{
	Arena a = arena_create(mem, SIZEOF(mem));
	Size len = (Size)size;
	Str text = { arena_array(&a, u8, len), len };
	memcpy(text.s, data, size);
	memcpy(copy, data, size); // neither pass may write to its input

	CfgIni in = { .text = text };
	Str found = {0}; // the name of the first `[target:...]` the text holds
	Size iters = 0;
	for (CfgIniType t = cfg_ini_next(&in); t != CFG_INI_DONE; t = cfg_ini_next(&in)) {
		// a call that does not consume would spin here instead of failing
		assert(++iters <= len);
		check_span(text.s, len, in.section);
		check_span(text.s, len, in.err_line);
		if (t == CFG_INI_ERR) {
			assert(in.lineno > 0);
			break;
		}
		if (t == CFG_INI_SEC && found.s == NULL &&
		    str_match(in.section, S("target:"), STR_PREFIX | STR_NOCASE) &&
		    in.section.len > SIZEOF("target:") - 1) {
			found = str_shave(in.section, SIZEOF("target:") - 1, STR_HEAD);
		}
		check_span(text.s, len, in.key);
		check_span(text.s, len, in.val);
		// the schema keeps its values decoded, so that path is fuzzed too
		Str d = cfg_decode(&a, in.val);
		assert(d.len <= in.val.len);
		if (d.s != in.val.s) {
			assert(d.s >= mem && d.s + d.len <= mem + ARENA_SIZE);
		}
	}

	// the whole schema over the same text. Warnings and errors are logged, but
	// the sink cannot write, so `out_flush` makes no platform call at all.
	Out *eout = out_create(&a, -1, 64);
	eout->lvl = LOG_WARN;

	// A name the input spells itself, so that the found path is the common one,
	// else the input's first line, cut short so that both a name that matches
	// and one that does not are reachable.
	Str want = found.s ? found
		: str_grab(text, MIN(str_index(text, '\n', STR_ENDEX), 16), STR_HEAD);
	CfgLoad got = cfg_load(&a, eout, S("config.ini"), text, want);
	if (got.ok) {
		check_target(got);
	}

	// and once more with a fixed name, which the input usually does not spell
	got = cfg_load(&a, eout, S("config.ini"), text, S("x"));
	if (got.ok) {
		check_target(got);
	}

	assert(memcmp(copy, text.s, size) == 0);
}

// Persistent mode: the same process takes every test case, so nothing may be
// left behind between them but the arena, which `fuzz_one` creates and drops.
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
			continue; // more than the arena holds the schema over
		}
		fuzz_one(buf, len);
	}
	return 0;
}
