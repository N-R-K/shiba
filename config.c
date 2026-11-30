// shiba configuration. Included by shiba.c after core.c, never compiled on its
// own. The INI parser is here; the schema that reads it and the target it
// produces sit next to it under their own banner.
//
// The parser only narrows spans over the text it is given: it never writes,
// never allocates, never copies and never assumes a NUL. Keys, section names
// and values come back as written, so case folding and escape decoding are the
// schema's business.

//////////////////// INI parser

typedef enum {
	CFG_INI_ERR = -1, // malformed; see err_line and lineno
	CFG_INI_DONE,
	CFG_INI_SEC,      // a section header; see section
	CFG_INI_KV,       // a key and a value; see key and val
} CfgIniType;

typedef struct {
	Str  text;     // what is left to read
	Str  section;  // the current section, without its brackets
	Str  key, val; // the last key and value, as written
	Str  err_line; // the line being read; meaningful on CFG_INI_ERR
	Size lineno;
} CfgIni;

static CfgIniType
cfg_ini_next(CfgIni *in)
{
	static const Str blanks = SC(" \t");
	in->key = in->val = in->err_line = (Str){0};
	while (in->text.len > 0) {
		++in->lineno;
		// one line: up to the first `\n`, or the rest. A `\r` is data, as
		// are NUL and any other byte
		Size nl = str_endex(in->text, '\n');
		Str line = str_grab_head(in->text, nl);
		in->text = str_shave_head(in->text, MIN(nl + 1, in->text.len));
		line = str_trim(line, blanks);
		if (line.len == 0) {
			continue; // blank line
		}
		in->err_line = line;

		if (str_match(line, S(";"), STR_MATCH_PREFIX) ||
		    str_match(line, S("#"), STR_MATCH_PREFIX)) {
			continue; // comment, whole lines only
		} else if (str_match(line, S("["), STR_MATCH_PREFIX)) {
			// `[x`, `[]` and `[x] junk` are malformed; the name is kept
			// verbatim, so it may hold a NUL or a `:`
			if (!str_match(line, S("]"), STR_MATCH_SUFFIX) || line.len < 3) {
				return CFG_INI_ERR;
			}
			in->section = str_grab_head(str_shave_head(line, 1), line.len - 2);
			return CFG_INI_SEC;
		}

		// the first separator wins, so a value may hold `=` and `:`
		Size sep = str_endex_set(line, S("=:"));
		if (sep == line.len) {
			return CFG_INI_ERR; // not a key/value line
		}
		Str key = str_trim_end(str_grab_head(line, sep), blanks);
		if (key.len == 0) {
			return CFG_INI_ERR; // empty key
		}
		Str val = str_trim_start(str_shave_head(line, sep + 1), blanks);
		// unquoting is span arithmetic, and only the outer quotes
		if (val.len >= 2 && str_match(val, S("\""), STR_MATCH_PREFIX) &&
		    str_match(val, S("\""), STR_MATCH_SUFFIX)) {
			val = str_grab_head(str_shave_head(val, 1), val.len - 2);
		}
		in->key = key;
		in->val = val;
		return CFG_INI_KV;
	}
	return CFG_INI_DONE;
}


//////////////////// Escapes

// Decode the `\n \t \\ \"` escapes of a value the schema keeps. A value
// without a backslash is returned unchanged, without a copy.
static Str
cfg_decode(Arena *a, Str s)
{
	if (str_index(s, '\\') < 0) {
		return s;
	}
	// decoding never grows, so one byte of arena for each byte of input is
	// the bound
	Str ret = { arena_array(a, u8, s.len), 0 };
	for (Size i = 0; i < s.len; ++i) {
		u8 ch = s.s[i];
		if (ch != '\\' || i + 1 == s.len) {
			ret.s[ret.len++] = ch; // a lone trailing backslash is data
			continue;
		}
		switch (s.s[++i]) {
		case 'n':  ch = '\n'; break;
		case 't':  ch = '\t'; break;
		default:   ch = s.s[i]; break; // `\\`, `\"` and any other `\X`
		}
		ret.s[ret.len++] = ch;
	}
	return ret;
}


//////////////////// Schema

// The keys of the file, in groups: the shared ones come first, which `[general]`
// and any target may set, then the ones only a target may. CFG_KEYS holds one
// row per key, in this same order, and is indexed by it.
typedef enum {
	K_SAFETY_NET, K_DEBOUNCE, K_DEBOUNCE_MAX, K_COOLDOWN, K_MBSYNC_TIMEOUT,
	K_RETRY_BACKOFF, K_LOCK_DIR, // shared, allowed in [general] and a target
	K_HOST, K_USER, K_PASSWORD_FILE, K_PASSWORD_COMMAND, K_PORT,
	K_MBSYNC_CHANNEL, K_MAILDIR, K_IDLE, K_MBSYNC_CONFIG, K_CA_FILE, // target only
	K_COUNT
} CfgKey;

typedef struct {
	Str    name;
	CfgKey key;
	bool   shared;
} CfgKeyInfo;

static const CfgKeyInfo CFG_KEYS[] = {
	{ SC("safety_net_interval"), K_SAFETY_NET,       true  },
	{ SC("debounce"),            K_DEBOUNCE,         true  },
	{ SC("debounce_max"),        K_DEBOUNCE_MAX,     true  },
	{ SC("cooldown"),            K_COOLDOWN,         true  },
	{ SC("mbsync_timeout"),      K_MBSYNC_TIMEOUT,   true  },
	{ SC("retry_backoff"),       K_RETRY_BACKOFF,    true  },
	{ SC("lock_dir"),            K_LOCK_DIR,         true  },
	{ SC("host"),                K_HOST,             false },
	{ SC("user"),                K_USER,             false },
	{ SC("password_file"),       K_PASSWORD_FILE,    false },
	{ SC("password_command"),    K_PASSWORD_COMMAND, false },
	{ SC("port"),                K_PORT,             false },
	{ SC("mbsync_channel"),      K_MBSYNC_CHANNEL,   false },
	{ SC("maildir"),             K_MAILDIR,          false },
	{ SC("idle"),                K_IDLE,             false },
	{ SC("mbsync_config"),       K_MBSYNC_CONFIG,    false },
	{ SC("ca_file"),             K_CA_FILE,          false },
};
_Static_assert(ARRLEN(CFG_KEYS) == (Size)K_COUNT, "one CFG_KEYS row per key");

// The key `name` is, case-insensitively; K_COUNT when it is not a key at all.
static CfgKey
cfg_key(Str name)
{
	for (Size i = 0; i < ARRLEN(CFG_KEYS); ++i) {
		if (str_nocase_eq(name, CFG_KEYS[i].name)) {
			return CFG_KEYS[i].key;
		}
	}
	return K_COUNT;
}

// The value one key holds: a null `val.s` means no section wrote it, a non-null
// one with `len` 0 means it was written empty. `line` is the line of the
// occurrence that won.
typedef struct { Str val; Size line; } CfgVal;
typedef struct { CfgVal v[K_COUNT]; } CfgRead;

// One target, resolved.
typedef struct {
	Str  name;               // the section's name, exactly as written
	Size line;               // its `[target:...]` header
	Str  host, user;
	Str  password_file, password_command; // exactly one of the two
	Str  mbsync_channel, mbsync_config, maildir, ca_file;
	Str  lock_dir;           // null when unset; the caller applies the default
	Str *idle; Size nidle;   // at least INBOX
	u16  port;               // 993 when unset
	i64  safety_net_ms, debounce_ms, debounce_max_ms, cooldown_ms;
	i64  mbsync_timeout_ms, retry_backoff_ms;
} Target;

// Read `text`, merge [general] with the section named `want`, apply the defaults
// and validate. `ok` is false when the file or the target is bad, in which case
// the reason has already been logged; warnings go to `eout` too, and do not stop
// the load.
typedef struct {
	bool   ok;
	Target tgt;
} CfgLoad;
static CfgLoad cfg_load(Arena *a, Out *eout, Str path, Str text, Str want);
static CfgLoad cfg_finalize(Arena *a, Out *eout, Str path, CfgRead *gen, CfgRead *tgt,
                            Size tgt_line, Str want);

// Every error about one target opens with it.
#define CFG_TGT(NAME) S("target `"), (NAME), S("`: ")

// Log `path:line: msg...` at `lvl`; a `line` of 0 means the problem is about the
// file as a whole and gets no prefix, and `str_from_i64` prints the number. The
// pieces go straight into the buffered log, which already is the buffer: writing
// is concatenation, so none of this is built in a buffer of our own first.
static void
cfg_log(Out *eout, LogLVL lvl, Str path, Size line, Str *sv, Size n)
{
	u8 number[24];
	LOG_BLOCK(eout, lvl) {
		if (line > 0) { // `path:line: `
			out_str(eout, path);
			out_str(eout, S(":"));
			out_str(eout, str_from_i64(number, SIZEOF(number), line));
			out_str(eout, S(": "));
		}
		for (Size i = 0; i < n; ++i) {
			out_str(eout, sv[i]);
		}
	}
}

// An error stops the load, so the failed result carries nothing: the reason has
// been logged, and the caller only has to know that the load failed.
static CfgLoad
cfg_fail(Out *eout, Str path, Size line, Str *sv, Size n)
{
	CfgLoad ret = {0};
	cfg_log(eout, LOG_ERROR, path, line, sv, n);
	return ret;
}

// the variadic macros are defined below their functions, so that the definitions
// themselves are not expanded
#define cfg_log(O, L, P, LN, ...) cfg_log((O), (L), (P), (LN), \
	(Str []){ __VA_ARGS__ }, ARRLEN((Str []){ __VA_ARGS__ }))
#define cfg_fail(O, P, L, ...) cfg_fail((O), (P), (L), \
	(Str []){ __VA_ARGS__ }, ARRLEN((Str []){ __VA_ARGS__ }))

// A duration: digits with an optional case-insensitive `s`, `m` or `h` suffix,
// positive, multiplied into milliseconds. `res` tells the two failures apart,
// since they are worded differently.
typedef enum {
	DUR_OK,
	DUR_BAD, // malformed, or not positive
	DUR_BIG, // its milliseconds would not fit a deadline; see DUR_MS_MAX
} DurRes;
typedef struct {
	DurRes res;
	i64    ms;
} Dur;

// A duration is used as a relative deadline, `now + ms`, where `now` is a
// monotonic millisecond count. Half the i64 range is therefore the most a
// duration may be: no such sum can overflow while `now` is below the other
// half, which a clock reading never comes close to. A config that says
// `9223372036854775s` is one line, though, and it would wrap the sum negative.
static const i64 DUR_MS_MAX = INT64_MAX / 2;
// A LOGIN astring has to fit the escaped command buffer of one connection.
enum { CFG_ASTRING_MAX = 1024 };

static Dur
cfg_duration(Str s)
{
	Dur ret = {0};
	i64 mult = 1000; // plain digits are seconds
	if (str_match(s, S("s"), STR_MATCH_SUFFIX | STR_MATCH_NOCASE)) {
		s = str_shave_tail(s, 1); mult = 1000;
	} else if (str_match(s, S("m"), STR_MATCH_SUFFIX | STR_MATCH_NOCASE)) {
		s = str_shave_tail(s, 1); mult = 60 * 1000;
	} else if (str_match(s, S("h"), STR_MATCH_SUFFIX | STR_MATCH_NOCASE)) {
		s = str_shave_tail(s, 1); mult = 60 * 60 * 1000;
	}
	I64Read n = str_to_i64(s);
	if (!n.ok || n.n <= 0) {
		ret.res = DUR_BAD;
	} else if (n.n > DUR_MS_MAX / mult) {
		ret.res = DUR_BIG;
	} else {
		ret.ms = n.n * mult;
	}
	return ret;
}

// Where a duration goes. Only the shared keys are durations.
static i64 *
cfg_duration_field(Target *t, CfgKey k)
{
	switch (k) {
	case K_SAFETY_NET:     return &t->safety_net_ms;
	case K_DEBOUNCE:       return &t->debounce_ms;
	case K_DEBOUNCE_MAX:   return &t->debounce_max_ms;
	case K_COOLDOWN:       return &t->cooldown_ms;
	case K_MBSYNC_TIMEOUT: return &t->mbsync_timeout_ms;
	case K_RETRY_BACKOFF:  return &t->retry_backoff_ms;
	// the caller walks exactly the shared keys, which are the durations
	default: ASSERT(0); return NULL;
	}
}

// The built-in default durations, as the milliseconds they are. A default is
// a value that is set, not a string that is parsed, so it never reaches
// `cfg_duration` and validation cannot fail it.
static i64
cfg_duration_default(CfgKey k)
{
	enum { SEC_MS = 1000, MIN_MS = 60 * SEC_MS };
	switch (k) {
	case K_SAFETY_NET:     return 20 * MIN_MS;
	case K_DEBOUNCE:       return 4 * SEC_MS;
	case K_DEBOUNCE_MAX:   return 24 * SEC_MS;
	case K_COOLDOWN:       return 90 * SEC_MS;
	case K_MBSYNC_TIMEOUT: return 10 * MIN_MS;
	case K_RETRY_BACKOFF:  return 30 * SEC_MS;
	default: ASSERT(0); return 0;
	}
}

// A byte below 0x20 or 0x7f: a CR, a NUL, a decoded `\t`, and so on. None of
// them can be meant anywhere, and the parser rejects none of them itself.
static bool
cfg_has_ctrl(Str s)
{
	for (Size i = 0; i < s.len; ++i) {
		if (s.s[i] < 0x20 || s.s[i] == 0x7f) {
			return true;
		}
	}
	return false;
}

static bool
cfg_has_non_ascii(Str s)
{
	for (Size i = 0; i < s.len; ++i) {
		if (s.s[i] >= 0x80) {
			return true;
		}
	}
	return false;
}

// A config path is absolute, or starts with `~/` for expansion with $HOME.
static bool
cfg_path_ok(Str s)
{
	return str_match(s, S("/"), STR_MATCH_PREFIX) ||
	       str_match(s, S("~/"), STR_MATCH_PREFIX);
}

static CfgLoad
cfg_load(Arena *a, Out *eout, Str path, Str text, Str want)
{
	CfgRead gen = {0}, tgt = {0};
	CfgRead *cur = NULL; // the section being read, NULL for a section we skip
	Size tgt_line = 0;   // header of the section for `want`, 0 when unseen

	CfgIni in = { .text = text };
	for (;;) {
		CfgIniType type = cfg_ini_next(&in);
		if (type == CFG_INI_DONE) {
			break;
		} else if (type == CFG_INI_ERR) {
			// only the line number, never the line: a mistyped line is
			// often a password source, and its text is what the log must
			// not carry
			return cfg_fail(eout, path, in.lineno, S("cannot parse this line"));
		}
		if (type == CFG_INI_SEC) {
			cur = NULL;
			Str sec = in.section;
			if (str_nocase_eq(sec, S("general"))) {
				cur = &gen;
			} else if (str_match(sec, S("target:"), STR_MATCH_PREFIX | STR_MATCH_NOCASE)) {
				// everything after `target:` is an exact name, since mbsync
				// looks a channel up with strcmp
				Str name = str_shave_head(sec, SIZEOF("target:") - 1);
				if (name.len == 0) {
					cfg_log(eout, LOG_WARN, path, in.lineno, S("ignoring section `["),
						sec, S("]`: empty target name"));
				} else if (str_index(name, '/') >= 0) {
					cfg_log(eout, LOG_WARN, path, in.lineno, S("ignoring section `["),
						sec, S("]`: target name cannot contain `/`"));
				} else if (str_eq(name, want)) {
					tgt = (CfgRead){0};
					cur = &tgt;
					tgt_line = in.lineno;
				}
				// any other target is skipped silently, so its keys are
				// never looked at, let alone validated
			} else {
				cfg_log(eout, LOG_WARN, path, in.lineno, S("ignoring section `["),
					sec, S("]`: unknown section type"));
			}
			continue;
		}

		// CFG_INI_KV
		if (in.section.s == NULL) {
			return cfg_fail(eout, path, in.lineno,
				S("key `"), in.key, S("` outside any section"));
		}
		if (cur == NULL) {
			continue; // a section this load does not care about
		}
		CfgKey k = cfg_key(in.key);
		if (k == K_COUNT) {
			return cfg_fail(eout, path, in.lineno,
				S("unknown key `"), in.key, S("`"));
		}
		if (cur == &gen && !CFG_KEYS[k].shared) {
			return cfg_fail(eout, path, in.lineno,
				S("`"), in.key, S("` is only allowed in a [target:...] section"));
		}
		// the last occurrence wins; a new matching header starts its section
		// over, and the line that stays with the value is its line
		cur->v[k].val  = in.val;
		cur->v[k].line = in.lineno;
	}
	return cfg_finalize(a, eout, path, &gen, &tgt, tgt_line, want);
}

// Merge the two sections, apply the defaults and validate. The order of the
// checks is the order of the messages: the first thing that can be wrong, and
// the most specific one, is the one reported.
static CfgLoad
cfg_finalize(Arena *a, Out *eout, Str path, CfgRead *gen, CfgRead *tgt, Size tgt_line,
             Str want)
{
	static const Str blanks = SC(" \t");
	static const CfgKey REQUIRED[] = { K_HOST, K_USER, K_MAILDIR };
	CfgLoad ret = {0};

	if (tgt_line == 0) {
		return cfg_fail(eout, path, 0, S("unknown target `"), want, S("`"));
	}

	// what each key resolved to: the target's slot, else the general one. Only
	// what the file wrote is kept, so validation sees that and nothing else: a
	// default is a value set below, never a string that goes through the
	// parsing. Decoding here is what limits the copy to the values that were
	// kept.
	CfgVal m[K_COUNT];
	for (CfgKey k = 0; k < K_COUNT; ++k) {
		m[k] = tgt->v[k].val.s ? tgt->v[k] : gen->v[k];
		if (m[k].val.s != NULL) {
			m[k].val = cfg_decode(a, m[k].val);
		}
	}

	// an empty value is a mistake for every key but `ca_file`, where it means
	// the system roots: a required one is thereby missing, and an optional
	// one is a typo
	for (CfgKey k = 0; k < K_COUNT; ++k) {
		if (k != K_CA_FILE && m[k].line > 0 && m[k].val.len == 0) {
			return cfg_fail(eout, path, m[k].line,
				S("`"), CFG_KEYS[k].name, S("` cannot be empty"));
		}
	}

	// nor can a control byte be: it would end up in a command line, in a log
	// or on the wire as itself
	for (CfgKey k = 0; k < K_COUNT; ++k) {
		if (m[k].line > 0 && cfg_has_ctrl(m[k].val)) {
			return cfg_fail(eout, path, m[k].line,
				S("control character in `"), CFG_KEYS[k].name, S("`"));
		}
	}
	if (cfg_has_ctrl(want)) {
		return cfg_fail(eout, path, tgt_line, CFG_TGT(want),
			S("control character in its name"));
	}

	for (Size i = 0; i < ARRLEN(REQUIRED); ++i) {
		CfgKey k = REQUIRED[i];
		if (m[k].val.s == NULL) { // no section wrote it
			return cfg_fail(eout, path, tgt_line, CFG_TGT(want),
				S("`"), CFG_KEYS[k].name, S("` is required"));
		}
	}
	if (m[K_USER].val.len > CFG_ASTRING_MAX) {
		return cfg_fail(eout, path, m[K_USER].line, CFG_TGT(want),
			S("`user` is too long"));
	}
	if (cfg_has_non_ascii(m[K_USER].val)) {
		return cfg_fail(eout, path, m[K_USER].line, CFG_TGT(want),
			S("non-ASCII byte in `user`"));
	}
	bool pfile = m[K_PASSWORD_FILE].val.s != NULL;
	bool pcmd  = m[K_PASSWORD_COMMAND].val.s != NULL;
	if (pfile == pcmd) {
		return cfg_fail(eout, path, tgt_line, CFG_TGT(want),
			S("set exactly one of `password_file` and `password_command`"));
	}
	// `~/` is expanded with $HOME later; anything else must be absolute, or the
	// path lands in whatever working directory this shiba was started from
	static const CfgKey PATH_KEYS[] = { K_MAILDIR, K_PASSWORD_FILE,
		K_MBSYNC_CONFIG, K_CA_FILE, K_LOCK_DIR };
	for (Size i = 0; i < ARRLEN(PATH_KEYS); ++i) {
		CfgKey k = PATH_KEYS[i];
		Str v = m[k].val;
		if (v.s == NULL || v.len == 0 || cfg_path_ok(v)) {
			continue;
		}
		return cfg_fail(eout, path, m[k].line, CFG_TGT(want),
			S("`"), CFG_KEYS[k].name, S("` must be absolute or start with `~/`"));
	}

	ret.tgt.port = 993; // the default, set here: only a written port is parsed
	if (m[K_PORT].val.s != NULL) {
		I64Read port = str_to_i64(m[K_PORT].val);
		if (!port.ok || port.n < 1 || port.n > 65535) {
			return cfg_fail(eout, path, m[K_PORT].line, CFG_TGT(want),
				S("bad port `"), m[K_PORT].val, S("`"));
		}
		ret.tgt.port = (u16)port.n;
	}

	// the shared keys up to retry_backoff are the durations; lock_dir is not
	for (CfgKey k = K_SAFETY_NET; k <= K_RETRY_BACKOFF; ++k) {
		i64 *field = cfg_duration_field(&ret.tgt, k);
		*field = cfg_duration_default(k); // only a written one is parsed
		if (m[k].val.s == NULL) {
			continue;
		}
		Dur d = cfg_duration(m[k].val);
		if (d.res == DUR_BAD) {
			return cfg_fail(eout, path, m[k].line, CFG_TGT(want),
				S("bad duration `"), m[k].val, S("`"));
		} else if (d.res == DUR_BIG) {
			return cfg_fail(eout, path, m[k].line, CFG_TGT(want),
				S("duration `"), m[k].val, S("` is too large"));
		}
		*field = d.ms;
	}
	if (ret.tgt.debounce_max_ms < ret.tgt.debounce_ms) {
		// the defaults are ordered, so at least one of the two was written
		Size line = m[K_DEBOUNCE_MAX].line > 0
			? m[K_DEBOUNCE_MAX].line : m[K_DEBOUNCE].line;
		return cfg_fail(eout, path, line, CFG_TGT(want),
			S("`debounce_max` is below `debounce`"));
	}

	// idle, the one list: sized by counting its separators first, one entry per
	// mailbox, each trimmed the way a value is, and compared exactly, since
	// mbsync and the server are the ones that must agree on a mailbox name. The
	// default is one entry, set here: it is not split and not checked, since
	// `INBOX` can be neither empty nor a duplicate.
	if (m[K_IDLE].val.s == NULL) {
		ret.tgt.idle  = arena_array(a, Str, 1);
		ret.tgt.idle[0] = S("INBOX");
		ret.tgt.nidle = 1;
	} else {
		Str rest = m[K_IDLE].val;
		Size n = 1;
		for (Size i = 0; i < rest.len; ++i) {
			if (rest.s[i] == ',') {
				++n;
			}
		}
		Str *list = arena_array(a, Str, n);
		Size cnt = 0;
		for (;;) {
			StrPair c = str_chop(rest, ',');
			Str e = str_trim(c.head, blanks);
			if (e.len == 0) {
				return cfg_fail(eout, path, m[K_IDLE].line, CFG_TGT(want),
					S("empty `idle` entry"));
			}
			if (e.len > CFG_ASTRING_MAX) {
				return cfg_fail(eout, path, m[K_IDLE].line, CFG_TGT(want),
					S("`idle` entry is too long"));
			}
			if (cfg_has_non_ascii(e)) {
				return cfg_fail(eout, path, m[K_IDLE].line, CFG_TGT(want),
					S("non-ASCII byte in `idle`"));
			}
			for (Size i = 0; i < cnt; ++i) {
				if (str_eq(list[i], e)) {
					return cfg_fail(eout, path, m[K_IDLE].line, CFG_TGT(want),
						S("duplicate mailbox `"), e, S("`"));
				}
			}
			ASSERT(cnt < n);
			list[cnt++] = e;
			if (!c.found) {
				break;
			}
			rest = c.tail;
		}
		ret.tgt.idle  = list;
		ret.tgt.nidle = cnt;
		if (cnt > MAX_CONS) {
			u8 num[24];
			return cfg_fail(eout, path, m[K_IDLE].line, CFG_TGT(want),
				S("more than "),
				str_from_i64(num, SIZEOF(num), (i64)MAX_CONS),
				S(" idle mailboxes"));
		}
	}

	ret.tgt.name = want; // the section's name, matched byte for byte
	ret.tgt.line = tgt_line;
	ret.tgt.host = m[K_HOST].val;
	ret.tgt.user = m[K_USER].val;
	ret.tgt.password_file    = m[K_PASSWORD_FILE].val;
	ret.tgt.password_command = m[K_PASSWORD_COMMAND].val;
	ret.tgt.maildir          = m[K_MAILDIR].val;
	ret.tgt.mbsync_config    = m[K_MBSYNC_CONFIG].val;
	ret.tgt.ca_file          = m[K_CA_FILE].val;
	ret.tgt.lock_dir         = m[K_LOCK_DIR].val;
	// the target's own name is the channel's default, as written, since that
	// is what mbsync is asked for
	ret.tgt.mbsync_channel = m[K_MBSYNC_CHANNEL].val.s
		? m[K_MBSYNC_CHANNEL].val : want;
	ret.ok = true;
	return ret;
}
