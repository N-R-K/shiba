# Sized strings (`Str`)

```c
typedef struct {
	u8  *s;
	Size len;
} Str;

typedef struct {
	Str  head;
	Str  tail;
	bool found;
} StrPair;

typedef enum {
	STR_NOCASE  = 1 << 0,
	STR_REVERSE = 1 << 1,
	STR_HEAD    = 1 << 2,  STR_START = STR_HEAD, STR_PREFIX = STR_HEAD,
	STR_TAIL    = 1 << 3,  STR_END   = STR_TAIL, STR_SUFFIX = STR_TAIL,
	STR_ENDEX   = 1 << 4,
} StrFlags;

#define S(X)   ((Str){ (u8 *)(X), SIZEOF(X) - 1 })
#define SC(X)  { (u8 *)(X), SIZEOF(X) - 1 } // for static initialization

#define ASSERT_STR_FLAGS(FLAGS, ALLOWED) ASSERT(((FLAGS) & ~(ALLOWED)) == 0)
#define ASSERT_VALID_STR(X) \
	ASSERT((X).len >= 0 && ((X).s != NULL || (X).len == 0))
```

A `Str` with `s == NULL` is absent; an empty-but-present string has
`s != NULL` and `len == 0`. Test presence with `s.s != NULL` rather than
`len == 0` unless absence is irrelevant or already excluded. `{0}` remains
the canonical absent value.

Always manipulate `Str` through `str_*` helpers rather than open-coding `s.s[i]` or pointer arithmetic at call sites; write a missing `str_*` helper instead of inline indexing. A byte read inside a plain indexed loop (`for (Size i = 0; i < s.len; ++i) { u8 ch = s.s[i]; ... }`) is fine. Typical helpers:

```c
static Str
str_shave(Str s, Size n, StrFlags flags)
{
	ASSERT_STR_FLAGS(flags, STR_HEAD | STR_TAIL);
	StrFlags dir = flags & (STR_HEAD | STR_TAIL);
	ASSERT(dir == STR_HEAD || dir == STR_TAIL);
	ASSERT_VALID_STR(s);
	ASSERT(n >= 0 && n <= s.len);
	if (dir == STR_HEAD) {
		if (n > 0) { // NULL + 0 is UB in C
			s.s += n;
		}
		s.len -= n;
	} else {
		s.len -= n;
	}
	return s;
}

static Str
str_grab(Str s, Size n, StrFlags flags)
{
	ASSERT_STR_FLAGS(flags, STR_HEAD | STR_TAIL);
	StrFlags dir = flags & (STR_HEAD | STR_TAIL);
	ASSERT(dir == STR_HEAD || dir == STR_TAIL);
	ASSERT_VALID_STR(s);
	ASSERT(n >= 0 && n <= s.len);
	if (dir == STR_TAIL && n > 0) {
		s.s += s.len - n;
	}
	s.len = n;
	return s;
}

static Str
str_from_span(u8 *beg, u8 *end)
{
	if (beg == end) {
		return (Str){ beg, 0 };
	}
	ASSERT(beg != NULL && end != NULL && beg < end);
	return (Str){ beg, end - beg };
}

static Str
str_from_cstr(const char *s)
{
	Str ret = { (u8 *)s, 0 };
	if (s) {
		for (; ret.s[ret.len] != '\0'; ++ret.len) {}
	}
	return ret;
}

static bool
str_eq(Str a, Str b)
{
	ASSERT_VALID_STR(a);
	ASSERT_VALID_STR(b);
	if (a.len != b.len) {
		return false;
	}
	for (Size i = 0; i < a.len; ++i) {
		if (a.s[i] != b.s[i]) {
			return false;
		}
	}
	return true;
}

static bool
str_match(Str s, Str match, StrFlags flags)
{
	ASSERT_STR_FLAGS(flags, STR_NOCASE | STR_HEAD | STR_TAIL);
	StrFlags dir = flags & (STR_HEAD | STR_TAIL);
	ASSERT(dir != (STR_HEAD | STR_TAIL));
	ASSERT_VALID_STR(s);
	ASSERT_VALID_STR(match);
	Str slice = s;
	if (dir != 0) {
		if (s.len < match.len) {
			return false;
		}
		slice = str_grab(s, match.len, dir);
	}
	if (!(flags & STR_NOCASE)) {
		return str_eq(slice, match);
	}
	if (slice.len != match.len) {
		return false;
	}
	for (Size i = 0; i < slice.len; ++i) {
		u8 a = slice.s[i];
		u8 b = match.s[i];
		if (a >= 'A' && a <= 'Z') {
			a = (u8)(a + ('a' - 'A'));
		}
		if (b >= 'A' && b <= 'Z') {
			b = (u8)(b + ('a' - 'A'));
		}
		if (a != b) {
			return false;
		}
	}
	return true;
}

static Size
str_index(Str s, u8 ch, StrFlags flags)
{
	ASSERT_STR_FLAGS(flags, STR_REVERSE | STR_ENDEX);
	ASSERT((flags & (STR_REVERSE | STR_ENDEX)) != (STR_REVERSE | STR_ENDEX));
	ASSERT_VALID_STR(s);
	if (flags & STR_REVERSE) for (Size i = s.len - 1; i >= 0; --i) {
		if (s.s[i] == ch) {
			return i;
		}
	} else for (Size i = 0; i < s.len; ++i) {
		if (s.s[i] == ch) {
			return i;
		}
	}
	return (flags & STR_ENDEX) ? s.len : -1;
}

static StrPair
str_chop(Str s, u8 delim, StrFlags flags)
{
	ASSERT_STR_FLAGS(flags, STR_REVERSE);
	StrPair ret = {0};
	Size n = str_index(s, delim, flags);
	ret.found = n >= 0;
	if (!ret.found) {
		n = (flags & STR_REVERSE) ? 0 : s.len;
	}
	ret.head = str_grab(s, n, STR_HEAD);
	ret.tail = str_shave(s, n + (ret.found ? 1 : 0), STR_HEAD);
	return ret;
}

static Str
str_dup(Arena *a, Str s)
{
	ASSERT_VALID_STR(s);
	Str ret = { arena_array(a, u8, s.len), s.len };
	for (Size i = 0; i < s.len; ++i) {
		ret.s[i] = s.s[i];
	}
	return ret;
}

// extends `head` in place if it sits at the arena front
static Str
str_cat(Arena *a, Str head, Str tail)
{
	ASSERT_VALID_STR(head);
	ASSERT_VALID_STR(tail);
	if (head.s == NULL || head.s + head.len != a->beg) {
		head = str_dup(a, head);
	}
	Str appended = str_dup(a, tail);
	ASSERT(head.len == 0 ? head.s == appended.s : head.s + head.len == appended.s);
	head.len += appended.len;
	return head;
}

static char *
str_to_cstr(Str s, Arena *a)
{
	return (char *)str_cat(a, s, S("\0")).s;
}
```

Additional string utilities: [str_utils.c](str_utils.c). Read it before implementing a new `str_*` helper.

- **Pitfall — `memcpy`/`memcmp` with NULL:** passing `(NULL, 0)` to `memcpy`/`memcmp` is UB in C before C2y. Either loop over `i < len` or guard with `if (len > 0)`.
- **Iterate tokens cleanly:** `str_tokenize()` treats `delim` as a set and skips leading delimiters. Use `str_chop()` instead when empty fields or the exact delimiter matter.
	```c
	while (s.len > 0) {
		StrPair tok = str_tokenize(s, S(","));
		// process tok.head
		s = tok.tail;
	}
	```
