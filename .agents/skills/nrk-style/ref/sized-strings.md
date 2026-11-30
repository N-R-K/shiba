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

#define S(X)         ((Str){ (u8 *)(X), SIZEOF(X) - 1 })
#define SC(X)        { (u8 *)(X), SIZEOF(X) - 1 }
```

Always manipulate `Str` through `str_*` helpers rather than open-coding `s.s[i]` or pointer arithmetic at call sites; write a missing `str_*` helper instead of inline indexing. A byte read inside a plain indexed loop (`for (Size i = 0; i < s.len; ++i) { u8 ch = s.s[i]; ... }`) is fine. Typical helpers:

```c
static Str
str_shave_head(Str s, Size n)
{
	ASSERT(n >= 0 && n <= s.len);
	if (n > 0) { // NULL + 0 is UB in C
		s.s   += n;
		s.len -= n;
	}
	return s;
}

static Str
str_shave_tail(Str s, Size n)
{
	ASSERT(n >= 0 && n <= s.len);
	s.len -= n;
	return s;
}

static Str
str_grab_head(Str s, Size n)
{
	ASSERT(n >= 0 && n <= s.len);
	s.len = n;
	return s;
}

static Str
str_grab_tail(Str s, Size n)
{
	ASSERT(n >= 0 && n <= s.len);
	if (n > 0) {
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

static u8
ascii_tolower(u8 ch)
{
	if (ch >= 'A' && ch <= 'Z') {
		return (u8)('a' + (ch - 'A'));
	}
	return ch;
}

static bool
str_nocase_eq(Str a, Str b)
{
	if (a.len != b.len) {
		return false;
	}
	for (Size i = 0; i < a.len; ++i) {
		if (ascii_tolower(a.s[i]) != ascii_tolower(b.s[i])) {
			return false;
		}
	}
	return true;
}

enum {
	STR_MATCH_NOCASE = 1 << 0,
	STR_MATCH_PREFIX = 1 << 1,
	STR_MATCH_SUFFIX = 1 << 2,
};

static bool
str_match(Str s, Str match, unsigned flags)
{
	ASSERT((flags & ~(STR_MATCH_NOCASE | STR_MATCH_PREFIX | STR_MATCH_SUFFIX)) == 0);
	ASSERT((flags & (STR_MATCH_PREFIX | STR_MATCH_SUFFIX)) != (STR_MATCH_PREFIX | STR_MATCH_SUFFIX));
	Str slice = s;
	if (flags & (STR_MATCH_PREFIX | STR_MATCH_SUFFIX)) {
		if (s.len < match.len) {
			return false;
		}
		slice = (flags & STR_MATCH_PREFIX)
			? str_grab_head(s, match.len)
			: str_grab_tail(s, match.len);
	}
	return ((flags & STR_MATCH_NOCASE) ? str_nocase_eq : str_eq)(slice, match);
}

static Size
str_index(Str s, u8 ch)
{
	ASSERT(s.len >= 0);
	for (Size i = 0; i < s.len; ++i) {
		if (s.s[i] == ch) {
			return i;
		}
	}
	return -1;
}

static StrPair
str_chop(Str s, u8 delim)
{
	StrPair ret = {0};
	Size n = str_index(s, delim);
	if (n < 0) {
		ret.head = s;
		ret.tail = str_shave_head(s, s.len);
		return ret;
	}
	ret.found = true;
	ret.head  = str_grab_head(s, n);
	ret.tail  = str_shave_head(s, n + 1);
	return ret;
}

static Str
str_dup(Arena *a, Str s)
{
	if (s.s == NULL) {
		ASSERT(s.len == 0);
	}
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
	if (head.s == NULL || head.s + head.len != a->beg) {
		head = str_dup(a, head);
	}
	Str appended = str_dup(a, tail);
	ASSERT(head.s + head.len == appended.s);
	head.len += appended.len;
	return head;
}

static char *
str_to_cstr(Str s, Arena *a)
{
	return (char *)str_cat(a, s, S("\0")).s;
}
```

- **Pitfall — `memcpy`/`memcmp` with NULL:** passing `(NULL, 0)` to `memcpy`/`memcmp` is UB in C before C2y. Either loop over `i < len` or guard with `if (len > 0)`.
- **Iterate tokens cleanly:**
  ```c
  for (StrPair c = { .tail = s, .found = true }; c.found;) {
  	c = str_chop(c.tail, ',');
  	// process c.head
  }
  ```
