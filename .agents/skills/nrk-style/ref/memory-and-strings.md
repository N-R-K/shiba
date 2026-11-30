# Memory, Signed Sizes, and Strings

## Base block

```c
#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef uint8_t    u8;
typedef uint16_t   u16;
typedef uint32_t   u32;
typedef uint64_t   u64;
typedef int8_t     i8;
typedef int16_t    i16;
typedef int32_t    i32;
typedef int64_t    i64;
typedef ptrdiff_t  Size;

#define SIZEOF(...)  ((Size)sizeof(__VA_ARGS__))
#define ARRLEN(...)  (SIZEOF(__VA_ARGS__) / SIZEOF(0[__VA_ARGS__]))
#define MIN(A, B)    ((A) < (B) ? (A) : (B))
#define MAX(A, B)    ((A) > (B) ? (A) : (B))
#define S(X)         ((Str){ (u8 *)(X), SIZEOF(X) - 1 })
#define SC(X)        { (u8 *)(X), SIZEOF(X) - 1 }

#ifdef __GNUC__
	// compile debug builds with -fsanitize=undefined -fsanitize-trap
	#define ASSERT(X)  ((X) ? (void)0 : __builtin_unreachable())
#else
	#define ASSERT(X)  ((void)0)
#endif
```

- Design structs so `{0}` is a valid empty state (`Str` with `s = NULL, len = 0`, null trie root, zeroed `len`/`cap` vector).
- `ASSERT` is for internal invariants only, never for runtime or input validation.

## Signed sizes and overflow checks

Use `Size` (`ptrdiff_t`) for all lengths, capacities, counts, and array indices. Unsigned types (`u32`, `u64`, `uintptr_t`) are for hashing, bit operations, alignment masks, and external ABIs.

Check *before* arithmetic, using integers rather than wrapping pointers:

```c
// safe addition / multiplication before computing
if (a > PTRDIFF_MAX - b) { /* overflow */ }
if (size > 0 && cnt > avail / size) { /* overflow or out of space */ }

// safe span check (never `beg + len > end`, which is UB on overflow)
if (len < 0 || len > end - beg) { /* out of bounds */ }
```

## Arenas

```c
typedef struct {
	u8 *beg;
	u8 *end;
} Arena;

enum { AZERO = 0x1 };

static Arena
arena_create(u8 *start, Size size)
{
	ASSERT(size >= 0);
	Arena ret = {0};
	ret.beg = start;
	ret.end = start ? start + size : NULL;
	return ret;
}

static void *
arena_alloc(Arena *a, Size cnt, Size size, Size align, int flags)
{
	ASSERT(size > 0);
	ASSERT(cnt >= 0);
	ASSERT(align > 0 && (align & (align - 1)) == 0);
	if (a->beg == NULL) {
		if (cnt == 0) {
			return NULL;
		}
		oom();
	}
	Size pad = (Size)(-(uintptr_t)a->beg & (uintptr_t)(align - 1));
	Size avail = (a->end - a->beg) - pad;
	if (avail < 0 || cnt > avail / size) {
		oom(); // non-local exit; never returns
	}
	u8 *ret = a->beg + pad;
	a->beg += (size * cnt) + pad;
	if (flags & AZERO) {
		for (Size i = 0; i < size * cnt; ++i) {
			ret[i] = 0;
		}
	}
	return ret;
}

#define arena_item(A, T)       ((T *)arena_alloc((A), 1, SIZEOF(T), (Size)_Alignof(T), AZERO))
#define arena_array(A, T, N)   ((T *)arena_alloc((A), (N), SIZEOF(T), (Size)_Alignof(T), 0))
#define arena_array_zero(A, T, N) ((T *)arena_alloc((A), (N), SIZEOF(T), (Size)_Alignof(T), AZERO))
```

Lifetime conventions:

- **`Arena *a`:** allocations outlive the function call.
- **`Arena scratch` (by value):** temporary memory automatically discarded when the function returns. Inside a loop, take a fresh copy per iteration (`Arena tmp = scratch;`).
- **Avoid arena stomping:**
  1. Finish all allocations in a `Arena scratch = *a;` copy before allocating from `*a` again—both share the same `beg`.
  2. Bind each `Arena *`-allocating call to its own statement (`Str a = str_dup(mem, x); Str b = str_dup(mem, y);`) rather than combining two in one expression or argument list where evaluation order is unspecified. Keeping allocations sequential also lets `str_cat` extend in place.

## Counted strings (`Str`) and `str_*` helpers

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
```

Always manipulate `Str` through `str_*` helpers rather than open-coding `s.s[i]` or pointer arithmetic at call sites. Write a missing `str_*` helper instead of inline indexing:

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
