# Arenas

```c
typedef struct {
	u8 *beg;
	u8 *end;
} Arena;

enum { ARENA_ZERO = 0x1 };
// A caller needing non-fatal overflow can add `ARENA_SOFTFAIL = 0x2` and return
// NULL from arena_alloc instead of calling oom().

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
	if (flags & ARENA_ZERO) {
		for (Size i = 0; i < size * cnt; ++i) {
			ret[i] = 0;
		}
	}
	return ret;
}

#define arena_item(A, T)       ((T *)arena_alloc((A), 1, SIZEOF(T), (Size)_Alignof(T), ARENA_ZERO))
#define arena_array(A, T, N)   ((T *)arena_alloc((A), (N), SIZEOF(T), (Size)_Alignof(T), 0))
#define arena_array_zero(A, T, N) ((T *)arena_alloc((A), (N), SIZEOF(T), (Size)_Alignof(T), ARENA_ZERO))
```

Lifetime conventions:

- **`Arena *a`:** allocations outlive the function call.
- **`Arena scratch` (by value):** temporary memory automatically discarded when the function returns. Inside a loop, take a fresh copy per iteration (`Arena tmp = scratch;`).
- **Avoid arena stomping:**
  1. Finish all allocations in a `Arena scratch = *a;` copy before allocating from `*a` again—both share the same `beg`.
  2. Bind each `Arena *`-allocating call to its own statement (`Str a = str_dup(mem, x); Str b = str_dup(mem, y);`) rather than combining two in one expression or argument list where evaluation order is unspecified. Keeping allocations sequential also lets `str_cat` extend in place.
