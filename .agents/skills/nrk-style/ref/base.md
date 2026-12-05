# Base block and signed sizes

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
#define MAXOF(T)     ((T)-1 < 1 ? ((((T)1 << (SIZEOF(T) * 8 - 2)) - 1) * 2 + 1) : (T)-1)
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
- Use `MAXOF(T)` for a type's maximum value in generic bounds and parsing code; keep named `<limits.h>` constants where a specific semantic limit is clearer.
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
