# Segmented arrays (`BAG(T)`)

Use for long-lived sequences that need O(1) random access: doubling chunks are allocated once and leave no abandoned arena copies the way `vec_push` growth does.

```c
// 37 chunks: 8, 16, 32, ... up to 2^40-8 elements in total.
#define BAG(T) \
	T *bag_chunks[37]; \
	Size len

static Size
bag__level(Size i)
{
	// i+8 is in [2^(c+3), 2^(c+4)); the first chunk holds 8 elements
	return (Size)(60 - __builtin_clzll((u64)i + 8));
}

static Size
bag__offset(Size i, Size c)
{
	return (Size)((u64)i - (((u64)8 << c) - 8));
}

static void *
bag__push(void **chunks, Arena *a, Size *len, Size esz, Size align)
{
	ASSERT(*len >= 0 && (u64)*len < (((u64)1 << 40) - 8));
	Size i = (*len)++;
	Size c = bag__level(i);
	if (chunks[c] == NULL) {
		chunks[c] = arena_alloc(a, (Size)8 << c, esz, align, 0);
	}
	return (u8 *)chunks[c] + bag__offset(i, c) * esz;
}

static void *
bag__at(void **chunks, Size i, Size len, Size esz)
{
	ASSERT(i >= 0 && i < len);
	Size c = bag__level(i);
	ASSERT(chunks[c] != NULL);
	return (u8 *)chunks[c] + bag__offset(i, c) * esz;
}

#define bag_push(V, A) ( \
	(__typeof__((V)->bag_chunks[0])) bag__push( \
		(void **)(V)->bag_chunks, (A), &(V)->len, \
		SIZEOF((V)->bag_chunks[0][0]), \
		(Size)_Alignof(__typeof__((V)->bag_chunks[0][0]))) \
)

#define bag_at(V, I) ( \
	(__typeof__((V)->bag_chunks[0])) bag__at( \
		(void **)(V)->bag_chunks, (I), (V)->len, \
		SIZEOF((V)->bag_chunks[0][0])) \
)
```

Embed it in a domain struct: `struct { BAG(i32); Str name; } rows = {0};` then `*bag_push(&rows, &a) = 42;` and `*bag_at(&rows, 0)`.

New chunk slots are unzeroed, as with `vec_push`; assign through the returned pointer.

`bag__level` counts in 64 bits so the same formula works on 32-bit and 64-bit targets; `i + 8` never exceeds 2^40.
