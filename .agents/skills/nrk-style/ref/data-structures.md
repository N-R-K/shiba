# Data Structures

Keep data structures small, intrusive where natural, and `{0}`-initializable.

## Intrusive linked lists (`head` and tail-pointer builds)

Use linked lists for **long-lived sequences** iterated linearly where `O(1)` random access is unnecessary: nodes never move or reallocate, so they leave no dead holes in arenas and keep pointer stability. Build them directly inline—trivial enough not to wrap in a helper:

- **LIFO (`head`, reverse order / last-wins):**

```c
typedef struct StrNode StrNode;
struct StrNode {
	StrNode *next;
	Str      str;
};

StrNode *head = NULL;
for (...) {
	StrNode *n = arena_item(a, StrNode);
	n->str  = ...;
	n->next = head;
	head    = n;
}
```

- **FIFO (`Node **tail`, insertion order):**

```c
StrNode  *head = NULL;
StrNode **tail = &head;
for (...) {
	StrNode *n = arena_item(a, StrNode);
	n->str = ...;
	*tail = n;
	tail  = &n->next;
}
```

## Temporary dynamic arrays (`vec_push`)

Any struct shaped `{ T *data; Size len, cap; }` works with `vec_push`. When its backing buffer sits at `a->beg`, growth extends in place without copying; otherwise it copies and leaves the old buffer behind. Because interleaved allocations are common, `vec_push` is meant for temporary/scratch arrays rather than long-lived arenas where abandoned copies leave holes:

```c
static void *
vec__grow(Arena *a, void *data, Size *cap, Size elemsize, Size align)
{
	ASSERT(*cap >= 0 && elemsize > 0);
	if (data == NULL) {
		ASSERT(*cap == 0);
		data = arena_alloc(a, 0, elemsize, align, 0);
	} else if (a->beg != (u8 *)data + *cap * elemsize) {
		void *copy = arena_alloc(a, *cap, elemsize, align, 0);
		u8 *src = data;
		u8 *dst = copy;
		for (Size i = 0; i < *cap * elemsize; ++i) {
			dst[i] = src[i];
		}
		data = copy;
	}
	Size extend = *cap ? *cap : 4;
	if (extend > PTRDIFF_MAX - *cap) {
		oom();
	}
	arena_alloc(a, extend, elemsize, align, 0);
	*cap += extend;
	return data;
}

#define vec_push(V, A) ( \
	((V)->data = ((V)->len >= (V)->cap) ? \
		vec__grow((A), (V)->data, &(V)->cap, \
			SIZEOF((V)->data[0]), (Size)_Alignof(__typeof__((V)->data[0]))) : \
		(V)->data), \
	(V)->data + (V)->len++ \
)
```

Note: `vec_push` leaves new slots unzeroed (zero or assign a compound literal at the call site: `*vec_push(&events, &scratch) = (Event){ ... };`).

## Segmented arrays (`BAG(T)`)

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

## 4-ary hash trie (long-lived map / set)

Use a 4-ary hash trie for **long-lived maps and sets**: nodes are pointer-stable, never move or resize, and play cleanly with arenas (`NULL` is empty, and the root embeds directly into domain structs like `Rule` or `Env`):

```c
static u64
str_hash(Str s)
{
	u64 h = 55555;
	for (Size i = 0; i < s.len; ++i) {
		h ^= s.s[i];
		h *= UINT64_C(1111111111111111111);
	}
	h ^= (u64)s.len;
	h *= UINT64_C(1111111111111111111);
	h ^= h >> 33;
	return h;
}

// for integer keys (e.g. window IDs), mix with splitmix64 before shifting
static u64
splitmix64(u64 x)
{
	x ^= x >> 30;
	x *= UINT64_C(0xBF58476D1CE4E5B9);
	x ^= x >> 27;
	x *= UINT64_C(0x94D049BB133111EB);
	x ^= x >> 31;
	return x;
}

typedef struct MapNode MapNode;
struct MapNode {
	MapNode *child[4];
	Str      key;
	Str      val;
};

// returns slot pointer; if `a == NULL`, performs lookup only (NULL if absent)
static Str *
map_upsert(MapNode **m, Str key, Arena *a)
{
	for (u64 h = str_hash(key); *m != NULL; h <<= 2) {
		if (str_eq((*m)->key, key)) {
			return &(*m)->val;
		}
		m = &(*m)->child[h >> 62];
	}
	if (a == NULL) {
		return NULL;
	}
	*m = arena_item(a, MapNode);
	(*m)->key = key; // caller ensures key lifetime (e.g. str_dup if needed)
	return &(*m)->val;
}
```

- If using a 32-bit hash (`u32 h`), index with `h >> 30`.
- **Combining hash trie + linked list:** add `MapNode *next;` alongside `child[4]` and thread each newly allocated node onto a `head` / `tail` list. That gives both `O(log n)` key lookup via `child[4]` and linear / insertion-order iteration via `next` without disrupting pointer stability or arena layout:

```c
typedef struct OrderedMapNode OrderedMapNode;
struct OrderedMapNode {
	OrderedMapNode *next;
	OrderedMapNode *child[4];
	Str             key;
	Str             val;
};

typedef struct {
	OrderedMapNode  *root; // trie root for lookup
	OrderedMapNode  *head; // linear list in insertion order
	OrderedMapNode **tail;
} OrderedMap;
```

On insert (`*m == NULL` in the trie loop), allocate `*m = arena_item(a, OrderedMapNode)`, link it onto `*map->tail = *m; map->tail = &(*m)->next;` (initialized to `&map->head` when `NULL`), and iterate `for (OrderedMapNode *n = map.head; n != NULL; n = n->next)` linearly. (When lookups only happen after the list is built, an external MSI index array over `head` works without even adding `child[4]`.)
- For deletion in long-running daemons, tombstone a field (e.g. `node->id = NONE`) and periodically rebuild the trie into a fresh arena when leaked nodes pass a threshold.

## MSI hash table (fixed-size, open addressing)

When maximum entry count is known upfront or when indexing an existing dense array, use a power-of-two Mask-Step-Index table (keep load up to ~80%):

```c
enum { MSI_EXP = 10 }; // 1024 slots

static i32
msi_step(u64 hash, int exp, i32 idx)
{
	u32 mask = ((u32)1 << exp) - 1;
	u32 step = (u32)(hash >> (64 - exp)) | 1; // odd step guarantees full cycle
	return (i32)(((u32)idx + step) & mask);
}

// lookup / insert loop:
// u64 h = str_hash(key);
// for (i32 i = (i32)h;;) {
// 	i = msi_step(h, MSI_EXP, i);
// 	if (table[i].s == NULL) {
// 		table[i] = key; // insert
// 		break;
// 	}
// 	if (str_eq(table[i], key)) {
// 		break; // found
// 	}
// }
```
