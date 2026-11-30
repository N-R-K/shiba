# 4-ary hash trie (long-lived map / set)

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
