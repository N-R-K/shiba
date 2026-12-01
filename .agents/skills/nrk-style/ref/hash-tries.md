# 4-ary hash trie (long-lived map / set)

Use a 4-ary hash trie for **long-lived maps and sets**: nodes are pointer-stable, never move or resize, and play cleanly with arenas (`NULL` is empty, and the root embeds directly into domain structs like `Rule` or `Env`):

```c
typedef struct Map {
	struct Map *child[4];
	Str key;  // can be other type too, like integer
	// payload...
} Map;

// returns node pointer; if `a == NULL`, performs lookup only (NULL if absent)
static Map *
map_upsert(Map **m, Str key, Arena *a)
{
	for (u64 h = str_hash(key); *m != NULL; h <<= 2) {
		if (str_eq((*m)->key, key)) {
			return *m;
		}
		m = &(*m)->child[h >> 62];
	}
	if (a == NULL) {
		return NULL;
	}
	*m = arena_item(a, Map);
	(*m)->key = key; // caller ensures key lifetime (e.g. str_dup if needed)
	return *m;
}
```

- The map is intrusive, but unlike the `vec` macros it's not generic.
- Since the implementation is small each map can be coded from scratch on demand.
- A `NULL` map is an empty map. E.g `Map *m = NULL`.
- Same properties as a hash table: lookup and insertions are amortize O(1), they depend on the constant hash length, not `n`. Worst case can degrade to O(n).
- Can be combined with intrusive linked list. This allows linear (insertion ordered if FIFO) iteration along with the usual hashmap benefits.
- Deletion are rare and thus not shown in here. If needed can be implemented via tombstone.
