# Intrusive linked lists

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
