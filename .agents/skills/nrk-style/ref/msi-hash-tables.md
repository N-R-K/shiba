# MSI hash table (fixed-size, open addressing)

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
