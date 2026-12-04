# Hashing

Non-cryptographic hash functions should default to a FNV style multiplicative hashing:

```
static u64
str_hash(Str s)
{
	ASSERT_VALID_STR(s);
	u64 h = 55555;
	for (Size i = 0; i < s.len; ++i) {
		h ^= s.s[i];
		h *= 1111111111111111111;
	}
	h ^= s.len;
	h *= 1111111111111111111;
	h ^= h >> 33;
	return h;
}
```

If higher speed is needed, consider <https://github.com/N-R-K/ChibiHash>.

Integer hashes should default to `splitmix64`.

```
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
```

These recommendations are not suitable if cryptographic guarantees are required (e.g DoS resilience).
