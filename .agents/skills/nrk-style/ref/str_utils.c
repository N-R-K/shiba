static int
str_cmp(Str a, Str b)
{
	ASSERT_VALID_STR(a);
	ASSERT_VALID_STR(b);
	Size len = a.len < b.len ? a.len : b.len;
	for (Size i = 0; i < len; ++i) {
		if (a.s[i] < b.s[i]) {
			return -1;
		} else if (a.s[i] > b.s[i]) {
			return 1;
		}
	}
	return (a.len == b.len) ? 0 : (a.len < b.len) ? -1 : 1;
}

static Size
str_index_set(Str s, Str needles, StrFlags flags)
{
	ASSERT_STR_FLAGS(flags, STR_REVERSE | STR_ENDEX);
	ASSERT((flags & (STR_REVERSE | STR_ENDEX)) != (STR_REVERSE | STR_ENDEX));
	ASSERT_VALID_STR(s);
	ASSERT_VALID_STR(needles);
	u8 map[256] = {0};
	for (Size i = 0; i < needles.len; ++i) {
		map[needles.s[i]] = 1;
	}
	if (flags & STR_REVERSE) for (Size i = s.len; i > 0; --i) {
		if (map[s.s[i - 1]]) {
			return i - 1;
		}
	} else for (Size i = 0; i < s.len; ++i) {
		if (map[s.s[i]]) {
			return i;
		}
	}
	return (flags & STR_ENDEX) ? s.len : -1;
}

static Size
str_index_str(Str hay, Str needle, StrFlags flags)
{
	ASSERT_STR_FLAGS(flags, STR_NOCASE);
	ASSERT_VALID_STR(hay);
	ASSERT_VALID_STR(needle);
	if (needle.len == 0) {
		return 0;
	}
	if (needle.len > hay.len) {
		return -1;
	}

	#define CH(S, I) ((u8)((flags & STR_NOCASE) ? \
		((S).s[I] >= 'A' && (S).s[I] <= 'Z' ? \
		(S).s[I] + ('a' - 'A') : (S).s[I]) : (S).s[I]))
	u8 *hay_start = hay.s;
	u64 needle_hash = 0;
	u64 hay_hash = 0;
	u64 base = 257;
	u64 base_out = 1;
	for (u64 n = (u64)(needle.len - 1), x = base; n > 0; n >>= 1, x *= x) {
		base_out *= (n & 1) ? x : 1;
	}
	for (Size i = 0; i < needle.len; ++i) {
		needle_hash = needle_hash * base + CH(needle, i);
		hay_hash = hay_hash * base + CH(hay, i);
	}
	for (;;) {
		if (needle_hash == hay_hash && str_match(hay, needle, flags | STR_HEAD)) {
			return hay.s - hay_start;
		}
		hay = str_shave(hay, 1, STR_HEAD);
		if (hay.len < needle.len) {
			return -1;
		}
		hay_hash = (hay_hash - CH(hay, -1) * base_out) * base
			+ CH(hay, needle.len - 1);
	}
	#undef CH
}

static StrPair
str_chop_set(Str s, Str chopset, StrFlags flags)
{
	ASSERT_STR_FLAGS(flags, STR_REVERSE);
	StrPair ret = {0};
	Size n = str_index_set(s, chopset, flags);
	ret.found = n >= 0;
	if (!ret.found) {
		n = (flags & STR_REVERSE) ? 0 : s.len;
	}
	ret.head = str_grab(s, n, STR_HEAD);
	ret.tail = str_shave(s, n + (ret.found ? 1 : 0), STR_HEAD);
	return ret;
}

static Str
str_trim(Str s, Str trimset, StrFlags flags)
{
	ASSERT_STR_FLAGS(flags, STR_HEAD | STR_TAIL);
	ASSERT(flags != 0);
	ASSERT_VALID_STR(s);
	ASSERT_VALID_STR(trimset);
	if (flags & STR_HEAD) {
		while (s.len > 0 && str_index(trimset, s.s[0], 0x0) >= 0) {
			s = str_shave(s, 1, STR_HEAD);
		}
	}
	if (flags & STR_TAIL) {
		while (s.len > 0 && str_index(trimset, s.s[s.len - 1], 0x0) >= 0) {
			s = str_shave(s, 1, STR_TAIL);
		}
	}
	return s;
}

// ret.found is unused
static StrPair
str_tokenize(Str s, Str delim)
{
	StrPair ret = {0};
	s = str_trim(s, delim, STR_HEAD);
	StrPair res = str_chop_set(s, delim, 0x0);
	ret.head = res.head;
	ret.tail = str_trim(res.tail, delim, STR_HEAD);
	return ret;
}

// src and dst must not overlap
static Str
str_copy(Str dst, Str src)
{
	ASSERT_VALID_STR(dst);
	ASSERT_VALID_STR(src);
	ASSERT(dst.len >= src.len);
	for (Size i = 0; i < src.len; ++i) {
		dst.s[i] = src.s[i];
	}
	if (dst.len > 0) {
		dst.s += src.len;
	}
	dst.len -= src.len;
	return dst;
}

static Str
str_alloc(Arena *a, Size len)
{
	ASSERT(len >= 0);
	return (Str){ arena_array(a, u8, len), len };
}
