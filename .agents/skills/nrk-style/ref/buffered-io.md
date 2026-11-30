# Buffered I/O

## Buffered output (`Out`)

All formatted output flows through `Out` instead of `printf` or temporary string concatenation. `err` is sticky: once set, writes short-circuit and the caller checks `out->err` once at flush/exit.

```c
typedef struct {
	u8  *buf;
	u8  *off;
	u8  *end;
	int  fd;
	int  err;
} Out;

static Out *
out_create(Arena *a, int fd, Size bufsize)
{
	ASSERT(bufsize > 0);
	Out *ret = arena_item(a, Out);
	ret->buf = ret->off = arena_array(a, u8, bufsize);
	ret->end = ret->buf + bufsize;
	ret->fd  = fd;
	return ret;
}

static void
out_flush(Out *out)
{
	if (out->fd == -2) {
		return; // silent /dev/null sink
	}
	if (out->fd < 0) {
		out->err = 1; // memory sink overflow
		return;
	}
	Size n = out->off - out->buf;
	out->off = out->buf;
	if (!out->err && n > 0) {
		out->err = os_write(out->fd, str_from_span(out->buf, out->buf + n)) < 0;
	}
}

static void
out_str(Out *out, Str s)
{
	if (out->fd == -2) {
		return;
	}
	u8 *p = s.s;
	u8 *end = s.len > 0 ? p + s.len : p;
	while (!out->err && p < end) {
		if (out->off == out->end) {
			out_flush(out);
		} else {
			while (out->off < out->end && p < end) {
				*out->off++ = *p++;
			}
		}
	}
}

static void
out_strv_(Out *out, Str *sv, Size n)
{
	for (Size i = 0; i < n; ++i) {
		out_str(out, sv[i]);
	}
}
#define out_strv(O, ...) \
	out_strv_((O), (Str []){ __VA_ARGS__ }, ARRLEN((Str []){ __VA_ARGS__ }))

static void
out_i64(Out *out, i64 n)
{
	u8 buf[32];
	u8 *end = buf + ARRLEN(buf);
	u8 *p = end;
	i64 t = n < 0 ? n : -n; // negative handles INT64_MIN without UB
	do {
		*--p = (u8)('0' - (t % 10));
	} while (t /= 10);
	if (n < 0) {
		*--p = '-';
	}
	out_str(out, str_from_span(p, end));
}
```

### Silent sinks (avoid `if (log)` branches)

When output or logging is optional, pass a silent `Out` (`fd = -2`, or `lvl = 0` bitmask when `Out` carries log levels) instead of `NULL` so callers execute one branchless path without setting `err`.

### Memory sinks as string builders

**1. Fixed caller / stack / scratch buffer (`out_mem_create`):** use when a bounded size is known (formatting a number, small path, or header). Overflow sets `err = 1` and drops the excess cleanly:

```c
static Out
out_mem_create(u8 *buf, Size cap)
{
	Out ret = {0};
	ret.buf = ret.off = buf;
	ret.end = cap > 0 ? buf + cap : buf;
	ret.fd  = -1;
	return ret;
}

static Str
out_mem_finalize(Out *out)
{
	return str_from_span(out->buf, out->off);
}
```

**2. Arena-tail sink (dynamic length):** use when building an arbitrarily sized string directly at the front of an `Arena *a`. Do not allocate from `a` until finalized; overflow triggers `oom()`:

```c
static Out
out_arena_create(Arena *a)
{
	Out ret = {0};
	ret.buf = ret.off = a->beg;
	ret.end = a->end;
	ret.fd  = -1; // if out_flush runs on overflow, call oom() or set err
	return ret;
}

static Str
out_arena_finalize(Out *a_out, Arena *a)
{
	ASSERT(a_out->buf == a->beg);
	if (a_out->err) {
		oom();
	}
	Str s = str_from_span(a_out->buf, a_out->off);
	a->beg = a_out->off;
	return s;
}
```
