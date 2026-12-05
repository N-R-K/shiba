// The TLS transport shiba connects over. Included by main_posix.c before the
// plain socket helpers and never compiled on its own: it knows what sits on
// top of an fd and nothing else, so the loop, the poll set and the signal pipe
// stay where a port to another OS would change them.
//
// Every call here is one non-blocking step. A TCP connect and a TLS handshake
// each take several poll rounds, so a step that cannot finish says which
// direction it is waiting on (OS_READ/OS_WRITE) instead of blocking. The read
// and write directions are kept apart because a TLS read can want write and a
// TLS write can want read.

#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>

#include <mbedtls/error.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>
#include <psa/crypto_extra.h>
#include <mbedtls/net_sockets.h>

enum { TLS_HOST_MAX = 256, TLS_CONNECT_MS = 10 * 1000, TLS_MAX_RETRIES = 8 };

// One process-wide TLS identity: the CA chain and the client configuration
// loaded into it. `tls_setup` loads it once and remembers a failure, so every
// connect after a bad start fails the same way instead of re-reading the disk.
typedef struct {
	bool inited;
	bool ok;
	Str err;
	u8 errbuf[256];
	Str dns_err;
	u8 dns_errbuf[256];
	bool dns_cached;
	bool dns_ok;
	u16 dns_port;
	Size dns_hostlen;
	u8 dns_host[TLS_HOST_MAX];
	struct addrinfo *dns_addrs;
	mbedtls_ssl_config conf;
	mbedtls_x509_crt ca;
} TlsState;

// Per-connection TLS state. While the connection is being established both
// paths share `hwant`, the direction the handshake waits on; once it is up,
// `rwant` and `wwant` belong to the read and write paths separately so one
// succeeding operation cannot clear the other's direction.
struct ConnTls {
	TlsState *state;
	int fd;
	const struct addrinfo *cur;
	struct addrinfo *addrs;
	u8 addrbuf[4096];
	i64 connect_deadline;
	int connect_errno;
	u16 port;
	Size hostlen;
	u8 hostbuf[TLS_HOST_MAX];
	bool tcp_done;
	bool tls_done;
	bool ssl_inited;
	bool failed;
	u8 hwant, rwant, wwant;
	Size errlen;
	u8 errbuf[256];
	mbedtls_ssl_context ssl;
};

static void
out_cstr(Out *o, const char *s)
{
	out_str(o, str_from_cstr((char *)s));
}

// Append `: <mbedtls text> (<code>)`, the way every transport error ends.
static void
out_rc(Out *o, int rc)
{
	out_str(o, S(": "));
	Size cap = (Size)(o->end - o->off);
	if (cap > 0) {
		char *p = (char *)o->off;
		mbedtls_strerror(rc, p, cap);
		Size n = 0;
		while (n + 1 < cap && p[n]) {
			++n;
		}
		o->off += n;
	}
	out_str(o, S(" ("));
	out_i64(o, rc);
	out_str(o, S(")"));
}

// Start the reason text; once one exists, later writes are dropped.
static Out
conn_err_begin(ConnTls *t)
{
	Out o = out_mem_create(t->errbuf, sizeof t->errbuf);
	if (t->failed) {
		o.end = o.off;
	}
	return o;
}

static void
conn_err_end(ConnTls *t, Out *o)
{
	if (!t->failed) {
		t->errlen = (Size)(o->off - o->buf);
		t->failed = true;
	}
}

static void
tls_errv(TlsState *s, Str *sv, Size n)
{
	Out o = out_mem_create(s->errbuf, sizeof s->errbuf);
	for (Size i = 0; i < n; ++i) {
		out_str(&o, sv[i]);
	}
	s->err = out_mem_finalize(&o);
}
#define tls_err(s, ...) tls_errv((s), (Str []){ __VA_ARGS__ }, ARRLEN((Str []){ __VA_ARGS__ }))

static void
tls_rc(TlsState *s, Str head, int rc)
{
	Out o = out_mem_create(s->errbuf, sizeof s->errbuf);
	out_str(&o, head);
	out_rc(&o, rc);
	s->err = out_mem_finalize(&o);
}

// Reset the chain on every attempt: a failed parse may have left part of it.
static bool
tls_ca_load(TlsState *s, Str path, const char *cpath)
{
	mbedtls_x509_crt_free(&s->ca);
	mbedtls_x509_crt_init(&s->ca);
	int r = mbedtls_x509_crt_parse_file(&s->ca, cpath);
	if (r == 0 || (r > 0 && s->ca.raw.len > 0)) {
		return true;
	}
	Out o = out_mem_create(s->errbuf, sizeof s->errbuf);
	out_strv(&o, S("cannot load CA `"), path, S("`"));
	if (r < 0) {
		out_rc(&o, r);
	} else {
		out_str(&o, S(": no certificate parsed"));
	}
	s->err = out_mem_finalize(&o);
	return false;
}

static bool
tls_ca_system(TlsState *s)
{
	// The OS package manager owns these, symlinks and root ownership are the
	// convention (Debian ships the bundle as a symlink), and OpenSSL and Go
	// read them as-is; second-guessing the file here would only break the
	// system store, not protect it.
	static const char *const PATHS[] = {
		"/etc/ssl/certs/ca-certificates.crt",
		"/etc/ssl/certs/ca-bundle.crt",
		"/etc/ssl/cert.pem",
		"/etc/pki/tls/certs/ca-bundle.crt",
	};
	for (Size i = 0; i < ARRLEN(PATHS); ++i) {
		if (tls_ca_load(s, str_from_cstr((char *)PATHS[i]), PATHS[i])) {
			return true;
		}
	}
	return false;
}

static bool
tls_setup(TlsState *s, Str ca_file, Arena scratch)
{
	if (s->inited) {
		return s->ok;
	}
	s->inited = true;
	mbedtls_ssl_config_init(&s->conf);
	mbedtls_x509_crt_init(&s->ca);
	if (psa_crypto_init() != PSA_SUCCESS) {
		tls_err(s, S("cannot initialize the TLS crypto library"));
		return false;
	}
	int r = mbedtls_ssl_config_defaults(&s->conf, MBEDTLS_SSL_IS_CLIENT,
		MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT);
	if (r != 0) {
		tls_rc(s, S("cannot set the TLS defaults"), r);
		return false;
	}
	bool ca_ok;
	if (ca_file.len == 0) {
		ca_ok = tls_ca_system(s);
	} else {
		ca_ok = tls_ca_load(s, ca_file, str_to_cstr(ca_file, &scratch));
	}
	if (!ca_ok) {
		return false;
	}
	mbedtls_ssl_conf_authmode(&s->conf, MBEDTLS_SSL_VERIFY_REQUIRED);
	mbedtls_ssl_conf_ca_chain(&s->conf, &s->ca, NULL);
	s->ok = true;
	return true;
}

// Release the CA chain, DNS cache and client configuration on shutdown. Every
// slot carved by one tls_init shares this state, so any of them names it.
static void
tls_free(ConnTls *slot)
{
	TlsState *s = slot ? slot->state : NULL;
	if (!s) {
		return;
	}
	if (s->dns_addrs) {
		freeaddrinfo(s->dns_addrs);
		s->dns_addrs = NULL;
	}
	mbedtls_ssl_config_free(&s->conf);
	mbedtls_x509_crt_free(&s->ca);
	s->inited = false;
	s->ok = false;
	s->dns_cached = false;
}

static TlsSlots
tls_init(Out *eout, Str ca_file, Arena *mem, Size n)
{
	TlsSlots r = {0};
	TlsState *state = arena_item(mem, TlsState);
	r.slots = arena_array(mem, ConnTls *, n);
	for (Size i = 0; i < n; ++i) {
		r.slots[i] = arena_item(mem, ConnTls);
		r.slots[i]->state = state;
	}
	Arena scratch = *mem;                 // after persistent allocations
	if (!tls_setup(state, ca_file, scratch)) {
		log(eout, LOG_FATAL, S("TLS unavailable: "), state->err);
		if (n > 0) {
			tls_free(r.slots[0]);
		}
		return r;
	}
	r.ok = true;
	return r;
}

static int
tls_send(void *ctx, const unsigned char *buf, size_t len)
{
	ConnTls *t = ctx;
	OsIo w = os_write(t->fd, (u8 *)buf, (Size)len, OS_WRITE_NONBLOCK);
	if (w.err == OS_IO_OK) {
		return (int)w.n;
	}
	return (w.err == OS_IO_AGAIN)
		? MBEDTLS_ERR_SSL_WANT_WRITE : MBEDTLS_ERR_NET_SEND_FAILED;
}

static int
tls_recv(void *ctx, unsigned char *buf, size_t len)
{
	ConnTls *t = ctx;
	OsIo r = os_read(t->fd, (u8 *)buf, (Size)len);
	if (r.err == OS_IO_OK) {
		return (int)r.n;
	}
	if (r.err == OS_IO_EOF) {
		return 0;
	}
	return (r.err == OS_IO_AGAIN)
		? MBEDTLS_ERR_SSL_WANT_READ : MBEDTLS_ERR_NET_RECV_FAILED;
}

static struct addrinfo *
tls_addrs_copy(Arena *a, const struct addrinfo *src)
{
	struct addrinfo *head = NULL, **tail = &head;
	for (; src; src = src->ai_next) {
		arena_rm_gap(a);
		struct addrinfo *n = arena_item_soft(a, struct addrinfo);
		if (!n) {
			return NULL;
		}
		n->ai_family = src->ai_family;
		n->ai_socktype = src->ai_socktype;
		n->ai_protocol = src->ai_protocol;
		n->ai_addrlen = src->ai_addrlen;
		// exactly `ai_addrlen` bytes, aligned for any socket address; a full
		// `sockaddr_storage` cell per address wastes ~100 bytes of the 4 KiB slot
		u8 *addr = arena_alloc(a, 1, (Size)src->ai_addrlen,
			(Size)_Alignof(struct sockaddr_storage), ARENA_SOFTFAIL);
		if (!addr) {
			return NULL;
		}
		n->ai_addr = memcpy(addr, src->ai_addr, (size_t)src->ai_addrlen);
		*tail = n;
		tail = &n->ai_next;
	}
	return head;
}

static bool
tls_connect_next(ConnTls *t)
{
	if (t->fd >= 0) {
		os_close(t->fd);
		t->fd = -1;
	}
	while (t->cur) {
		const struct addrinfo *ai = t->cur;
		t->cur = ai->ai_next;
		int fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
		if (fd < 0) {
			t->connect_errno = errno;
			continue;
		}
		int fl = fcntl(fd, F_GETFL);
		int fdf = fcntl(fd, F_GETFD);
		if (fl < 0 || fdf < 0
		    || fcntl(fd, F_SETFL, fl | O_NONBLOCK) != 0
		    || fcntl(fd, F_SETFD, fdf | FD_CLOEXEC) != 0) {
			t->connect_errno = errno;
			os_close(fd);
			continue;
		}
		int rc = connect(fd, ai->ai_addr, ai->ai_addrlen);
		if (rc == 0 || (rc < 0 && (errno == EINPROGRESS || errno == EINTR))) {
			t->fd = fd;
			t->tcp_done = (rc == 0);
			t->hwant = OS_WRITE;
			t->connect_deadline = os_now_ms() + TLS_CONNECT_MS;
			t->connect_errno = 0;
			return true;
		}
		t->connect_errno = errno;
		os_close(fd);
	}
	t->state->dns_cached = false;
	return false;
}

static Str
conn_host(const ConnTls *t)
{
	return (Str){ (u8 *)t->hostbuf, t->hostlen };
}

static void
conn_connect_err(ConnTls *t)
{
	Out o = conn_err_begin(t);
	out_strv(&o, S("cannot connect to `"), conn_host(t), S("` port "));
	out_i64(&o, t->port);
	if (t->connect_errno != 0) {
		out_str(&o, S(": "));
		out_cstr(&o, strerror(t->connect_errno));
	} else {
		out_str(&o, S(": no address"));
	}
	conn_err_end(t, &o);
}

static void
tls_resolve(TlsState *s, Str host, u16 port, Arena scratch)
{
	ASSERT(host.len > 0 && host.s != NULL && host.len <= TLS_HOST_MAX);
	if (s->dns_cached && s->dns_port == port && s->dns_hostlen == host.len
	    && memcmp(s->dns_host, host.s, (size_t)host.len) == 0) {
		return;
	}
	if (s->dns_addrs) {
		freeaddrinfo(s->dns_addrs);
		s->dns_addrs = NULL;
	}
	s->dns_ok = false;
	s->dns_port = port;
	s->dns_hostlen = host.len;
	memcpy(s->dns_host, host.s, (size_t)host.len);
	s->dns_err = (Str){0};
	char *chost = str_to_cstr(host, &scratch);
	u8 pbuf[24];
	char *cport = str_to_cstr(str_from_i64(pbuf, sizeof pbuf, port), &scratch);
	struct addrinfo hints = {0};
	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = SOCK_STREAM;
	struct addrinfo *res = NULL;
	int gai = getaddrinfo(chost, cport, &hints, &res);
	if (gai != 0) {
		Out o = out_mem_create(s->dns_errbuf, sizeof s->dns_errbuf);
		out_str(&o, str_from_cstr((char *)gai_strerror(gai)));
		s->dns_err = out_mem_finalize(&o);
		return;
	}
	s->dns_addrs = res;
	s->dns_ok = true;
	s->dns_cached = true;
}

// Fail over promptly so a blackholed address cannot stall the session.
static OsIoRes
tls_progress(ConnTls *t)
{
	if (t->failed) {
		return OS_IO_ERR;
	}
	if (!t->tcp_done) {
		// SO_ERROR reads 0 while a connect is still in progress, so it is
		// checked before getpeername and only a nonzero value is a failure.
		int soerr = 0;
		socklen_t slen = sizeof soerr;
		bool retry = false;
		if (getsockopt(t->fd, SOL_SOCKET, SO_ERROR, &soerr, &slen) != 0) {
			t->connect_errno = errno;
			retry = true;
		} else if (soerr != 0) {
			t->connect_errno = soerr;
			retry = true;
		} else {
			struct sockaddr_storage ss;
			socklen_t alen = sizeof ss;
			if (getpeername(t->fd, (struct sockaddr *)&ss, &alen) != 0) {
				if (errno == ENOTCONN || errno == EINPROGRESS
				    || errno == EALREADY) {
					if (os_now_ms() >= t->connect_deadline) {
						t->connect_errno = ETIMEDOUT;
						retry = true;
					} else {
						t->hwant = OS_WRITE;
						return OS_IO_AGAIN;
					}
				} else {
					t->connect_errno = errno;
					retry = true;
				}
			} else {
				t->tcp_done = true;
			}
		}
		if (!t->tcp_done && retry && !tls_connect_next(t)) {
			conn_connect_err(t);
			return OS_IO_ERR;
		}
		if (!t->tcp_done) {
			return OS_IO_AGAIN;
		}
	}
	if (!t->tls_done) {
		if (os_now_ms() >= t->connect_deadline) {
			t->connect_errno = ETIMEDOUT;
			conn_connect_err(t);
			return OS_IO_ERR;
		}
		int r = mbedtls_ssl_handshake(&t->ssl);
		if (r == 0) {
			t->tls_done = true;
		} else if (r == MBEDTLS_ERR_SSL_WANT_READ) {
			t->hwant = OS_READ;
			return OS_IO_AGAIN;
		} else if (r == MBEDTLS_ERR_SSL_WANT_WRITE) {
			t->hwant = OS_WRITE;
			return OS_IO_AGAIN;
		} else {
			t->hwant = 0;
			uint32_t flags = mbedtls_ssl_get_verify_result(&t->ssl);
			if (flags != 0) {
				Out o = conn_err_begin(t);
				out_str(&o, S("certificate verification failed: "));
				Size cap = (Size)(o.end - o.off);
				if (cap > 0) {
					int n = mbedtls_x509_crt_verify_info(
						(char *)o.off, cap, "", flags);
					if (n > 0) {
						o.off += MIN((Size)n, cap - 1);
					}
				}
				conn_err_end(t, &o);
			} else {
				Out o = conn_err_begin(t);
				out_str(&o, S("TLS handshake failed"));
				out_rc(&o, r);
				conn_err_end(t, &o);
			}
			return OS_IO_ERR;
		}
	}
	return OS_IO_OK;
}

static OsIo
conn_read(Conn *c, u8 *buf, Size len)
{
	if (c->kind == CONN_PLAIN) {
		ASSERT(c->fd >= 0);
		return os_read(c->fd, buf, len);
	}
	ASSERT(c->kind == CONN_TLS);
	ConnTls *t = c->impl;
	if (!t || t->failed || c->fd < 0) {
		return (OsIo){ .err = OS_IO_ERR };
	}
	OsIoRes pr = tls_progress(t);
	c->fd = t->fd;
	if (pr != OS_IO_OK) {
		t->rwant = 0;
		return (OsIo){ .err = pr };
	}
	for (int i = 0; i < TLS_MAX_RETRIES; ++i) {
		int n = mbedtls_ssl_read(&t->ssl, buf, (size_t)len);
		if (n > 0) {
			t->rwant = 0;
			return (OsIo){ .err = OS_IO_OK, .n = (Size)n };
		}
		if (n == 0 || n == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) {
			t->rwant = 0;
			return (OsIo){ .err = OS_IO_EOF };
		}
		if (n == MBEDTLS_ERR_SSL_WANT_READ) {
			// A post-handshake message may be fully buffered while read
			// still asks for input; consuming it lets the data through.
			if (mbedtls_ssl_check_pending(&t->ssl)) {
				continue;
			}
			t->rwant = OS_READ;
			return (OsIo){ .err = OS_IO_AGAIN };
		}
		if (n == MBEDTLS_ERR_SSL_WANT_WRITE) {
			t->rwant = OS_WRITE;
			return (OsIo){ .err = OS_IO_AGAIN };
		}
		if (n == MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET) {
			continue;
		}
		t->rwant = 0;
		Out o = conn_err_begin(t);
		out_str(&o, S("TLS read failed"));
		out_rc(&o, n);
		conn_err_end(t, &o);
		return (OsIo){ .err = OS_IO_ERR };
	}
	// A buffered ticket leaves no socket data to wait for: write readiness
	// wakes the loop so the next step can drain it.
	t->rwant = OS_READ | OS_WRITE;
	return (OsIo){ .err = OS_IO_AGAIN };
}

static OsIo
conn_write(Conn *c, u8 *buf, Size len)
{
	if (c->kind == CONN_PLAIN) {
		ASSERT(c->fd >= 0);
		return os_write(c->fd, buf, len, OS_WRITE_NONBLOCK);
	}
	ASSERT(c->kind == CONN_TLS);
	ConnTls *t = c->impl;
	if (!t || t->failed || c->fd < 0) {
		return (OsIo){ .err = OS_IO_ERR };
	}
	OsIoRes pr = tls_progress(t);
	c->fd = t->fd;
	if (pr != OS_IO_OK) {
		t->wwant = 0;
		return (OsIo){ .err = pr };
	}
	// The write can drive the handshake, so it can consume a ticket before it
	// writes a byte; retry those, bounded like the read path.
	for (int i = 0; i < TLS_MAX_RETRIES; ++i) {
		int n = mbedtls_ssl_write(&t->ssl, buf, (size_t)len);
		if (n >= 0) {
			t->wwant = 0;
			return (OsIo){ .err = OS_IO_OK, .n = (Size)n };
		}
		if (n == MBEDTLS_ERR_SSL_WANT_READ) {
			t->wwant = OS_READ;
			return (OsIo){ .err = OS_IO_AGAIN };
		}
		if (n == MBEDTLS_ERR_SSL_WANT_WRITE) {
			t->wwant = OS_WRITE;
			return (OsIo){ .err = OS_IO_AGAIN };
		}
		if (n == MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET) {
			continue;
		}
		t->wwant = 0;
		Out o = conn_err_begin(t);
		out_str(&o, S("TLS write failed"));
		out_rc(&o, n);
		conn_err_end(t, &o);
		return (OsIo){ .err = OS_IO_ERR };
	}
	t->wwant = OS_WRITE; // a buffered ticket is left: retry on the next poll
	return (OsIo){ .err = OS_IO_AGAIN };
}

// The poll directions the connection needs. A queued write adds OS_WRITE only
// while the transport is not already waiting on a read for it, which is what
// keeps a write blocked on the handshake from spinning the loop.
static u8
conn_want(const Conn *c, bool write_pending)
{
	if (c->kind == CONN_TLS && c->impl) {
		const ConnTls *t = c->impl;
		if (!t->tls_done) {
			return t->hwant;
		}
		u8 ev = (u8)(t->rwant | t->wwant);
		if (write_pending && !(t->wwant & OS_READ)) {
			ev |= OS_WRITE;
		}
		return ev;
	}
	return write_pending ? OS_WRITE : 0;
}

static i64
conn_next_ms(const Conn *c, i64 now)
{
	if (c->kind != CONN_TLS || !c->impl) {
		return -1;
	}
	const ConnTls *t = c->impl;
	if (t->tcp_done && t->tls_done) {
		return -1;
	}
	return (t->connect_deadline > now) ? t->connect_deadline - now : 0;
}

static Str
conn_err(const Conn *c)
{
	if (c->kind != CONN_TLS) {
		return (Str){0};
	}
	const ConnTls *t = c->impl;
	if (!t || !t->failed) {
		return (Str){0};
	}
	return (Str){ (u8 *)t->errbuf, t->errlen };
}

static void
conn_close(Conn *c)
{
	if (c->kind == CONN_TLS && c->impl) {
		ConnTls *t = c->impl;
		if (t->ssl_inited) {
			mbedtls_ssl_free(&t->ssl);
		}
		c->impl = NULL;
	}
	if (c->fd >= 0) {
		os_close(c->fd);
	}
	c->fd = -1;
}

static Conn
conn_open(int fd)
{
	return (Conn){ .fd = fd, .kind = CONN_PLAIN, .impl = NULL };
}

// `scratch` is by value: mbedtls copies the hostname before it goes away.
static bool
conn_connect(Conn *c, Str host, u16 port, Arena scratch, ConnTls *slot)
{
	*c = (Conn){ .fd = -1, .kind = CONN_TLS };
	ConnTls *t = slot;
	ASSERT(t != NULL);
	TlsState *s = t->state;
	ASSERT(s != NULL);
	UNPOISON(t->addrbuf, SIZEOF(t->addrbuf));
	*t = (ConnTls){0};
	t->state = s;
	c->impl = t;
	t->fd = -1;
	if (host.len <= 0 || str_index(host, '\0', 0x0) >= 0
	    || host.len > (Size)TLS_HOST_MAX) {
		Out o = conn_err_begin(t);
		out_str(&o, S("invalid host name"));
		conn_err_end(t, &o);
		return false;
	}
	t->hostlen = host.len;
	memcpy(t->hostbuf, host.s, (size_t)host.len);
	t->port = port;
	if (!s->ok) {
		Out o = conn_err_begin(t);
		out_strv(&o, S("TLS unavailable: "), s->err);
		conn_err_end(t, &o);
		return false;
	}
	tls_resolve(s, host, port, scratch);
	if (!s->dns_ok) {
		Out o = conn_err_begin(t);
		out_strv(&o, S("cannot resolve `"), host, S("`: "), s->dns_err);
		conn_err_end(t, &o);
		return false;
	}
	Arena addrs = arena_create(t->addrbuf, (Size)sizeof t->addrbuf);
	t->addrs = tls_addrs_copy(&addrs, s->dns_addrs);
	if (!t->addrs) {
		Out o = conn_err_begin(t);
		out_str(&o, S("cannot copy resolved addresses"));
		conn_err_end(t, &o);
		return false;
	}
	t->cur = t->addrs;
	if (!tls_connect_next(t)) {
		conn_connect_err(t);
		return false;
	}
	int fd = t->fd;
	c->fd = fd;
	char *chost = str_to_cstr(host, &scratch);
	mbedtls_ssl_init(&t->ssl);
	t->ssl_inited = true;
	int r = mbedtls_ssl_setup(&t->ssl, &s->conf);
	if (r != 0) {
		Out o = conn_err_begin(t);
		out_str(&o, S("TLS setup failed"));
		out_rc(&o, r);
		conn_err_end(t, &o);
		goto fail;
	}
	r = mbedtls_ssl_set_hostname(&t->ssl, chost);
	if (r != 0) {
		Out o = conn_err_begin(t);
		out_str(&o, S("cannot set the TLS hostname: "));
		out_i64(&o, r);
		conn_err_end(t, &o);
		goto fail;
	}
	mbedtls_ssl_set_bio(&t->ssl, t, tls_send, tls_recv, NULL);
	return true;

fail:
	mbedtls_ssl_free(&t->ssl);
	t->ssl_inited = false;
	os_close(fd);
	t->fd = -1;
	c->fd = -1;
	return false;
}
