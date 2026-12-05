// Real implicit-TLS fetch over Conn: connect, handshake, send a request and
// read the first response bytes. Takes HOST PORT CAFILE ok|fail|fail-imap|fail-hostname,
// where `fail` expects a certificate verification error that names the
// certificate, `fail-hostname` adds a hostname mismatch, and `fail-imap`
// expects the same reason to reach an ImapCon and survive its close.
#define main shiba_test_main
#include "../main_posix.c"
#undef main

#include <stdio.h>
#include <arpa/inet.h>
#include <netinet/in.h>

static bool
contains(Str hay, Str needle)
{
	for (Size i = 0; i + needle.len <= hay.len; ++i) {
		if (str_match(str_shave(hay, i, STR_HEAD), needle, STR_PREFIX)) {
			return true;
		}
	}
	return false;
}

static bool
contains_nocase(Str hay, Str needle)
{
	for (Size i = 0; i + needle.len <= hay.len; ++i) {
		if (str_match(str_shave(hay, i, STR_HEAD), needle, STR_PREFIX | STR_NOCASE)) {
			return true;
		}
	}
	return false;
}

static bool
deadline_check(void)
{
	ConnTls t = {0};
	t.connect_deadline = 5000;
	Conn c = { .fd = -1, .kind = CONN_TLS, .impl = &t };
	bool ok = conn_next_ms(&c, 1000) == 4000;
	Conn plain = conn_open(-1);
	ok = ok && conn_next_ms(&plain, 1000) == -1;
	t.tcp_done = t.tls_done = true;
	ok = ok && conn_next_ms(&c, 1000) == -1;
	if (!ok) {
		fprintf(stderr, "FAIL conn_next_ms\n");
	}
	return ok;
}

static bool
dns_cache_check(void)
{
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0) {
		return false;
	}
	struct sockaddr_in sa = { .sin_family = AF_INET };
	sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	bool ok = bind(fd, (struct sockaddr *)&sa, sizeof sa) == 0;
	socklen_t slen = (socklen_t)sizeof sa;
	ok = ok && getsockname(fd, (struct sockaddr *)&sa, &slen) == 0;
	if (!ok) {
		os_close(fd);
		return false;
	}
	u8 scratchbuf[1 << 12];
	Arena scratch = arena_create(scratchbuf, sizeof scratchbuf);
	ConnTls slot = {0};
	TlsState state = {0};
	slot.state = &state;
	mbedtls_ssl_config_init(&state.conf);
	ok = psa_crypto_init() == PSA_SUCCESS;
	if (ok) {
		ok = mbedtls_ssl_config_defaults(&state.conf, MBEDTLS_SSL_IS_CLIENT,
			MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT) == 0;
	}
	if (ok) {
		Str host = S("127.0.0.1");
		state.ok = true;
		tls_resolve(&state, host, ntohs(sa.sin_port), scratch);
		ok = state.dns_ok;
		if (ok) {
			Conn c;
			ok = conn_connect(&c, host, ntohs(sa.sin_port), scratch, &slot);
			if (ok) {
				u8 buf[1];
				for (int i = 0; i < 50 && state.dns_cached; ++i) {
					OsIo r = conn_read(&c, buf, 1);
					if (r.err == OS_IO_ERR) {
						break;
					}
					if (r.err != OS_IO_AGAIN) {
						ok = false;
						break;
					}
					OsPoll p = { .fd = c.fd, .ev = conn_want(&c, false) };
					os_poll(&p, 1, 10);
				}
				ok = ok && !state.dns_cached;
			}
			conn_close(&c);
		}
		state.ok = false;
	}
	if (state.dns_addrs) {
		freeaddrinfo(state.dns_addrs);
		state.dns_addrs = NULL;
	}
	state.dns_cached = false;
	mbedtls_ssl_config_free(&state.conf);
	os_close(fd);
	if (!ok) {
		fprintf(stderr, "FAIL dns cache invalidation\n");
	}
	return ok;
}

static bool
dns_stale_check(void)
{
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0) {
		return false;
	}
	struct sockaddr_in sa = { .sin_family = AF_INET };
	sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	bool ok = bind(fd, (struct sockaddr *)&sa, sizeof sa) == 0;
	socklen_t slen = (socklen_t)sizeof sa;
	ok = ok && getsockname(fd, (struct sockaddr *)&sa, &slen) == 0;
	if (!ok) {
		os_close(fd);
		return false;
	}
	u8 scratchbuf[1 << 12];
	Arena scratch = arena_create(scratchbuf, sizeof scratchbuf);
	ConnTls ta = {0}, tb = {0};
	TlsState state = {0};
	ta.state = tb.state = &state;
	mbedtls_ssl_config_init(&state.conf);
	ok = psa_crypto_init() == PSA_SUCCESS;
	if (ok) {
		ok = mbedtls_ssl_config_defaults(&state.conf, MBEDTLS_SSL_IS_CLIENT,
			MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT) == 0;
	}
	if (ok) {
		Str host = S("127.0.0.1");
		u16 port = ntohs(sa.sin_port);
		state.ok = true;
		tls_resolve(&state, host, port, scratch);
		ok = state.dns_ok;
		if (ok) {
			Conn a = { .fd = -1 }, b = { .fd = -1 };
			ok = conn_connect(&a, host, port, scratch, &ta);
			if (ok) {
				ok = conn_connect(&b, host, port, scratch, &tb);
			}
			if (ok) {
				freeaddrinfo(state.dns_addrs);
				state.dns_addrs = NULL;
				state.dns_cached = false;
				u8 buf[1];
				for (int i = 0; i < 50 && ok; ++i) {
					OsIo r = conn_read(&a, buf, 1);
					if (r.err == OS_IO_ERR) {
						break;
					}
					if (r.err != OS_IO_AGAIN) {
						ok = false;
						break;
					}
					OsPoll p = { .fd = a.fd, .ev = conn_want(&a, false) };
					os_poll(&p, 1, 10);
				}
				Str err = conn_err(&a);
				ok = ok && err.len > 0 && contains(err, S("cannot connect to"));
			}
			conn_close(&b);
			conn_close(&a);
		}
		state.ok = false;
	}
	if (state.dns_addrs) {
		freeaddrinfo(state.dns_addrs);
		state.dns_addrs = NULL;
	}
	state.dns_cached = false;
	mbedtls_ssl_config_free(&state.conf);
	os_close(fd);
	if (!ok) {
		fprintf(stderr, "FAIL dns stale address check\n");
	}
	return ok;
}

// Hand the live connection to ImapCon and let the handshake fail. The reason
// must outlive imap_con_close: ImapCon keeps its own copy, because closing
// frees the connection's buffer that conn_err points into.
static int
imap_fail_run(Conn c)
{
	ImapCon con;
	Out log = {0}; // a zero-level Out is silent
	imap_con_start(&con, c, S("u"), S("p"), S("INBOX"), &log, os_now_ms());
	i64 deadline = os_now_ms() + 10000;
	while (con.state != IMAP_CON_FAILED && con.state != IMAP_CON_NO_IDLE
	    && os_now_ms() < deadline) {
		OsPoll p;
		imap_con_poll(&con, &p);
		if (p.fd < 0) {
			break;
		}
		i64 left = deadline - os_now_ms();
		int r = os_poll(&p, 1, left > 0 ? left : 0);
		if (r == OS_POLL_INTR) {
			continue;
		}
		if (r == OS_POLL_ERR) {
			break;
		}
		if (r > 0) {
			imap_con_ready(&con, os_now_ms());
		}
	}
	imap_con_close(&con);
	if (con.state == IMAP_CON_FAILED
	    && contains(con.err, S("certificate"))) {
		return 0;
	}
	fprintf(stderr, "FAIL fail-imap: state %d, err `%.*s`\n",
		(int)con.state, (int)con.err.len, (char *)con.err.s);
	return 1;
}

int
main(int argc, char **argv)
{
	if (argc == 1) {
		return (deadline_check() && dns_cache_check() && dns_stale_check()) ? 0 : 1;
	}
	if (argc != 5) {
		fprintf(stderr, "usage: %s HOST PORT CAFILE ok|fail|fail-imap|fail-hostname\n",
			argv[0]);
		return 2;
	}
	Str host = str_from_cstr(argv[1]);
	Str cafile = str_from_cstr(argv[3]);
	I64Read pr = str_to_i64(str_from_cstr(argv[2]));
	if (!pr.ok || pr.n < 1 || pr.n > 65535) {
		fprintf(stderr, "bad port `%s`\n", argv[2]);
		return 2;
	}
	bool want_ok = str_eq(str_from_cstr(argv[4]), S("ok"));
	bool want_fail = str_eq(str_from_cstr(argv[4]), S("fail"));
	bool want_imapfail = str_eq(str_from_cstr(argv[4]), S("fail-imap"));
	bool want_hostfail = str_eq(str_from_cstr(argv[4]), S("fail-hostname"));
	if (!want_ok && !want_fail && !want_imapfail && !want_hostfail) {
		fprintf(stderr, "mode must be `ok`, `fail`, `fail-imap` or `fail-hostname`\n");
		return 2;
	}
	u8 scratchbuf[1 << 16];
	Arena scratch = arena_create(scratchbuf, sizeof scratchbuf);
	ConnTls slot = {0};
	TlsState state = {0};
	slot.state = &state;
	if (!tls_setup(&state, cafile, scratch)) {
		fprintf(stderr, "tls_setup: %.*s\n",
			(int)state.err.len, (char *)state.err.s);
		tls_free(&slot);
		return 1;
	}

	Conn c;
	if (!conn_connect(&c, host, (u16)pr.n, scratch, &slot)) {
		Str err = conn_err(&c);
		fprintf(stderr, "connect failed: %.*s\n", (int)err.len, (char *)err.s);
		conn_close(&c);
		tls_free(&slot);
		return 1;
	}
	if (want_imapfail) {
		int status = imap_fail_run(c); // the ImapCon owns and closes it now
		tls_free(&slot);
		return status;
	}

	Str req = S("GET / HTTP/1.0\r\n\r\n");
	u8 resp[4096];
	Size sent = 0, got = 0;
	OsIoRes last = OS_IO_AGAIN;
	Str last_err = {0};
	bool done = false;
	i64 deadline = os_now_ms() + 10000;
	while (os_now_ms() < deadline) {
		u8 ev = (u8)(OS_READ | conn_want(&c, sent < req.len));
		OsPoll p = { .fd = c.fd, .ev = ev };
		i64 left = deadline - os_now_ms();
		int r = os_poll(&p, 1, left);
		if (r == OS_POLL_INTR) {
			continue;
		}
		if (r == OS_POLL_ERR) {
			fprintf(stderr, "poll failed\n");
			last = OS_IO_ERR;
			break;
		}
		if (r == 0) {
			continue;
		}

		if (sent < req.len) {
			OsIo w = conn_write(&c, req.s + sent, req.len - sent);
			if (w.err == OS_IO_OK) {
				sent += w.n;
			} else if (w.err != OS_IO_AGAIN) {
				last = w.err;
				last_err = conn_err(&c);
				break;
			}
		}
		OsIo rd = conn_read(&c, resp + got, SIZEOF(resp) - got);
		if (rd.err == OS_IO_OK) {
			got += rd.n;
			if (got >= 5) {
				done = true;
				break;
			}
		} else if (rd.err != OS_IO_AGAIN) {
			last = rd.err;
			last_err = conn_err(&c);
			break;
		}
	}

	int status = 1;
	if (want_ok) {
		Str head = { resp, got };
		if (done && str_match(head, S("HTTP/"), STR_PREFIX)) {
			status = 0;
		} else {
			fprintf(stderr, "FAIL ok: no HTTP response, got %d, err `%.*s`\n",
				(int)got, (int)last_err.len, (char *)last_err.s);
		}
	} else if (want_hostfail) {
		if (last == OS_IO_ERR && contains(last_err, S("certificate")) &&
		    (contains_nocase(last_err, S("hostname")) ||
		     contains_nocase(last_err, S("CN")) ||
		     contains(last_err, S("does not match")))) {
			status = 0;
		} else {
			fprintf(stderr,
				"FAIL fail-hostname: result %d, err `%.*s`, want a hostname mismatch\n",
				last, (int)last_err.len, (char *)last_err.s);
		}
	} else {
		if (last == OS_IO_ERR && contains(last_err, S("certificate"))) {
			status = 0;
		} else {
			fprintf(stderr,
				"FAIL fail: result %d, err `%.*s`, want a certificate error\n",
				last, (int)last_err.len, (char *)last_err.s);
		}
	}
	conn_close(&c);
	tls_free(&slot);
	return status;
}
