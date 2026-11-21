// A server can send more session tickets than one read or write step retries.
// Both paths must yield to the loop instead of spinning on them forever.
#define main shiba_test_main
#define mbedtls_ssl_read fake_ssl_read
#define mbedtls_ssl_write fake_ssl_write
#include "../main_posix.c"
#undef mbedtls_ssl_write
#undef mbedtls_ssl_read
#undef main

#include <stdio.h>

static int read_calls, write_calls;

int
fake_ssl_read(mbedtls_ssl_context *ssl, unsigned char *buf, size_t len)
{
	(void)ssl; (void)buf; (void)len;
	++read_calls;
	return MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET;
}

int
fake_ssl_write(mbedtls_ssl_context *ssl, const unsigned char *buf, size_t len)
{
	(void)ssl; (void)buf; (void)len;
	++write_calls;
	return MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET;
}

int
main(void)
{
	OsConnTls t = { .fd = 1, .tcp_done = true, .tls_done = true };
	OsConn c = { .fd = 1, .kind = OS_CONN_TLS, .impl = &t };
	u8 buf[1];

	OsIo r = os_conn_read(&c, buf, sizeof buf);
	if (r.err != OS_IO_AGAIN || read_calls != TLS_MAX_RETRIES
	    || t.rwant != (OS_READ | OS_WRITE)) {
		fprintf(stderr, "FAIL read ticket flood: %d calls, err %d\n",
			read_calls, r.err);
		return 1;
	}

	OsIo w = os_conn_write(&c, buf, sizeof buf);
	if (w.err != OS_IO_AGAIN || write_calls != TLS_MAX_RETRIES
	    || t.wwant != OS_WRITE) {
		fprintf(stderr, "FAIL write ticket flood: %d calls, err %d\n",
			write_calls, w.err);
		return 1;
	}
	return 0;
}
