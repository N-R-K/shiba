CC ?= cc
CFLAGS ?= -O2
WARNINGS = -std=c11 -Wall -Wextra -Wno-unused
PREFIX ?= /usr/local
DESTDIR ?=

.PHONY: all clean install

all: shiba

shiba: main_posix.c watcher_inotify.h tls.c watcher_inotify.c dir_posix.c core.c config.c pass.c imap.c imapcon.c watch.c shiba.c
	$(CC) $(CPPFLAGS) $(MBEDTLS_CPPFLAGS) $(CFLAGS) $(WARNINGS) $(LDFLAGS) -o $@ main_posix.c $(LDLIBS) $(MBEDTLS_LIBS)

install: shiba
	install -d $(DESTDIR)$(PREFIX)/bin
	install -d $(DESTDIR)$(PREFIX)/share/man/man1
	install -d $(DESTDIR)$(PREFIX)/share/man/man5
	install -m 755 shiba $(DESTDIR)$(PREFIX)/bin/shiba
	install -m 644 etc/shiba.1 $(DESTDIR)$(PREFIX)/share/man/man1/shiba.1
	install -m 644 etc/shiba.conf.5 $(DESTDIR)$(PREFIX)/share/man/man5/shiba.conf.5

clean:
	rm -f shiba

include etc/mbedtls.mk
