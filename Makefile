CC ?= cc
CFLAGS ?= -O2
WARNINGS = -std=c11 -Wall -Wextra -Wno-unused
PREFIX ?= /usr/local
DESTDIR ?=

.PHONY: all clean install

all: shiba

shiba: main_posix.c tls.c watcher_inotify.c core.c config.c pass.c imap.c imapcon.c watch.c shiba.c
	$(CC) $(CPPFLAGS) $(MBEDTLS_CPPFLAGS) $(CFLAGS) $(WARNINGS) $(LDFLAGS) -o $@ main_posix.c $(LDLIBS) $(MBEDTLS_LIBS)

install: shiba
	mkdir -p $(DESTDIR)$(PREFIX)/bin
	mkdir -p $(DESTDIR)$(PREFIX)/share/man/man1
	mkdir -p $(DESTDIR)$(PREFIX)/share/man/man5
	cp shiba $(DESTDIR)$(PREFIX)/bin/shiba
	chmod 755 $(DESTDIR)$(PREFIX)/bin/shiba
	cp etc/shiba.1 $(DESTDIR)$(PREFIX)/share/man/man1/shiba.1
	chmod 644 $(DESTDIR)$(PREFIX)/share/man/man1/shiba.1
	cp etc/shiba.conf.5 $(DESTDIR)$(PREFIX)/share/man/man5/shiba.conf.5
	chmod 644 $(DESTDIR)$(PREFIX)/share/man/man5/shiba.conf.5

clean:
	rm -f shiba

include etc/mbedtls.mk
