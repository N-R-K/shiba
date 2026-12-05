include Makefile

WARNINGS += -Wshadow -Wconversion -Wno-sign-conversion
# The tests are always built this way: sanitizers and a trap on undefined
# behavior are what find the bugs, and none of them is a benchmark, so there is
# no release build of a test. `shiba` itself is the release artifact, and its
# debug twin is what the tests run. `-g3` keeps the macros in the debug info and
# `-gz=zstd` compresses its sections (this binutils and clang both take zstd;
# `-gz=zlib` if a toolchain ever does not).
DEBUG = -O0 -g3 -gz=zstd -DDEBUG -fsanitize=address,undefined -fsanitize-trap=undefined -fno-omit-frame-pointer
# AFL++ drives the parser in persistent mode, which needs its own compiler
# wrapper, hence its own target. The harness drives the parser and the schema,
# not the whole core, so clang's unused-function warnings are off here.
FUZZ_CC ?= afl-clang-fast
# `-Wno-shorten-64-to-32` is for AFL++'s own test-case length macro, which
# shortens `read`'s result; `-fno-sanitize-recover` is what makes a UB trap a
# crash the fuzzer sees
FUZZ = -O1 -g3 -gz=zstd -Wno-unused-function -Wno-shorten-64-to-32 \
	-fsanitize=address,undefined -fno-sanitize-recover=undefined
# fuzzing takes time, so this is five minutes: a check that the harness still
# compiles is `make -f etc/dev.mk tests/fuzz`, and a run is not meant to be
# shortened
FUZZ_SECONDS ?= 300
# no TUI and stop at the first crash: this is a check, not a session. AFL++
# sets its own ASAN_OPTIONS, so ours would only fight it
FUZZ_ENV = AFL_NO_UI=1 AFL_BENCH_UNTIL_CRASH=1 AFL_SKIP_CPUFREQ=1 \
	AFL_NO_AFFINITY=1 AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1

.PHONY: test e2e fuzz fuzz-imap dev-clean

shiba-debug: main_posix.c watcher_inotify.h tls.c watcher_inotify.c dir_posix.c core.c config.c pass.c imap.c imapcon.c watch.c shiba.c
	$(CC) $(CPPFLAGS) $(MBEDTLS_CPPFLAGS) $(CFLAGS) $(WARNINGS) $(DEBUG) $(LDFLAGS) -o $@ main_posix.c $(LDLIBS) $(MBEDTLS_LIBS)

tests/test: tests/test.c core.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARNINGS) $(DEBUG) $(LDFLAGS) -o $@ tests/test.c $(LDLIBS)

tests/app-test: tests/app-test.c core.c config.c pass.c imap.c imapcon.c watch.c shiba.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARNINGS) $(DEBUG) $(LDFLAGS) -o $@ tests/app-test.c $(LDLIBS)

tests/pass-test: tests/pass-test.c core.c config.c pass.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARNINGS) $(DEBUG) $(LDFLAGS) -o $@ tests/pass-test.c $(LDLIBS)

tests/pass-posix-test: tests/pass-posix-test.c main_posix.c watcher_inotify.h tls.c watcher_inotify.c dir_posix.c core.c config.c pass.c imap.c imapcon.c watch.c shiba.c
	$(CC) $(CPPFLAGS) $(MBEDTLS_CPPFLAGS) $(CFLAGS) $(WARNINGS) $(DEBUG) $(LDFLAGS) -o $@ tests/pass-posix-test.c $(LDLIBS) $(MBEDTLS_LIBS)

tests/config-test: tests/config-test.c core.c config.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARNINGS) $(DEBUG) $(LDFLAGS) -o $@ tests/config-test.c $(LDLIBS)

tests/imap-test: tests/imap-test.c core.c imap.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARNINGS) $(DEBUG) $(LDFLAGS) -o $@ tests/imap-test.c $(LDLIBS)

tests/lock-test: tests/lock-test.c main_posix.c watcher_inotify.h tls.c watcher_inotify.c dir_posix.c core.c config.c pass.c imap.c imapcon.c watch.c shiba.c
	$(CC) $(CPPFLAGS) $(MBEDTLS_CPPFLAGS) $(CFLAGS) $(WARNINGS) $(DEBUG) $(LDFLAGS) -o $@ tests/lock-test.c $(LDLIBS) $(MBEDTLS_LIBS)

tests/loop-test: tests/loop-test.c main_posix.c watcher_inotify.h tls.c watcher_inotify.c dir_posix.c core.c config.c pass.c imap.c imapcon.c watch.c shiba.c
	$(CC) $(CPPFLAGS) $(MBEDTLS_CPPFLAGS) $(CFLAGS) $(WARNINGS) $(DEBUG) $(LDFLAGS) -o $@ tests/loop-test.c $(LDLIBS) $(MBEDTLS_LIBS)

tests/imapcon-test: tests/imapcon-test.c main_posix.c watcher_inotify.h tls.c watcher_inotify.c dir_posix.c core.c config.c pass.c imap.c imapcon.c watch.c shiba.c
	$(CC) $(CPPFLAGS) $(MBEDTLS_CPPFLAGS) $(CFLAGS) $(WARNINGS) $(DEBUG) $(LDFLAGS) -o $@ tests/imapcon-test.c $(LDLIBS) $(MBEDTLS_LIBS)

tests/tls-test: tests/tls-test.c main_posix.c watcher_inotify.h tls.c watcher_inotify.c dir_posix.c core.c config.c pass.c imap.c imapcon.c watch.c shiba.c
	$(CC) $(CPPFLAGS) $(MBEDTLS_CPPFLAGS) $(CFLAGS) $(WARNINGS) $(DEBUG) $(LDFLAGS) -o $@ tests/tls-test.c $(LDLIBS) $(MBEDTLS_LIBS)

tests/tls-ticket-test: tests/tls-ticket-test.c main_posix.c watcher_inotify.h tls.c watcher_inotify.c dir_posix.c core.c config.c pass.c imap.c imapcon.c watch.c shiba.c
	$(CC) $(CPPFLAGS) $(MBEDTLS_CPPFLAGS) $(CFLAGS) $(WARNINGS) $(DEBUG) $(LDFLAGS) -o $@ tests/tls-ticket-test.c $(LDLIBS) $(MBEDTLS_LIBS)

tests/watch-test: tests/watch-test.c main_posix.c watcher_inotify.h tls.c shiba.c core.c config.c pass.c imap.c imapcon.c watch.c watcher_inotify.c dir_posix.c
	$(CC) $(CPPFLAGS) $(MBEDTLS_CPPFLAGS) $(CFLAGS) $(WARNINGS) $(DEBUG) $(LDFLAGS) -o $@ tests/watch-test.c $(LDLIBS) $(MBEDTLS_LIBS)

tests/watch-fake-test: tests/watch-fake-test.c core.c watch.c dir_posix.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARNINGS) $(DEBUG) $(LDFLAGS) -o $@ tests/watch-fake-test.c $(LDLIBS)

# The first five suites run the code against test platforms; lock-test,
# loop-test, imapcon-test, pass-posix-test and tls-test run the real POSIX layer.
# tests/smoke.sh runs the binary on a real file, which is the only thing
# covering os_read_file and the signal self-pipe: configs that fail to load or
# find a password (exit 2 and 1), and a daemon that really invokes mbsync with
# the right argv after a Maildir change before exiting 143 on SIGTERM and 130
# on SIGINT. Each passes -C and a temporary lock_dir, so no $HOME or
# $XDG_CONFIG_HOME of whoever runs this can reach them. The last check starts a
# local openssl TLS server and fetches from it with the real transport: once
# with the right CA, once with an unrelated CA and once with a same-CA
# certificate for the wrong hostname.
test: shiba-debug tests/test tests/app-test tests/pass-test tests/config-test \
	tests/imap-test tests/lock-test tests/loop-test tests/imapcon-test \
	tests/pass-posix-test tests/tls-test tests/tls-ticket-test tests/watch-test tests/watch-fake-test
	./tests/test
	./tests/app-test
	./tests/config-test
	./tests/pass-test
	./tests/pass-posix-test
	./tests/imap-test
	./tests/lock-test
	./tests/loop-test
	./tests/imapcon-test
	./tests/tls-test
	./tests/tls-ticket-test
	./tests/watch-test
	./tests/watch-fake-test
	./tests/smoke.sh

e2e: shiba-debug
	./tests/e2e.sh

# needs afl++, and the run is slow by design, so it stays out of all and test.
# Building `tests/fuzz` on its own is the quick check that the harness still
# compiles; a run is minutes. The seeds are `tests/fuzz-in`, staged with
# `etc/example.ini`: a byte level fuzzer cannot invent `safety_net_interval` from
# `host`, so a seed that spells every key is what makes the key table and
# everything behind it reachable at all, and the staging keeps that file from
# being copied and drifting. The two together measure 411 of the harness's 829
# instrumented edges in 45 seconds, against 317 for the seed alone. `-G` keeps
# the fuzzer inside the input the harness accepts, and a fresh output directory
# makes the run repeatable. `AFL_BENCH_UNTIL_CRASH` stops at the first crash,
# but afl-fuzz reports that by exiting 0, so the crashes directory is what fails
# this. Without a TUI it also prints a line per test case and one per queue
# cycle, which are dropped with the blank lines between them: the summary and
# any crash are what matter.
tests/fuzz: tests/fuzz.c core.c config.c
	$(FUZZ_CC) $(CPPFLAGS) $(WARNINGS) $(FUZZ) $(LDFLAGS) -o $@ tests/fuzz.c $(LDLIBS)

tests/fuzz-imap: tests/fuzz-imap.c core.c imap.c
	$(FUZZ_CC) $(CPPFLAGS) $(WARNINGS) $(FUZZ) $(LDFLAGS) -o $@ tests/fuzz-imap.c $(LDLIBS)

fuzz: tests/fuzz
	rm -rf tests/fuzz-in-all tests/fuzz-out
	mkdir tests/fuzz-in-all
	cp tests/fuzz-in/*.ini etc/example.ini tests/fuzz-in-all/
	$(FUZZ_ENV) afl-fuzz -i tests/fuzz-in-all -o tests/fuzz-out \
		-m none -V $(FUZZ_SECONDS) -G 65536 -- tests/fuzz 2>&1 \
		| grep -v -e 'Fuzzing test case' -e 'Entering queue cycle' -e '^$$'
	@crashes=$$(ls tests/fuzz-out/default/crashes | grep -v '^README.txt$$' | wc -l); \
	if [ "$$crashes" != 0 ]; then \
		echo "$$crashes crash(es) saved in tests/fuzz-out/default/crashes"; \
		exit 1; \
	fi

# The classifier's harness runs the same bytes as one refill and as one byte per
# refill and asserts the facts match, so a split CRLF, literal marker or payload
# cannot change what the stream means. The seed is a small valid exchange,
# including a literal whose payload holds CR and LF. `-G` is the harness's
# MAX_IN, and the crash check is the same as above.
fuzz-imap: tests/fuzz-imap
	rm -rf tests/fuzz-imap-in-all tests/fuzz-imap-out
	mkdir tests/fuzz-imap-in-all
	cp tests/fuzz-imap-in/*.imap tests/fuzz-imap-in-all/
	$(FUZZ_ENV) afl-fuzz -i tests/fuzz-imap-in-all -o tests/fuzz-imap-out \
		-m none -V $(FUZZ_SECONDS) -G 65536 -- tests/fuzz-imap 2>&1 \
		| grep -v -e 'Fuzzing test case' -e 'Entering queue cycle' -e '^$$'
	@crashes=$$(ls tests/fuzz-imap-out/default/crashes | grep -v '^README.txt$$' | wc -l); \
	if [ "$$crashes" != 0 ]; then \
		echo "$$crashes crash(es) saved in tests/fuzz-imap-out/default/crashes"; \
		exit 1; \
	fi

dev-clean:
	rm -f shiba-debug tests/test tests/app-test tests/pass-test \
		tests/config-test tests/imap-test tests/lock-test tests/loop-test \
		tests/imapcon-test tests/pass-posix-test tests/tls-test tests/tls-ticket-test tests/fuzz \
		tests/fuzz-imap tests/watch-test tests/watch-fake-test
	rm -rf tests/fuzz-in-all tests/fuzz-out \
		tests/fuzz-imap-in-all tests/fuzz-imap-out

clean: dev-clean
