// Integration test for the real per-channel lock in the POSIX platform. It
// includes main_posix.c, so `main` is renamed and the real os_lock_acquire runs
// against the filesystem instead of a stub.
#define _DEFAULT_SOURCE // mkdtemp under -std=c11
#define main shiba_test_main
#include "../main_posix.c"
#undef main

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures;

static void
check(bool ok, char *what)
{
	if (!ok) {
		fprintf(stderr, "FAIL %s\n", what);
		++failures;
	}
}

static Str
cs(char *s)
{
	return str_from_cstr(s);
}

int
main(void)
{
	Arena a = arena_create(malloc(1 << 16), 1 << 16);
	u8 *base_mem = a.beg;
	char base[] = "/tmp/shiba-lock-test-XXXXXX";
	if (mkdtemp(base) == NULL) {
		perror("mkdtemp");
		return 1;
	}
	char dirbuf[256], linkbuf[256], victimbuf[256];
	snprintf(dirbuf, sizeof(dirbuf), "%s/lock", base);
	snprintf(linkbuf, sizeof(linkbuf), "%s/link", base);
	snprintf(victimbuf, sizeof(victimbuf), "%s/victim", base);

	Str dir = cs(dirbuf), chan = S("chan");
	Str path = lock_path(&a, dir, chan);
	// a umask that strips the owner bits must not leave a directory we cannot
	// use; the chmod after mkdir is what puts them back
	mode_t old_umask = umask(0700);
	OsLock l1 = os_lock_acquire(a, dir, path, chan);
	umask(old_umask);
	check(l1.fd >= 0, "first lock");
	check(l1.err.len == 0, "no error on the first lock");

	char *cpath = str_to_cstr(path, &a);
	char buf[16] = {0};
	int fd = open(cpath, O_RDONLY);
	Size n = (fd < 0) ? -1 : read(fd, buf, sizeof(buf));
	if (fd >= 0) {
		close(fd);
	}
	check(n == chan.len && memcmp(buf, chan.s, (size_t)n) == 0,
		"the channel is written into the file");

	struct stat st;
	check(stat(cpath, &st) == 0 && S_ISREG(st.st_mode) &&
		(st.st_mode & 077) == 0, "the file is regular and 0600");
	check(stat(dirbuf, &st) == 0 && S_ISDIR(st.st_mode) &&
		(st.st_mode & 077) == 0, "the directory is 0700");

	OsLock l2 = os_lock_acquire(a, dir, path, chan);
	check(l2.fd < 0, "a second lock is refused");
	check(str_eq(l2.err, S("another shiba owns the channel")), "the reason is the owner");
	if (l2.fd >= 0) {
		close(l2.fd);
	}

	close(l1.fd);
	OsLock l3 = os_lock_acquire(a, dir, path, chan);
	check(l3.fd >= 0, "the lock is free again after close");
	if (l3.fd >= 0) {
		close(l3.fd);
	}

	// a pre-existing loose file is forced to 0600
	if (chmod(cpath, 0666) == 0) {
		OsLock loose = os_lock_acquire(a, dir, path, chan);
		check(loose.fd >= 0, "a loose file can still be locked");
		if (loose.fd >= 0) {
			close(loose.fd);
		}
		check(stat(cpath, &st) == 0 && (st.st_mode & 077) == 0,
			"a loose file is restricted to 0600");
	}

	// the lock directory safety checks: a writable directory and a symlink
	// are refused
	if (chmod(dirbuf, 0777) == 0) {
		OsLock l4 = os_lock_acquire(a, dir, path, chan);
		check(l4.fd < 0 && str_eq(l4.err,
			S("the lock directory is group or world writable")),
			"a group or world writable directory is refused");
		if (l4.fd >= 0) {
			close(l4.fd);
		}
		chmod(dirbuf, 0700);
	}
	if (symlink(dirbuf, linkbuf) == 0) {
		Str ldir = cs(linkbuf);
		Str lpath = lock_path(&a, ldir, chan);
		OsLock l5 = os_lock_acquire(a, ldir, lpath, chan);
		check(l5.fd < 0 && str_eq(l5.err,
			S("the lock directory is not a directory")),
			"a symlinked directory is refused");
		if (l5.fd >= 0) {
			close(l5.fd);
		}
	}

	// O_NOFOLLOW: a symlink where the lock file should be is refused, and the
	// victim it points at is not locked, truncated or written
	int vfd = open(victimbuf, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
	if (vfd >= 0) {
		os_write(vfd, (u8 *)"victim", 6, OS_WRITE_ALL);
		close(vfd);
	}
	unlink(cpath);
	if (symlink(victimbuf, cpath) == 0) {
		OsLock l6 = os_lock_acquire(a, dir, path, chan);
		check(l6.fd < 0, "a symlinked lock file is refused");
		if (l6.fd >= 0) {
			close(l6.fd);
		}
		char got[8] = {0};
		vfd = open(victimbuf, O_RDONLY | O_CLOEXEC);
		Size vn = (vfd < 0) ? -1 : read(vfd, got, sizeof(got));
		if (vfd >= 0) {
			close(vfd);
		}
		check(vn == 6 && memcmp(got, "victim", 6) == 0,
			"the symlink victim is untouched");
	}
	unlink(cpath);
	unlink(victimbuf);
	unlink(linkbuf);
	rmdir(dirbuf);
	rmdir(base);
	free(base_mem);
	if (failures) {
		fprintf(stderr, "%d lock check(s) failed\n", failures);
		return 1;
	}
	return 0;
}
