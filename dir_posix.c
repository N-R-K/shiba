// POSIX directory seam: os_dir_* over dirent and openat.
// Included by main_posix.c, and directly by the fake-seam test.

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

static Str
dir_reason(int err)
{
	switch (err) {
	case ENOENT:       return S("no such file or directory");
	case ENOTDIR:      return S("not a directory");
	case EACCES:       return S("permission denied");
	case ELOOP:        return S("too many levels of symbolic links");
	case ENAMETOOLONG: return S("file name too long");
	case EMFILE:       return S("too many open files");
	case ENFILE:       return S("too many open files in system");
	default:           return S("directory access failed");
	}
}

static OsDir
os_dir_open(OsDir parent, Str path)
{
	int fd;
	if (parent.path) {
		fd = open((char *)path.s, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	} else {
		fd = openat(dirfd((DIR *)parent.state), (char *)path.s,
			O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	}
	if (fd < 0) {
		return (OsDir){ .err = dir_reason(errno) };
	}
	DIR *dir = fdopendir(fd);
	if (!dir) {
		int err = errno;
		close(fd);
		return (OsDir){ .err = dir_reason(err) };
	}
	return (OsDir){ .state = (struct OsDirState *)dir };
}

static OsDirEntry
os_dir_next(OsDir dir)
{
	DIR *d = (DIR *)dir.state;
	for (;;) {
		errno = 0;
		struct dirent *de = readdir(d);
		if (!de) {
			if (errno != 0) {
				return (OsDirEntry){ .res = OS_DIR_ERR,
					.err = dir_reason(errno) };
			}
			return (OsDirEntry){ .res = OS_DIR_END };
		}
		Str name = str_from_cstr(de->d_name);
		if (str_eq(name, S(".")) || str_eq(name, S(".."))) {
			continue;
		}
		if (!os_dir_exists(dir, name)) {
			continue;
		}
		return (OsDirEntry){ .res = OS_DIR_NEXT, .name = name };
	}
}

static bool
os_dir_exists(OsDir parent, Str name)
{
	struct stat st;
	return fstatat(dirfd((DIR *)parent.state), (char *)name.s, &st,
		AT_SYMLINK_NOFOLLOW) == 0 && S_ISDIR(st.st_mode);
}

static void
os_dir_close(OsDir dir)
{
	if (dir.state) {
		closedir((DIR *)dir.state);
	}
}
