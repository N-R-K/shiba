// watcher_inotify.h -- size of the opaque inotify watch state.
// Included by main_posix.c before shiba.c so Watch can allocate it.
#ifndef WATCHER_INOTIFY_H
#define WATCHER_INOTIFY_H

#include <stddef.h>

// One allocation per Watch: the reader cursor followed by the raw event batch.
// The application allocates this many bytes, aligned to max_align_t, names the
// pointer struct OsWatchState *, and never sees the layout.
#define OS_WATCH_STATE_SIZE (16 * 1024 + 2 * sizeof(ptrdiff_t))

#endif
