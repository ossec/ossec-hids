/* Copyright (C) 2026 Atomicorp LLC
 * All rights reserved.
 *
 * Look directory entries up in the directory that was opened, and do not
 * follow a symlink below a configured directory (ANT-2026-MBH20U16).
 */

#ifdef __linux__
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <string.h>

#include "shared.h"
#include "syscheck.h"

#ifndef WIN32
#include <fcntl.h>
#ifdef __linux__
#include <sys/syscall.h>
#ifdef __NR_openat2
#include <linux/openat2.h>
#endif
#endif

/* Open a regular file relative to dir_fd without ever invoking open() on a
 * FIFO or device (ANT-2026-KJUYCRS8), and when following a symlink refuse
 * kernel pseudo-fs targets and /proc/<pid>/root magiclinks (ANT-2026-3NCANKLN).
 */
static int openat_regular(int dir_fd, const char *name, int flags,
                          int follow_leaf)
{
    struct stat st;
    int fd;
    int saved_errno;

#if defined(__linux__) && defined(O_PATH)
    {
        int pinned = -1;
        int path_flags = O_PATH | O_CLOEXEC;
        char proc_fd[64];

        if (!follow_leaf) {
            path_flags |= O_NOFOLLOW;
        }

#if defined(__NR_openat2) && defined(RESOLVE_NO_MAGICLINKS)
        if (follow_leaf) {
            struct open_how how;

            memset(&how, 0, sizeof(how));
            /* openat2() rejects O_NONBLOCK with O_PATH (EINVAL); only
             * O_CLOEXEC/O_DIRECTORY/O_NOFOLLOW are valid with O_PATH. */
            how.flags = (unsigned long long)path_flags;
            how.resolve = RESOLVE_NO_MAGICLINKS;
            pinned = (int)syscall(__NR_openat2, dir_fd, name, &how,
                                  sizeof(how));
            if (pinned < 0 && errno == ENOSYS) {
                pinned = openat(dir_fd, name, path_flags | O_NONBLOCK);
            }
        } else {
            pinned = openat(dir_fd, name, path_flags | O_NONBLOCK);
        }
#else
        pinned = openat(dir_fd, name, path_flags | O_NONBLOCK);
#endif
        if (pinned < 0) {
            return (-1);
        }

        if (fstat(pinned, &st) < 0) {
            saved_errno = errno;
            close(pinned);
            errno = saved_errno;
            return (-1);
        }
        if (!S_ISREG(st.st_mode)) {
            close(pinned);
            errno = EINVAL;
            return (-1);
        }
        if (follow_leaf && os_pseudofs_fd(pinned)) {
            close(pinned);
            errno = EINVAL;
            return (-1);
        }

        snprintf(proc_fd, sizeof(proc_fd), "/proc/self/fd/%d", pinned);
        fd = open(proc_fd, flags & ~O_NOFOLLOW);
        saved_errno = errno;
        close(pinned);
        if (fd >= 0) {
            return (fd);
        }
        if (saved_errno != ENOENT && saved_errno != ENOTDIR) {
            errno = saved_errno;
            return (-1);
        }
        /* /proc not mounted: fall through to fstatat() + openat(). */
    }
#endif

    if (fstatat(dir_fd, name, &st,
                follow_leaf ? 0 : AT_SYMLINK_NOFOLLOW) < 0) {
        return (-1);
    }
    if (!S_ISREG(st.st_mode)) {
        errno = EINVAL;
        return (-1);
    }

    fd = openat(dir_fd, name,
                follow_leaf ? (flags & ~O_NOFOLLOW) : (flags | O_NOFOLLOW));
    if (fd < 0) {
        return (-1);
    }
    if (fstat(fd, &st) < 0) {
        saved_errno = errno;
        close(fd);
        errno = saved_errno;
        return (-1);
    }
    if (!S_ISREG(st.st_mode) || (follow_leaf && os_pseudofs_fd(fd))) {
        close(fd);
        errno = EINVAL;
        return (-1);
    }
    return (fd);
}

static int open_directory(const char *path)
{
    int fd;

    fd = open(path, O_RDONLY | O_DIRECTORY
#ifdef O_CLOEXEC
              | O_CLOEXEC
#endif
              );
    return (fd);
}

/* Longest configured directory that is a prefix of path. */
static int configured_prefix(const char *path, size_t *len_out)
{
    int i;
    int best = -1;
    size_t best_len = 0;

    if (syscheck.dir == NULL) {
        return (-1);
    }

    for (i = 0; syscheck.dir[i] != NULL; i++) {
        size_t len = strlen(syscheck.dir[i]);

        while (len > 1 && syscheck.dir[i][len - 1] == '/') {
            len--;
        }
        if (len < best_len) {
            continue;
        }
        if (strncmp(path, syscheck.dir[i], len) != 0) {
            continue;
        }
        if (path[len] != '\0' && path[len] != '/') {
            continue;
        }
        best = i;
        best_len = len;
    }

    if (best < 0) {
        return (-1);
    }
    /* For wildcard-expanded entries, trust only the literal prefix spelled
     * out before the first wildcard component (ANT-2026-JT5K9E27). */
    if (syscheck.dir_literal != NULL && syscheck.dir_literal[best] < best_len) {
        best_len = syscheck.dir_literal[best];
    }
    *len_out = best_len;
    return (best);
}

/* Walk path. Intermediate components below the configured directory are
 * opened with O_NOFOLLOW. When want_dir is 0, the final component is lstat'd
 * and if out_fd is set it is opened as a regular file (O_NOFOLLOW unless
 * follow_leaf). When want_dir is 1, the final component is opened as a
 * directory with O_DIRECTORY | O_NOFOLLOW and returned in *out_fd. */
static int walk_monitored(const char *path, int follow_leaf, int want_dir,
                          struct stat *out_st, int *out_fd)
{
    char pending[PATH_MAX + 1];
    char *cursor;
    char *slash;
    size_t prefix = 0;
    size_t n;
    int dirfd = -1;
    int fd = -1;
    int saved_errno;

    if (out_fd) {
        *out_fd = -1;
    }
    if (path == NULL || path[0] == '\0') {
        errno = EINVAL;
        return (-1);
    }
    n = strlen(path);
    if (n >= sizeof(pending)) {
        errno = ENAMETOOLONG;
        return (-1);
    }
    memcpy(pending, path, n + 1);

    if (configured_prefix(path, &prefix) >= 0) {
        if (prefix == 0) {
            if (pending[0] == '/') {
                dirfd = open_directory("/");
                cursor = pending + 1;
            } else {
                dirfd = open_directory(".");
                cursor = pending;
            }
        } else {
            char saved = pending[prefix];

            pending[prefix] = '\0';
            dirfd = open_directory(pending[0] ? pending : "/");
            pending[prefix] = saved;
            cursor = pending + prefix;
            if (!want_dir && dirfd < 0 && errno == ENOTDIR && saved == '\0') {
                /* The configured entry is a file, not a directory (listed by
                 * name). Start at its parent so the entry is the final
                 * component (ANT-2026-8WNTFNKS). */
                cursor = strrchr(pending, '/');
                if (cursor != NULL) {
                    *cursor++ = '\0';
                    dirfd = open_directory(pending[0] ? pending : "/");
                } else {
                    cursor = pending;
                    dirfd = open_directory(".");
                }
            }
        }
    } else if (pending[0] == '/') {
        dirfd = open_directory("/");
        cursor = pending + 1;
    } else {
        dirfd = open_directory(".");
        cursor = pending;
    }
    if (dirfd < 0) {
        return (-1);
    }

    while (*cursor == '/') {
        cursor++;
    }
    if (*cursor == '\0') {
        if (want_dir) {
            *out_fd = dirfd;
            return (0);
        }
        if (fstat(dirfd, out_st) < 0) {
            saved_errno = errno;
            close(dirfd);
            errno = saved_errno;
            return (-1);
        }
        close(dirfd);
        return (0);
    }

    for (;;) {
        while (*cursor == '/') {
            cursor++;
        }
        if (*cursor == '\0') {
            break;
        }
        slash = strchr(cursor, '/');
        if (slash) {
            *slash = '\0';
        }

        if (strcmp(cursor, "..") == 0) {
            close(dirfd);
            errno = ELOOP;
            return (-1);
        }
        if (cursor[0] == '\0' || strcmp(cursor, ".") == 0) {
            if (slash) {
                cursor = slash + 1;
                continue;
            }
            break;
        }

        if (slash != NULL) {
            fd = openat(dirfd, cursor, O_RDONLY | O_DIRECTORY | O_NOFOLLOW
#ifdef O_CLOEXEC
                        | O_CLOEXEC
#endif
                        );
            saved_errno = errno;
            close(dirfd);
            dirfd = fd;
            if (dirfd < 0) {
                errno = saved_errno;
                return (-1);
            }
            cursor = slash + 1;
            continue;
        }

        if (want_dir) {
            fd = openat(dirfd, cursor, O_RDONLY | O_DIRECTORY | O_NOFOLLOW
#ifdef O_CLOEXEC
                        | O_CLOEXEC
#endif
                        );
            saved_errno = errno;
            close(dirfd);
            if (fd < 0) {
                errno = saved_errno;
                return (-1);
            }
            *out_fd = fd;
            return (0);
        }

        if (out_fd == NULL) {
            if (fstatat(dirfd, cursor, out_st, AT_SYMLINK_NOFOLLOW) < 0) {
                saved_errno = errno;
                close(dirfd);
                errno = saved_errno;
                return (-1);
            }
            close(dirfd);
            return (0);
        }

        fd = openat_regular(dirfd, cursor,
                            O_RDONLY | O_NONBLOCK
#ifdef O_NOCTTY
                            | O_NOCTTY
#endif
#ifdef O_CLOEXEC
                            | O_CLOEXEC
#endif
                            , follow_leaf);
        saved_errno = errno;
        close(dirfd);
        if (fd < 0) {
            errno = saved_errno;
            return (-1);
        }
        if (fstat(fd, out_st) < 0) {
            saved_errno = errno;
            close(fd);
            errno = saved_errno;
            return (-1);
        }
        if (!S_ISREG(out_st->st_mode)) {
            close(fd);
            errno = EINVAL;
            return (-1);
        }
        {
            int flags = fcntl(fd, F_GETFL);

            if (flags != -1 && (flags & O_NONBLOCK) &&
                    fcntl(fd, F_SETFL, flags & ~O_NONBLOCK) < 0) {
                saved_errno = errno;
                close(fd);
                errno = saved_errno;
                return (-1);
            }
        }
        *out_fd = fd;
        return (0);
    }

    close(dirfd);
    errno = EINVAL;
    return (-1);
}

int fim_lstat_entry(DIR *parent, const char *name, const char *path,
                    struct stat *st)
{
    if (parent != NULL && name != NULL) {
        return (fstatat(dirfd(parent), name, st, AT_SYMLINK_NOFOLLOW));
    }
    return (lstat(path, st));
}

int fim_open_entry(DIR *parent, const char *name, const char *path, int flags)
{
#ifdef O_CLOEXEC
    flags |= O_CLOEXEC;
#endif
#ifdef O_NOCTTY
    flags |= O_NOCTTY;
#endif
    if (parent != NULL && name != NULL) {
        return (openat_regular(dirfd(parent), name, flags, 0));
    }
    return (openat_regular(AT_FDCWD, path, flags, 0));
}

int fim_open_entry_follow(DIR *parent, const char *name, const char *path)
{
    int flags = O_RDONLY | O_NONBLOCK;

#ifdef O_CLOEXEC
    flags |= O_CLOEXEC;
#endif
#ifdef O_NOCTTY
    flags |= O_NOCTTY;
#endif
    if (parent != NULL && name != NULL) {
        return (openat_regular(dirfd(parent), name, flags, 1));
    }
    return (openat_regular(AT_FDCWD, path, flags, 1));
}

DIR *fim_opendir_entry(DIR *parent, const char *name, const char *path)
{
    int fd;
    DIR *dp;

    if (parent == NULL || name == NULL) {
        return (opendir(path));
    }

    fd = openat(dirfd(parent), name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW
#ifdef O_CLOEXEC
                | O_CLOEXEC
#endif
                );
    if (fd < 0) {
        return (NULL);
    }
    dp = fdopendir(fd);
    if (dp == NULL) {
        int saved = errno;

        close(fd);
        errno = saved;
    }
    return (dp);
}

int fim_lstat_monitored(const char *path, struct stat *st)
{
    return (walk_monitored(path, 0, 0, st, NULL));
}

FILE *fim_fopen_monitored(const char *path, int follow_leaf)
{
    struct stat st;
    int fd = -1;
    FILE *fp;
    int saved;

    if (walk_monitored(path, follow_leaf, 0, &st, &fd) < 0) {
        return (NULL);
    }
    fp = fdopen(fd, "r");
    if (fp == NULL) {
        saved = errno;
        close(fd);
        errno = saved;
    }
    return (fp);
}

DIR *fim_opendir_monitored(const char *path)
{
    int fd = -1;
    DIR *dp;
    int saved;

    if (walk_monitored(path, 0, 1, NULL, &fd) < 0) {
        return (NULL);
    }
    dp = fdopendir(fd);
    if (dp == NULL) {
        saved = errno;
        close(fd);
        errno = saved;
    }
    return (dp);
}

#else /* WIN32 */

static size_t fim_wlen(const WCHAR *w)
{
    size_t n = 0;

    while (w[n] != 0) {
        n++;
    }
    return (n);
}

int fim_win_stat(const char *path, struct stat *st)
{
    WCHAR *wpath;
    size_t len;
    int rc;
    int saved;

    if (path == NULL || st == NULL) {
        errno = EINVAL;
        return (-1);
    }

    wpath = os_win_utf8_to_wide(path);
    if (wpath == NULL) {
        errno = EINVAL;
        return (-1);
    }

    /* MSVCRT _wstat fails with ENOENT on trailing separators for non-root
     * directories (e.g. "C:/dir/"); strip them while preserving "C:/" and "/". */
    len = fim_wlen(wpath);
    while (len > 1 && (wpath[len - 1] == (WCHAR)'/' || wpath[len - 1] == (WCHAR)'\\')) {
        if (wpath[len - 2] == (WCHAR)':') {
            break;
        }
        wpath[--len] = 0;
    }

#if defined(_FILE_OFFSET_BITS) && (_FILE_OFFSET_BITS == 64) && defined(__MINGW32__)
    rc = _wstati64(wpath, st);
#elif defined(__MINGW32__)
    rc = wstat(wpath, st);
#else
    rc = _wstat(wpath, st);
#endif
    saved = errno;
    free(wpath);
    errno = saved;
    return (rc);
}

int fim_win_open(const char *path, int flags)
{
    WCHAR *wpath;
    int fd;
    int saved;

    if (path == NULL) {
        errno = EINVAL;
        return (-1);
    }

    wpath = os_win_utf8_to_wide(path);
    if (wpath == NULL) {
        errno = EINVAL;
        return (-1);
    }

    fd = _wopen(wpath, flags);
    saved = errno;
    free(wpath);
    errno = saved;
    return (fd);
}

FILE *fim_win_fopen(const char *path, const char *mode)
{
    WCHAR *wpath;
    WCHAR wmode[16];
    size_t i;
    FILE *fp;
    int saved;

    if (path == NULL || mode == NULL) {
        errno = EINVAL;
        return (NULL);
    }

    for (i = 0; mode[i] != '\0'; i++) {
        if (i + 1 >= sizeof(wmode) / sizeof(wmode[0]) ||
                (unsigned char)mode[i] >= 0x80) {
            errno = EINVAL;
            return (NULL);
        }
        wmode[i] = (WCHAR)(unsigned char)mode[i];
    }
    wmode[i] = 0;

    wpath = os_win_utf8_to_wide(path);
    if (wpath == NULL) {
        errno = EINVAL;
        return (NULL);
    }

    fp = _wfopen(wpath, wmode);
    saved = errno;
    free(wpath);
    errno = saved;
    return (fp);
}

DWORD fim_win_get_file_attributes(const char *path)
{
    WCHAR *wpath;
    DWORD attrs;
    DWORD err;

    if (path == NULL) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return (INVALID_FILE_ATTRIBUTES);
    }

    wpath = os_win_utf8_to_wide(path);
    if (wpath == NULL) {
        return (INVALID_FILE_ATTRIBUTES);
    }

    attrs = GetFileAttributesW(wpath);
    err = GetLastError();
    free(wpath);
    SetLastError(err);
    return (attrs);
}

HANDLE fim_win_create_file(const char *path, DWORD access, DWORD share,
                           LPSECURITY_ATTRIBUTES sa, DWORD disp, DWORD flags,
                           HANDLE tmpl)
{
    WCHAR *wpath;
    HANDLE h;
    DWORD err;

    if (path == NULL) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return (INVALID_HANDLE_VALUE);
    }

    wpath = os_win_utf8_to_wide(path);
    if (wpath == NULL) {
        return (INVALID_HANDLE_VALUE);
    }

    h = CreateFileW(wpath, access, share, sa, disp, flags, tmpl);
    err = GetLastError();
    free(wpath);
    SetLastError(err);
    return (h);
}

int fim_lstat_entry(DIR *parent, const char *name, const char *path,
                    struct stat *st)
{
    (void)parent;
    (void)name;
    return (fim_win_stat(path, st));
}

int fim_open_entry(DIR *parent, const char *name, const char *path, int flags)
{
    (void)parent;
    (void)name;
    return (fim_win_open(path, flags));
}

int fim_open_entry_follow(DIR *parent, const char *name, const char *path)
{
    (void)parent;
    (void)name;
    return (fim_win_open(path, O_RDONLY));
}

DIR *fim_opendir_entry(DIR *parent, const char *name, const char *path)
{
    (void)parent;
    (void)name;
    return (opendir(path));
}

int fim_lstat_monitored(const char *path, struct stat *st)
{
    return (fim_win_stat(path, st));
}

FILE *fim_fopen_monitored(const char *path, int follow_leaf)
{
    (void)follow_leaf;
    return (fim_win_fopen(path, "rb"));
}

#endif /* WIN32 */
