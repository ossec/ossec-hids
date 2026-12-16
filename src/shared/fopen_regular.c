/* Copyright (C) 2026 Atomicorp LLC
 * All rights reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "shared.h"

#ifndef WIN32
#ifdef Linux
#include <sys/vfs.h>
#endif

/* Open path for reading, accepting only a regular file.
 *
 * O_NONBLOCK keeps a FIFO without a writer from hanging open(2);
 * O_NOCTTY keeps a planted tty from becoming the controlling terminal.
 * After fstat() confirms S_ISREG, O_NONBLOCK is cleared so reads behave
 * normally. Non-regular files return NULL with errno EINVAL.
 *
 * Own translation unit so callers do not pull file_op.o's __local_name.
 */
FILE *fopen_regular(const char *path)
{
    int fd;
    int flags;
    int oflags;
    int saved_errno;
    struct stat st;
    FILE *fp;

    oflags = O_RDONLY | O_NONBLOCK;
#ifdef O_NOCTTY
    oflags |= O_NOCTTY;
#endif
#ifdef O_CLOEXEC
    /* Command monitors inherit whatever logcollector still has open. */
    oflags |= O_CLOEXEC;
#endif

    fd = open(path, oflags);
    if (fd < 0) {
        return (NULL);
    }

    if (fstat(fd, &st) == -1) {
        saved_errno = errno;
        close(fd);
        errno = saved_errno;
        return (NULL);
    }

    if (!S_ISREG(st.st_mode)) {
        close(fd);
        errno = EINVAL;
        return (NULL);
    }

    flags = fcntl(fd, F_GETFL);
    if (flags != -1 && (flags & O_NONBLOCK)) {
        if (fcntl(fd, F_SETFL, flags & ~O_NONBLOCK) < 0) {
            saved_errno = errno;
            close(fd);
            errno = saved_errno;
            return (NULL);
        }
    }

    fp = fdopen(fd, "r");
    if (fp == NULL) {
        saved_errno = errno;
        close(fd);
        errno = saved_errno;
        return (NULL);
    }

    return (fp);
}

/* Open path for reading without following any symlink component.
 *
 * Starts at "/" or "." and walks each name with openat(O_NOFOLLOW).
 * Directory components use O_DIRECTORY; the final entry must be a
 * regular file (O_NONBLOCK|O_NOCTTY, then O_NONBLOCK cleared). A
 * symlink anywhere in the path fails with ELOOP (or EINVAL if the
 * final open succeeded on a non-regular file — should not happen with
 * O_NOFOLLOW on a link).
 */
FILE *fopen_regular_nofollow(const char *path)
{
    char pending[PATH_MAX + 1];
    char *cursor;
    char *slash;
    int dirfd = -1;
    int fd = -1;
    int flags;
    int oflags;
    int saved_errno;
    struct stat st;
    FILE *fp;
    size_t n;

    if (path[0] == '\0') {
        errno = EINVAL;
        return (NULL);
    }

    n = strlen(path);
    if (n >= sizeof(pending)) {
        errno = ENAMETOOLONG;
        return (NULL);
    }
    memcpy(pending, path, n + 1);

    if (pending[0] == '/') {
        dirfd = open("/", O_RDONLY | O_DIRECTORY
#ifdef O_CLOEXEC
                     | O_CLOEXEC
#endif
                     );
        cursor = pending + 1;
    } else {
        dirfd = open(".", O_RDONLY | O_DIRECTORY
#ifdef O_CLOEXEC
                     | O_CLOEXEC
#endif
                     );
        cursor = pending;
    }
    if (dirfd < 0) {
        return (NULL);
    }

    while (*cursor != '\0') {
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

        if (slash == NULL) {
            /* Final component: regular file, do not follow a link. */
            oflags = O_RDONLY | O_NOFOLLOW | O_NONBLOCK;
#ifdef O_NOCTTY
            oflags |= O_NOCTTY;
#endif
#ifdef O_CLOEXEC
            oflags |= O_CLOEXEC;
#endif
            fd = openat(dirfd, cursor, oflags);
            saved_errno = errno;
            close(dirfd);
            dirfd = -1;
            if (fd < 0) {
                errno = saved_errno;
                return (NULL);
            }

            if (fstat(fd, &st) == -1) {
                saved_errno = errno;
                close(fd);
                errno = saved_errno;
                return (NULL);
            }
            if (!S_ISREG(st.st_mode)) {
                close(fd);
                errno = EINVAL;
                return (NULL);
            }

            flags = fcntl(fd, F_GETFL);
            if (flags != -1 && (flags & O_NONBLOCK)) {
                if (fcntl(fd, F_SETFL, flags & ~O_NONBLOCK) < 0) {
                    saved_errno = errno;
                    close(fd);
                    errno = saved_errno;
                    return (NULL);
                }
            }

            fp = fdopen(fd, "r");
            if (fp == NULL) {
                saved_errno = errno;
                close(fd);
                errno = saved_errno;
                return (NULL);
            }
            return (fp);
        }

        /* Intermediate directory: must be a real directory, not a link. */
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
            return (NULL);
        }

        cursor = slash + 1;
    }

    /* Path ended in a directory (trailing slash) or was "/" / "." alone. */
    if (dirfd >= 0) {
        close(dirfd);
    }
    errno = EINVAL;
    return (NULL);
}

/* /proc, /sys and related kernel pseudo filesystems report S_ISREG, but
 * read() can wait as long as a local user wants (/proc/kmsg, /proc/<pid>/maps).
 * Linux magic numbers, same style as the table in fs_op.c (ANT-2026-3NCANKLN).
 */
int os_pseudofs_fd(int fd)
{
#ifdef Linux
    struct statfs st;

    if (fstatfs(fd, &st) < 0) {
        return (0);
    }
    switch ((unsigned long)st.f_type) {
        case 0x9fa0UL:     /* PROC_SUPER_MAGIC */
        case 0x62656572UL: /* SYSFS_MAGIC */
        case 0x64626720UL: /* DEBUGFS_MAGIC */
        case 0x74726163UL: /* TRACEFS_MAGIC */
        case 0x73636673UL: /* SECURITYFS_MAGIC */
        case 0x62656570UL: /* CONFIGFS_MAGIC */
        case 0x27e0ebUL:   /* CGROUP_SUPER_MAGIC */
        case 0x63677270UL: /* CGROUP2_SUPER_MAGIC */
            return (1);
        default:
            break;
    }
#else
    (void)fd;
#endif
    return (0);
}

#define SAFELINKS_MAX 40

int open_safelinks(const char *path, int oflags)
{
    char pending[PATH_MAX + 1];
    char target[PATH_MAX + 1];
    char dot[] = ".";
    char *cursor;
    char *name;
    char *slash;
    char *rest;
    struct stat dst;
    struct stat lst;
    uid_t author = 0;
    int dflags;
    int links = 0;
    int dirfd;
    int fd;
    int saved_errno;
    size_t n;
    ssize_t tlen;

    n = strlen(path);
    if (n == 0) {
        errno = ENOENT;
        return (-1);
    }
    if (n >= sizeof(pending)) {
        errno = ENAMETOOLONG;
        return (-1);
    }
    memcpy(pending, path, n + 1);

    dflags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW;
#ifdef O_CLOEXEC
    dflags |= O_CLOEXEC;
    oflags |= O_CLOEXEC;
#endif

    dirfd = open(pending[0] == '/' ? "/" : ".", dflags);
    if (dirfd < 0) {
        return (-1);
    }
    cursor = pending;

    for (;;) {
        while (*cursor == '/') {
            cursor++;
        }

        name = cursor;
        slash = strchr(cursor, '/');
        if (*cursor == '\0') {
            name = dot;
            rest = cursor;
        } else if (slash) {
            *slash = '\0';
            rest = slash + 1;
        } else {
            rest = cursor + strlen(cursor);
        }

        if (fstatat(dirfd, name, &lst, AT_SYMLINK_NOFOLLOW) < 0) {
            goto error;
        }

        if (S_ISLNK(lst.st_mode)) {
            if (++links > SAFELINKS_MAX) {
                goto refuse;
            }
            if (fstat(dirfd, &dst) < 0) {
                goto error;
            }
            /* A directory group/other can write, without the sticky bit,
             * can hold a link placed by anyone.
             */
            if ((dst.st_mode & (S_IWGRP | S_IWOTH)) &&
                    !(dst.st_mode & S_ISVTX)) {
                goto refuse;
            }
            /* A root-owned link does not replace an account already
             * noted. An application-owned link to a root-owned link to a
             * root-only file stays refused: author is still the
             * application uid when the final file is checked.
             */
            if (dst.st_uid != 0) {
                if (author != 0 && author != dst.st_uid) {
                    goto refuse;
                }
                author = dst.st_uid;
            }
            if (lst.st_uid != 0) {
                if (author != 0 && author != lst.st_uid) {
                    goto refuse;
                }
                author = lst.st_uid;
            }

            tlen = readlinkat(dirfd, name, target, sizeof(target));
            if (tlen < 0) {
                goto error;
            }
            if (tlen == 0) {
                errno = ENOENT;
                goto error;
            }
            if (fstatat(dirfd, name, &dst, AT_SYMLINK_NOFOLLOW) < 0) {
                goto error;
            }
            if (dst.st_ino != lst.st_ino || dst.st_dev != lst.st_dev ||
                    dst.st_uid != lst.st_uid) {
                goto refuse;
            }

            n = strlen(rest);
            if ((size_t)tlen + 1 + n >= sizeof(pending)) {
                errno = ENAMETOOLONG;
                goto error;
            }
            memmove(pending + tlen + 1, rest, n + 1);
            memcpy(pending, target, (size_t)tlen);
            pending[tlen] = slash ? '/' : '\0';
            cursor = pending;

            if (target[0] == '/') {
                close(dirfd);
                dirfd = open("/", dflags);
                if (dirfd < 0) {
                    return (-1);
                }
            }
            continue;
        }

        if (*rest != '\0') {
            fd = openat(dirfd, name, dflags);
            saved_errno = errno;
            close(dirfd);
            dirfd = fd;
            if (dirfd < 0) {
                errno = saved_errno;
                return (-1);
            }
            cursor = rest;
            continue;
        }

        /* Last component. Check its owner before open so a planted FIFO
         * or device is not opened at all.
         */
        if (author != 0 && lst.st_uid != author) {
            goto refuse;
        }
        if (name == dot || slash) {
            oflags |= O_DIRECTORY;
        }
        fd = openat(dirfd, name, oflags | O_NOFOLLOW);
        saved_errno = errno;
        close(dirfd);
        if (fd < 0) {
            errno = saved_errno;
            return (-1);
        }
        if (author != 0 && (fstat(fd, &lst) < 0 || lst.st_uid != author)) {
            close(fd);
            errno = ELOOP;
            return (-1);
        }
        return (fd);
    }

refuse:
    errno = ELOOP;
error:
    saved_errno = errno;
    close(dirfd);
    errno = saved_errno;
    return (-1);
}

FILE *fopen_regular_safelinks(const char *path)
{
    int fd;
    int flags;
    int oflags;
    int saved_errno;
    struct stat st;
    FILE *fp;

    oflags = O_RDONLY | O_NONBLOCK;
#ifdef O_NOCTTY
    oflags |= O_NOCTTY;
#endif

    fd = open_safelinks(path, oflags);
    if (fd < 0) {
        return (NULL);
    }

    if (fstat(fd, &st) == -1) {
        saved_errno = errno;
        close(fd);
        errno = saved_errno;
        return (NULL);
    }

    if (!S_ISREG(st.st_mode) || os_pseudofs_fd(fd)) {
        close(fd);
        errno = EINVAL;
        return (NULL);
    }

    flags = fcntl(fd, F_GETFL);
    if (flags != -1 && (flags & O_NONBLOCK)) {
        if (fcntl(fd, F_SETFL, flags & ~O_NONBLOCK) < 0) {
            saved_errno = errno;
            close(fd);
            errno = saved_errno;
            return (NULL);
        }
    }

    fp = fdopen(fd, "r");
    if (fp == NULL) {
        saved_errno = errno;
        close(fd);
        errno = saved_errno;
        return (NULL);
    }

    return (fp);
}

#endif /* !WIN32 */
