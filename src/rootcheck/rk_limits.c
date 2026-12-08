/* Copyright (C) 2026 OSSEC Project
 * All rights reserved.
 *
 * Bounds for one rootcheck scan: do not follow a symlink a local user
 * planted, do not walk a directory twice, and do not hash or re-read the
 * same file for every hard link.
 */

#include "shared.h"
#include "rootcheck.h"

#include <limits.h>

#ifndef WIN32
#include <fcntl.h>
#endif

#define RK_DIR_SLOTS      65536
#define RK_CONTENT_SLOTS  1024
#define RK_HASH_SLOTS     4096

struct rk_ino {
    dev_t dev;
    ino_t ino;
    int used;
};

static struct rk_ino rk_dirs[RK_DIR_SLOTS];
static struct rk_ino rk_content[RK_CONTENT_SLOTS];
static struct rk_ino rk_hashed[RK_HASH_SLOTS];
static unsigned rk_content_pat;
static size_t rk_hash_left = (size_t)-1;
static int rk_hash_capped;

static unsigned rk_pat_hash(const char *pattern)
{
    unsigned h = 5381;
    int n = 0;

    if (pattern == NULL) {
        return (0);
    }
    while (*pattern != '\0') {
        h = h * 33u + (unsigned char)*pattern;
        pattern++;
        n++;
    }
    h ^= (unsigned)n;
    return (h);
}

static int rk_ino_seen(struct rk_ino *table, int slots, dev_t dev, ino_t ino,
                       int insert)
{
    unsigned start;
    int i;

    start = (unsigned)ino ^ ((unsigned)dev << 16);
    start %= (unsigned)slots;
    for (i = 0; i < slots; i++) {
        unsigned s = (start + (unsigned)i) % (unsigned)slots;

        if (!table[s].used) {
            if (!insert) {
                return (0);
            }
            table[s].used = 1;
            table[s].dev = dev;
            table[s].ino = ino;
            return (0);
        }
        if (table[s].dev == dev && table[s].ino == ino) {
            return (1);
        }
    }
    /* Full and not present. Callers must not treat that as "already
     * seen": a skipped directory is a scan hole (ANT-2026-01ZBFGGU).
     */
    return (insert ? -1 : 0);
}

void rk_dir_seen_reset(void)
{
    memset(rk_dirs, 0, sizeof(rk_dirs));
}

/* 1 if this directory was already entered in the current walk. */
int rk_dir_seen(dev_t dev, ino_t ino)
{
    return (rk_ino_seen(rk_dirs, RK_DIR_SLOTS, dev, ino, 1) == 1);
}

void rk_scan_reset(void)
{
    memset(rk_content, 0, sizeof(rk_content));
    memset(rk_hashed, 0, sizeof(rk_hashed));
    rk_content_pat = 0;
    rk_hash_capped = 0;
    rk_hash_left = rootcheck.file_max_size > 0 ? rootcheck.file_max_size
                   : (size_t)-1;
}

/* 1 if this inode was already read for this pattern. */
int rk_content_seen(dev_t dev, ino_t ino, const char *pattern)
{
    unsigned h = rk_pat_hash(pattern);

    if (h != rk_content_pat) {
        memset(rk_content, 0, sizeof(rk_content));
        rk_content_pat = h;
    }
    return (rk_ino_seen(rk_content, RK_CONTENT_SLOTS, dev, ino, 1) == 1);
}

/* 1 if this file may be hashed now. A repeated inode and bytes past the
 * scan cap are not hashed (ANT-2026-R2QFLFC3, ANT-2026-4MM2JARN).
 */
int rk_hash_charge(dev_t dev, ino_t ino, off_t size)
{
    size_t sz;

    sz = size > 0 ? (size_t)size : 0;
    if (rootcheck.file_max_size > 0 && sz > rootcheck.file_max_size) {
        return (0);
    }
    if (rk_ino_seen(rk_hashed, RK_HASH_SLOTS, dev, ino, 0) == 1) {
        return (0);
    }
    if (sz > rk_hash_left) {
        if (!rk_hash_capped) {
            merror("%s: WARN: Rootcheck hash budget for this scan is used. "
                   "Further files are not hashed.", ARGV0);
            rk_hash_capped = 1;
        }
        return (0);
    }
    if (rk_ino_seen(rk_hashed, RK_HASH_SLOTS, dev, ino, 1) != 0) {
        return (0);
    }
    rk_hash_left -= sz;
    return (1);
}

void rk_netstat_note(const char *line, const char *proto, char *ports)
{
    const char *p;
    size_t n;

    if (line == NULL || proto == NULL || proto[0] == '\0' || ports == NULL) {
        return;
    }
    n = strlen(proto);
    if (strncmp(line, proto, n) != 0) {
        return;
    }

    p = line;
    while (*p != '\0') {
        if (*p >= '0' && *p <= '9' &&
                (p == line || p[-1] < '0' || p[-1] > '9')) {
            const char *s = p;
            int port = 0;
            int over = 0;

            while (*s >= '0' && *s <= '9') {
                port = port * 10 + (*s - '0');
                if (port > 65535) {
                    over = 1;
                    break;
                }
                s++;
            }
            if (!over &&
                    (*s == ' ' || *s == '\t' || *s == '\0' ||
                     *s == '\n' || *s == '\r')) {
                ports[port] = 1;
            }
            if (*s == '\0') {
                break;
            }
            p = s;
            continue;
        }
        p++;
    }
}

#ifndef WIN32

/* Open path without following a symlink. A symlink component is not
 * opened: kind is RK_PATH_LINK and the return is -1. Otherwise kind is
 * RK_PATH_OPEN and the return is a non-blocking, close-on-exec fd, or
 * RK_PATH_NONE and -1.
 */
int rk_open_nofollow(const char *path, int *kind)
{
    char pending[PATH_MAX + 1];
    char *cursor;
    char *name;
    char *slash;
    struct stat st;
    int dflags;
    int fd;
    int dfd;
    size_t n;

    if (kind) {
        *kind = RK_PATH_NONE;
    }
    if (path == NULL || path[0] == '\0') {
        errno = ENOENT;
        return (-1);
    }
    n = strlen(path);
    if (n >= sizeof(pending)) {
        errno = ENAMETOOLONG;
        return (-1);
    }
    memcpy(pending, path, n + 1);

    dflags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW;
#ifdef O_CLOEXEC
    dflags |= O_CLOEXEC;
#endif
    dfd = open(pending[0] == '/' ? "/" : ".", dflags);
    if (dfd < 0) {
        return (-1);
    }

    cursor = pending[0] == '/' ? pending + 1 : pending;
    while (*cursor == '/') {
        cursor++;
    }
    if (*cursor == '\0') {
        if (kind) {
            *kind = RK_PATH_OPEN;
        }
        return (dfd);
    }

    for (;;) {
        slash = strchr(cursor, '/');
        if (slash == cursor) {
            cursor++;
            continue;
        }
        if (slash) {
            *slash = '\0';
            name = cursor;
            cursor = slash + 1;
        } else {
            name = cursor;
            cursor = cursor + strlen(cursor);
        }
        if (name[0] == '\0') {
            /* "dir//" leaves us already inside dir. */
            if (*cursor == '\0') {
                if (kind) {
                    *kind = RK_PATH_OPEN;
                }
                return (dfd);
            }
            continue;
        }

        if (fstatat(dfd, name, &st, AT_SYMLINK_NOFOLLOW) < 0) {
            int saved = errno;
            close(dfd);
            errno = saved;
            return (-1);
        }
        if (S_ISLNK(st.st_mode)) {
            close(dfd);
            if (kind) {
                *kind = RK_PATH_LINK;
            }
            errno = ELOOP;
            return (-1);
        }

        if (*cursor == '\0') {
            int oflags = O_RDONLY | O_NOFOLLOW | O_NONBLOCK;
            int saved;
#ifdef O_NOCTTY
            oflags |= O_NOCTTY;
#endif
#ifdef O_CLOEXEC
            oflags |= O_CLOEXEC;
#endif
            fd = openat(dfd, name, S_ISDIR(st.st_mode)
                        ? (oflags | O_DIRECTORY) : oflags);
            saved = errno;
            close(dfd);
            if (fd < 0) {
                errno = saved;
                if (errno == ELOOP && kind) {
                    *kind = RK_PATH_LINK;
                }
                return (-1);
            }
            if (kind) {
                *kind = RK_PATH_OPEN;
            }
            return (fd);
        }

        fd = openat(dfd, name, dflags);
        {
            int saved = errno;
            close(dfd);
            if (fd < 0) {
                errno = saved;
                return (-1);
            }
        }
        dfd = fd;
        while (*cursor == '/') {
            cursor++;
        }
    }
}

#endif /* !WIN32 */
