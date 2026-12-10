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
/* A full table must not walk every slot for each new directory. */
#define RK_PROBE_MAX      64

struct rk_ino {
    dev_t dev;
    ino_t ino;
    int used;
};

struct rk_content_slot {
    dev_t dev;
    ino_t ino;
    unsigned pat;
    int result;
    int used;
};

static struct rk_ino rk_dirs[RK_DIR_SLOTS];
static struct rk_content_slot rk_content[RK_CONTENT_SLOTS];
static struct rk_ino rk_hashed[RK_HASH_SLOTS];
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
    int limit = slots;

    start = (unsigned)ino ^ ((unsigned)dev << 16);
    start %= (unsigned)slots;
    /* Stop after a short probe. An inode that is not in that window is
     * treated as unseen, so a saturated table cannot skip a directory
     * and cannot scan every slot for each new one. The modulus stays
     * the full table so early inserts are still found at their home slot.
     */
    if (limit > RK_PROBE_MAX) {
        limit = RK_PROBE_MAX;
    }
    for (i = 0; i < limit; i++) {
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
    rk_hash_capped = 0;
    rk_hash_left = rootcheck.file_max_size > 0 ? rootcheck.file_max_size
                   : (size_t)-1;
}

static int rk_content_slot(dev_t dev, ino_t ino, unsigned pat, int insert,
                           int result)
{
    unsigned start;
    int i;
    int slots = RK_CONTENT_SLOTS;

    start = (unsigned)ino ^ ((unsigned)dev << 16) ^ pat;
    start %= (unsigned)RK_CONTENT_SLOTS;
    if (slots > RK_PROBE_MAX) {
        slots = RK_PROBE_MAX;
    }
    for (i = 0; i < slots; i++) {
        unsigned s = (start + (unsigned)i) % (unsigned)RK_CONTENT_SLOTS;

        if (!rk_content[s].used) {
            if (!insert) {
                return (-1);
            }
            rk_content[s].used = 1;
            rk_content[s].dev = dev;
            rk_content[s].ino = ino;
            rk_content[s].pat = pat;
            rk_content[s].result = result;
            return (-1);
        }
        if (rk_content[s].dev == dev && rk_content[s].ino == ino &&
                rk_content[s].pat == pat) {
            return (rk_content[s].result);
        }
    }
    return (-1);
}

/* 1 if this inode was already read for this exact pattern. *result is
 * the earlier match (1) or miss (0). A different pattern keeps its own
 * entry. An fdopen failure is not stored (ANT-2026-4MM2JARN).
 */
int rk_content_lookup(dev_t dev, ino_t ino, const char *pattern, int *result)
{
    int found = rk_content_slot(dev, ino, rk_pat_hash(pattern), 0, 0);

    if (found < 0) {
        return (0);
    }
    if (result != NULL) {
        *result = found;
    }
    return (1);
}

void rk_content_store(dev_t dev, ino_t ino, const char *pattern, int result)
{
    (void)rk_content_slot(dev, ino, rk_pat_hash(pattern), 1, result ? 1 : 0);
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

/* Port at the end of one address token: "0.0.0.0:22", ":::22", "*.59730". */
static int rk_port_at_end(const char *tok, int *port)
{
    const char *colon;
    const char *dot;
    const char *s;
    int v = 0;

    if (tok == NULL || port == NULL) {
        return (0);
    }
    colon = strrchr(tok, ':');
    dot = strrchr(tok, '.');
    if (dot != NULL && (colon == NULL || dot > colon)) {
        colon = dot;
    }
    if (colon == NULL || colon[1] < '0' || colon[1] > '9') {
        return (0);
    }
    for (s = colon + 1; *s >= '0' && *s <= '9'; s++) {
        v = v * 10 + (*s - '0');
        if (v > 65535) {
            return (0);
        }
    }
    if (*s != '\0') {
        return (0);
    }
    *port = v;
    return (1);
}

void rk_netstat_note_local(const char *line, char *ports)
{
    char buf[OS_SIZE_1024];
    char *save = NULL;
    char *tok;
    const char *p;
    int port = 0;
    size_t n;

    if (line == NULL || ports == NULL) {
        return;
    }
    p = line;
    while (*p == ' ' || *p == '\t') {
        p++;
    }
    /* Section headers ("UDP: IPv4") and column titles are not endpoints. */
    if (*p == '\0' || *p == '-' ||
            (*p >= 'A' && *p <= 'Z') || (*p >= 'a' && *p <= 'z')) {
        return;
    }
    n = strlen(p);
    if (n >= sizeof(buf)) {
        n = sizeof(buf) - 1;
    }
    memcpy(buf, p, n);
    buf[n] = '\0';
    tok = strtok_r(buf, " \t\r\n", &save);
    if (tok != NULL && rk_port_at_end(tok, &port)) {
        ports[port] = 1;
    }
}

void rk_netstat_note(const char *line, const char *proto, char *ports)
{
    char buf[OS_SIZE_1024];
    char *save = NULL;
    char *tok;
    size_t n;
    int field = 0;
    int port = 0;

    if (line == NULL || proto == NULL || proto[0] == '\0' || ports == NULL) {
        return;
    }
    n = strlen(proto);
    if (strncmp(line, proto, n) != 0) {
        return;
    }
    n = strlen(line);
    if (n >= sizeof(buf)) {
        n = sizeof(buf) - 1;
    }
    memcpy(buf, line, n);
    buf[n] = '\0';

    /* net-tools: proto, recv-q, send-q, local, foreign, state.
     * Only the local address is a bound port. A foreign :443 must not
     * mark 443 as shown.
     */
    for (tok = strtok_r(buf, " \t\r\n", &save); tok != NULL;
            tok = strtok_r(NULL, " \t\r\n", &save)) {
        if (field == 3) {
            if (rk_port_at_end(tok, &port)) {
                ports[port] = 1;
            }
            return;
        }
        field++;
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
