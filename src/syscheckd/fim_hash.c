/* Copyright (C) 2026 Atomicorp LLC
 * All rights reserved.
 *
 * One-pass checksum of a monitored file, bounded by syscheck.file_max_size
 * so a sparse file cannot stall the daemon (ANT-2026-J8XF7LCX).
 * Opens stay on the directory that was listed, or refuse a symlink below
 * a configured directory (ANT-2026-MBH20U16).
 */

#include <errno.h>
#include <string.h>
#include <time.h>

#include "shared.h"
#include "syscheck.h"
#include "os_crypto/md5_sha1/md5_sha1_op.h"

#define FIM_WARN_BURST    20
#define FIM_WARN_INTERVAL 60

#ifndef WIN32
#define FIM_INODE_CACHE_MAX     4096
#define FIM_INODE_CACHE_MIN_SZ  65536

typedef struct _fim_cached_hash {
    os_md5 mf_sum;
    os_sha1 sf_sum;
    os_sha256 sha256_sum;
} fim_cached_hash_t;

static OSHash *fim_inode_cache = NULL;
static size_t fim_inode_cache_count = 0;

static void fim_inode_cache_clear(void)
{
    unsigned int i;
    OSHashNode *node;

    if (fim_inode_cache == NULL) {
        return;
    }
    for (i = 0; i <= fim_inode_cache->rows; i++) {
        for (node = fim_inode_cache->table[i]; node != NULL; node = node->next) {
            free(node->data);
            node->data = NULL;
        }
    }
    OSHash_Free(fim_inode_cache);
    fim_inode_cache = NULL;
    fim_inode_cache_count = 0;
}
#endif

void fim_hash_cache_begin(void)
{
#ifndef WIN32
    fim_inode_cache_clear();
    fim_inode_cache = OSHash_Create();
    if (fim_inode_cache != NULL) {
        (void)OSHash_setSize(fim_inode_cache, 1024);
    }
#endif
}

void fim_hash_cache_end(void)
{
#ifndef WIN32
    fim_inode_cache_clear();
#endif
}

static fim_warn_rl_t fim_size_warn_rl = {0, 0, 0};

/* Allow up to FIM_WARN_BURST warnings per FIM_WARN_INTERVAL seconds,
 * logging a summary of suppressed lines when the window rolls
 * (ANT-2026-31O9JL5Q). */
int fim_warn_ratelimit(fim_warn_rl_t *rl, const char *what)
{
    time_t now;

    if (rl == NULL) {
        return (1);
    }

    now = time(NULL);
    if (rl->window_start == 0 || (now - rl->window_start) >= FIM_WARN_INTERVAL) {
        if (rl->suppressed > 0) {
            merror("%s: WARN: %u more warnings about %s were suppressed.",
                   ARGV0, rl->suppressed, what ? what : "repeated events");
        }
        rl->window_start = now;
        rl->logged = 0;
        rl->suppressed = 0;
    }

    if (rl->logged < FIM_WARN_BURST) {
        rl->logged++;
        return (1);
    }

    rl->suppressed++;
    return (0);
}

static int c_hash_stream(const char *file_name, FILE *fp, const struct stat *st,
                         os_md5 mf_sum, os_sha1 sf_sum, os_sha256 sha256_sum)
{
#ifndef WIN32
    char cache_key[128];
    int use_cache = 0;
#endif

    strncpy(mf_sum, "xxx", 4);
    strncpy(sf_sum, "xxx", 4);
    strncpy(sha256_sum, "xxx", 4);

    if (syscheck.file_max_size > 0 && st != NULL && st->st_size > 0 &&
            (size_t)st->st_size > syscheck.file_max_size) {
        if (fp != NULL) {
            fclose(fp);
        }
        if (!c_read_is_quiet() &&
                fim_warn_ratelimit(&fim_size_warn_rl,
                                   "files over the checksum size limit")) {
            merror("%s: WARN: File '%s' is over the checksum size limit.",
                   ARGV0, file_name);
        }
        return (1);
    }

    if (fp == NULL) {
        return (-1);
    }

#ifndef WIN32
    /* Deduplicate hashing of the same inode (hardlinks or symlinks to a large
     * sparse file) within a single scan or realtime round (ANT-2026-Q1K5GLPP). */
    if (fim_inode_cache != NULL) {
        struct stat fst;

        if (fstat(fileno(fp), &fst) == 0 && S_ISREG(fst.st_mode) &&
                (fst.st_nlink > 1 || fst.st_size >= FIM_INODE_CACHE_MIN_SZ)) {
            fim_cached_hash_t *hit;

            snprintf(cache_key, sizeof(cache_key), "%lu:%lu:%lld:%lld:%lld",
                     (unsigned long)fst.st_dev,
                     (unsigned long)fst.st_ino,
                     (long long)fst.st_size,
                     (long long)fst.st_mtime,
                     (long long)fst.st_ctime);
            hit = (fim_cached_hash_t *)OSHash_Get(fim_inode_cache, cache_key);
            if (hit != NULL) {
                fclose(fp);
                memcpy(mf_sum, hit->mf_sum, sizeof(os_md5));
                memcpy(sf_sum, hit->sf_sum, sizeof(os_sha1));
                memcpy(sha256_sum, hit->sha256_sum, sizeof(os_sha256));
                return (0);
            }
            use_cache = 1;
        }
    }
#endif

    if (OS_MD5_SHA1_SHA256_Fp(fp, mf_sum, sf_sum, sha256_sum,
                              syscheck.file_max_size) < 0) {
        fclose(fp);
        strncpy(mf_sum, "xxx", 4);
        strncpy(sf_sum, "xxx", 4);
        strncpy(sha256_sum, "xxx", 4);
        if (errno == EFBIG) {
            if (!c_read_is_quiet() &&
                    fim_warn_ratelimit(&fim_size_warn_rl,
                                       "files over the checksum size limit")) {
                merror("%s: WARN: File '%s' grew past the checksum size limit.",
                       ARGV0, file_name);
            }
            return (1);
        }
        return (-1);
    }
    fclose(fp);

#ifndef WIN32
    if (use_cache && fim_inode_cache != NULL &&
            fim_inode_cache_count < FIM_INODE_CACHE_MAX) {
        fim_cached_hash_t *entry = (fim_cached_hash_t *)calloc(1, sizeof(*entry));

        if (entry != NULL) {
            memcpy(entry->mf_sum, mf_sum, sizeof(os_md5));
            memcpy(entry->sf_sum, sf_sum, sizeof(os_sha1));
            memcpy(entry->sha256_sum, sha256_sum, sizeof(os_sha256));
            if (OSHash_Add(fim_inode_cache, cache_key, entry) > 0) {
                fim_inode_cache_count++;
            } else {
                free(entry);
            }
        }
    }
#endif
    return (0);
}

int c_hash_file(const char *file_name, const struct stat *st,
                os_md5 mf_sum, os_sha1 sf_sum, os_sha256 sha256_sum)
{
    return (c_hash_stream(file_name, fim_fopen_monitored(file_name, 0),
                          st, mf_sum, sf_sum, sha256_sum));
}

int c_hash_file_follow(const char *file_name, const struct stat *st,
                       os_md5 mf_sum, os_sha1 sf_sum, os_sha256 sha256_sum)
{
    return (c_hash_stream(file_name, fim_fopen_monitored(file_name, 1),
                          st, mf_sum, sf_sum, sha256_sum));
}

int c_hash_entry(DIR *parent, const char *name, const char *file_name,
                 const struct stat *st,
                 os_md5 mf_sum, os_sha1 sf_sum, os_sha256 sha256_sum)
{
    int fd;
    struct stat opened;
    FILE *fp;

    if (syscheck.file_max_size > 0 && st != NULL && st->st_size > 0 &&
            (size_t)st->st_size > syscheck.file_max_size) {
        return (c_hash_stream(file_name, NULL, st, mf_sum, sf_sum, sha256_sum));
    }

    /* MinGW has no O_NONBLOCK or fcntl. A FIFO cannot block open() there. */
#ifndef WIN32
    fd = fim_open_entry(parent, name, file_name, O_RDONLY | O_NONBLOCK);
#else
    fd = fim_open_entry(parent, name, file_name, O_RDONLY);
#endif
    if (fd < 0 || fstat(fd, &opened) < 0 || !S_ISREG(opened.st_mode)) {
        if (fd >= 0) {
            close(fd);
        }
        return (c_hash_stream(file_name, NULL, st, mf_sum, sf_sum, sha256_sum));
    }
#ifndef WIN32
    {
        int flags = fcntl(fd, F_GETFL);

        if (flags != -1 && (flags & O_NONBLOCK)) {
            (void)fcntl(fd, F_SETFL, flags & ~O_NONBLOCK);
        }
    }
#endif
    fp = fdopen(fd, "r");
    if (fp == NULL) {
        close(fd);
        return (c_hash_stream(file_name, NULL, st, mf_sum, sf_sum, sha256_sum));
    }
    return (c_hash_stream(file_name, fp, st, mf_sum, sf_sum, sha256_sum));
}

/* Follow a symlink that is an entry of parent. The parent directory fd
 * stays pinned, so a swapped path is not walked again. Existing sums are
 * left alone when there is no regular file to hash (#2538). */
int c_hash_entry_follow(DIR *parent, const char *name, const char *file_name,
                        const struct stat *st,
                        os_md5 mf_sum, os_sha1 sf_sum, os_sha256 sha256_sum)
{
    int fd;
    struct stat opened;
    FILE *fp;

    (void)st;

    if (parent == NULL || name == NULL) {
        return (c_hash_file_follow(file_name, st, mf_sum, sf_sum, sha256_sum));
    }

    fd = fim_open_entry_follow(parent, name, file_name);
    if (fd < 0 || fstat(fd, &opened) < 0 || !S_ISREG(opened.st_mode)
#ifndef WIN32
            || os_pseudofs_fd(fd)
#endif
            ) {
        if (fd >= 0) {
            close(fd);
        }
        return (0);
    }

#ifndef WIN32
    {
        int flags = fcntl(fd, F_GETFL);

        if (flags != -1 && (flags & O_NONBLOCK)) {
            (void)fcntl(fd, F_SETFL, flags & ~O_NONBLOCK);
        }
    }
#endif
    fp = fdopen(fd, "r");
    if (fp == NULL) {
        close(fd);
        strncpy(mf_sum, "xxx", 4);
        strncpy(sf_sum, "xxx", 4);
        strncpy(sha256_sum, "xxx", 4);
        return (-1);
    }
    return (c_hash_stream(file_name, fp, &opened, mf_sum, sf_sum, sha256_sum));
}
