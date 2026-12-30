/* Copyright (C) 2026 OSSEC Project
 * All rights reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

/* Persistent file bookmarks for ossec-logcollector (<only-future-events>no</only-future-events>).
 * Tracks (inode / Windows file index, byte offset) per monitored file path so
 * logs written across agent restarts or upgrades are not skipped.
 */

#include "shared.h"
#include "logcollector.h"
#include "os_crypto/sha256/sha256_op.h"

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#ifdef WIN32
#include <direct.h>
#include <io.h>
#define BMK_DEFAULT_DIR "bookmarks"
#else
#include <signal.h>
#include <unistd.h>
#define BMK_DEFAULT_DIR DEFAULTDIR "/queue/logcollector"
#endif

static char bmk_dir_override[PATH_MAX + 1] = "";

#ifndef WIN32
static volatile sig_atomic_t logr_stop_flag = 0;

void logcollector_request_shutdown(int sig)
{
    (void)sig;
    logr_stop_flag = 1;
}

int logcollector_shutdown_requested(void)
{
    return (logr_stop_flag != 0);
}
#endif

void logcollector_bookmark_set_dir(const char *dir)
{
    if (!dir || dir[0] == '\0') {
        bmk_dir_override[0] = '\0';
        return;
    }
    snprintf(bmk_dir_override, sizeof(bmk_dir_override), "%s", dir);
}

static const char *bmk_dir(void)
{
    return (bmk_dir_override[0] != '\0') ? bmk_dir_override : BMK_DEFAULT_DIR;
}

/* Portable uint64_t / int64_t decimal formatters (avoid MSVCRT %llu/%lld). */
static void bmk_u64_to_str(uint64_t v, char *buf, size_t sz)
{
    char tmp[32];
    size_t n = 0;
    size_t i;

    if (!buf || sz < 2) {
        if (buf && sz == 1) {
            buf[0] = '\0';
        }
        return;
    }
    if (v == 0) {
        buf[0] = '0';
        buf[1] = '\0';
        return;
    }
    while (v > 0 && n < sizeof(tmp)) {
        tmp[n++] = (char)('0' + (v % 10));
        v /= 10;
    }
    if (n + 1 > sz) {
        buf[0] = '\0';
        return;
    }
    for (i = 0; i < n; i++) {
        buf[i] = tmp[n - 1 - i];
    }
    buf[n] = '\0';
}

static int bmk_parse_u64(const char *s, uint64_t *out, const char **endp)
{
    uint64_t v = 0;
    const char *p = s;

    if (!p || *p < '0' || *p > '9') {
        return (-1);
    }
    while (*p >= '0' && *p <= '9') {
        uint64_t d = (uint64_t)(*p - '0');
        if (v > (UINT64_MAX - d) / 10ULL) {
            return (-1);
        }
        v = v * 10ULL + d;
        p++;
    }
    *out = v;
    if (endp) {
        *endp = p;
    }
    return (0);
}

static int64_t bmk_stream_tell(FILE *fp)
{
    if (!fp) {
        return (-1);
    }
#ifdef WIN32
    return (int64_t)_ftelli64(fp);
#else
    return (int64_t)ftello(fp);
#endif
}

static int bmk_stream_seek(FILE *fp, int64_t off, int whence)
{
    if (!fp) {
        return (-1);
    }
#ifdef WIN32
    return _fseeki64(fp, (__int64)off, whence);
#else
    return fseeko(fp, (off_t)off, whence);
#endif
}

int logcollector_bookmark_is_eligible(const logreader *lr)
{
    if (!lr || !lr->file || !lr->logformat) {
        return (0);
    }
    if (!lr->future_set || lr->future != 0) {
        return (0);
    }
    if (strcmp(lr->logformat, "syslog-pipe") == 0 ||
            strcmp(lr->logformat, "command") == 0 ||
            strcmp(lr->logformat, "full_command") == 0 ||
            strcmp(lr->logformat, "journald") == 0 ||
            strcmp(lr->logformat, "eventlog") == 0 ||
            strcmp(lr->logformat, "eventchannel") == 0) {
        return (0);
    }
    return (1);
}

static int bmk_path_for(const char *log_path, char *out, size_t out_sz)
{
    os_sha256 digest;
    int n;

    if (!log_path || !out || out_sz == 0) {
        return (-1);
    }
    if (OS_SHA256_Str(log_path, digest) != 0) {
        return (-1);
    }
    n = snprintf(out, out_sz, "%s/file-%s.bmk", bmk_dir(), digest);
    if (n < 0 || (size_t)n >= out_sz) {
        return (-1);
    }
    return (0);
}

static int bmk_ensure_dir(void)
{
    const char *dir = bmk_dir();
#ifdef WIN32
    struct stat st;
    if (stat(dir, &st) == 0) {
        return (S_ISDIR(st.st_mode) ? 0 : -1);
    }
    if (_mkdir(dir) == 0 || errno == EEXIST) {
        return (0);
    }
    return (-1);
#else
    struct stat st;
    if (lstat(dir, &st) == 0) {
        if (!S_ISDIR(st.st_mode)) {
            merror("%s: ERROR: Bookmark directory '%s' is not a directory.",
                   ARGV0, dir);
            return (-1);
        }
        return (0);
    }
    if (mkdir(dir, 0750) == 0) {
        return (0);
    }
    if (errno == EEXIST && lstat(dir, &st) == 0 && S_ISDIR(st.st_mode)) {
        return (0);
    }
    merror("%s: ERROR: Unable to create bookmark directory '%s': %s.",
           ARGV0, dir, strerror(errno));
    return (-1);
#endif
}

int logcollector_bookmark_load(const char *path, uint64_t *inode_out,
                               int64_t *offset_out)
{
    char bmk_path[PATH_MAX + 1];
    char line[128];
    FILE *fp;
    const char *p;
    uint64_t ino = 0;
    uint64_t off = 0;

    if (!path || !inode_out || !offset_out) {
        return (0);
    }
    if (bmk_path_for(path, bmk_path, sizeof(bmk_path)) != 0) {
        return (0);
    }

#ifdef WIN32
    fp = fopen(bmk_path, "r");
#else
    {
        int fd;
        int oflags = O_RDONLY | O_NONBLOCK;
        struct stat st;
#ifdef O_NOFOLLOW
        oflags |= O_NOFOLLOW;
#endif
#ifdef O_NOCTTY
        oflags |= O_NOCTTY;
#endif
#ifdef O_CLOEXEC
        oflags |= O_CLOEXEC;
#endif
        fp = NULL;
        fd = open(bmk_path, oflags);
        if (fd >= 0) {
            if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode)) {
                fp = fdopen(fd, "r");
            }
            if (!fp) {
                close(fd);
            }
        }
    }
#endif
    if (!fp) {
        return (0);
    }

    if (!fgets(line, sizeof(line), fp)) {
        fclose(fp);
        return (0);
    }
    fclose(fp);

    if (strncmp(line, "v1 ", 3) != 0) {
        return (0);
    }
    p = line + 3;
    if (bmk_parse_u64(p, &ino, &p) != 0 || *p != ' ') {
        return (0);
    }
    p++;
    if (bmk_parse_u64(p, &off, &p) != 0) {
        return (0);
    }
    if (*p != '\n' && *p != '\r' && *p != '\0') {
        return (0);
    }
    if (off > (uint64_t)INT64_MAX) {
        return (0);
    }

    *inode_out = ino;
    *offset_out = (int64_t)off;
    return (1);
}

int logcollector_bookmark_save(const char *path, uint64_t inode, int64_t offset)
{
    char bmk_path[PATH_MAX + 1];
    char tmp_path[PATH_MAX + 1];
    char ino_s[32];
    char off_s[32];
    char payload[96];
    int n;
#ifndef WIN32
    int fd;
#endif
    FILE *fp;

    if (!path || offset < 0) {
        return (-1);
    }
    if (bmk_ensure_dir() != 0) {
        return (-1);
    }
    if (bmk_path_for(path, bmk_path, sizeof(bmk_path)) != 0) {
        return (-1);
    }

    bmk_u64_to_str(inode, ino_s, sizeof(ino_s));
    bmk_u64_to_str((uint64_t)offset, off_s, sizeof(off_s));
    n = snprintf(payload, sizeof(payload), "v1 %s %s\n", ino_s, off_s);
    if (n <= 0 || (size_t)n >= sizeof(payload)) {
        return (-1);
    }

    {
        int tn = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%lu",
                          bmk_path, (unsigned long)getpid());
        if (tn < 0 || (size_t)tn >= sizeof(tmp_path)) {
            return (-1);
        }
    }

#ifdef WIN32
    fp = fopen(tmp_path, "wb");
    if (!fp) {
        return (-1);
    }
    if (fwrite(payload, 1, (size_t)n, fp) != (size_t)n || fflush(fp) != 0) {
        fclose(fp);
        remove(tmp_path);
        return (-1);
    }
    fclose(fp);
    if (!MoveFileExA(tmp_path, bmk_path, MOVEFILE_REPLACE_EXISTING)) {
        remove(tmp_path);
        return (-1);
    }
    return (0);
#else
    (void)unlink(tmp_path);
    fd = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (fd < 0) {
        return (-1);
    }
    fp = fdopen(fd, "w");
    if (!fp) {
        close(fd);
        (void)unlink(tmp_path);
        return (-1);
    }
    if (fwrite(payload, 1, (size_t)n, fp) != (size_t)n || fflush(fp) != 0) {
        fclose(fp);
        (void)unlink(tmp_path);
        return (-1);
    }
    if (fclose(fp) != 0) {
        (void)unlink(tmp_path);
        return (-1);
    }
    if (rename(tmp_path, bmk_path) != 0) {
        (void)unlink(tmp_path);
        return (-1);
    }
    return (0);
#endif
}

/* Apply a saved bookmark when opening a file on startup.
 * Returns:
 *   1 if positioned via bookmark (caller must NOT seek to SEEK_END or drain)
 *   0 if no bookmark existed (first run; caller seeks to SEEK_END normally
 *     and we persist the initial EOF bookmark)
 *  -1 on seek error
 */
int logcollector_bookmark_apply_on_open(int i, int64_t file_size,
                                        uint64_t file_inode)
{
    uint64_t saved_inode = 0;
    int64_t saved_offset = 0;

    if (!logcollector_bookmark_is_eligible(&logff[i]) || !logff[i].fp) {
        logff[i].bookmark_enabled = 0;
        return (0);
    }

    logff[i].bookmark_enabled = 1;

    if (!logcollector_bookmark_load(logff[i].file, &saved_inode, &saved_offset)) {
        /* First run with bookmarking enabled: start at EOF to avoid flooding
         * with historical logs, then persist the initial position. */
        logff[i].bookmark_saved_inode = file_inode;
        logff[i].bookmark_saved_offset = (file_size >= 0) ? file_size : 0;
        logff[i].bookmark_dirty = 0;
        (void)logcollector_bookmark_save(logff[i].file, file_inode,
                                         logff[i].bookmark_saved_offset);
        return (0);
    }

    if (saved_inode == file_inode && saved_offset >= 0 &&
            (file_size < 0 || saved_offset <= file_size)) {
        char ino_s[32];
        char off_s[32];

        if (bmk_stream_seek(logff[i].fp, saved_offset, SEEK_SET) != 0) {
            merror(FSEEK_ERROR, ARGV0, logff[i].file, errno, strerror(errno));
            return (-1);
        }
        logff[i].size = (off_t)saved_offset;
        logff[i].bookmark_saved_inode = saved_inode;
        logff[i].bookmark_saved_offset = saved_offset;
        logff[i].bookmark_dirty = 0;
        bmk_u64_to_str(saved_inode, ino_s, sizeof(ino_s));
        bmk_u64_to_str((uint64_t)saved_offset, off_s, sizeof(off_s));
        verbose("%s: INFO: Resuming '%s' from bookmark (inode=%s, offset=%s).",
                ARGV0, logff[i].file, ino_s, off_s);
        return (1);
    }

    /* File rotated (inode changed) or truncated while stopped: read from 0. */
    if (bmk_stream_seek(logff[i].fp, 0, SEEK_SET) != 0) {
        merror(FSEEK_ERROR, ARGV0, logff[i].file, errno, strerror(errno));
        return (-1);
    }
    logff[i].size = 0;
    logff[i].bookmark_saved_inode = file_inode;
    logff[i].bookmark_saved_offset = 0;
    logff[i].bookmark_dirty = 1;
    verbose("%s: INFO: Bookmarked file '%s' rotated or truncated while stopped; "
            "reading from offset 0.", ARGV0, logff[i].file);
    return (1);
}

void logcollector_bookmark_mark(int i)
{
    int64_t pos;
    uint64_t ino;

    if (!logff || !logff[i].bookmark_enabled || !logff[i].fp) {
        return;
    }
    /* Do not advance the bookmark while discarding the tail of an over-long
     * line or buffering an incomplete multi-line group: restarting at that
     * offset would emit the remainder as a standalone event. */
    if (logff[i].skip_to_nl || logff[i].ml_lines) {
        return;
    }
    pos = bmk_stream_tell(logff[i].fp);
    if (pos < 0) {
        return;
    }
    ino = (uint64_t)logff[i].fd;
    if (ino != logff[i].bookmark_saved_inode ||
            pos != logff[i].bookmark_saved_offset) {
        logff[i].bookmark_dirty = 1;
    }
}

void logcollector_bookmark_flush_all(int max_file)
{
    int i;

    if (!logff) {
        return;
    }
    for (i = 0; i <= max_file; i++) {
        int64_t pos;
        uint64_t ino;

        if (!logff[i].bookmark_enabled || !logff[i].bookmark_dirty ||
                !logff[i].file || !logff[i].fp) {
            continue;
        }
        if (logff[i].skip_to_nl || logff[i].ml_lines) {
            continue;
        }
        pos = bmk_stream_tell(logff[i].fp);
        if (pos < 0) {
            continue;
        }
        ino = (uint64_t)logff[i].fd;
        if (logcollector_bookmark_save(logff[i].file, ino, pos) == 0) {
            logff[i].bookmark_saved_inode = ino;
            logff[i].bookmark_saved_offset = pos;
            logff[i].bookmark_dirty = 0;
        }
    }
}
