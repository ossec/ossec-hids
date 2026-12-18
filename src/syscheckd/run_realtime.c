/* Copyright (C) 2009 Trend Micro Inc.
 * All right reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include <limits.h>
#include <errno.h>
#ifndef WIN32
#include <time.h>
#endif

#ifdef WIN32
#define sleep(x) Sleep(x * 1000)
#endif

#include "shared.h"

#ifdef INOTIFY_ENABLED
#include <sys/inotify.h>
#endif

#include "syscheck.h"
#include "error_messages/error_messages.h"
#include "win_acl_op.h"

/* Prototypes */
int realtime_checksumfile(const char *file_name) __attribute__((nonnull));


/* Checksum of the realtime file being monitored */
int realtime_checksumfile(const char *file_name)
{
    char *buf;
    struct stat statbuf;

    buf = (char *) OSHash_Get(syscheck.fp, file_name);

    /* Directories are never cached, so a cached path that is a directory
     * now means the file was replaced (rm f; mkdir f) faster than the
     * delete could be confirmed. c_read_file() would report it as a
     * changed file; only read_file() below scans and watches it. Report
     * the deletion and continue as a new path. */
#ifdef WIN32
    if (buf != NULL && fim_win_stat(file_name, &statbuf) == 0 && S_ISDIR(statbuf.st_mode))
#else
    if (buf != NULL && lstat(file_name, &statbuf) == 0 && S_ISDIR(statbuf.st_mode))
#endif
    {
        char alert_msg[OS_MAXSTR + 1];

        alert_msg[OS_MAXSTR] = '\0';
        snprintf(alert_msg, OS_MAXSTR, "-1 %s", fim_msg_name(file_name));
        /* Keep the cache entry if delivery fails so the next event for
         * this name can still report the deletion. */
        if (send_syscheck_msg(alert_msg) == 0) {
            /* Before read_file(). The diff store names this path as a
             * directory, so a later delete would also drop snapshots for
             * files inside the new directory. */
            seechanges_delfile(file_name);
            free(OSHash_Delete(syscheck.fp, file_name));
        } else {
            merror("%s: WARN: Failed to send syscheck delete for '%s'. "
                   "Deletion will be retried on the next event.", ARGV0, file_name);
        }
        buf = NULL;
    }

    if (buf != NULL) {
        char c_sum[OS_MAXSTR + 1];

        c_sum[0] = '\0';
        c_sum[OS_MAXSTR] = '\0';

        /* -1: missing (alert deferred when the realtime queue asked).
         * -2: read failed with no metadata change; caller retries.
         *  1: metadata changed while checksum read failed; report metadata
         *     and return -2 so caller keeps retrying for the hash. */
        int read_rc = c_read_file(file_name, buf, c_sum);

        if (read_rc < 0) {
            return (read_rc);
        }

        {
            int sum_off = fim_sum_data_offset(buf);

            if (!fim_sum_equal(c_sum, buf + sum_off)) {
                char alert_msg[OS_MAXSTR + 1];

                /* Send every difference to the manager, including xxx -> real
                 * after a restart (ANT-2026-0OLUX565); analysisd decides
                 * whether to alert or update quietly. */
                alert_msg[OS_MAXSTR] = '\0';

                seechanges_txn_t *diff_txn = NULL;
                #ifdef WIN32
                {
                    char *sum_only = NULL;
                    char *acl_txt = NULL;
                    char *fullalert = NULL;
                    int has_acl = 0;
                    size_t slen = fim_sum_data_len(c_sum);

                    os_calloc(OS_MAXSTR + 1, sizeof(char), sum_only);
                    os_calloc(OS_MAXSTR + 1, sizeof(char), acl_txt);
                    if (slen > (size_t)OS_MAXSTR) {
                        slen = (size_t)OS_MAXSTR;
                    }
                    memcpy(sum_only, c_sum, slen);
                    sum_only[slen] = '\0';

                    /* fim_win_acl_change_text() already no-ops unless the
                     * new sum carries an ACL digest/snapshot that changed,
                     * so do not gate on sum_off (legacy 7/8-flag cache).
                     * Cap ACL diff text at 4096 bytes so alerts stay under
                     * OS_MAXSTR - OS_HEADER_SIZE (ANT-2026-BWI3SKMH). */
                    has_acl = (fim_win_acl_change_text(buf + sum_off, c_sum,
                                                       acl_txt, 4096) > 0);
                    if (buf[5] == 's' || buf[5] == 'n') {
                        fullalert = seechanges_addfile_txn(file_name, &diff_txn);
                    }
                    if (has_acl && fullalert) {
                        const char *trunc_marker = "\n... diff was truncated ...";
                        int max_msg = OS_MAXSTR - OS_HEADER_SIZE;
                        int prefix_len = snprintf(alert_msg, (size_t)max_msg + 1,
                                                  "%s %s\n%s\nWhat changed:\n",
                                                  sum_only, fim_msg_name(file_name), acl_txt);
                        if (prefix_len > 0 && prefix_len < max_msg) {
                            size_t avail = (size_t)(max_msg - prefix_len);
                            size_t flen = strlen(fullalert);
                            if (flen <= avail) {
                                memcpy(alert_msg + prefix_len, fullalert, flen + 1);
                            } else if (avail > strlen(trunc_marker)) {
                                size_t keep = avail - strlen(trunc_marker);
                                char *nl;
                                memcpy(alert_msg + prefix_len, fullalert, keep);
                                alert_msg[prefix_len + keep] = '\0';
                                nl = strrchr(alert_msg + prefix_len, '\n');
                                if (nl) {
                                    *nl = '\0';
                                }
                                strncat(alert_msg, trunc_marker,
                                        (size_t)max_msg - strlen(alert_msg));
                            }
                        }
                    } else if (has_acl) {
                        snprintf(alert_msg, OS_MAXSTR, "%s %s\n%s",
                                 sum_only, fim_msg_name(file_name), acl_txt);
                    } else if (fullalert) {
                        snprintf(alert_msg, OS_MAXSTR, "%s %s\n%s",
                                 sum_only, fim_msg_name(file_name), fullalert);
                    } else {
                        snprintf(alert_msg, OS_MAXSTR, "%s %s",
                                 sum_only, fim_msg_name(file_name));
                    }
                    free(fullalert);
                    free(sum_only);
                    free(acl_txt);
                }
                #else
                {
                    char *fullalert = NULL;

                    if (buf[5] == 's' || buf[5] == 'n') {
                        fullalert = seechanges_addfile_txn(file_name, &diff_txn);
                        if (fullalert) {
                            snprintf(alert_msg, OS_MAXSTR, "%s %s\n%s",
                                     c_sum, fim_msg_name(file_name), fullalert);
                            free(fullalert);
                            fullalert = NULL;
                        } else {
                            snprintf(alert_msg, OS_MAXSTR, "%s %s",
                                     c_sum, fim_msg_name(file_name));
                        }
                    } else {
                        snprintf(alert_msg, OS_MAXSTR, "%s %s",
                                 c_sum, fim_msg_name(file_name));
                    }
                }
                #endif
                if (send_syscheck_msg(alert_msg) != 0) {
                    seechanges_txn_rollback(diff_txn);
                    merror("%s: WARN: Failed to send syscheck update for '%s'. "
                          "Change will be retried on the next event/scan.", ARGV0, file_name);
                    /* Do not keep this on the realtime retry list. A down
                     * queue would pin every changed path and the daemon
                     * would never idle. The cache is unchanged, so the
                     * next scan or notification sends it. */
                    return (0);
                }
                seechanges_txn_commit(diff_txn);

                /* Refresh local cache only after a successful send. */
                {
                    char *updated;
                    char *old_data = buf;
                    int nflags;
                    int fields = 1;
                    size_t clen = fim_sum_data_len(c_sum);
                    size_t i;

                    for (i = 0; i < clen; i++) {
                        if (c_sum[i] == ':') {
                            fields++;
                        }
                    }
                    if (fields >= 9) {
                        nflags = 9;
                    } else if (fields >= 8) {
                        nflags = 8;
                    } else {
                        nflags = 7;
                    }

                    os_calloc((size_t)nflags + strlen(c_sum) + 1, sizeof(char), updated);
                    /* Copy only the old flag prefix — never pull size digits
                     * from legacy 6-flag entries into the flag slots. */
                    {
                        size_t flag_copy = (sum_off < 7) ? (size_t)sum_off : 7;

                        memcpy(updated, buf, flag_copy);
                        if (sum_off < 7) {
                            /* Legacy cache had no sha256 enable flag. */
                            updated[6] = '-';
                        }
                    }
                    if (nflags >= 8) {
                        updated[7] = (fields >= 8) ? '+' : '-';
                        /* When only ACL forced the attrs slot, keep the slot
                         * disabled unless the old entry marked attrs enabled. */
                        if (fields == 9 && (sum_off < 8 || buf[7] != '+')) {
                            updated[7] = '-';
                        }
                    }
                    if (nflags >= 9) {
                        updated[8] = '+';
                    }
                    memcpy(updated + nflags, c_sum, strlen(c_sum) + 1);
                    if (OSHash_Update(syscheck.fp, file_name, updated) == 1) {
                        free(old_data);
                    } else {
                        free(updated);
                    }
                }

                if (read_rc == 1) {
                    return (-2);
                }
                return (1);
            }
        }
        return (read_rc == 1 ? -2 : 0);
    } else {
        /* New file */
        char *c;
        int i;
        int found = 0;
        int read_rc = 0;
        buf = strdup(file_name);

        /* Find container directory (normalize trailing slashes so
         * "/srv/slash/" matches "/srv/slash" and "/" itself,
         * ANT-2026-K4MNBCDL). */
        while (buf != NULL) {
            size_t blen;

            c = strrchr(buf, '/');
            if (c == NULL) {
                break;
            }
            if (c == buf) {
                if (buf[1] == '\0') {
                    break;
                }
                buf[1] = '\0';
            } else {
                *c = '\0';
            }
            blen = strlen(buf);
            while (blen > 1 && buf[blen - 1] == '/') {
                blen--;
                buf[blen] = '\0';
            }

            for (i = 0; syscheck.dir && syscheck.dir[i]; i++) {
                size_t dlen = strlen(syscheck.dir[i]);

                while (dlen > 1 && syscheck.dir[i][dlen - 1] == '/') {
                    dlen--;
                }
                if (dlen == blen && strncmp(syscheck.dir[i], buf, dlen) == 0) {
                    debug1("%s: DEBUG: Scanning new file '%s' with options for directory '%s'.", ARGV0, file_name, buf);
                    /* New realtime paths are files; read_dir() would opendir()
                     * and WARN on ENOENT races for ephemeral names (#1792).
                     */
#ifdef WIN32
                    /* On Windows, the parent root watch already covers
                     * subdirectories (bWatchSubtree=TRUE); do not add a
                     * redundant watch for a new child directory
                     * (ANT-2026-OT0004UB). */
                    read_rc = read_file(file_name,
                                        syscheck.opts[i] & ~CHECK_REALTIME,
                                        syscheck.filerestrict[i]);
#else
                    read_rc = read_file(file_name, syscheck.opts[i],
                                        syscheck.filerestrict[i]);
#endif
                    found = 1;
                    break;
                }
            }

            if (found) {
                break;
            }
        }

        free(buf);
        /* A sharing failure on a file that is not in the database yet
         * returns -1 from read_file. Closing the handle may not notify
         * again, so the queue must retry it. */
        if (read_rc < 0) {
            return (-2);
        }
    }

    return (0);
}

/* First look is delayed so an editor can finish a save (vim replace,
 * Windows truncate while the file is still locked). A missing path is
 * confirmed once before a delete alert. A failed read stays queued:
 * closing the handle does not generate another notification (#1386).
 */
#define RT_FIRST_DELAY_MS       200
#define RT_DELETE_CONFIRM_MS    1000
#define RT_RETRY_CAP_MS         5000
/* Short retries, then 30s. After this many failures the file stays
 * unreadable (mode 000 and similar). Drop it so the queue cannot grow
 * without bound; the next scheduled scan stores the placeholder.
 */
#define RT_UNREADABLE_MAX       120

typedef struct _rt_pend {
    char *path;
    unsigned long long due;
    int attempts;
    int missing_seen;
    int moved_dir;
    struct _rt_pend *next;
} rt_pend;

static const char *rt_dir_sep(const char *dir)
{
    size_t len;

    if (dir == NULL || dir[0] == '\0') {
        return ("");
    }
    len = strlen(dir);
    if (dir[len - 1] == '/'
#ifdef WIN32
            || dir[len - 1] == '\\'
#endif
       ) {
        return ("");
    }
    return ("/");
}

static rt_pend *rt_pend_head = NULL;
static OSHash *rt_pend_hash = NULL;

static unsigned long long rt_now_ms(void)
{
#ifdef WIN32
    return (unsigned long long)GetTickCount();
#else
    struct timespec ts;

    /* Wall clock jumps (NTP) would stall or fire every pending retry. */
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        return ((unsigned long long)ts.tv_sec * 1000ULL) +
               (unsigned long long)(ts.tv_nsec / 1000000L);
    }

    {
        struct timeval tv;

        gettimeofday(&tv, NULL);
        return ((unsigned long long)tv.tv_sec * 1000ULL) +
               (unsigned long long)(tv.tv_usec / 1000);
    }
#endif
}

/* Absolute due time. On Windows the clock is 32-bit and wraps. */
static unsigned long long rt_due_after(unsigned int delay_ms)
{
#ifdef WIN32
    return (unsigned long long)((unsigned long)rt_now_ms() + delay_ms);
#else
    return rt_now_ms() + (unsigned long long)delay_ms;
#endif
}

/* Milliseconds from now until due. Zero when due or already past. */
static unsigned long long rt_until(unsigned long long due)
{
    unsigned long long now = rt_now_ms();

#ifdef WIN32
    unsigned long left = (unsigned long)due - (unsigned long)now;

    if (left >= 0x80000000UL) {
        return 0;
    }
    return (unsigned long long)left;
#else
    if (due <= now) {
        return 0;
    }
    return due - now;
#endif
}

static unsigned int rt_backoff_ms(int attempts)
{
    static const unsigned int steps[] = {200, 500, 1000, 2000, RT_RETRY_CAP_MS};

    if (attempts < 1) {
        return steps[0];
    }
    if (attempts <= (int)(sizeof(steps) / sizeof(steps[0]))) {
        return steps[attempts - 1];
    }
    /* After the short retries, wake infrequently. RT_UNREADABLE_MAX
     * drops the entry so a file that never becomes readable does not
     * stay queued until the process exits. */
    return 30000;
}

static int rt_path_missing(const char *path)
{
    struct stat st;

#ifdef WIN32
    if (fim_win_stat(path, &st) < 0 && (errno == ENOENT || errno == ENOTDIR))
#else
    /* Use fim_lstat_monitored() and treat ELOOP as missing so replacing a
     * moved directory with a symlink cannot keep stale entries alive
     * (ANT-2026-2RRKV12F). */
    if (fim_lstat_monitored(path, &st) < 0 &&
            (errno == ENOENT || errno == ENOTDIR || errno == ELOOP))
#endif
    {
        return (1);
    }
    return (0);
}

static void rt_pend_drop(rt_pend *prev, rt_pend *entry)
{
    if (prev != NULL) {
        prev->next = entry->next;
    } else {
        rt_pend_head = entry->next;
    }
    if (rt_pend_hash != NULL) {
        OSHash_Delete(rt_pend_hash, entry->path);
    }
    free(entry->path);
    free(entry);
}

static void realtime_enqueue_ex(const char *file_name, int moved_dir)
{
    rt_pend *entry;
    unsigned long long soon;

    if (file_name == NULL || file_name[0] == '\0') {
        return;
    }

    /* No system call takes such a path, now or on a retry. */
    if (strlen(file_name) >= PATH_MAX) {
        debug1("%s: DEBUG: Path too long for real time monitoring: '%s'.",
               ARGV0, file_name);
        return;
    }

    if (rt_pend_hash == NULL) {
        rt_pend_hash = OSHash_Create();
        if (rt_pend_hash == NULL) {
            realtime_checksumfile(file_name);
            return;
        }
    }

    soon = rt_due_after(RT_FIRST_DELAY_MS);
    entry = (rt_pend *)OSHash_Get(rt_pend_hash, file_name);
    if (entry != NULL) {
        /* Another notification arrived. Look again shortly, but do not
         * push the due time out or a busy file would never be read. */
        entry->missing_seen = 0;
        if (moved_dir) {
            entry->moved_dir = 1;
        }
        if (rt_until(entry->due) > RT_FIRST_DELAY_MS) {
            entry->due = soon;
        }
        return;
    }

    os_calloc(1, sizeof(rt_pend), entry);
    os_strdup(file_name, entry->path);
    entry->due = soon;
    entry->moved_dir = moved_dir ? 1 : 0;
    if (OSHash_Add(rt_pend_hash, entry->path, entry) != 2) {
        free(entry->path);
        free(entry);
        realtime_checksumfile(file_name);
        return;
    }
    entry->next = rt_pend_head;
    rt_pend_head = entry;
}

void realtime_enqueue(const char *file_name)
{
    realtime_enqueue_ex(file_name, 0);
}

#if defined(INOTIFY_ENABLED) || defined(WIN32)
static int realtime_overflow_pending(void);
#endif
#ifdef INOTIFY_ENABLED
#define RT_ROOT_POLL_MS 1000
static int rt_roots_have_watched(void);
static unsigned long long rt_roots_next_ms(void);
static void realtime_check_roots(void);
#endif

int realtime_pending_ms(void)
{
    rt_pend *entry;
    unsigned long long best = 0;
    int have = 0;

#if defined(INOTIFY_ENABLED) || defined(WIN32)
    /* Keep the main loop tight while overflow recoveries remain. */
    if (realtime_overflow_pending()) {
        return (0);
    }
#endif

#ifdef INOTIFY_ENABLED
    if (rt_roots_have_watched()) {
        best = rt_roots_next_ms();
        have = 1;
    }
#endif

    for (entry = rt_pend_head; entry != NULL; entry = entry->next) {
        unsigned long long left = rt_until(entry->due);

        if (!have || left < best) {
            best = left;
            have = 1;
        }
    }
    if (!have) {
        return (-1);
    }
    if (best > 600000ULL) {
        return (600000);
    }
    return ((int)best);
}

#if defined(INOTIFY_ENABLED) || defined(WIN32)
/* Overflow recovery is deferred out of RTCallBack so the alertable wait
 * thread is not blocked on a recursive read_dir. Duplicate watches for
 * the same directory are coalesced. inotify (IN_Q_OVERFLOW) defers it the
 * same way so the kernel queue is drained between tree walks. */
#ifdef WIN32
#define rt_path_ncmp    strncasecmp
#define rt_path_sep(c)  ((c) == '/' || (c) == '\\')
#else
#define rt_path_ncmp    strncmp
#define rt_path_sep(c)  ((c) == '/')
#endif

typedef struct _rt_ovf {
    struct _rt_ovf *next;
    char *dir;
    int opts;
    int cfg; /* best-matching syscheck.dir index, or -1 */
} rt_ovf;

static rt_ovf *rt_ovf_head = NULL;
static OSHash *rt_ovf_hash = NULL;

static int rt_path_under_dir(const char *path, const char *dir)
{
    size_t len;

    if (path == NULL || dir == NULL || dir[0] == '\0') {
        return (0);
    }

    len = strlen(dir);
    while (len > 1 && rt_path_sep(dir[len - 1])) {
        len--;
    }
    if (rt_path_ncmp(path, dir, len) != 0) {
        return (0);
    }
    /* Only "/" still ends in a separator here. */
    return (path[len] == '\0' || rt_path_sep(path[len]) ||
            rt_path_sep(dir[len - 1]));
}

/* Longest-prefix match against configured syscheck directories. */
static int rt_ovf_cfg_for_dir(const char *dir)
{
    int i;
    int best = -1;
    size_t best_len = 0;

    for (i = 0; syscheck.dir && syscheck.dir[i]; i++) {
        size_t len = strlen(syscheck.dir[i]);
        char next;

        while (len > 1 && rt_path_sep(syscheck.dir[i][len - 1])) {
            len--;
        }
        if (len < best_len) {
            continue;
        }
        if (rt_path_ncmp(dir, syscheck.dir[i], len) != 0) {
            continue;
        }
        next = dir[len];
        if (next != '\0' && !rt_path_sep(next)) {
            continue;
        }
        best_len = len;
        best = i;
    }
    return (best);
}

/* CHECK_REALTIME does not change what recovery reads; compare the rest.
 * A non-recursive ancestor walk does not cover child directories.
 * Different configured dirs (opts/restrict) must not cover each other. */
static int rt_ovf_compatible(const rt_ovf *a, int opts_b, int cfg_b)
{
    if (a == NULL) {
        return (0);
    }
    if ((a->opts & CHECK_NORECURSE) || (opts_b & CHECK_NORECURSE)) {
        return (0);
    }
    if (a->cfg != cfg_b) {
        return (0);
    }
    return ((a->opts & ~CHECK_REALTIME) == (opts_b & ~CHECK_REALTIME));
}

static void rt_ovf_unlink(rt_ovf *target)
{
    rt_ovf *prev = NULL;
    rt_ovf *curr;

    for (curr = rt_ovf_head; curr != NULL; curr = curr->next) {
        if (curr == target) {
            if (prev != NULL) {
                prev->next = curr->next;
            } else {
                rt_ovf_head = curr->next;
            }
            if (rt_ovf_hash != NULL) {
                OSHash_Delete(rt_ovf_hash, curr->dir);
            }
            free(curr->dir);
            free(curr);
            return;
        }
        prev = curr;
    }
}

/* Keep only maximal ancestors when opts/config match. Nested Windows
 * watches share a subtree notify filter, so one parent recovery covers
 * children under the same configured directory. */
static void rt_ovf_coalesce_pending(void)
{
    rt_ovf *curr;
    rt_ovf *next;
    rt_ovf *other;

    for (curr = rt_ovf_head; curr != NULL; curr = next) {
        next = curr->next;
        for (other = rt_ovf_head; other != NULL; other = other->next) {
            if (other == curr) {
                continue;
            }
            if (!rt_ovf_compatible(other, curr->opts, curr->cfg)) {
                continue;
            }
            if (rt_path_under_dir(curr->dir, other->dir)) {
                rt_ovf_unlink(curr);
                break;
            }
        }
    }
}

static void rt_overflow_schedule(const char *dir, int opts)
{
    rt_ovf *entry;
    rt_ovf *curr;
    rt_ovf *next;
    int cfg;

    if (dir == NULL || dir[0] == '\0') {
        return;
    }

    if (rt_ovf_hash == NULL) {
        rt_ovf_hash = OSHash_Create();
        if (rt_ovf_hash == NULL) {
            return;
        }
    }

    cfg = rt_ovf_cfg_for_dir(dir);

    /* Skip when an ancestor is already queued; drop descendants of dir. */
    for (curr = rt_ovf_head; curr != NULL; curr = next) {
        next = curr->next;
        if (!rt_ovf_compatible(curr, opts, cfg)) {
            continue;
        }
        if (rt_path_under_dir(dir, curr->dir)) {
            return;
        }
        if (rt_path_under_dir(curr->dir, dir)) {
            rt_ovf_unlink(curr);
        }
    }

    if (OSHash_Get(rt_ovf_hash, dir) != NULL) {
        return;
    }

    os_calloc(1, sizeof(*entry), entry);
    os_strdup(dir, entry->dir);
    entry->opts = opts;
    entry->cfg = cfg;
    if (OSHash_Add(rt_ovf_hash, entry->dir, entry) != 2) {
        free(entry->dir);
        free(entry);
        return;
    }
    entry->next = rt_ovf_head;
    rt_ovf_head = entry;
}

/* Queue cached paths under dir that are gone so realtime_pending_process
 * can confirm deletes (read_dir only visits names that still exist). */
static void rt_overflow_queue_missing(const char *dir)
{
    unsigned int i;
    OSHashNode *curr;

    if (syscheck.fp == NULL || dir == NULL) {
        return;
    }

    for (i = 0; i <= syscheck.fp->rows; i++) {
        for (curr = syscheck.fp->table[i]; curr != NULL; curr = curr->next) {
            if (curr->key != NULL && rt_path_under_dir(curr->key, dir) &&
                    rt_path_missing(curr->key)) {
                realtime_enqueue(curr->key);
            }
        }
    }
}

/* Process at most one queued recovery per call so the main loop can keep
 * draining notifications and rt_pend work between large tree walks. */
static void realtime_overflow_process(void)
{
    rt_ovf *entry;
    int scan_opts;
    OSMatch *restriction = NULL;

    /* APCs may queue overlapping children while a prior recovery runs;
     * collapse so each pass only walks maximal ancestors. */
    rt_ovf_coalesce_pending();
    entry = rt_ovf_head;
    if (entry == NULL) {
        return;
    }

    rt_ovf_head = entry->next;
    OSHash_Delete(rt_ovf_hash, entry->dir);
    scan_opts = entry->opts;
    if (entry->cfg >= 0 && syscheck.dir && syscheck.dir[entry->cfg]) {
        scan_opts = syscheck.opts[entry->cfg];
        restriction = syscheck.filerestrict[entry->cfg];
    }
#ifdef WIN32
    /* The watch covers the subtree. inotify watches do not: keep the flag
     * there so a directory whose IN_CREATE was lost gets its watch. */
    scan_opts &= ~CHECK_REALTIME;
#endif

    /* Only reconcile deletes after a complete enumeration. A failed
     * open (offline share, transient path) must not look like a mass
     * delete of every cached child. */
    if (read_dir_complete(entry->dir, scan_opts, restriction) == 0) {
        rt_overflow_queue_missing(entry->dir);
    } else {
        merror("%s: WARN: overflow recovery scan of '%s' incomplete; "
               "skipping delete reconciliation.", ARGV0, entry->dir);
    }

    free(entry->dir);
    free(entry);
}

static int realtime_overflow_pending(void)
{
    return (rt_ovf_head != NULL);
}
#endif /* INOTIFY_ENABLED || WIN32 */

void realtime_pending_process(void)
{
    rt_pend *entry;
    rt_pend *prev;
    rt_pend *next;
#ifdef INOTIFY_ENABLED
    char **moved_dirs = NULL;
    size_t moved_count = 0;
    size_t moved_cap = 0;
#endif

#ifdef INOTIFY_ENABLED
    realtime_check_roots();
#endif

#if defined(INOTIFY_ENABLED) || defined(WIN32)
    /* Run deferred overflow recovery before per-path checksums. */
    realtime_overflow_process();
#endif

    fim_hash_cache_begin();
    prev = NULL;
    for (entry = rt_pend_head; entry != NULL; entry = next) {
        int read_rc;

        next = entry->next;
        if (rt_until(entry->due) > 0) {
            prev = entry;
            continue;
        }

        /* Do not alert a delete on the first look. Editors replace a
         * file by unlinking it, and the new name appears a moment later. */
        if (!entry->moved_dir && rt_path_missing(entry->path) && !entry->missing_seen) {
            entry->missing_seen = 1;
            entry->due = rt_due_after(RT_DELETE_CONFIRM_MS);
            prev = entry;
            continue;
        }

        c_read_set_quiet(entry->attempts > 0);
        /* Do not alert from inside the checksum. The file can disappear
         * after rt_path_missing() and before the stat in c_read_file.
         * A new file must not be stored with an "xxx" checksum either. */
        c_read_defer_missing_alert(1);
        c_read_set_hold_baseline(1);
        read_rc = realtime_checksumfile(entry->path);
        c_read_set_hold_baseline(0);
        c_read_defer_missing_alert(0);
        c_read_set_quiet(0);

        if (read_rc == -1) {
            if (!entry->missing_seen) {
                entry->missing_seen = 1;
                entry->due = rt_due_after(RT_DELETE_CONFIRM_MS);
                prev = entry;
                continue;
            }

            {
                char alert_msg[OS_MAXSTR + 1];
                void *oldsum;

                alert_msg[OS_MAXSTR] = '\0';
                snprintf(alert_msg, OS_MAXSTR, "-1 %s", fim_msg_name(entry->path));
                /* Keep the cache entry if delivery fails so a later overflow
                 * or scan can still report the deletion. */
                if (send_syscheck_msg(alert_msg) != 0) {
                    merror("%s: WARN: Failed to send syscheck delete for '%s'. "
                           "Deletion will be retried.", ARGV0, entry->path);
                    entry->attempts++;
                    entry->due = rt_due_after(rt_backoff_ms(entry->attempts));
                    prev = entry;
                    continue;
                }
                seechanges_delfile(entry->path);
                if (syscheck.fp != NULL) {
                    oldsum = OSHash_Delete(syscheck.fp, entry->path);
                    free(oldsum);
                }
            }
            rt_pend_drop(prev, entry);
            continue;
        }

        if (read_rc == -2) {
            entry->missing_seen = 0;
            entry->attempts++;
            if (entry->attempts >= RT_UNREADABLE_MAX) {
                merror("%s: ERROR: Realtime check of '%s' gave up after %d unreadable attempts.",
                       ARGV0, entry->path, entry->attempts);
                rt_pend_drop(prev, entry);
                continue;
            }
            entry->due = rt_due_after(rt_backoff_ms(entry->attempts));
            if (entry->attempts == 1) {
                debug1("%s: DEBUG: Realtime check of '%s' will be retried.",
                       ARGV0, entry->path);
            }
            prev = entry;
            continue;
        }

#ifdef INOTIFY_ENABLED
        if (entry->moved_dir) {
            char *mp = strdup(entry->path);
            if (mp != NULL) {
                if (moved_count >= moved_cap) {
                    size_t ncap = moved_cap ? moved_cap * 2 : 8;
                    char **tmp = (char **)realloc(moved_dirs, ncap * sizeof(char *));
                    if (tmp != NULL) {
                        moved_dirs = tmp;
                        moved_cap = ncap;
                    }
                }
                if (moved_count < moved_cap) {
                    moved_dirs[moved_count++] = mp;
                } else {
                    free(mp);
                }
            }
        }
#endif
        rt_pend_drop(prev, entry);
    }
    fim_hash_cache_end();

#ifdef INOTIFY_ENABLED
    /* Queue missing cached children of moved-away directories after the
     * loop so rt_overflow_queue_missing() can safely append to rt_pend_head
     * (ANT-2026-2RRKV12F). */
    if (moved_dirs != NULL) {
        size_t mi;

        for (mi = 0; mi < moved_count; mi++) {
            rt_overflow_queue_missing(moved_dirs[mi]);
            free(moved_dirs[mi]);
        }
        free(moved_dirs);
    }
#endif
}

#ifdef INOTIFY_ENABLED
#include <sys/inotify.h>

#ifdef IN_DONT_FOLLOW
#define REALTIME_MONITOR_FLAGS  (IN_MODIFY|IN_ATTRIB|IN_MOVED_FROM|IN_MOVED_TO|IN_CREATE|IN_DELETE|IN_DELETE_SELF|IN_DONT_FOLLOW)
#else
#define REALTIME_MONITOR_FLAGS  (IN_MODIFY|IN_ATTRIB|IN_MOVED_FROM|IN_MOVED_TO|IN_CREATE|IN_DELETE|IN_DELETE_SELF)
#endif
#define REALTIME_EVENT_SIZE     (sizeof (struct inotify_event))
#define REALTIME_EVENT_BUFFER   (2048 * (REALTIME_EVENT_SIZE + 16))

/* Per-daemon and per-owner inotify watch limits (ANT-2026-LY51GNUF). */
typedef struct _rt_uid_quota {
    uid_t uid;
    int count;
    time_t last_warn;
} rt_uid_quota_t;

static OSHash *rt_watch_owners = NULL;
static rt_uid_quota_t *rt_uid_table = NULL;
static size_t rt_uid_count = 0;
static size_t rt_uid_cap = 0;
static int rt_watch_total = 0;
static int rt_watch_nonroot_total = 0;
static time_t rt_daemon_limit_warn = 0;
static int rt_kernel_max_watches = 0;

/* Configured realtime root watch tracking (ANT-2026-QRSMMFBH). */
typedef struct _rt_root_watch {
    int cfg_idx;
    int wd;
    int missing;
} rt_root_watch_t;

static rt_root_watch_t *rt_roots = NULL;
static size_t rt_roots_count = 0;
static size_t rt_roots_cap = 0;
static unsigned long long rt_root_next_check = 0;

static int rt_is_configured_root(const char *dir)
{
    int i;
    size_t dlen;

    if (dir == NULL || syscheck.dir == NULL) {
        return (-1);
    }
    dlen = strlen(dir);
    while (dlen > 1 && dir[dlen - 1] == '/') {
        dlen--;
    }

    for (i = 0; syscheck.dir[i] != NULL; i++) {
        size_t clen = strlen(syscheck.dir[i]);

        while (clen > 1 && syscheck.dir[i][clen - 1] == '/') {
            clen--;
        }
        if (clen == dlen && strncmp(syscheck.dir[i], dir, dlen) == 0) {
            return (i);
        }
    }
    return (-1);
}

static unsigned int rt_watch_flags(const char *dir)
{
    unsigned int flags = REALTIME_MONITOR_FLAGS;

#ifdef IN_DONT_FOLLOW
    /* Follow symlinks only when watching a configured root entry itself
     * (ANT-2026-QRSMMFBH). */
    if (rt_is_configured_root(dir) >= 0) {
        flags &= ~IN_DONT_FOLLOW;
    }
#else
    (void)dir;
#endif
    return (flags);
}

static int rt_effective_max_watches(void)
{
    if (syscheck.max_watches > 0) {
        return (syscheck.max_watches);
    }
    if (rt_kernel_max_watches <= 0) {
        FILE *fp = fopen("/proc/sys/fs/inotify/max_user_watches", "r");
        long val = 8192;

        if (fp != NULL) {
            if (fscanf(fp, "%ld", &val) != 1 || val < 128) {
                val = 8192;
            }
            fclose(fp);
        }
        rt_kernel_max_watches = (val > 2097152) ? 2097152 : (int)val;
    }
    return (rt_kernel_max_watches / 2);
}

static rt_uid_quota_t *rt_uid_slot(uid_t uid, int create)
{
    size_t i;

    for (i = 0; i < rt_uid_count; i++) {
        if (rt_uid_table[i].uid == uid) {
            return (&rt_uid_table[i]);
        }
    }
    if (!create) {
        return (NULL);
    }
    if (rt_uid_count >= rt_uid_cap) {
        size_t ncap = rt_uid_cap ? rt_uid_cap * 2 : 16;
        rt_uid_quota_t *tmp = (rt_uid_quota_t *)realloc(
            rt_uid_table, ncap * sizeof(rt_uid_quota_t));
        if (tmp == NULL) {
            return (NULL);
        }
        rt_uid_table = tmp;
        rt_uid_cap = ncap;
    }
    rt_uid_table[rt_uid_count].uid = uid;
    rt_uid_table[rt_uid_count].count = 0;
    rt_uid_table[rt_uid_count].last_warn = 0;
    return (&rt_uid_table[rt_uid_count++]);
}

static int rt_watch_allow(uid_t uid, const char *dir)
{
    int daemon_lim = rt_effective_max_watches();
    time_t now = time(NULL);

    if (daemon_lim <= 0) {
        return (1);
    }

    if (rt_watch_total >= daemon_lim) {
        if (now - rt_daemon_limit_warn >= 3600) {
            rt_daemon_limit_warn = now;
            merror("%s: WARN: Realtime watch limit reached (%d); refusing new "
                   "watch on '%s'. Raise syscheck.max_watches if needed.",
                   ARGV0, daemon_lim, dir);
        }
        return (0);
    }

    if (uid != 0) {
        int nonroot_pool = daemon_lim / 2;
        int per_uid_lim = daemon_lim / 8;
        rt_uid_quota_t *slot = rt_uid_slot(uid, 1);

        if (nonroot_pool < 1) {
            nonroot_pool = 1;
        }
        if (per_uid_lim < 1) {
            per_uid_lim = 1;
        }

        if (rt_watch_nonroot_total >= nonroot_pool ||
                (slot != NULL && slot->count >= per_uid_lim)) {
            if (slot == NULL || (now - slot->last_warn) >= 3600) {
                if (slot != NULL) {
                    slot->last_warn = now;
                }
                merror("%s: WARN: Per-owner realtime watch limit reached for "
                       "uid %lu (%d/%d); refusing watch on '%s'.",
                       ARGV0, (unsigned long)uid,
                       slot ? slot->count : 0, per_uid_lim, dir);
            }
            return (0);
        }
    }

    return (1);
}

static void rt_watch_record(const char *wdchar, uid_t uid)
{
    rt_uid_quota_t *slot;
    uid_t *stored;

    if (rt_watch_owners == NULL) {
        rt_watch_owners = OSHash_Create();
    }
    if (rt_watch_owners != NULL) {
        stored = (uid_t *)malloc(sizeof(uid_t));
        if (stored != NULL) {
            *stored = uid;
            if (OSHash_Add(rt_watch_owners, wdchar, stored) != 2) {
                free(stored);
            }
        }
    }

    rt_watch_total++;
    if (uid != 0) {
        rt_watch_nonroot_total++;
        slot = rt_uid_slot(uid, 1);
        if (slot != NULL) {
            slot->count++;
        }
    }
}

static void rt_watch_forget(const char *wdchar)
{
    uid_t *stored;

    if (rt_watch_owners == NULL) {
        return;
    }
    stored = (uid_t *)OSHash_Delete(rt_watch_owners, wdchar);
    if (stored == NULL) {
        return;
    }

    if (rt_watch_total > 0) {
        rt_watch_total--;
    }
    if (*stored != 0) {
        rt_uid_quota_t *slot = rt_uid_slot(*stored, 0);

        if (rt_watch_nonroot_total > 0) {
            rt_watch_nonroot_total--;
        }
        if (slot != NULL && slot->count > 0) {
            slot->count--;
        }
    }
    free(stored);
}

static void rt_root_record(const char *dir, int wd)
{
    int cfg = rt_is_configured_root(dir);
    size_t i;

    if (cfg < 0 || !(syscheck.opts[cfg] & CHECK_REALTIME)) {
        return;
    }

    for (i = 0; i < rt_roots_count; i++) {
        if (rt_roots[i].cfg_idx == cfg) {
            rt_roots[i].wd = wd;
            rt_roots[i].missing = 0;
            return;
        }
    }
    if (rt_roots_count >= rt_roots_cap) {
        size_t ncap = rt_roots_cap ? rt_roots_cap * 2 : 16;
        rt_root_watch_t *tmp = (rt_root_watch_t *)realloc(
            rt_roots, ncap * sizeof(rt_root_watch_t));
        if (tmp == NULL) {
            return;
        }
        rt_roots = tmp;
        rt_roots_cap = ncap;
    }
    rt_roots[rt_roots_count].cfg_idx = cfg;
    rt_roots[rt_roots_count].wd = wd;
    rt_roots[rt_roots_count].missing = 0;
    rt_roots_count++;
    if (rt_root_next_check == 0) {
        rt_root_next_check = rt_due_after(RT_ROOT_POLL_MS);
    }
}

static int rt_roots_have_watched(void)
{
    return (rt_roots_count > 0 && syscheck.realtime != NULL &&
            syscheck.realtime->fd >= 0);
}

static unsigned long long rt_roots_next_ms(void)
{
    if (rt_root_next_check == 0) {
        return (RT_ROOT_POLL_MS);
    }
    return (rt_until(rt_root_next_check));
}

static void realtime_purge_dirtb(void);

static void realtime_check_roots(void)
{
    size_t i;

    if (!rt_roots_have_watched()) {
        return;
    }
    if (rt_root_next_check != 0 && rt_until(rt_root_next_check) > 0) {
        return;
    }
    rt_root_next_check = rt_due_after(RT_ROOT_POLL_MS);

    for (i = 0; i < rt_roots_count; i++) {
        int cfg = rt_roots[i].cfg_idx;
        const char *dir;
        int probe_wd;

        if (syscheck.dir == NULL || syscheck.dir[cfg] == NULL) {
            continue;
        }
        dir = syscheck.dir[cfg];
        probe_wd = inotify_add_watch(syscheck.realtime->fd, dir,
                                     rt_watch_flags(dir));

        if (!rt_roots[i].missing && probe_wd == rt_roots[i].wd && probe_wd >= 0) {
            continue;
        }

        if (!rt_roots[i].missing) {
            char old_wdchar[32 + 1];
            char *old_dir;

            merror("%s: WARN: Realtime directory '%s' was removed or replaced.",
                   ARGV0, dir);
            if (rt_roots[i].wd >= 0) {
                inotify_rm_watch(syscheck.realtime->fd, rt_roots[i].wd);
                old_wdchar[32] = '\0';
                snprintf(old_wdchar, 32, "%d", rt_roots[i].wd);
                old_dir = (char *)OSHash_Delete(syscheck.realtime->dirtb, old_wdchar);
                rt_watch_forget(old_wdchar);
                free(old_dir);
            }
            rt_roots[i].wd = -1;
            rt_roots[i].missing = 1;
            if (probe_wd >= 0) {
                char probe_wdchar[32 + 1];
                probe_wdchar[32] = '\0';
                snprintf(probe_wdchar, 32, "%d", probe_wd);
                if (OSHash_Get(syscheck.realtime->dirtb, probe_wdchar) == NULL) {
                    inotify_rm_watch(syscheck.realtime->fd, probe_wd);
                }
            }
            realtime_purge_dirtb();
            rt_overflow_queue_missing(dir);

            /* Re-probe: if a replacement directory is already present, resume. */
            if (probe_wd >= 0) {
                if (realtime_adddir(dir, syscheck.opts[cfg]) > 0) {
                    verbose("%s: INFO: Realtime monitoring resumed for '%s'.",
                            ARGV0, dir);
                    rt_overflow_schedule(dir, syscheck.opts[cfg]);
                }
            }
        } else if (probe_wd >= 0) {
            char probe_wdchar[32 + 1];

            probe_wdchar[32] = '\0';
            snprintf(probe_wdchar, 32, "%d", probe_wd);
            if (OSHash_Get(syscheck.realtime->dirtb, probe_wdchar) == NULL) {
                inotify_rm_watch(syscheck.realtime->fd, probe_wd);
            }
            if (realtime_adddir(dir, syscheck.opts[cfg]) > 0) {
                verbose("%s: INFO: Realtime monitoring resumed for '%s'.",
                        ARGV0, dir);
                rt_overflow_schedule(dir, syscheck.opts[cfg]);
            }
        }
    }
}

/* Start real time monitoring using inotify */
int realtime_start()
{
    verbose("%s: INFO: Initializing real time file monitoring (not started).", ARGV0);

    syscheck.realtime = (rtfim *) calloc(1, sizeof(rtfim));
    if (syscheck.realtime == NULL) {
        ErrorExit(MEM_ERROR, ARGV0, errno, strerror(errno));
    }
    syscheck.realtime->dirtb = OSHash_Create();
    syscheck.realtime->fd = -1;

#ifdef INOTIFY_ENABLED
    syscheck.realtime->fd = inotify_init();
    if (syscheck.realtime->fd < 0) {
        merror("%s: ERROR: Unable to initialize inotify.", ARGV0);
        return (-1);
    }
#endif

    return (1);
}

/* Verify whether the stored name odir still resolves to the directory behind
 * watch descriptor wd without traversing a symlink below a configured
 * directory (ANT-2026-37849G6U, ANT-2026-A9QCNQKR).
 * If odir now resolves only through a symlink (mv d e; ln -s e d),
 * fim_lstat_monitored() refuses it and the watch must adopt the new real path.
 */
static int rt_watch_name_valid(const char *odir, int wd)
{
    struct stat ost;
    int check_wd;
    unsigned int flags = REALTIME_MONITOR_FLAGS;

    if (fim_lstat_monitored(odir, &ost) < 0 || !S_ISDIR(ost.st_mode)) {
        return (0);
    }

#ifdef IN_DONT_FOLLOW
    flags &= ~IN_DONT_FOLLOW;
#endif

    check_wd = inotify_add_watch(syscheck.realtime->fd, odir, flags);
    if (check_wd == wd) {
        return (1);
    }
    if (check_wd >= 0) {
        char check_wdchar[32 + 1];

        check_wdchar[32] = '\0';
        snprintf(check_wdchar, 32, "%d", check_wd);
        /* Remove only if we just created a stray watch not already in dirtb. */
        if (OSHash_Get(syscheck.realtime->dirtb, check_wdchar) == NULL) {
            inotify_rm_watch(syscheck.realtime->fd, check_wd);
        }
    }
    return (0);
}

/* Add a directory to real time checking, watching dir_fd via /proc/self/fd
 * on Linux when available so a race on the path name cannot redirect the
 * watch onto another directory and symlinked configured roots are watched at
 * their target (ANT-2026-37849G6U).
 */
int realtime_adddir_fd(int dir_fd, const char *dir, __attribute__((unused)) int opts)
{
    if (!syscheck.realtime) {
        realtime_start();
    }

    /* Check if it is ready to use */
    if (syscheck.realtime->fd < 0) {
        return (-1);
    } else {
        int wd = -1;

        if(syscheck.skip_nfs) {
            short is_nfs = IsNFS(dir);
            if( is_nfs == 1 ) {
                merror("%s: ERROR: %s NFS Directories do not support iNotify.", ARGV0, dir);
            	return(-1);
            }
            else {
                debug2("%s: DEBUG: syscheck.skip_nfs=%d, %s::is_nfs=%d", ARGV0, syscheck.skip_nfs, dir, is_nfs);
            }
        }

#ifdef __linux__
        if (dir_fd >= 0) {
            char proc_fd[64];
            unsigned int fd_flags = REALTIME_MONITOR_FLAGS;

#ifdef IN_DONT_FOLLOW
            /* /proc/self/fd/N is a magic symlink to the already-opened dir. */
            fd_flags &= ~IN_DONT_FOLLOW;
#endif
            snprintf(proc_fd, sizeof(proc_fd), "/proc/self/fd/%d", dir_fd);
            wd = inotify_add_watch(syscheck.realtime->fd, proc_fd, fd_flags);
            if (wd < 0 && (errno == ENOENT || errno == ENOTDIR)) {
                wd = inotify_add_watch(syscheck.realtime->fd,
                                       dir,
                                       rt_watch_flags(dir));
            }
        } else {
            wd = inotify_add_watch(syscheck.realtime->fd,
                                   dir,
                                   rt_watch_flags(dir));
        }
#else
        (void)dir_fd;
        wd = inotify_add_watch(syscheck.realtime->fd,
                               dir,
                               rt_watch_flags(dir));
#endif
        if (wd < 0) {
            merror("%s: ERROR: Unable to add directory to real time "
                   "monitoring: '%s'. %d %s", ARGV0, dir, wd, strerror(errno));
            return (-1);
        } else {
            char wdchar[32 + 1];
            char *odir;

            wdchar[32] = '\0';
            snprintf(wdchar, 32, "%d", wd);

            odir = (char *)OSHash_Get(syscheck.realtime->dirtb, wdchar);

            /* Entry not present: enforce watch quotas only on new watches so
             * renames of already-watched directories keep updating dirtb
             * (ANT-2026-LY51GNUF). */
            if (!odir) {
                struct stat st;
                uid_t dir_uid = 0;
                char *ndir;

                if (dir_fd >= 0 && fstat(dir_fd, &st) == 0) {
                    dir_uid = st.st_uid;
                } else if (lstat(dir, &st) == 0) {
                    dir_uid = st.st_uid;
                }

                if (!rt_watch_allow(dir_uid, dir)) {
                    inotify_rm_watch(syscheck.realtime->fd, wd);
                    return (-1);
                }

                ndir = strdup(dir);
                if (ndir == NULL) {
                    ErrorExit("%s: ERROR: Out of memory. Exiting.", ARGV0);
                }

                OSHash_Add(syscheck.realtime->dirtb, wdchar, ndir);
                rt_watch_record(wdchar, dir_uid);
                debug1("%s: DEBUG: Directory added for real time monitoring: "
                       "'%s'.", ARGV0, ndir);
            }
            /* A watch follows the inode, so a renamed directory keeps its
             * descriptor. Store the new name, or every later event in it
             * is built with the old one. A stored name that still leads
             * to this directory is kept, so a link swapped in during the
             * walk cannot take over the entry. */
            else if (strcmp(odir, dir) != 0 && !rt_watch_name_valid(odir, wd)) {
                char *ndir;

                ndir = strdup(dir);
                if (ndir == NULL) {
                    ErrorExit("%s: ERROR: Out of memory. Exiting.", ARGV0);
                }

                if (OSHash_Update(syscheck.realtime->dirtb, wdchar, ndir) == 1) {
                    debug1("%s: DEBUG: Directory renamed for real time "
                           "monitoring: '%s' -> '%s'.", ARGV0, odir, ndir);
                    free(odir);
                } else {
                    free(ndir);
                }
            }
            rt_root_record(dir, wd);
        }
    }

    return (1);
}

/* Add a directory to real time checking */
int realtime_adddir(const char *dir, int opts)
{
    return (realtime_adddir_fd(-1, dir, opts));
}

/* The kernel dropped events, and the IN_IGNORED of a removed directory may
 * have been among them: forget every path no longer behind its descriptor. */
static void realtime_purge_dirtb(void)
{
    unsigned int i;
    OSHash *dirtb;
    OSHashNode *curr;
    OSHashNode *next;

    if (syscheck.realtime == NULL || syscheck.realtime->dirtb == NULL ||
            syscheck.realtime->fd < 0) {
        return;
    }

    dirtb = syscheck.realtime->dirtb;
    for (i = 0; i <= dirtb->rows; i++) {
        for (curr = dirtb->table[i]; curr != NULL; curr = next) {
            int wd;
            int oldwd = atoi(curr->key);
            char *dir;
            char wdchar[32 + 1];

            next = curr->next;
            wdchar[32] = '\0';

            /* A directory that is still watched answers with its own
             * descriptor (inotify_add_watch returns the existing one) */
            wd = inotify_add_watch(syscheck.realtime->fd,
                                   (char *)curr->data,
                                   rt_watch_flags((char *)curr->data));
            if (wd == oldwd) {
                continue;
            }

            /* Deleted, or renamed away: the old watch, if it is still
             * alive, follows the inode and not this path. Do not store
             * whatever the old name now resolves to; the post-overflow
             * rescan will re-watch real directories via read_dir_on(). */
            inotify_rm_watch(syscheck.realtime->fd, oldwd);
            snprintf(wdchar, 32, "%d", oldwd);
            dir = (char *)OSHash_Delete(dirtb, wdchar);
            rt_watch_forget(wdchar);

            if (wd >= 0) {
                snprintf(wdchar, 32, "%d", wd);
                if (OSHash_Get(dirtb, wdchar) == NULL) {
                    inotify_rm_watch(syscheck.realtime->fd, wd);
                }
            }
            free(dir);
        }
    }
}

/* Process events in the real time queue */
int realtime_process()
{
    ssize_t len;
    size_t i = 0;
    char buf[REALTIME_EVENT_BUFFER + 1];
    struct inotify_event *event;

    buf[REALTIME_EVENT_BUFFER] = '\0';

    len = read(syscheck.realtime->fd, buf, REALTIME_EVENT_BUFFER);
    if (len < 0) {
        merror("%s: ERROR: Unable to read from real time buffer.", ARGV0);
    } else if (len > 0) {
        buf[len] = '\0';
        while (i < (size_t) len) {
            char wdchar[32 + 1];
            char *dir;

            event = (struct inotify_event *) (void *) &buf[i];

            wdchar[32] = '\0';
            snprintf(wdchar, 32, "%d", event->wd);

            /* Last event of a watch (directory deleted or unmounted). The
             * kernel does not reuse the descriptor: drop its path from
             * the table, or every removed directory leaks its entry. */
            if (event->mask & IN_IGNORED) {
                dir = (char *)OSHash_Delete(syscheck.realtime->dirtb, wdchar);
                rt_watch_forget(wdchar);
                if (dir) {
                    debug1("%s: DEBUG: Directory removed from real time "
                           "monitoring: '%s'.", ARGV0, dir);
                    free(dir);
                }
            }

            /* The kernel queue filled up and events were dropped. The
             * queue is shared by all watches, so any of them may have
             * lost changes: walk every realtime directory again, and
             * drop dirtb entries whose IN_IGNORED may have been lost. */
            if (event->mask & IN_Q_OVERFLOW) {
                int j;

                merror("%s: ERROR: real time queue overflow (inotify events "
                       "were lost). Rescanning real time directories.", ARGV0);
                for (j = 0; syscheck.dir && syscheck.dir[j] != NULL; j++) {
                    if (syscheck.opts[j] & CHECK_REALTIME) {
                        rt_overflow_schedule(syscheck.dir[j], syscheck.opts[j]);
                    }
                }
                realtime_purge_dirtb();
            }

            dir = (char *)OSHash_Get(syscheck.realtime->dirtb, wdchar);

            /* Attribute changes (touch, chmod, chown) on a directory do not
             * create new files and nothing is cached for directories; avoid
             * triggering a full subtree re-walk (ANT-2026-G616UKHO). */
            if ((event->mask & IN_ATTRIB) && (event->mask & IN_ISDIR)) {
                dir = NULL;
            }

            if (event->len && dir) {
                char final_name[MAX_LINE + 1];
                int is_moved_dir = ((event->mask & IN_MOVED_FROM) &&
                                    (event->mask & IN_ISDIR)) ? 1 : 0;

                final_name[MAX_LINE] = '\0';

                snprintf(final_name, MAX_LINE, "%s%s%s",
                         dir, rt_dir_sep(dir), event->name);
                /* Delay the read so a vim replace is not seen as a delete.
                 * The daemon loop drains the queue; do not sleep here. */
                realtime_enqueue_ex(final_name, is_moved_dir);
            }

            i += REALTIME_EVENT_SIZE + event->len;
        }
    }

    return (0);
}

#elif defined(WIN32)
typedef struct _win32rtfim {
    HANDLE h;
    OVERLAPPED overlap;

    char *dir;
    int opts;
    TCHAR buffer[1228800];
} win32rtfim;

int realtime_win32read(win32rtfim *rtlocald);

void CALLBACK RTCallBack(DWORD dwerror, DWORD dwBytes, LPOVERLAPPED overlap)
{
    int lcount;
    size_t offset = 0;
    size_t buf_limit;
    char wdchar[32 + 1];
    char final_path[MAX_LINE + 1];
    win32rtfim *rtlocald;
    PFILE_NOTIFY_INFORMATION pinfo;
    char finalfile[MAX_LINE + 1];

    /* Resolve the watch that completed this overlapped I/O. Keys are the
     * Offset values assigned in realtime_adddir(), not a fixed "0". */
    wdchar[32] = '\0';
    snprintf(wdchar, 32, "%d", (int)overlap->Offset);
    rtlocald = OSHash_Get(syscheck.realtime->dirtb, wdchar);
    if (rtlocald == NULL) {
        merror("%s: ERROR: real time call back called, but hash has no "
               "entry for watch '%s'.", ARGV0, wdchar);
        return;
    }

    /* Closing / aborted watches must not re-arm ReadDirectoryChangesW. */
    if (dwerror == ERROR_OPERATION_ABORTED ||
            dwerror == ERROR_INVALID_HANDLE ||
            dwerror == ERROR_NOTIFY_CLEANUP) {
        merror("%s: ERROR: real time watch ended for '%s' (%lu).",
               ARGV0, rtlocald->dir, (unsigned long)dwerror);
        return;
    }

    /* Overflow is ERROR_NOTIFY_ENUM_DIR, or a successful completion with
     * no bytes. Failed completions also report dwBytes==0 — do not treat
     * those as overflow (would re-arm and spin the APC). */
    if (dwerror == ERROR_NOTIFY_ENUM_DIR ||
            (dwerror == ERROR_SUCCESS && dwBytes == 0)) {
        merror("%s: ERROR: real time buffer overflow on '%s' (error %lu).",
               ARGV0, rtlocald->dir, (unsigned long)dwerror);
        realtime_win32read(rtlocald);
        /* Defer enumeration + delete reconcile to the main loop so this
         * APC does not block other watches (and so repeats coalesce). */
        rt_overflow_schedule(rtlocald->dir, rtlocald->opts);
        return;
    }

    if (dwerror != ERROR_SUCCESS) {
        /* Unknown failure: do not re-arm (avoids an APC spin). */
        merror("%s: ERROR: real time call back error %lu on '%s'.",
               ARGV0, (unsigned long)dwerror, rtlocald->dir);
        return;
    }

    buf_limit = (size_t)dwBytes;
    if (buf_limit > sizeof(rtlocald->buffer)) {
        buf_limit = sizeof(rtlocald->buffer);
    }

    do {
        size_t hdr_size = offsetof(FILE_NOTIFY_INFORMATION, FileName);
        size_t next_off;
        int wlen;
        int n;

        if (offset > buf_limit || buf_limit - offset < hdr_size) {
            merror("%s: ERROR: Truncated real time event header on '%s'.",
                   ARGV0, rtlocald->dir);
            break;
        }

        pinfo = (PFILE_NOTIFY_INFORMATION) &rtlocald->buffer[offset];
        next_off = (size_t)pinfo->NextEntryOffset;

        if (pinfo->FileNameLength == 0 ||
                (pinfo->FileNameLength % sizeof(WCHAR)) != 0 ||
                (size_t)pinfo->FileNameLength > buf_limit - offset - hdr_size ||
                pinfo->FileNameLength / sizeof(WCHAR) > (size_t)INT_MAX) {
            merror("%s: ERROR: Invalid real time filename length (%lu) on '%s'; "
                   "skipping event.",
                   ARGV0, (unsigned long)pinfo->FileNameLength, rtlocald->dir);
        } else {
            wlen = (int)(pinfo->FileNameLength / sizeof(WCHAR));
            lcount = os_win_wide_to_utf8(pinfo->FileName, wlen,
                                         finalfile, sizeof(finalfile));
            if (lcount <= 0) {
                merror("%s: ERROR: Unable to convert real time filename under "
                       "'%s' to UTF-8 (error %lu); skipping event.",
                       ARGV0, rtlocald->dir, (unsigned long)GetLastError());
            } else {
                /* Build a path that matches scheduled FIM (forward-slash form).
                 * Credit: Brad Lhotsky (@reyjrar) for identifying the realtime vs
                 * full-scan slash mismatch in PR #235.
                 */
                n = snprintf(final_path, sizeof(final_path), "%s%s%s",
                             rtlocald->dir, rt_dir_sep(rtlocald->dir), finalfile);
                if (n < 0 || (size_t)n >= sizeof(final_path)) {
                    merror("%s: ERROR: Real time path too long under '%s'; "
                           "skipping event.", ARGV0, rtlocald->dir);
                } else {
                    int skip_win_event = 0;

                    os_normalize_path(final_path);

#ifdef FILE_ACTION_MODIFIED
                    /* Skip directory metadata modifications (ANT-2026-G616UKHO). */
                    if (pinfo->Action == FILE_ACTION_MODIFIED) {
                        DWORD fattrs = fim_win_get_file_attributes(final_path);
                        if (fattrs != INVALID_FILE_ATTRIBUTES &&
                                (fattrs & FILE_ATTRIBUTE_DIRECTORY)) {
                            skip_win_event = 1;
                        }
                    }
#endif

                    /* Queue the change. A locked truncate must be retried after
                     * this callback returns; closing the file is not a new event. */
                    if (!skip_win_event) {
                        realtime_enqueue(final_path);
                    }
                }
            }
        }

        if (next_off == 0) {
            break;
        }
        if (next_off > buf_limit - offset) {
            merror("%s: ERROR: Truncated real time event chain on '%s'.",
                   ARGV0, rtlocald->dir);
            break;
        }
        offset += next_off;
    } while (1);

    realtime_win32read(rtlocald);

    return;
}

int realtime_start()
{
    verbose("%s: INFO: Initializing real time file monitoring (not started).", ARGV0);

    os_calloc(1, sizeof(rtfim), syscheck.realtime);
    syscheck.realtime->dirtb = (void *)OSHash_Create();
    syscheck.realtime->fd = -1;
    syscheck.realtime->evt = CreateEvent(NULL, TRUE, FALSE, NULL);

    return (0);
}

int realtime_win32read(win32rtfim *rtlocald)
{
    int rc;
    DWORD notify_filter;

    notify_filter = FILE_NOTIFY_CHANGE_FILE_NAME |
                    FILE_NOTIFY_CHANGE_DIR_NAME |
                    FILE_NOTIFY_CHANGE_SIZE |
                    FILE_NOTIFY_CHANGE_LAST_WRITE |
                    FILE_NOTIFY_CHANGE_SECURITY;
    /* Attribute notifications only when check_attrs is enabled for this dir. */
    if (rtlocald->opts & CHECK_ATTRS) {
        notify_filter |= FILE_NOTIFY_CHANGE_ATTRIBUTES;
    }

    rc = ReadDirectoryChangesW(rtlocald->h,
                               rtlocald->buffer,
                               sizeof(rtlocald->buffer) / sizeof(TCHAR),
                               TRUE,
                               notify_filter,
                               0,
                               &rtlocald->overlap,
                               RTCallBack);
    if (rc == 0) {
        merror("%s: ERROR: Unable to set directory for monitoring: %s",
               ARGV0, rtlocald->dir);
        sleep(2);
    }

    return (0);
}

int realtime_adddir(const char *dir, int opts)
{
    char wdchar[32 + 1];
    win32rtfim *rtlocald;

    if (os_win_network_path(dir)) {
        merror(WIN_NETPATH, ARGV0, dir);
        return (0);
    }

    if (!syscheck.realtime) {
        realtime_start();
    }

    /* Maximum limit for realtime on Windows */
    if (syscheck.realtime->fd > 256) {
        merror("%s: ERROR: Unable to add directory to real time "
               "monitoring: '%s' - Maximum size permitted.", ARGV0, dir);
        return (0);
    }

    os_calloc(1, sizeof(win32rtfim), rtlocald);

    rtlocald->h = fim_win_create_file(dir,
                                      FILE_LIST_DIRECTORY,
                                      FILE_SHARE_DELETE | FILE_SHARE_READ | FILE_SHARE_WRITE,
                                      NULL,
                                      OPEN_EXISTING,
                                      FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED,
                                      NULL);


    if (rtlocald->h == INVALID_HANDLE_VALUE ||
            rtlocald->h == NULL) {
        free(rtlocald);
        rtlocald = NULL;
        merror("%s: ERROR: Unable to add directory to real time "
               "monitoring: '%s'.", ARGV0, dir);
        return (0);
    }

    rtlocald->overlap.Offset = ++syscheck.realtime->fd;
    rtlocald->opts = opts;

    /* Set key for hash */
    wdchar[32] = '\0';
    snprintf(wdchar, 32, "%d", (int)rtlocald->overlap.Offset);

    if (OSHash_Get(syscheck.realtime->dirtb, wdchar)) {
        merror("%s: ERROR: Entry already in the real time hash: %s",
               ARGV0, wdchar);
        CloseHandle(rtlocald->h);
        free(rtlocald);
        rtlocald = NULL;
        return (0);
    }

    /* Add final elements to the hash (ensure UTF-8 watch root so RTCallBack
     * never concatenates legacy ACP root bytes with UTF-8 filenames). */
    rtlocald->dir = os_win_ensure_utf8(dir);
    if (rtlocald->dir == NULL) {
        os_strdup(dir, rtlocald->dir);
    }
    OSHash_Add(syscheck.realtime->dirtb, strdup(wdchar), rtlocald);

    /* Add directory to be monitored */
    realtime_win32read(rtlocald);

    return (1);
}

#else /* !WIN32 */

int realtime_start()
{
    verbose("%s: ERROR: Unable to initialize real time file monitoring.", ARGV0);

    return (0);
}

int realtime_adddir(__attribute__((unused)) const char *dir,
                    __attribute__((unused)) int opts)
{
    return (0);
}

int realtime_process()
{
    return (0);
}

#endif /* WIN32 */

