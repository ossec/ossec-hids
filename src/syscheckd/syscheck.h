/* Copyright (C) 2009 Trend Micro Inc.
 * All right reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#ifndef __SYSCHECK_H
#define __SYSCHECK_H

#include "config/syscheck-config.h"
#define MAX_LINE PATH_MAX+256

/* Notify list size */
#define NOTIFY_LIST_SIZE    32

/* Global config */
extern syscheck_config syscheck;

/** Function Prototypes **/

/* Check the integrity of the files against the saved database */
void run_check(void);

/* Run run_check periodically */
void start_daemon(void) __attribute__((noreturn));

/* Read the XML config */
int Read_Syscheck_Config(const char *cfgfile) __attribute__((nonnull));

/* Create the database */
int create_db(void);

/* Check database for changes */
int run_dbcheck(void);

/* After a complete scan of dir, alert/delete cached paths that are gone.
 * Do not call after an incomplete walk (offline share, open failure). */
void syscheck_reconcile_missing(const char *dir);

/* 1 if dir + optional '/' + name + NUL fits in PATH_MAX (ANT-2026-1UF4D24F).
 * needs_sep: 1 when Join will insert a separator. */
int OS_SyscheckEntryFits(size_t dir_size, size_t name_len, int needs_sep);

/* Build dir/name into f_name. Returns 0 on success, -1 if too long. */
int OS_SyscheckJoinEntryPath(char *f_name, size_t f_name_sz,
                             const char *dir_name, size_t dir_size,
                             const char *entry_name);

/* Escape C0 control bytes and DEL as \xHH for outgoing syscheck messages. */
const char *fim_msg_name(const char *path);

/* Format optional extended FIM sum fields (:mtime:inode:uname:gname). */
#ifdef WIN32
void fim_format_ext_fields(const struct stat *st, HANDLE hFile, void *pSidOwner,
                           int check_owner, int check_group,
                           int check_mtime, int check_inode,
                           int prefix_slots,
                           char *out, size_t out_size);
#else
void fim_format_ext_fields(const struct stat *st,
                           int check_owner, int check_group,
                           int check_mtime, int check_inode,
                           char *out, size_t out_size);
#endif

/* Scan directory */
int read_dir(const char *dir_name, int opts, OSMatch *restriction);

/* Scan directory; -1 if any directory in the tree could not be opened. */
int read_dir_complete(const char *dir_name, int opts, OSMatch *restriction);

/* Scan a single path (file, or directory via read_dir). */
int read_file(const char *file_name, int opts, OSMatch *restriction);

/* Return 1 if path is the configured entry (ignore, nodiff) or lies below it. */
int syscheck_path_under(const char *path, const char *entry);


/* Check the registry for changes */
void os_winreg_check(void);

/* Start real time */
int realtime_start(void);

/* Add a directory to real time monitoring.
 * opts: syscheck directory options (Windows uses CHECK_ATTRS for the
 * attribute notify mask; ignored on other platforms).
 */
int realtime_adddir(const char *dir, int opts) __attribute__((nonnull(1)));
int realtime_adddir_fd(int dir_fd, const char *dir, int opts) __attribute__((nonnull(2)));

/* Process real time queue */
int realtime_process(void);

/* Queue a realtime path. The checksum runs after a short delay.
 * A failed read stays queued until it succeeds or the file is gone.
 */
void realtime_enqueue(const char *file_name);

/* Run realtime checksums whose delay has elapsed. */
void realtime_pending_process(void);

/* Milliseconds until the next queued realtime checksum, or -1 if idle. */
int realtime_pending_ms(void);

/* Suppress checksum warnings while a realtime retry is in progress. */
void c_read_set_quiet(int quiet);
int c_read_is_quiet(void);

/* When set, read_file() does not store an "xxx" checksum as a baseline.
 * The realtime queue retries until the file can be read. */
void c_read_set_hold_baseline(int hold);
int c_read_holding_baseline(void);

/* When set, a missing path returns -1 without sending the delete alert.
 * The realtime queue confirms the path is still gone before it alerts. */
void c_read_defer_missing_alert(int defer);

/* shared.h (merror) must be included before this macro is used. */
#define c_read_warn(...) do { \
        if (!c_read_is_quiet()) { \
            merror(__VA_ARGS__); \
        } \
    } while (0)

/* Process the content of the file changes */
char *seechanges_addfile(const char *filename) __attribute__((nonnull));

/* Deferred-commit variant: keeps the previous snapshot until the caller
 * confirms alert delivery with seechanges_txn_commit(), or restores it
 * with seechanges_txn_rollback() so retries do not lose the diff. */
typedef struct _seechanges_txn seechanges_txn_t;
char *seechanges_addfile_txn(const char *filename, seechanges_txn_t **txn) __attribute__((nonnull(1)));
void seechanges_txn_commit(seechanges_txn_t *txn);
void seechanges_txn_rollback(seechanges_txn_t *txn);

/* Drop the report_changes snapshot for a path that is gone. */
void seechanges_delfile(const char *filename) __attribute__((nonnull));

/* Helpers for Windows file diff (exposed for unit tests on all platforms). */
int seechanges_win_path_key(const char *filename, char out[65]) __attribute__((nonnull));
char *seechanges_adapt_win_fc_output(const char *command_output) __attribute__((nonnull));

/* Shared rate limiter for noisy syscheckd warnings (ANT-2026-31O9JL5Q). */
typedef struct _fim_warn_rl {
    time_t window_start;
    unsigned int logged;
    unsigned int suppressed;
} fim_warn_rl_t;

int fim_warn_ratelimit(fim_warn_rl_t *rl, const char *what);

/* Get checksum changes.
 * Returns 0 on success, 1 if metadata changed while checksum read failed
 * (newsum carries the last known hashes), -1 if missing (delete alerted,
 * unless the realtime queue deferred it), -2 if metadata or checksum read
 * failed with no metadata change (caller should skip/retry).
 */
int c_read_file(const char *file_name, const char *oldsum, char *newsum) __attribute__((nonnull));

#ifndef WIN32
/* Checksums of the path a symbolic link holds.
 * Returns 0 on success, -1 if the link cannot be read.
 */
int c_read_link(const char *file_name, char *mf_sum, char *sf_sum, char *sha256_sum) __attribute__((nonnull));
#endif

#include "os_crypto/md5_sha1/md5_sha1_op.h"
/* 0 hashed, 1 over syscheck.file_max_size (sums are xxx), -1 unreadable. */
int c_hash_file(const char *file_name, const struct stat *st,
                os_md5 mf_sum, os_sha1 sf_sum, os_sha256 sha256_sum);
/* Like c_hash_file, but follow a symlink in the final path component. */
int c_hash_file_follow(const char *file_name, const struct stat *st,
                       os_md5 mf_sum, os_sha1 sf_sum, os_sha256 sha256_sum);
/* Hash the entry `name` of an already-open directory, not `path`. */
int c_hash_entry(DIR *parent, const char *name, const char *file_name,
                 const struct stat *st,
                 os_md5 mf_sum, os_sha1 sf_sum, os_sha256 sha256_sum);
/* Follow a symlink entry of parent. Does not re-walk `file_name`.
 * Leaves the caller's sums unchanged when the target is not a regular file. */
int c_hash_entry_follow(DIR *parent, const char *name, const char *file_name,
                        const struct stat *st,
                        os_md5 mf_sum, os_sha1 sf_sum, os_sha256 sha256_sum);
/* Per-scan / per-round inode hash cache so hardlinks and symlinks to one
 * large sparse file are hashed once per scan/round (ANT-2026-Q1K5GLPP). */
void fim_hash_cache_begin(void);
void fim_hash_cache_end(void);

/* Look up `name` in the directory `parent` was opened on. A NULL parent
 * falls back to `path` (Windows, and callers with no directory fd). */
int fim_lstat_entry(DIR *parent, const char *name, const char *path,
                    struct stat *st);
int fim_open_entry(DIR *parent, const char *name, const char *path, int flags);
/* Follow a symlink leaf of parent. Does not re-walk path. */
int fim_open_entry_follow(DIR *parent, const char *name, const char *path);
DIR *fim_opendir_entry(DIR *parent, const char *name, const char *path);
/* lstat that does not follow a symlink below a configured directory. */
int fim_lstat_monitored(const char *path, struct stat *st);
/* Open a regular file under a configured directory. follow_leaf follows
 * only the final component. */
FILE *fim_fopen_monitored(const char *path, int follow_leaf);
/* Open a directory without following symlinks past the literal configured prefix. */
DIR *fim_opendir_monitored(const char *path);

#ifdef WIN32
/* Wide-character Win32 filesystem wrappers accepting UTF-8 paths (falling
 * back to CP_ACP for legacy ANSI config entries) so filenames outside the
 * active code page are neither best-fit aliased nor silently dropped.
 */
int fim_win_stat(const char *path, struct stat *st);
int fim_win_open(const char *path, int flags);
FILE *fim_win_fopen(const char *path, const char *mode);
DWORD fim_win_get_file_attributes(const char *path);
HANDLE fim_win_create_file(const char *path, DWORD access, DWORD share,
                           LPSECURITY_ATTRIBUTES sa, DWORD disp, DWORD flags,
                           HANDLE tmpl);
#endif

int send_syscheck_msg(const char *msg) __attribute__((nonnull));
int send_rootcheck_msg(const char *msg) __attribute__((nonnull));

#endif

