/* Copyright (C) 2009 Trend Micro Inc.
 * All right reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#ifndef __ROOTCHECK_H
#define __ROOTCHECK_H

#include <stddef.h>
#include <sys/stat.h>
#include <dirent.h>

#include "list_op.h"
#include "config/rootcheck-config.h"
extern rkconfig rootcheck;

/* Output types */
#define QUEUE   101
#define SYSLOG  102

/* Maximum files to search on the whole system */
#define MAX_RK_SYS      512

/* Maximum lines of a policy file read for a pattern (ANT-2026-J8XF7LCX). */
#define MAX_RK_READ_LINES   100000

/* rk_types */
#define ALERT_OK                0
#define ALERT_SYSTEM_ERR        1
#define ALERT_SYSTEM_CRIT       2
#define ALERT_ROOTKIT_FOUND     3
#define ALERT_POLICY_VIOLATION  4

#define ROOTCHECK           "rootcheck"

/* Default to 10 hours */
#define ROOTCHECK_WAIT          72000

/** Prototypes **/

/* Check if file is present on dir */
int isfile_ondir(const char *file, const char *dir);

int rk_check_file(char *file, char *pattern);

/* Returns 1 if matched, 0 if not found, -1 if the walk was depth-capped. */
int rk_check_dir(const char *dir, const char *file, char *pattern);

/* lstat()/open()/opendir() the entry 'name' (full path 'path') of the open
 * directory 'parent' via fstatat()/openat()/fdopendir() with
 * AT_SYMLINK_NOFOLLOW/O_NOFOLLOW on dirfd(parent), instead of going through
 * 'path' again from the root: a directory we are walking can be renamed or
 * swapped for a symlink between opendir() and the lstat()/open() of one of
 * its entries, and lstat() only refuses to follow the last path component.
 * 'parent' may be NULL (the directories a scan starts at, or Windows),
 * in which case these fall back to the plain path-based calls.
 */
int rk_lstat_entry(DIR *parent, const char *name, const char *path,
                    struct stat *statbuf);
int rk_open_entry(DIR *parent, const char *name, const char *path, int flags);
DIR *rk_opendir_entry(DIR *parent, const char *name, const char *path);

/* Check if pattern is present on string */
int pt_matches(const char *str, char *pattern);

/* Check if the patterns is made up completely of negate matches */
int pt_check_negate(const char *pattern);

/* Check if a file exist (using stat, fopen and opendir) */
int is_file(char *file_name);

/* Check if an entry is in the registry */
int is_registry(char *entry_name, char *reg_option, char *reg_value);

/* Read cl configuration file */
int rkcl_get_entry(FILE *fp, const char *msg, OSList *p_list);

/* Normalize a string, removing white spaces and tabs
 * from the beginning and the end of it.
 */
char *normalize_string(char *str);

/* Check if regex is present on the file.
 * Similar to `strings file | grep -r regex`
 */
int os_string(char *file, char *regex);

/* Check for NTFS ADS (Windows only) */
int os_check_ads(const char *full_path);

/*
 * Byte capacity of the BackupRead destination for an NTFS stream name
 * (UTF-16 ":name:$DATA"). Must hold the longest name NTFS returns
 * ((1+255+6)*2 = 524). WIN32 builds use MAX_PATH/WCHAR; the host-side
 * value matches Windows MAX_PATH=260 and 2-byte WCHAR for regressions.
 *
 * ANT-2026-R4SS008F: was MAX_PATH+1 (261), which overflowed for names
 * longer than 123 characters.
 */
#ifdef WIN32
#define OS_ADS_STREAM_NAME_BYTES ((MAX_PATH + 36) * sizeof(WCHAR))
#else
#define OS_ADS_STREAM_NAME_BYTES ((260 + 36) * 2)
#endif

/* 1 if nbytes fits in the ADS name buffer, else 0. */
int os_ads_stream_name_fits(size_t nbytes);

/* Worst-case printable ASCII length of an NTFS stream name (\uXXXX per UTF-16 unit). */
#define OS_ADS_STREAM_NAME_TEXT (((OS_ADS_STREAM_NAME_BYTES / 2) * 6) + 1)

/* Format a UTF-16LE NTFS stream name as printable ASCII, escaping non-ASCII,
 * control characters, and '\\' as \uXXXX (ANT-2026-AOM61KMN).
 * Returns 1 if the full stream name fit in out, 0 on error or truncation.
 */
int os_ads_stream_name_text(const unsigned char *utf16, size_t nbytes,
                            char *out, size_t out_sz);

/* Get list of processes */
OSList *os_get_process_list(void);

/* Check if a process is running */
int is_process(char *value, OSList *p_list);

/*  Delete the process list */
int del_plist(OSList *p_list);

/* Append MD5/SHA1/SHA256 hashes of file_path to dest */
void rk_append_file_hash(const char *file_path, char *dest, size_t dest_size);

/* Dynamic policy finding list helpers (ANT-2026-80ZCP6U9). */
void rk_alert_clear(void);

/* Used to report messages */
int notify_rk(int rk_type, const char *msg);

/* Start the rootcheck externally */
int rootcheck_init(int test_config);

/* run_rk_check: checks the integrity of the files against the
 * saved database
 */
void run_rk_check(void);

/*** Plugins prototypes ***/
void check_rc_files(const char *basedir, FILE *fp);
void check_rc_trojans(const char *basedir, FILE *fp);
void check_rc_unixaudit(FILE *fp, OSList *p_list);
void check_rc_winaudit(FILE *fp, OSList *p_list);
void check_rc_winmalware(FILE *fp, OSList *p_list);
void check_rc_winapps(FILE *fp, OSList *p_list);
void check_rc_dev(const char *basedir);
void check_rc_sys(const char *basedir);
void check_rc_pids(void);

/* Cap PID-scan pauses per rootcheck pass (ANT-2026-AE2I21JQ). */
int rk_pid_budget_take(int *paused, int limit);

/* Milliseconds of ps(1) stall charged to one rootcheck scan. A call that
 * returns faster than a fifth of a second is not charged.
 */
#define RK_PS_BUDGET_MS 30000

/* rk_open_nofollow() */
#define RK_PATH_NONE 0
#define RK_PATH_OPEN 1
#define RK_PATH_LINK 2

/* Forget directories already entered. Each policy directory and the
 * syscheck-style rootcheck walk call this before they start, so a second
 * directory is still scanned (ANT-2026-01ZBFGGU).
 */
void rk_dir_seen_reset(void);

/* 1 if this directory inode was already entered in the current walk. */
int rk_dir_seen(dev_t dev, ino_t ino);

/* New scan: content-read dedup and the hash byte budget. */
void rk_scan_reset(void);

/* 1 if this inode was already read for this exact pattern. *result is
 * 1 (matched) or 0 (completed miss). A different pattern is its own
 * entry (ANT-2026-4MM2JARN).
 */
int rk_content_lookup(dev_t dev, ino_t ino, const char *pattern, int *result);
void rk_content_store(dev_t dev, ino_t ino, const char *pattern, int result);

/* Drop compiled rootcheck patterns at the start of a scan. */
void rk_regex_reset(void);

/* 1 if this file may be hashed now. A repeated inode, or bytes past the
 * scan cap, are not hashed (ANT-2026-R2QFLFC3).
 */
int rk_hash_charge(dev_t dev, ino_t ino, off_t size);

/* Mark the local port on one netstat -an row for proto. ports is 65536
 * bytes. Queue counts and the foreign address are ignored.
 */
void rk_netstat_note(const char *line, const char *proto, char *ports);

/* Mark the local port on a Solaris `netstat -P` row, which has no
 * protocol column. Section headers are ignored.
 */
void rk_netstat_note_local(const char *line, char *ports);

#ifndef WIN32
/* Open path without following a symlink. A symlink component is not
 * opened: *kind is RK_PATH_LINK and the return is -1. A successful open
 * is O_NOFOLLOW|O_NONBLOCK and *kind is RK_PATH_OPEN.
 */
int rk_open_nofollow(const char *path, int *kind);

/* Run `ps -p pid` with no shell. 1 if it exited 0, 0 if it ran and did
 * not, -1 if it was killed or the budget was already spent. Slow calls
 * subtract their wall time from *budget_ms (ANT-2026-A2E6NWZB).
 */
int rk_run_ps(const char *ps, int pid, char *out, size_t out_size,
              int *budget_ms);

/* One ps budget for the whole rootcheck scan. Policy enumeration and
 * the hidden-PID pass share it.
 */
extern int rk_ps_left_ms;
void rk_ps_budget_reset(void);

/* exec argv with no shell and pass each stdout line to on_line.
 * 0 if the process exited 0 within timeout_ms, -1 otherwise.
 */
int rk_exec_lines(const char *path, char *const argv[], int timeout_ms,
                  void (*on_line)(const char *line, void *ctx), void *ctx);
#endif

/* Verify if "pid" is in the proc directory */
int check_rc_readproc(int pid);

void check_rc_ports(void);
void check_open_ports(void);
void check_rc_if(void);

#ifndef WIN32
/* Quote a kernel-reported interface name for a single shell word. */
int rk_shell_quote_ifname(const char *ifname, char *out, size_t out_sz);
#endif

/* Open rootkit_files / rootkit_trojans / system_audit / windows_* policy
 * files. On the manager/local build, refuse non-root or group/other-writable
 * policies and do not follow symlinks (ANT-2026-B5Y9PIU1). On Windows,
 * refuse UNC paths and mapped drives.
 */
FILE *rk_fopen_policy(const char *file);

/* Descriptor/stat check used by rk_fopen_policy() on manager/local builds. */
int rk_policy_stat_ok(const struct stat *st);

/* Set when rk_fopen_policy() refused a present file for policy reasons
 * (already logged); callers should not emit a generic "No … file" error.
 */
extern int rk_fopen_policy_refused;

int Read_Rootcheck_Config(const char *cfgfile);

/* Global variables */
extern char **rk_sys_file;
extern char **rk_sys_name;
extern int rk_sys_count;

/* All the ports */
extern char total_ports_udp[65535 + 1];
extern char total_ports_tcp[65535 + 1];

/* Process struct */
typedef struct _Proc_Info {
    char *p_name;
    char *p_path;
} Proc_Info;

#endif /* __ROOTCHECK_H */

