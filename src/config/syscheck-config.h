/* Copyright (C) 2009 Trend Micro Inc.
 * All right reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#ifndef __SYSCHECKC_H
#define __SYSCHECKC_H

#define MAX_DIR_SIZE    64
#define MAX_DIR_ENTRY   128
#define SYSCHECK_WAIT   300

/* Checking options */
#define CHECK_MD5SUM        0000001
#define CHECK_PERM          0000002
#define CHECK_SIZE          0000004
#define CHECK_OWNER         0000010
#define CHECK_GROUP         0000020
#define CHECK_SHA1SUM       0000040
#define CHECK_REALTIME      0000100
#define CHECK_SEECHANGES    0000200
#define CHECK_SHA256SUM     0000400
#define CHECK_GENERIC       0001000
#define CHECK_NORECURSE     0002000
#define CHECK_ATTRS         0004000  /* Windows file attributes (Hidden, etc.) */
#define CHECK_ACL           0010000  /* Windows NTFS DACL/ACE matrix */
#define CHECK_MTIME         0020000  /* File modification time (st_mtime) */
#define CHECK_INODE         0040000  /* File inode / Windows file index */

/* Windows registry view (WoW64). Stored per windows_registry entry. */
#define ARCH_32BIT  0
#define ARCH_64BIT  1
#define ARCH_BOTH   2   /* parse-time only; expands to 64 then 32 */


#include <stdio.h>

#include "os_regex/os_regex.h"

typedef struct _rtfim {
    int fd;
    OSHash *dirtb;
#ifdef WIN32
    HANDLE evt;
#endif
} rtfim;

typedef struct _config {
    unsigned int tsleep;            /* sleep for sometime for daemon to settle */
    int sleep_after;
    /* Checksums stop after this many bytes (0 = no limit). ANT-2026-J8XF7LCX */
    size_t file_max_size;
    /* report_changes copies stop after this many bytes (0 = no limit). */
    size_t diff_max_size;
    size_t diff_quota_size;
    /* Cumulative diff seconds allowed per minute (0 = no limit). ANT-2026-VQ0DF7OJ */
    int diff_max_time;
    /* Max inotify watches on Unix (0 = half of kernel max_user_watches). ANT-2026-LY51GNUF */
    int max_watches;
    int rootcheck;                  /* set to 0 when rootcheck is disabled */
    int disabled;                   /* is syscheck disabled? */
    int scan_on_start;
    int realtime_count;
    short skip_nfs;

    int time;                       /* frequency (secs) for syscheck to run */
    int queue;                      /* file descriptor of socket to write to queue */

    int *opts;                      /* attributes set in the <directories> tag element */

    char *remote_db;
    char *db;

    char *scan_day;                 /* run syscheck on this day */
    char *scan_time;                /* run syscheck at this time */

    char **ignore;                  /* list of files/dirs to ignore */
    OSMatch **ignore_regex;         /* regex of files/dirs to ignore */

    char **nodiff;                  /* list of files/dirs to never output diff */
    OSMatch **nodiff_regex;         /* regex of files/dirs to never output diff */

    char **dir;                     /* array of directories to be scanned */
    size_t *dir_literal;            /* leading literal prefix length per dir[] (ANT-2026-JT5K9E27) */
    OSMatch **filerestrict;

    /* Windows only registry checking */
#ifdef WIN32
    char **registry_ignore;         /* list of registry entries to ignore */
    void **registry_ignore_regex;   /* regex of registry entries to ignore */
    char **registry;                /* array of registry entries to be scanned */
    int *registry_arch;             /* ARCH_32BIT / ARCH_64BIT per registry[] */
    FILE *reg_fp;
#endif

    OSHash *fp;

    rtfim *realtime;

} syscheck_config;

int dump_syscheck_entry(syscheck_config *syscheck, const char *entry, int vals, int reg, const char *restrictfile) __attribute__((nonnull(1, 2)));

char *syscheck_opts2str(char *buf, int buflen, int opts);

#endif /* __SYSCHECKC_H */

