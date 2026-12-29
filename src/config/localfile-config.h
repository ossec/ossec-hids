/* Copyright (C) 2009 Trend Micro Inc.
 * All right reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#ifndef __CLOGREADER_H
#define __CLOGREADER_H

#define EVENTLOG     "eventlog"
#define EVENTCHANNEL "eventchannel"
#define VCHECK_FILES    64
#define DATE_MODIFIED   1

/* Variable-length multiline regex modes */
#define ML_MATCH_START         0
#define ML_MATCH_ALL           1
#define ML_MATCH_END           2

#define ML_REPLACE_WSPACE      0
#define ML_REPLACE_NO_REPLACE  1
#define ML_REPLACE_NONE        2

#define ML_DEFAULT_TIMEOUT     5
#define ML_MAX_TIMEOUT         3600

/* For ino_t and uint64_t */
#include <sys/types.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>

/* Logreader config */
typedef struct _logreader {
    off_t size;
    int ign;

#ifdef WIN32
    HANDLE h;
    uint64_t fd;
#else
    ino_t fd;
#endif

    /* ffile - format file is only used when
     * the file has format string to retrieve
     * the date,
     */
    char *ffile;
    char *file;
    char *logformat;
    char *djb_program_name;
    char *command;
    char *alias;
    char future;
    /* Discard through the next newline after an over-long syslog read that
     * hit EOF mid-line (ANT-2026-RNCE3SO7). */
    char skip_to_nl;
    char *query;

    void *(*read)(int i, int *rc, int drop_it);

    void *ptr;
    FILE *fp;
    /* The two streams replaced most recently. Read until each has been
     * quiet for an hour, so a writer that still has the old file open is
     * not dropped, and a second rotation does not close the first one
     * (ANT-2026-TVEOTHXH, ANT-2026-2VJFZW9W). rotated_name / older_name
     * are the locations those lines were written under; a date-name
     * change replaces logreader.file before the old stream goes quiet.
     */
    FILE *rotated_fp;
    char rotated_skip;
    time_t rotated_idle;
    char *rotated_name;
    FILE *older_fp;
    char older_skip;
    time_t older_idle;
    char *older_name;
    /* A rotation open failed. The next try reads from the start, so lines
     * written while the new file could not be opened are not skipped.
     */
    char reopen_head;
    /* Incomplete multi-line:N group pending at EOF (ANT-2026-N9GI9MJA). */
    int ml_lines;
    time_t ml_since;
    /* Variable-length multiline regex configuration and runtime state. */
    char *multiline_regex;
    char multiline_match;
    char multiline_replace;
    int multiline_timeout;
    void *multiline_state;
} logreader;

typedef struct _logreader_config {
    int agent_cfg;
    int accept_remote;
    /* Max names one wildcard <location> may add. 0 means unset. */
    int max_wildcard_files;
    logreader *config;
} logreader_config;

#endif /* __CLOGREADER_H */

