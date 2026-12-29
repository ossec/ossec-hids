/* Copyright (C) 2009 Trend Micro Inc.
 * All right reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#ifndef __LOGREADER_H
#define __LOGREADER_H

#ifndef ARGV0
#define ARGV0 "ossec-logcollector"
#endif

#include "shared.h"
#include "config/localfile-config.h"
#include "config/config.h"

/*** Function prototypes ***/

/* Read logcollector config */
int LogCollectorConfig(const char *cfgfile, int accept_remote);

/* Start log collector daemon */
void LogCollectorStart(void) __attribute__((noreturn));

/* Handle files */
int handle_file(int i, int do_fseek, int do_log);

/* Raise RLIMIT_NOFILE to cover nfiles plus a reserve for the queue and log. */
void logcollector_raise_nofile(int nfiles);

/* Read what is already written, one line budget at a time.
 * Returns 1 when the stream is caught up or made no forward progress,
 * 0 when the budget stopped it with more bytes still unread.
 */
int logcollector_read_remaining(int i);

#ifndef WIN32
/* Keep the open stream across a rotation. A pipe is closed instead.
 * Returns 0 when the oldest parked stream still has unread lines, and
 * the open file was left in place.
 */
int logcollector_park_stream(int i);

/* One reader visit on each parked stream. Closes one after an hour of quiet. */
void logcollector_read_parked(int i);

/* 1 if the name now refers to a different inode than the open stream. */
int logcollector_name_replaced(int i);

/* 1 if the open file shrank below the last recorded size or the read offset. */
int logcollector_file_shrunk(int i);
#endif

/* Per-visit line budget for file readers (logcollector.max_lines). */
void logr_begin_read(void);
int logr_consume_line(int drop_it);
int logr_budget_exhausted(void);
char *logr_fgets(char *str, int size, int pos, int drop_it);
int logr_fdrain_to_newline(int pos, int drop_it);

/* Persistent file bookmarks (only-future-events="no"). */
void logcollector_bookmark_set_dir(const char *dir);
int logcollector_bookmark_is_eligible(const logreader *lr);
int logcollector_bookmark_load(const char *path, uint64_t *inode_out,
                               int64_t *offset_out);
int logcollector_bookmark_save(const char *path, uint64_t inode,
                               int64_t offset);
int logcollector_bookmark_apply_on_open(int i, int64_t file_size,
                                        uint64_t file_inode);
void logcollector_bookmark_mark(int i);
void logcollector_bookmark_flush_all(int max_file);
#ifndef WIN32
void logcollector_request_shutdown(int sig);
int logcollector_shutdown_requested(void);
#endif

/* Read syslog file */
void *read_syslog(int pos, int *rc, int drop_it);

/* Read snort full file */
void *read_snortfull(int pos, int *rc, int drop_it);

/* Read ossec alert file */
void *read_ossecalert(int pos, int *rc, int drop_it);

/* Read nmap grepable format */
void *read_nmapg(int pos, int *rc, int drop_it);

/* Read mysql log format */
void *read_mysql_log(int pos, int *rc, int drop_it);

/* Read mysql log format */
void *read_mssql_log(int pos, int *rc, int drop_it);

/* Read postgresql log format */
void *read_postgresql_log(int pos, int *rc, int drop_it);

/* read multi line logs */
void *read_multiline(int pos, int *rc, int drop_it);

/* read indented multi line logs */
void *read_multiline_indented(int pos, int *rc, int drop_it);

/* Read DJB multilog format */
/* Initializes multilog */
int init_djbmultilog(int pos);
void *read_djbmultilog(int pos, int *rc, int drop_it);

/* Read events from output of command */
void *read_command(int pos, int *rc, int drop_it);
void *read_fullcommand(int pos, int *rc, int drop_it);

/* Read auditd events */
void *read_audit(int pos, int *rc, int drop_it);

/* Read ModSecurity / libmodsecurity serial audit logs */
void *read_modsec_audit(int pos, int *rc, int drop_it);

#ifdef WIN32
void win_startel(char *evt_log);
void win_readel();
void win_read_vista_sec();
void win_start_event_channel(char *evt_log, char future, char *query);
void win_format_event_string(char *string);
void win_format_event_source(char *source);
#endif

#ifdef HAVE_SYSTEMD
/* Read systemd entries */
void *sd_read_journal(int pos, int *rc, int drop_it);
#endif

/*** Global variables ***/
extern int loop_timeout;
extern int logr_queue;
extern int open_file_attempts;
extern int vcheck_files;
extern int max_lines;
extern logreader *logff;

#endif /* __LOGREADER_H */
