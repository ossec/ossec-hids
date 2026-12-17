/* Copyright (C) 2009 Trend Micro Inc.
 * All rights reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _EXECD_H
#define _EXECD_H

#ifndef ARGV0
#define ARGV0 "ossec-execd"
#endif

/* Add/delete arguments for the commands */
#define ADD_ENTRY       "add"
#define DELETE_ENTRY    "delete"

/* Maximum number of active responses active */
#define MAX_AR      64

/* Maximum number of command arguments */
#define MAX_ARGS    32

/* Execd select timeout -- in seconds */
#define EXECD_TIMEOUT       90
#define EXECD_READD_TIMEOUT 1

extern int repeated_offenders_timeout[];

/** Function prototypes **/

void WinExecdRun(char *exec_msg);
int ReadExecConfig(void);
char *GetCommandbyName(const char *name, int *timeout) __attribute__((nonnull));
pid_t ExecCmd(char *const *cmd) __attribute__((nonnull));
void ExecCmd_Win32(char *cmd);
int ExecdConfig(const char *cfgfile) __attribute__((nonnull));
int WinExecd_Start(void);
void WinTimeoutRun(int timeout);

/* Timeout data structure */
typedef struct _timeout_data {
    time_t time_of_addition;
    int time_to_block;
    char **command;
    pid_t delete_pid;   /* The "delete" command, once it has been started */
    int readd;          /* 1 if a new "add" is queued behind an in-flight delete */
} timeout_data;

void FreeTimeoutEntry(timeout_data *timeout_entry);

/* 1 if ip is a literal address and dst holds its canonical text.
 * Host names, "-", CIDR, and a leading "!" return 0.
 */
int CanonicalIP(const char *ip, char *dst, size_t dstlen);

/* 1 if the execq address field may be handed to an active-response script.
 * "-" is the placeholder. Anything else must be one literal address or host
 * name, never a path (GHSA-p82h-q6hf-cmc9).
 */
int ExecdSafeSrcip(const char *ip);

/* Start "delete" for entries that have timed out. An entry stays on the
 * list, with delete_pid set, until that child is reaped.
 */
int ExecdTimeoutLaunchDeletes(OSList *timeout_list, time_t now,
                              int *childcount);

/* Drop the entry whose delete_pid is pid. Returns 1 if one was removed. */
int ExecdTimeoutReapDelete(OSList *timeout_list, pid_t pid);

/* Build the repeated_offenders hash key for args (includes location and
 * filename for filename-only commands, ANT-2026-7H490OG8). */
void ExecdRepeatedKey(char *dst, size_t dst_sz, char *const *args);

/* Returns 1 if request is incomplete or already on the timeout list.
 * When a matching entry's "delete" is still running, queues a deferred re-add
 * on that entry instead of blocking in waitpid() (ANT-2026-AUQ62BNY).
 * Updates timeout to retain strictest policy (permanent wins, longer wins).
 */
int ExecdTimeoutDupCheck(OSList *timeout_list, char **timeout_args,
                         int timeout_value,
                         time_t curr_time, OSHash *repeated_hash,
                         int *childcount);

#endif

