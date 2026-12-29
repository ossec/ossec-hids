/* Copyright (C) 2009 Trend Micro Inc.
 * All rights reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

/* Functions to handle operation with files */

#ifndef __FILE_H
#define __FILE_H

#include <stdio.h>
#include <time.h>
#include <stdbool.h>
#ifdef WIN32
#include <winsock2.h>
#include <windows.h>
#endif
#define OS_PIDFILE "/var/run"

/* Set the program name - must be done before *anything* else */
void OS_SetName(const char *name) __attribute__((nonnull));

time_t File_DateofChange(const char *file) __attribute__((nonnull));

int IsDir(const char *file) __attribute__((nonnull));

/* fgets() for files that may hold NUL bytes: they are stored as spaces */
char *fgets_no_nul(char *str, int size, FILE *fp) __attribute__((nonnull));

/* Discard bytes through the next newline (or EOF). 1 if newline seen, else 0. */
int fdrain_to_newline(FILE *fp) __attribute__((nonnull));

int CreatePID(const char *name, int pid) __attribute__((nonnull));

char *GetRandomNoise();

int DeletePID(const char *name) __attribute__((nonnull));

int MergeFiles(const char *finalpath, char **files) __attribute__((nonnull));

int MergeAppendFile(const char *finalpath, const char *files) __attribute__((nonnull(1)));

int UnmergeFiles(const char *finalpath, const char *optdir) __attribute__((nonnull(1)));

/* Daemonize a process */
void goDaemon(void);

/* Daemonize a process without closing stdin/stdout/stderr */
void goDaemonLight(void);

/* Not really a file operation, but returns the uname */
char *getuname(void);

/* Return basename of path */
char *basename_ex(char *path) __attribute__((nonnull));

/* Rename file or directory */
int rename_ex(const char *source, const char *destination) __attribute__((nonnull));

/* Create temporary file */
int mkstemp_ex(char *tmp_path) __attribute__((nonnull));

#ifndef WIN32
/* Open a log file for appending, refusing links and special files */
int open_log_append(const char *path) __attribute__((nonnull));

/* Open for reading; only a regular file. Uses O_NONBLOCK|O_NOCTTY so a
 * FIFO or device cannot hang the caller; clears O_NONBLOCK on success.
 * Returns NULL with errno EINVAL when the path is not a regular file.
 * Follows intermediate and leaf symbolic links (same as open/fopen).
 */
FILE *fopen_regular(const char *path) __attribute__((nonnull));

/* Like fopen_regular(), but resolves the path one component at a time with
 * openat(O_NOFOLLOW): a symlink as any component (parent or leaf) is
 * refused (errno ELOOP). Used by report_changes snapshots so a local user
 * cannot redirect the copy at a root-only file (ANT-2026-2138NB95).
 */
FILE *fopen_regular_nofollow(const char *path) __attribute__((nonnull));

/* Open path with oflags. A symbolic link is followed only when root alone
 * can have placed it, or the file it ends at belongs to the account that
 * can have. A refused link fails with ELOOP. The descriptor is close-on-exec.
 */
int open_safelinks(const char *path, int oflags) __attribute__((nonnull));

/* fopen_regular() with open_safelinks(). A file on /proc or /sys is refused
 * (errno EINVAL): those pass S_ISREG but a read need not return.
 */
FILE *fopen_regular_safelinks(const char *path) __attribute__((nonnull));

/* 1 if fd is on a kernel filesystem whose read() can block (Linux /proc, /sys). */
int os_pseudofs_fd(int fd);
#endif

/* Checks for Windows Vista */
#ifdef WIN32
int checkVista();
extern int isVista;

/* Rewrite '\\' to '/' in place so FIM paths, ignores, and alerts share one form. */
void os_normalize_path(char *path);

/* Expand * and ? in a Windows path (FindFirstFile, one path component at a
 * time so directory wildcards work). Returns a NULL-terminated list of
 * strdup'd paths; caller frees each entry and the array. Returns NULL if
 * nothing matched.
 */
char **expand_win32_wildcards(const char *path);
#endif

int w_ref_parent_folder(const char *path);

/**
 * Same as w_ref_parent_folder(), but when win_seps is non-zero treat both
 * '/' and '\\' as separators (Windows path rules). Used by host-side
 * regressions of the WIN32 branch (ANT-2026-1IXHWDKW).
 */
int w_ref_parent_folder_ex(const char *path, int win_seps);

/* Turn a file name received from the manager into a single path component,
 * in place: path separators and a leading '.' become '-', so the file stays
 * in the directory it is created in.
 */
void w_clean_filename(char *name);

/**
 * Same as w_clean_filename(), but when win_seps is non-zero use the Windows
 * path rules ('\\' is a separator too, ':' selects a drive or a stream).
 */
void w_clean_filename_ex(char *name, int win_seps);

/* 1 when path is a UNC path (\\server, \\?\UNC\, \??\UNC\, \\.\pipe, or //server)
 * or, on Windows, a drive letter that is currently a mapped network drive.
 * \\?\C:\ and \??\C:\ are local extended paths when they contain no ".."
 * component and the drive is not mapped.
 */
int os_win_network_path(const char *path);

/* Rewrite a System32 path component to Sysnative (WoW64 native view).
 * Returns 1 when out was filled with a rewritten path, 0 when unchanged
 * (already Sysnative/SysWOW64, no System32 component, or overflow).
 * Pure string transform — callers gate on WoW64 (Antigravity Defect 9).
 */
int os_win_sysnative_rewrite(const char *in, char *out, size_t n);

#ifdef WIN32
/* 1 when this process is 32-bit on a 64-bit Windows host (WoW64). */
int os_win_is_wow64(void);

/* Convert a NUL-terminated UTF-8 path to a heap-allocated UTF-16 WCHAR string.
 * Falls back to CP_ACP when s is not valid UTF-8 (legacy ANSI ossec.conf).
 * Caller frees the returned buffer with free(). Returns NULL on error.
 */
WCHAR *os_win_utf8_to_wide(const char *s);

/* Convert UTF-16 w (wlen WCHARs, or NUL-terminated when wlen < 0) to
 * NUL-terminated UTF-8 in out[0..out_sz-1] using WC_ERR_INVALID_CHARS.
 * Returns UTF-8 byte length (excluding NUL) on success, or -1 on error.
 */
int os_win_wide_to_utf8(const WCHAR *w, int wlen, char *out, size_t out_sz);

/* Return a heap-allocated UTF-8 copy of s. If s is already valid UTF-8,
 * duplicates s as-is; otherwise decodes s via CP_ACP and re-encodes as UTF-8.
 * Caller frees the returned string with free(). Returns NULL on error.
 */
char *os_win_ensure_utf8(const char *s);

/* Expand %VAR% references in src using ExpandEnvironmentStringsW and write
 * the UTF-8 result into out[0..out_sz-1]. Returns 0 on success, -1 on error.
 */
int os_win_expand_env_utf8(const char *src, char *out, size_t out_sz);
#endif

void remove_control_characters(char *str);

/* Replace C0 control characters and DEL in place with replacement (keeps
 * string length intact so preceding escape backslashes remain paired). */
void replace_control_characters(char *str, char replacement);

/* Flags for remove_control_characters_ex(). */
#define RCC_KEEP_TAB 0x1 /* keep '\\t' (log bodies: tab-separated formats) */
#define RCC_KEEP_NL  0x2 /* keep '\\n' (syscheck report_changes / ACL framing) */

/* Remove C0 control characters and DEL in place, except those selected by
 * keep (RCC_KEEP_* flags; 0 removes all). */
void remove_control_characters_ex(char *str, int keep);

/* True for local "syscheck" / "syscheck-registry", or the module after the
 * last "->" in an agent location ("(name) ip->syscheck"). */
int OS_IsSyscheckLocation(const char *location);

/* Return 1 if path is the configured entry (ignore, nodiff) or lies below it. */
int syscheck_path_under(const char *path, const char *entry);

bool is_control_character(char c);
#endif /* __FILE_H */
