/* Copyright (C) 2009 Trend Micro Inc.
 * All rights reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#ifndef WIN32
#include <sys/resource.h>
#include <sys/wait.h>
#endif
#include <time.h>
#include <unistd.h>

#include "shared.h"
#ifdef WIN32
#include <aclapi.h>
#include <sddl.h>
#endif
#include "os_crypto/sha256/sha256_op.h"
#include "syscheck.h"

/* Prototypes */
static char *gen_diff_alert(const char *diff_location, int is_fc_output) __attribute__((nonnull));
static int seechanges_dupfile(const char *old, const char *current) __attribute__((nonnull));
#ifndef WIN32
static int seechanges_safedir(const char *dir) __attribute__((nonnull));
static void seechanges_abs_path(const char *in, char *out, size_t outsz) __attribute__((nonnull));
#endif
static int seechanges_createpath(const char *filename, const char *orig_name, size_t file_need) __attribute__((nonnull(1)));
static void seechanges_unlink_counted(const char *path) __attribute__((nonnull));
static void seechanges_quota_prune(size_t add, size_t drop);
static int seechanges_quota_allow(const char *filename, size_t add, size_t drop) __attribute__((nonnull));
static void seechanges_note_added(size_t n);

#ifdef USE_MAGIC
#include <magic.h>

/* Global variables */
extern magic_t magic_cookie;


int is_text(magic_t cookie, const void *buf, size_t len)
{
    const char *magic = magic_buffer(cookie, buf, len);

    if (!magic) {
        const char *err = magic_error(cookie);
        merror("%s: ERROR: magic_buffer: %s", ARGV0, err ? err : "unknown");
        return (1); // TODO default to true?
    } else {
        if (strncmp(magic, "text/", 5) == 0) {
            return (1);
        }
    }

    return (0);
}
#endif

/* Normalize a local Windows path (X:/... or X:\...) to a deterministic
 * SHA-256 directory key under queue/diff/local/<key>. Rejects relative paths,
 * ".." traversal, UNC/network paths, and NTFS alternate data streams.
 * Compiled on all platforms so host-side regression tests can exercise it. */
int seechanges_win_path_key(const char *filename, char out[65])
{
    char norm[OS_MAXSTR + 1];
    size_t len;
    size_t i;

    if (!isalpha((unsigned char)filename[0]) || filename[1] != ':' ||
            (filename[2] != '/' && filename[2] != '\\') ||
            filename[3] == '\0') {
        return (0);
    }
    if (w_ref_parent_folder_ex(filename, 1) || os_win_network_path(filename)) {
        return (0);
    }
    if (strchr(filename + 2, ':') != NULL) {
        return (0);
    }

    len = strlen(filename);
    if (len == 0 || len >= sizeof(norm)) {
        return (0);
    }
    {
        size_t out_len = 0;

        for (i = 0; i < len; i++) {
            unsigned char c = (unsigned char)filename[i];
            char ch;

            if (c == '\\') {
                ch = '/';
            } else if (c >= 'A' && c <= 'Z') {
                ch = (char)(c - 'A' + 'a');
            } else {
                ch = (char)c;
            }
            if (ch == '/' && out_len > 0 && norm[out_len - 1] == '/') {
                continue;
            }
            norm[out_len++] = ch;
        }
        while (out_len > 3 && norm[out_len - 1] == '/') {
            out_len--;
        }
        norm[out_len] = '\0';
        if (out_len <= 3) {
            return (0);
        }
    }

    if (OS_SHA256_Str(norm, out) != 0) {
        return (0);
    }
    return (1);
}

/* Convert Windows `fc.exe /n <old> <new>` output to Unix diff(1)-style
 * `< ` / `---` / `> ` lines. Compiled on all platforms for unit testing. */
char *seechanges_adapt_win_fc_output(const char *command_output)
{
    char *adapted_output;
    const char *line;
    const char *line_end;
    const char *next_line;
    const char *split_tag = "---";
    int line_mode = 0; /* 0: waiting for section, 1: old (<), 2: new (>) */
    int first_hunk = 0;
    size_t written = 0;
    size_t out_cap = OS_MAXSTR;

    line = strchr(command_output, '\n');
    if (!line) {
        return (NULL);
    }
    line++;

    os_calloc(out_cap + 1, sizeof(char), adapted_output);

    while (line && *line != '\0' && written < out_cap) {
        size_t seg_len;

        line_end = strchr(line, '\n');
        if (line_end) {
            next_line = line_end + 1;
            seg_len = (size_t)(line_end - line);
            if (seg_len > 0 && line[seg_len - 1] == '\r') {
                seg_len--;
            }
        } else {
            next_line = NULL;
            seg_len = strlen(line);
            if (seg_len > 0 && line[seg_len - 1] == '\r') {
                seg_len--;
            }
        }

        if (seg_len >= 5 && strncmp(line, "*****", 5) == 0) {
            if (line_mode == 0) {
                if (first_hunk && written < out_cap) {
                    int w = snprintf(adapted_output + written,
                                     out_cap - written + 1, "%s\n", split_tag);
                    if (w > 0) {
                        written += ((size_t)w > out_cap - written)
                                   ? (out_cap - written) : (size_t)w;
                    }
                }
                first_hunk = 1;
                line_mode = 1;
            } else if (line_mode == 1) {
                if (written < out_cap) {
                    int w = snprintf(adapted_output + written,
                                     out_cap - written + 1, "%s\n", split_tag);
                    if (w > 0) {
                        written += ((size_t)w > out_cap - written)
                                   ? (out_cap - written) : (size_t)w;
                    }
                }
                line_mode = 2;
            } else {
                line_mode = 0;
            }
            line = next_line;
            continue;
        }

        if (line_mode == 1 || line_mode == 2) {
            /* Native Windows fc.exe /n emits "<spaces><digits>:  <text>" (two
             * spaces after ':'), while some compatible implementations emit one
             * space. Anchor the parse at start-of-line so non-numbered status
             * lines are ignored and leading spaces in file content are kept. */
            const char *p = line;
            const char *end = line + seg_len;
            const char *digits_start;

            while (p < end && *p == ' ') {
                p++;
            }
            digits_start = p;
            while (p < end && isdigit((unsigned char)*p)) {
                p++;
            }
            if (p > digits_start && p < end && *p == ':') {
                const char *content;
                size_t content_len;
                const char *prefix = (line_mode == 1) ? "< " : "> ";
                int w;

                p++; /* skip ':' */
                if (p + 2 <= end && p[0] == ' ' && p[1] == ' ') {
                    p += 2;
                } else if (p < end && p[0] == ' ') {
                    p += 1;
                }
                content = p;
                content_len = (size_t)(end - content);
                if (content_len > out_cap - written) {
                    content_len = out_cap - written;
                }
                w = snprintf(adapted_output + written,
                             out_cap - written + 1,
                             "%s%.*s%s",
                             prefix,
                             (int)content_len, content,
                             next_line ? "\n" : "");
                if (w > 0) {
                    written += ((size_t)w > out_cap - written)
                               ? (out_cap - written) : (size_t)w;
                }
            }
        }

        line = next_line;
    }

    /* Trim a trailing newline so gen_diff_alert line counting matches diff(1). */
    if (written == 0) {
        free(adapted_output);
        if (strstr(command_output, "Resync Failed") != NULL) {
            return (strdup("Files are too different."));
        }
        return (NULL);
    }

    return (adapted_output);
}

/* Run diff(1) / fc.exe with a per-minute cumulative time budget and resource
 * caps so crafted files cannot stall FIM (ANT-2026-VQ0DF7OJ). Small files
 * (<= 64 KiB) always get a 1-second slice so ordinary config diffs survive
 * even if a large file exhausted the minute's budget. */
#define DIFF_SMALL_FILE_MAX 65536

static double seechanges_mono_sec(void)
{
#ifndef WIN32
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        return ((double)ts.tv_sec + (double)ts.tv_nsec / 1000000000.0);
    }
#else
    LARGE_INTEGER freq;
    LARGE_INTEGER counter;

    if (QueryPerformanceFrequency(&freq) && freq.QuadPart > 0 &&
            QueryPerformanceCounter(&counter)) {
        return ((double)counter.QuadPart / (double)freq.QuadPart);
    }
#endif
    return ((double)time(NULL));
}

#ifndef WIN32
static int seechanges_run_diff(const char *filename, const char *new_tmp,
                               const char *old_tmp, const char *diff_tmp)
{
    static double win_start = 0.0;
    static double win_used = 0.0;
    double now;
    double elapsed;
    unsigned int cpu_lim = 0;
    pid_t pid;
    int wstatus = 0;
    struct stat st;
    size_t fsize = 0;

    if (stat(new_tmp, &st) == 0 && st.st_size > 0) {
        fsize = (size_t)st.st_size;
    }

    now = seechanges_mono_sec();
    if (win_start == 0.0 || (now - win_start) >= 60.0) {
        win_start = now;
        win_used = 0.0;
    }

    if (syscheck.diff_max_time > 0) {
        double rem = (double)syscheck.diff_max_time - win_used;

        if (rem <= 0.0) {
            if (fsize <= DIFF_SMALL_FILE_MAX) {
                cpu_lim = 1;
            } else {
                merror("%s: WARN: No diff for '%s': syscheck.diff_max_time "
                       "(%d s/min) exhausted.",
                       ARGV0, filename, syscheck.diff_max_time);
                return (-1);
            }
        } else {
            cpu_lim = (unsigned int)rem;
            if ((double)cpu_lim < rem) {
                cpu_lim++;
            }
            if (cpu_lim < 1) {
                cpu_lim = 1;
            }
        }
    }

    pid = fork();
    if (pid < 0) {
        merror("%s: ERROR: Unable to fork diff for '%s': %s",
               ARGV0, filename, strerror(errno));
        return (-1);
    }

    if (pid == 0) {
        int out_fd = open(diff_tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
        int null_fd = open("/dev/null", O_RDWR);

        if (out_fd < 0) {
            _exit(126);
        }
        if (dup2(out_fd, STDOUT_FILENO) < 0) {
            _exit(126);
        }
        if (out_fd != STDOUT_FILENO) {
            close(out_fd);
        }
        if (null_fd >= 0) {
            (void)dup2(null_fd, STDIN_FILENO);
            (void)dup2(null_fd, STDERR_FILENO);
            if (null_fd > STDERR_FILENO) {
                close(null_fd);
            }
        }

        if (cpu_lim > 0) {
            struct rlimit rl;

            rl.rlim_cur = (rlim_t)cpu_lim;
            rl.rlim_max = (rlim_t)cpu_lim;
            (void)setrlimit(RLIMIT_CPU, &rl);
        }

        execlp("diff", "diff", new_tmp, old_tmp, (char *)NULL);
        _exit(127);
    }

    while (waitpid(pid, &wstatus, 0) < 0) {
        if (errno != EINTR) {
            merror("%s: ERROR: waitpid failed for diff on '%s': %s",
                   ARGV0, filename, strerror(errno));
            return (-1);
        }
    }

    elapsed = seechanges_mono_sec() - now;
    if (elapsed > 0.0) {
        win_used += elapsed;
    }

    if (WIFEXITED(wstatus) && WEXITSTATUS(wstatus) <= 1) {
        return (0);
    }

    if (WIFSIGNALED(wstatus) &&
            (WTERMSIG(wstatus) == SIGXCPU || WTERMSIG(wstatus) == SIGKILL)) {
        merror("%s: WARN: No diff for '%s': diff exceeded "
               "syscheck.diff_max_time (%d s/min).",
               ARGV0, filename, syscheck.diff_max_time);
        return (-1);
    }

    merror("%s: ERROR: Unable to run diff on '%s'.", ARGV0, filename);
    return (-1);
}
#else
#define SEECHANGES_WIN_MAX_MEMORY (512U * 1024U * 1024U)
#define SEECHANGES_WIN_STOP_CODE  0xFD1FU

static void seechanges_to_backslashes(const char *in, char *out, size_t outsz)
{
    size_t i = 0;

    while (in[i] != '\0' && i + 1 < outsz) {
        out[i] = (in[i] == '/') ? '\\' : in[i];
        i++;
    }
    out[i] = '\0';
}

static HANDLE seechanges_win_diff_job(void)
{
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits;
    HANDLE job = CreateJobObjectA(NULL, NULL);

    if (job == NULL) {
        return (NULL);
    }

    memset(&limits, 0, sizeof(limits));
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_PROCESS_MEMORY |
                                              JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE |
                                              JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
    limits.ProcessMemoryLimit = SEECHANGES_WIN_MAX_MEMORY;

    if (!SetInformationJobObject(job, JobObjectExtendedLimitInformation,
                                 &limits, sizeof(limits))) {
        CloseHandle(job);
        return (NULL);
    }

    return (job);
}

static int seechanges_run_diff(const char *filename, const char *old_file,
                               const char *new_file, const char *diff_file)
{
    static double win_start = 0.0;
    static double win_used = 0.0;
    double now;
    double elapsed;
    unsigned int cpu_lim = 0;
    struct stat st;
    size_t fsize = 0;
    char system_dir[MAX_PATH];
    char old_win[OS_MAXSTR + 1];
    char new_win[OS_MAXSTR + 1];
    char diff_win[OS_MAXSTR + 1];
    char *cmdline = NULL;
    size_t cmdlen;
    UINT syslen;
    SECURITY_ATTRIBUTES sa = { sizeof(SECURITY_ATTRIBUTES), NULL, FALSE };
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    HANDLE out = INVALID_HANDLE_VALUE;
    HANDLE nul = INVALID_HANDLE_VALUE;
    HANDLE job = NULL;
    DWORD exit_code = (DWORD)-1;
    int timed_out = 0;
    int truncated = 0;
    BOOL created;
    int rc = -1;

    if (stat(old_file, &st) == 0 && st.st_size > 0) {
        fsize = (size_t)st.st_size;
    }

    now = seechanges_mono_sec();
    if (win_start == 0.0 || (now - win_start) >= 60.0) {
        win_start = now;
        win_used = 0.0;
    }

    if (syscheck.diff_max_time > 0) {
        double rem = (double)syscheck.diff_max_time - win_used;

        if (rem <= 0.0) {
            if (fsize <= DIFF_SMALL_FILE_MAX) {
                cpu_lim = 1;
            } else {
                merror("%s: WARN: No diff for '%s': syscheck.diff_max_time "
                       "(%d s/min) exhausted.",
                       ARGV0, filename, syscheck.diff_max_time);
                return (-1);
            }
        } else {
            cpu_lim = (unsigned int)rem;
            if ((double)cpu_lim < rem) {
                cpu_lim++;
            }
            if (cpu_lim < 1) {
                cpu_lim = 1;
            }
        }
    }

    syslen = GetSystemDirectoryA(system_dir, sizeof(system_dir));
    if (syslen == 0 || syslen >= sizeof(system_dir)) {
        merror("%s: ERROR: Unable to locate Windows system directory for fc.exe.", ARGV0);
        return (-1);
    }

    seechanges_to_backslashes(old_file, old_win, sizeof(old_win));
    seechanges_to_backslashes(new_file, new_win, sizeof(new_win));
    seechanges_to_backslashes(diff_file, diff_win, sizeof(diff_win));

    cmdlen = strlen(system_dir) + strlen(old_win) + strlen(new_win) + 40;
    os_malloc(cmdlen, cmdline);
    snprintf(cmdline, cmdlen, "\"%s\\fc.exe\" /n /t \"%s\" \"%s\"",
             system_dir, old_win, new_win);

    out = CreateFileA(diff_win, GENERIC_WRITE, FILE_SHARE_READ, &sa,
                      CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    nul = CreateFileA("NUL", GENERIC_READ | GENERIC_WRITE,
                      FILE_SHARE_READ | FILE_SHARE_WRITE, &sa,
                      OPEN_EXISTING, 0, NULL);
    if (out == INVALID_HANDLE_VALUE || nul == INVALID_HANDLE_VALUE) {
        merror("%s: ERROR: Unable to open diff output file '%s' (err=%lu).",
               ARGV0, diff_win, (unsigned long)GetLastError());
        goto cleanup;
    }

    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = nul;
    si.hStdOutput = out;
    si.hStdError = nul;

    job = seechanges_win_diff_job();

    SetHandleInformation(out, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
    SetHandleInformation(nul, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
    created = CreateProcessA(NULL, cmdline, NULL, NULL, TRUE,
                             CREATE_SUSPENDED | CREATE_NO_WINDOW,
                             NULL, NULL, &si, &pi);
    SetHandleInformation(out, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(nul, HANDLE_FLAG_INHERIT, 0);

    if (!created) {
        merror("%s: ERROR: Unable to start fc.exe for '%s' (err=%lu).",
               ARGV0, filename, (unsigned long)GetLastError());
        goto cleanup;
    }

    if (job != NULL && !AssignProcessToJobObject(job, pi.hProcess)) {
        CloseHandle(job);
        job = NULL;
    }

    ResumeThread(pi.hThread);

    while (WaitForSingleObject(pi.hProcess, 100) == WAIT_TIMEOUT) {
        LARGE_INTEGER written;

        if (GetFileSizeEx(out, &written) && written.QuadPart >= OS_MAXSTR) {
            truncated = 1;
        } else if (cpu_lim > 0 && (seechanges_mono_sec() - now) >= (double)cpu_lim) {
            timed_out = 1;
        } else {
            continue;
        }

        TerminateProcess(pi.hProcess, SEECHANGES_WIN_STOP_CODE);
        WaitForSingleObject(pi.hProcess, INFINITE);
        break;
    }

    GetExitCodeProcess(pi.hProcess, &exit_code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);

    elapsed = seechanges_mono_sec() - now;
    if (elapsed > 0.0) {
        win_used += elapsed;
    }

    if (timed_out && exit_code == SEECHANGES_WIN_STOP_CODE) {
        merror("%s: WARN: No diff for '%s': fc.exe exceeded "
               "syscheck.diff_max_time (%d s/min).",
               ARGV0, filename, syscheck.diff_max_time);
        rc = -1;
    } else if ((truncated && exit_code == SEECHANGES_WIN_STOP_CODE) ||
               exit_code == 0 || exit_code == 1) {
        rc = 0;
    } else {
        merror("%s: ERROR: Unable to run fc.exe on '%s' (exit=%lu).",
               ARGV0, filename, (unsigned long)exit_code);
        rc = -1;
    }

cleanup:
    if (job != NULL) {
        CloseHandle(job);
    }
    if (out != INVALID_HANDLE_VALUE) {
        CloseHandle(out);
    }
    if (nul != INVALID_HANDLE_VALUE) {
        CloseHandle(nul);
    }
    free(cmdline);
    return (rc);
}
#endif

/* Return TRUE if the file name match one of the ``nodiff`` entries.
   Return FALSE otherwise */
int is_nodiff(const char *filename){
    if (syscheck.nodiff){
        int i;
        for (i = 0; syscheck.nodiff[i] != NULL; i++){
            if (syscheck_path_under(filename, syscheck.nodiff[i])) {
                return (TRUE);
            }
        }
    }
    if (syscheck.nodiff_regex) {
        int i;
        for (i = 0; syscheck.nodiff_regex[i] != NULL; i++) {
            if (OSMatch_Execute(filename, strlen(filename),
                                syscheck.nodiff_regex[i])) {
                 return (TRUE);
            }
        }
    }
    return (FALSE);
}

/* Generate diffs alerts */
static char *gen_diff_alert(const char *diff_location, int is_fc_output)
{
    size_t n = 0;
    FILE *fp;
    char *tmp_str;
    char buf[OS_MAXSTR + 1];
    char diff_alert[OS_MAXSTR + 1];
    int truncated = 0;

    buf[OS_MAXSTR] = '\0';
    diff_alert[OS_MAXSTR] = '\0';

#ifdef WIN32
    fp = fopen(diff_location, "rb");
#else
    fp = fopen(diff_location, "r");
#endif
    if (!fp) {
        merror("%s: ERROR: Unable to generate diff alert.", ARGV0);
        return (NULL);
    }

    if (is_fc_output) {
        char *raw = NULL;
        char *adapted = NULL;
        size_t alen;

        os_calloc(OS_MAXSTR + 1, sizeof(char), raw);
        n = fread(raw, 1, OS_MAXSTR, fp);
        if (n == 0) {
            merror("%s: ERROR: Unable to generate diff alert (fread).", ARGV0);
            free(raw);
            fclose(fp);
            return (NULL);
        }
        raw[n] = '\0';
        if (!feof(fp)) {
            truncated = 1;
        }
        fclose(fp);

        adapted = seechanges_adapt_win_fc_output(raw);
        free(raw);
        if (!adapted) {
            return (NULL);
        }

        alen = strlen(adapted);
        if (alen >= 4000) {
            truncated = 1;
            n = (alen >= 4096 - 1) ? (4096 - 1) : alen;
            memcpy(buf, adapted, n);
            buf[n] = '\0';
            tmp_str = strrchr(buf, '\n');
            if (tmp_str) {
                *tmp_str = '\0';
            } else {
                buf[256] = '\0';
            }
        } else {
            memcpy(buf, adapted, alen + 1);
        }
        free(adapted);
    } else {
        n = fread(buf, 1, 4096 - 1, fp);
        if (n <= 0) {
            merror("%s: ERROR: Unable to generate diff alert (fread).", ARGV0);
            fclose(fp);
            return (NULL);
        } else if (n >= 4000) {
            truncated = 1;
            /* Clear the last newline */
            buf[n] = '\0';
            tmp_str = strrchr(buf, '\n');
            if (tmp_str) {
                *tmp_str = '\0';
            } else {
                /* Weird diff with only one large line */
                buf[256] = '\0';
            }
        } else {
            buf[n] = '\0';
        }

        if (!feof(fp)) {
            truncated = 1;
        }
        fclose(fp);
    }

    n = 0;

    /* Get up to 20 line changes */
    tmp_str = buf;

    while (tmp_str && (*tmp_str != '\0')) {
        tmp_str = strchr(tmp_str, '\n');
        if (!tmp_str) {
            break;
        } else if (n >= 19) {
            *tmp_str = '\0';
            truncated = 1;
            break;
        }
        n++;
        tmp_str++;
    }

    /* Create alert */
    snprintf(diff_alert, 4096 - 1, "%.4060s%s",
             buf, truncated ?
             "\n... diff was truncated ..." :
             "");

    return (strdup(diff_alert));
}

/* Remove a last-entry that is a symlink or already larger than the diff
 * cap. unlink() on a symlink removes the link, not its target. */
static void seechanges_reclaim_snapshot(const char *path)
{
    struct stat snap;

#ifndef WIN32
    if (lstat(path, &snap) < 0) {
        return;
    }
    if (S_ISLNK(snap.st_mode)) {
        (void)unlink(path);
        return;
    }
#else
    if (stat(path, &snap) < 0) {
        return;
    }
#endif
    if (S_ISREG(snap.st_mode) && syscheck.diff_max_size > 0 &&
            snap.st_size > 0 &&
            (size_t)snap.st_size > syscheck.diff_max_size) {
        seechanges_unlink_counted(path);
    }
}

#ifndef WIN32
/* Create or replace the snapshot without following a symlink at the
 * final path. A planted last-entry link must not be truncated. */
static FILE *seechanges_open_dest(const char *path)
{
    int fd;
    FILE *fp;

    fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0640);
    if (fd < 0 && errno == ELOOP) {
        if (unlink(path) == 0) {
            fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0640);
        }
    }
    if (fd < 0) {
        return (NULL);
    }
    fp = fdopen(fd, "w");
    if (!fp) {
        close(fd);
    }
    return (fp);
}
#endif

static int seechanges_dupfile(const char *old, const char *current)
{
    size_t n;
    FILE *fpr;
    FILE *fpw;
    unsigned char buf[2048 + 1];

    buf[2048] = '\0';

#ifndef WIN32
    /* Component walk with O_NOFOLLOW so a leaf or parent symlink cannot
     * redirect the snapshot at a root-only file (ANT-2026-2138NB95). */
    fpr = fopen_regular_nofollow(old);
#else
    fpr = fim_win_fopen(old, "rb");
#endif
    if (!fpr) {
        return (0);
    }

    if (syscheck.diff_max_size > 0) {
        struct stat srcst;

#ifndef WIN32
        if (fstat(fileno(fpr), &srcst) == 0 && srcst.st_size > 0 &&
                (size_t)srcst.st_size > syscheck.diff_max_size) {
            fclose(fpr);
            return (0);
        }
#else
        if (fim_win_stat(old, &srcst) == 0 && srcst.st_size > 0 &&
                (size_t)srcst.st_size > syscheck.diff_max_size) {
            fclose(fpr);
            return (0);
        }
#endif
    }

#ifndef WIN32
    fpw = seechanges_open_dest(current);
#else
    fpw = fopen(current, "wb");
#endif
    if (!fpw) {
        fclose(fpr);
        return (0);
    }

    n = fread(buf, 1, 2048, fpr);
#ifdef USE_MAGIC
    if (is_text(magic_cookie, buf, n) == 0) {
        goto cleanup;
    }
#endif

    {
        size_t copied = 0;

        do {
            if (n > 0) {
                copied += n;
                if (syscheck.diff_max_size > 0 && copied > syscheck.diff_max_size) {
                    fclose(fpr);
                    fclose(fpw);
                    unlink(current);
                    return (0);
                }
                if (fwrite(buf, 1, n, fpw) != n) {
                    fclose(fpr);
                    fclose(fpw);
                    unlink(current);
                    return (0);
                }
            }
        } while ((n = fread(buf, 1, 2048, fpr)) > 0);
    }

#ifdef USE_MAGIC
cleanup:
#endif
    if (fclose(fpr) == EOF) {
        fclose(fpw);
        unlink(current);
        return (0);
    }
    if (fclose(fpw) == EOF) {
        unlink(current);
        return (0);
    }
    return (1);
}

#ifndef WIN32
/* The diff store is written as root and by path name. A directory of it that
 * is a link, or where another user can replace our entries, would let that
 * user choose the files we write to.
 */
static int seechanges_safedir(const char *dir)
{
    struct stat st;

    if (lstat(dir, &st) < 0 || !S_ISDIR(st.st_mode)) {
        return (0);
    }

    if (st.st_uid != 0 && st.st_uid != geteuid()) {
        return (0);
    }

    /* DIFF_DIR_PATH is shared with the ossec group: sticky bit required */
    if ((st.st_mode & (S_IWGRP | S_IWOTH)) && !(st.st_mode & S_ISVTX)) {
        return (0);
    }

    return (1);
}
#endif

/* One last-entry per file, plus a byte cap on the whole diff store
 * (ANT-2026-4T9F7XIQ). Charge each store directory and last-entry inode a
 * fixed cost on top of snapshot bytes so empty or refused files cannot
 * exhaust inodes (ANT-2026-CC683EDW). History files from older versions are
 * removed the first time a snapshot is written. */
#define SEECHANGES_ENTRY_COST 4096

static size_t seechanges_store_used;
static int seechanges_store_scanned;

static size_t seechanges_entry_cost(const struct stat *st)
{
    size_t n = SEECHANGES_ENTRY_COST;

    if (S_ISREG(st->st_mode) && st->st_size > 0) {
        n += (size_t)st->st_size;
    }
    return (n);
}

static void seechanges_note_removed(size_t n);
static void seechanges_note_added(size_t n);
static int seechanges_quota_allow(const char *filename, size_t add, size_t drop);
static void seechanges_rmdir_parents(char *dir);

#ifdef WIN32
/* Apply a protected DACL granting full control only to LocalSystem (SY) and
 * Builtin Administrators (BA), inherited by all subdirectories and snapshot
 * files. Fails closed if the DACL cannot be set so protected source files
 * cannot be exposed to standard users on fresh installs or upgrades. */
static int seechanges_win_restrict_dir(const char *dir)
{
    PSECURITY_DESCRIPTOR sd = NULL;
    PACL dacl = NULL;
    BOOL present = FALSE;
    BOOL defaulted = FALSE;
    char win_dir[OS_MAXSTR + 1];
    DWORD err;

    if (!ConvertStringSecurityDescriptorToSecurityDescriptorA(
                "D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)",
                SDDL_REVISION_1, &sd, NULL)) {
        merror("%s: ERROR: Unable to build diff store DACL for '%s' (err=%lu).",
               ARGV0, dir, (unsigned long)GetLastError());
        return (0);
    }
    if (!GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted) || !present || !dacl) {
        LocalFree(sd);
        merror("%s: ERROR: Unable to extract diff store DACL for '%s'.", ARGV0, dir);
        return (0);
    }

    seechanges_to_backslashes(dir, win_dir, sizeof(win_dir));
    err = SetNamedSecurityInfoA(win_dir, SE_FILE_OBJECT,
                                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                                NULL, NULL, dacl, NULL);
    LocalFree(sd);
    if (err != ERROR_SUCCESS) {
        merror("%s: ERROR: Unable to restrict permissions on '%s' (err=%lu). "
               "Not using it for diffs.", ARGV0, dir, (unsigned long)err);
        return (0);
    }
    return (1);
}

static int seechanges_win_acl_ready = 0;
#endif

/* Create the missing directories of the path and check the existing ones */
static int seechanges_createpath(const char *filename, const char *orig_name, size_t file_need)
{
    char *buffer = NULL;
    char *tmpstr = NULL;
    char *newdir = NULL;
    char local_root[OS_MAXSTR + 1];
    size_t local_root_len;
    size_t missing_dirs = 0;

    snprintf(local_root, sizeof(local_root), "%s/local/", DIFF_DIR_PATH);
    local_root_len = strlen(local_root);

    os_strdup(filename, buffer);
    newdir = buffer;
    tmpstr = strchr(buffer + 1, '/');
    if (!tmpstr) {
        merror("%s: ERROR: Invalid path name: '%s'", ARGV0, filename);
        free(buffer);
        return (0);
    }

    /* Count missing directories under queue/diff/local before creating any,
     * so we can prune orphaned snapshots before mkdir() runs (ANT-2026-CED2LGMA). */
    {
        char *probe = tmpstr;
        while (probe) {
            *probe = '\0';
            if (IsDir(newdir) != 0 &&
                    strncmp(newdir, local_root, local_root_len) == 0) {
                missing_dirs++;
            }
            *probe = '/';
            probe = strchr(probe + 1, '/');
        }
        if (missing_dirs > 0 || file_need > 0) {
            seechanges_quota_prune(missing_dirs * SEECHANGES_ENTRY_COST + file_need, 0);
        }
    }

    *tmpstr = '\0';
    tmpstr++;

    while (1) {
        if (IsDir(newdir) != 0) {
            int charge_dir = (strncmp(newdir, local_root, local_root_len) == 0);

            if (charge_dir &&
                    !seechanges_quota_allow(orig_name ? orig_name : filename,
                                            SEECHANGES_ENTRY_COST, 0)) {
                seechanges_rmdir_parents(newdir);
                free(buffer);
                return (0);
            }
#ifndef WIN32
            if (mkdir(newdir, 0750) == -1)
#else
            if (mkdir(newdir) == -1)
#endif
            {
                merror(MKDIR_ERROR, ARGV0, newdir, errno, strerror(errno));
                seechanges_rmdir_parents(newdir);
                free(buffer);
                return (0);
            }
            if (charge_dir) {
                seechanges_note_added(SEECHANGES_ENTRY_COST);
            }
#ifdef WIN32
            if (strcmp(newdir, DIFF_DIR_PATH) == 0 ||
                    (strncmp(newdir, local_root, local_root_len - 1) == 0 &&
                     newdir[local_root_len - 1] == '\0')) {
                if (!seechanges_win_restrict_dir(newdir)) {
                    free(buffer);
                    return (0);
                }
            }
#endif
        } else {
#ifndef WIN32
            size_t diff_len = strlen(DIFF_DIR_PATH);

            /* Only directories at or under DIFF_DIR_PATH (exact prefix). */
            if (strncmp(newdir, DIFF_DIR_PATH, diff_len) == 0 &&
                (newdir[diff_len] == '\0' || newdir[diff_len] == '/') &&
                !seechanges_safedir(newdir)) {
                merror("%s: ERROR: '%s' must be a directory that only root can "
                       "change. Not using it for diffs.", ARGV0, newdir);
                free(buffer);
                return (0);
            }
#else
            if (!seechanges_win_acl_ready &&
                    (strcmp(newdir, DIFF_DIR_PATH) == 0 ||
                     (strncmp(newdir, local_root, local_root_len - 1) == 0 &&
                      newdir[local_root_len - 1] == '\0'))) {
                if (!seechanges_win_restrict_dir(newdir)) {
                    free(buffer);
                    return (0);
                }
            }
#endif
        }

        if (*tmpstr == '\0') {
            break;
        }

        tmpstr[-1] = '/';
        tmpstr = strchr(tmpstr, '/');
        if (!tmpstr) {
            break;
        }
        *tmpstr = '\0';
        tmpstr++;
    }

#ifdef WIN32
    seechanges_win_acl_ready = 1;
#endif
    free(buffer);
    return (1);
}

static void seechanges_note_removed(size_t n)
{
    if (!seechanges_store_scanned || n == 0) {
        return;
    }
    if (n > seechanges_store_used) {
        seechanges_store_used = 0;
    } else {
        seechanges_store_used -= n;
    }
}

static void seechanges_note_added(size_t n)
{
    if (!seechanges_store_scanned || n == 0) {
        return;
    }
    seechanges_store_used += n;
}

static void seechanges_unlink_counted(const char *path)
{
    struct stat st;
    size_t n = 0;

#ifndef WIN32
    if (lstat(path, &st) == 0 && S_ISREG(st.st_mode)) {
#else
    if (stat(path, &st) == 0 && S_ISREG(st.st_mode)) {
#endif
        n = seechanges_entry_cost(&st);
    }
    if (unlink(path) == 0) {
        seechanges_note_removed(n);
    }
}

#ifndef WIN32
/* A directory we will read or delete. Same rule as seechanges_safedir,
 * applied to an fd so a symlink cannot be swapped in after the check. */
static int seechanges_dir_trusted(const struct stat *st)
{
    if (!S_ISDIR(st->st_mode)) {
        return (0);
    }
    if (st->st_uid != 0 && st->st_uid != geteuid()) {
        return (0);
    }
    if ((st->st_mode & (S_IWGRP | S_IWOTH)) && !(st->st_mode & S_ISVTX)) {
        return (0);
    }
    return (1);
}

/* Open DIFF_DIR_PATH/local without following a symlink at local/. */
static int seechanges_open_local(void)
{
    int base;
    int local;
    struct stat st;

    base = open(DIFF_DIR_PATH, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (base < 0) {
        return (-1);
    }
    if (fstat(base, &st) < 0 || !seechanges_dir_trusted(&st)) {
        close(base);
        return (-1);
    }
    local = openat(base, "local", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    close(base);
    if (local < 0) {
        return (-1);
    }
    if (fstat(local, &st) < 0 || !seechanges_dir_trusted(&st)) {
        close(local);
        return (-1);
    }
    return (local);
}

static int seechanges_open_child(int parentfd, const char *name)
{
    int fd;
    struct stat st;

    fd = openat(parentfd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return (-1);
    }
    if (fstat(fd, &st) < 0 || !seechanges_dir_trusted(&st)) {
        close(fd);
        return (-1);
    }
    return (fd);
}

/* Remove name from parentfd. Symlinks are unlinked, not followed.
 * Returns the size of regular files actually unlinked. */
static size_t seechanges_rmtree_at(int parentfd, const char *name, int depth)
{
    int fd;
    int walkfd;
    DIR *dp;
    struct dirent *ent;
    struct stat st;
    size_t bytes = 0;

    if (depth > 256 || name[0] == '\0' || strchr(name, '/') != NULL) {
        return (0);
    }
    if (fstatat(parentfd, name, &st, AT_SYMLINK_NOFOLLOW) < 0) {
        return (0);
    }
    if (!S_ISDIR(st.st_mode)) {
        size_t n = 0;

        if (S_ISREG(st.st_mode)) {
            n = seechanges_entry_cost(&st);
        }
        if (unlinkat(parentfd, name, 0) == 0) {
            return (n);
        }
        return (0);
    }

    fd = seechanges_open_child(parentfd, name);
    if (fd < 0) {
        return (0);
    }
    walkfd = dup(fd);
    if (walkfd < 0) {
        close(fd);
        return (0);
    }
    dp = fdopendir(walkfd);
    if (!dp) {
        close(walkfd);
        close(fd);
        return (0);
    }
    while ((ent = readdir(dp)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
            continue;
        }
        bytes += seechanges_rmtree_at(fd, ent->d_name, depth + 1);
    }
    closedir(dp);
    close(fd);
    if (unlinkat(parentfd, name, AT_REMOVEDIR) == 0) {
        bytes += SEECHANGES_ENTRY_COST;
    }
    return (bytes);
}

/* dir is the snapshot directory. The leaf is already gone; climb from
 * its parent and stop at queue/diff/local. */
static void seechanges_rmdir_parents(char *dir)
{
    char root[OS_MAXSTR + 1];
    size_t root_len;
    char *slash;

    snprintf(root, OS_MAXSTR, "%s/local", DIFF_DIR_PATH);
    root_len = strlen(root);
    slash = strrchr(dir, '/');
    if (!slash) {
        return;
    }
    *slash = '\0';
    for (;;) {
        if (strlen(dir) <= root_len) {
            break;
        }
        if (rmdir(dir) < 0) {
            break;
        }
        seechanges_note_removed(SEECHANGES_ENTRY_COST);
        slash = strrchr(dir, '/');
        if (!slash) {
            break;
        }
        *slash = '\0';
    }
}

static void seechanges_scan_at(int dirfd, char *live, size_t live_sz,
                               size_t live_len, int depth)
{
    int walkfd;
    DIR *dp;
    struct dirent *ent;

    if (depth > 256) {
        return;
    }
    walkfd = dup(dirfd);
    if (walkfd < 0) {
        return;
    }
    dp = fdopendir(walkfd);
    if (!dp) {
        close(walkfd);
        return;
    }
    while ((ent = readdir(dp)) != NULL) {
        struct stat st;
        size_t namelen;

        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
            continue;
        }
        if (strchr(ent->d_name, '/') != NULL) {
            continue;
        }
        if (fstatat(dirfd, ent->d_name, &st, AT_SYMLINK_NOFOLLOW) < 0 ||
                S_ISLNK(st.st_mode)) {
            continue;
        }
        if (S_ISDIR(st.st_mode)) {
            int child;
            size_t next_len;
            int missing;

            child = seechanges_open_child(dirfd, ent->d_name);
            if (child < 0) {
                continue;
            }
            namelen = strlen(ent->d_name);
            if (live_len + 1 + namelen >= live_sz) {
                close(child);
                continue;
            }
            live[live_len] = '/';
            memcpy(live + live_len + 1, ent->d_name, namelen + 1);
            next_len = live_len + 1 + namelen;
            missing = (lstat(live, &st) < 0 &&
                       (errno == ENOENT || errno == ENOTDIR || errno == ELOOP));
            if (missing) {
                close(child);
                (void)seechanges_rmtree_at(dirfd, ent->d_name, depth + 1);
            } else {
                seechanges_scan_at(child, live, live_sz, next_len, depth + 1);
                close(child);
                /* Drop empty directories left behind by older versions or
                 * refused snapshots; count surviving ones toward quota. */
                if (unlinkat(dirfd, ent->d_name, AT_REMOVEDIR) != 0) {
                    seechanges_store_used += SEECHANGES_ENTRY_COST;
                }
            }
            live[live_len] = '\0';
            continue;
        }
        if (strncmp(ent->d_name, "state.", 6) == 0 ||
                strncmp(ent->d_name, "diff.", 5) == 0) {
            (void)unlinkat(dirfd, ent->d_name, 0);
            continue;
        }
        if (strcmp(ent->d_name, DIFF_LAST_FILE) == 0 &&
                S_ISREG(st.st_mode)) {
            /* A snapshot taken before the per-file cap must not sit in the
             * quota forever. The next change of that path starts clean. */
            if (syscheck.diff_max_size > 0 && st.st_size > 0 &&
                    (size_t)st.st_size > syscheck.diff_max_size) {
                (void)unlinkat(dirfd, ent->d_name, 0);
                continue;
            }
            seechanges_store_used += seechanges_entry_cost(&st);
        }
    }
    closedir(dp);
}
#else
/* Remove a single hash directory under DIFF_DIR_PATH/local/ and all files inside. */
static size_t seechanges_win_rmtree(const char *dir)
{
    DIR *dp;
    struct dirent *ent;
    char child[OS_MAXSTR + 1];
    struct stat st;
    size_t bytes = 0;

    dp = opendir(dir);
    if (!dp) {
        return (0);
    }
    while ((ent = readdir(dp)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
            continue;
        }
        if (snprintf(child, sizeof(child), "%s/%s", dir, ent->d_name) >= (int)sizeof(child)) {
            continue;
        }
        if (stat(child, &st) == 0 && S_ISREG(st.st_mode)) {
            size_t n = seechanges_entry_cost(&st);
            if (unlink(child) == 0) {
                bytes += n;
            }
        }
    }
    closedir(dp);
    if (rmdir(dir) == 0) {
        bytes += SEECHANGES_ENTRY_COST;
    }
    return (bytes);
}

static void seechanges_rmdir_parents(char *dir)
{
    char root[OS_MAXSTR + 1];
    size_t root_len;
    char *slash;

    snprintf(root, OS_MAXSTR, "%s/local", DIFF_DIR_PATH);
    root_len = strlen(root);
    slash = strrchr(dir, '/');
    if (!slash) {
        return;
    }
    *slash = '\0';
    for (;;) {
        if (strlen(dir) <= root_len) {
            break;
        }
        if (rmdir(dir) < 0) {
            break;
        }
        seechanges_note_removed(SEECHANGES_ENTRY_COST);
        slash = strrchr(dir, '/');
        if (!slash) {
            break;
        }
        *slash = '\0';
    }
}

static void seechanges_win_scan_local(void)
{
    char local_dir[OS_MAXSTR + 1];
    char entry_dir[OS_MAXSTR + 1];
    char file_path[OS_MAXSTR + 1];
    DIR *dp;
    struct dirent *ent;

    snprintf(local_dir, sizeof(local_dir), "%s/local", DIFF_DIR_PATH);
    dp = opendir(local_dir);
    if (!dp) {
        return;
    }
    while ((ent = readdir(dp)) != NULL) {
        DIR *sub;
        struct dirent *fent;
        struct stat st;

        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
            continue;
        }
        if (snprintf(entry_dir, sizeof(entry_dir), "%s/%s",
                     local_dir, ent->d_name) >= (int)sizeof(entry_dir)) {
            continue;
        }
        if (stat(entry_dir, &st) < 0 || !S_ISDIR(st.st_mode)) {
            continue;
        }
        sub = opendir(entry_dir);
        if (!sub) {
            continue;
        }
        while ((fent = readdir(sub)) != NULL) {
            if (strcmp(fent->d_name, ".") == 0 || strcmp(fent->d_name, "..") == 0) {
                continue;
            }
            if (snprintf(file_path, sizeof(file_path), "%s/%s",
                         entry_dir, fent->d_name) >= (int)sizeof(file_path)) {
                continue;
            }
            if (strncmp(fent->d_name, "state.", 6) == 0 ||
                    strncmp(fent->d_name, "diff.", 5) == 0) {
                (void)unlink(file_path);
                continue;
            }
            if (strcmp(fent->d_name, DIFF_LAST_FILE) == 0 &&
                    stat(file_path, &st) == 0 && S_ISREG(st.st_mode)) {
                if (syscheck.diff_max_size > 0 && st.st_size > 0 &&
                        (size_t)st.st_size > syscheck.diff_max_size) {
                    (void)unlink(file_path);
                    continue;
                }
                seechanges_store_used += seechanges_entry_cost(&st);
            }
        }
        closedir(sub);
        if (rmdir(entry_dir) != 0) {
            seechanges_store_used += SEECHANGES_ENTRY_COST;
        }
    }
    closedir(dp);
}
#endif

static void seechanges_ensure_store(void)
{
    if (seechanges_store_scanned) {
        return;
    }
    seechanges_store_used = 0;
#ifndef WIN32
    {
        int fd;
        char live[OS_MAXSTR + 1];

        live[0] = '\0';
        fd = seechanges_open_local();
        if (fd >= 0) {
            seechanges_scan_at(fd, live, sizeof(live), 0, 0);
            close(fd);
        }
    }
#else
    seechanges_win_scan_local();
#endif
    seechanges_store_scanned = 1;
}

static size_t seechanges_snapshot_size(const char *path)
{
    struct stat st;

#ifndef WIN32
    if (lstat(path, &st) == 0 && S_ISREG(st.st_mode)) {
#else
    if (stat(path, &st) == 0 && S_ISREG(st.st_mode)) {
#endif
        return (seechanges_entry_cost(&st));
    }
    return (0);
}

#ifndef SEECHANGES_PRUNE_WAIT
#define SEECHANGES_PRUNE_WAIT 60
#endif

static time_t seechanges_last_prune = 0;

static int seechanges_quota_fits(size_t add, size_t drop)
{
    size_t base;
    size_t next;

    if (syscheck.diff_quota_size == 0) {
        return (1);
    }
    if (drop > seechanges_store_used) {
        drop = seechanges_store_used;
    }
    base = seechanges_store_used - drop;
    next = base + add;
    if (next < base || next > syscheck.diff_quota_size) {
        return (0);
    }
    return (1);
}

/* Re-walk the diff store when quota is tight so snapshots of deleted or
 * renamed-away files are reclaimed without waiting for a daemon restart
 * (ANT-2026-CED2LGMA). Rate-limited to once per SEECHANGES_PRUNE_WAIT s.
 */
static void seechanges_quota_prune(size_t add, size_t drop)
{
    time_t now;

    seechanges_ensure_store();
    if (seechanges_quota_fits(add, drop)) {
        return;
    }
    now = time(NULL);
    if (seechanges_last_prune != 0 &&
            now >= seechanges_last_prune &&
            (now - seechanges_last_prune) < SEECHANGES_PRUNE_WAIT) {
        return;
    }
    seechanges_last_prune = now;
    seechanges_store_scanned = 0;
    seechanges_ensure_store();
}

static int seechanges_quota_allow(const char *filename, size_t add, size_t drop)
{
    seechanges_ensure_store();
    if (!seechanges_quota_fits(add, drop)) {
        merror("%s: WARN: '%s' would exceed syscheck.diff_quota_size. "
               "Not copying it.", ARGV0, filename);
        return (0);
    }
    return (1);
}

static void seechanges_drop_replaced(const char *state_path, const char *diff_path,
                                     size_t old_sz, size_t new_sz)
{
    struct stat st;

    /* Leave old_sz in the counter when the state file is still on disk. */
#ifndef WIN32
    if (lstat(state_path, &st) == 0 && unlink(state_path) == 0) {
#else
    if (stat(state_path, &st) == 0 && unlink(state_path) == 0) {
#endif
        seechanges_note_removed(old_sz);
    }
#ifndef WIN32
    if (lstat(diff_path, &st) == 0) {
#else
    if (stat(diff_path, &st) == 0) {
#endif
        size_t n = 0;

        if (S_ISREG(st.st_mode)) {
            n = seechanges_entry_cost(&st);
        }
        if (unlink(diff_path) != 0 && n > 0) {
            seechanges_note_added(n);
        }
    }
    seechanges_note_added(new_sz);
}

#ifndef WIN32
/* A symlink target is resolved against the directory that holds the link.
 * Store paths are relative when DEFAULTDIR is, so hand diff(1) an absolute
 * target or the redirect lands under tmp/. */
static void seechanges_abs_path(const char *in, char *out, size_t outsz)
{
    char cwd[PATH_MAX];

    if (in[0] == '/') {
        snprintf(out, outsz, "%s", in);
        return;
    }
    if (getcwd(cwd, sizeof(cwd)) == NULL) {
        snprintf(out, outsz, "%s", in);
        return;
    }
    if (in[0] == '.' && in[1] == '/') {
        in += 2;
    }
    snprintf(out, outsz, "%s/%s", cwd, in);
}
#endif

void seechanges_delfile(const char *filename)
{
#ifndef WIN32
    char relbuf[OS_MAXSTR + 1];
    char dir[OS_MAXSTR + 1];
    const char *rel;
    char *cursor;
    char *slash;
    char *leaf;
    int fd;
    int next;
    size_t removed;

    /* The store mirrors the path as written. Refuse relative paths or any ".."
     * component so the walk cannot climb out of queue/diff/local and unlink
     * files in the live tree (ANT-2026-CLIYE9XN). */
    if (filename[0] != '/' || w_ref_parent_folder(filename)) {
        return;
    }
    rel = filename + 1;
    if (rel[0] == '\0') {
        return;
    }
    if (snprintf(relbuf, sizeof(relbuf), "%s", rel) >= (int)sizeof(relbuf)) {
        return;
    }
    fd = seechanges_open_local();
    if (fd < 0) {
        return;
    }

    leaf = strrchr(relbuf, '/');
    if (leaf != NULL) {
        *leaf = '\0';
        leaf++;
        cursor = relbuf;
        while ((slash = strchr(cursor, '/')) != NULL) {
            *slash = '\0';
            next = seechanges_open_child(fd, cursor);
            close(fd);
            if (next < 0) {
                return;
            }
            fd = next;
            cursor = slash + 1;
        }
        next = seechanges_open_child(fd, cursor);
        close(fd);
        if (next < 0) {
            return;
        }
        fd = next;
    } else {
        leaf = relbuf;
    }

    removed = seechanges_rmtree_at(fd, leaf, 0);
    close(fd);
    seechanges_note_removed(removed);
    snprintf(dir, OS_MAXSTR, "%s/local/%s", DIFF_DIR_PATH, rel);
    seechanges_rmdir_parents(dir);
#else
    os_sha256 key;
    char dir[OS_MAXSTR + 1];
    size_t removed;

    if (!seechanges_win_path_key(filename, key)) {
        return;
    }
    snprintf(dir, OS_MAXSTR, "%s/local/%s", DIFF_DIR_PATH, key);
    removed = seechanges_win_rmtree(dir);
    seechanges_note_removed(removed);
#endif
}

struct _seechanges_txn {
    char *old_location;
    char *tmp_location;
    size_t old_sz;
    size_t new_sz;
};

void seechanges_txn_commit(seechanges_txn_t *txn)
{
    struct stat st;

    if (!txn) {
        return;
    }
#ifndef WIN32
    if (lstat(txn->tmp_location, &st) == 0 && unlink(txn->tmp_location) == 0) {
#else
    if (stat(txn->tmp_location, &st) == 0 && unlink(txn->tmp_location) == 0) {
#endif
        seechanges_note_removed(txn->old_sz);
    }
    seechanges_note_added(txn->new_sz);
    free(txn->old_location);
    free(txn->tmp_location);
    free(txn);
}

void seechanges_txn_rollback(seechanges_txn_t *txn)
{
    if (!txn) {
        return;
    }
    (void)unlink(txn->old_location);
    if (rename(txn->tmp_location, txn->old_location) < 0) {
        merror("%s: ERROR: Unable to restore %s after failed delivery: %s",
               ARGV0, txn->old_location, strerror(errno));
        seechanges_unlink_counted(txn->tmp_location);
    }
    free(txn->old_location);
    free(txn->tmp_location);
    free(txn);
}

/* Check if the file has changed */
char *seechanges_addfile_txn(const char *filename, seechanges_txn_t **txn_out)
{
    time_t old_date_of_change;
    time_t new_date_of_change;
    char old_location[OS_MAXSTR + 1];
    char tmp_location[OS_MAXSTR + 1];
    char diff_location[OS_MAXSTR + 1];
#ifndef WIN32
    char old_tmp[OS_MAXSTR + 1];
    char new_tmp[OS_MAXSTR + 1];
    char diff_tmp[OS_MAXSTR + 1];
    char diff_cmd[OS_MAXSTR + 1];
#else
    os_sha256 win_key;
    DWORD win_attrs;
    int is_fc_output = 0;
#endif
    os_sha256 sha256_old;
    os_sha256 sha256_new;
    int status = -1;
    int replaced = 0;
    size_t old_sz = 0;
    size_t new_sz = 0;
    struct stat statbuf;
    char *alert = NULL;

    if (txn_out) {
        *txn_out = NULL;
    }

#ifndef WIN32
    /* Same as seechanges_delfile(): the snapshot path is built from
     * filename + 1, so a relative path or ".." component could place it
     * outside queue/diff/local (ANT-2026-CLIYE9XN). */
    if (filename[0] != '/' || w_ref_parent_folder(filename)) {
        merror("%s: WARN: '%s' is not an absolute safe path. Not using it for diffs.",
               ARGV0, filename);
        return (NULL);
    }

    /* Refuse a leaf symlink (lstat). Parent-component symlinks are still
     * followed by lstat/stat; those are refused when hashing and copying
     * via fopen_regular_nofollow() (ANT-2026-2138NB95). FIFO / device
     * refusal remains in the open helper (ANT-2026-KZAJSOET).
     */
    if (lstat(filename, &statbuf) < 0 || !S_ISREG(statbuf.st_mode)) {
        debug1("%s: DEBUG: Not a regular file, no diff for '%s'.", ARGV0, filename);
        return (NULL);
    }
#else
    if (!seechanges_win_path_key(filename, win_key)) {
        merror("%s: WARN: '%s' is not an absolute safe path. Not using it for diffs.",
               ARGV0, filename);
        return (NULL);
    }

    win_attrs = fim_win_get_file_attributes(filename);
    if (win_attrs == INVALID_FILE_ATTRIBUTES ||
            (win_attrs & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT |
                          FILE_ATTRIBUTE_OFFLINE | FILE_ATTRIBUTE_DEVICE)) != 0) {
        debug1("%s: DEBUG: Not a regular local file, no diff for '%s'.", ARGV0, filename);
        return (NULL);
    }

    if (fim_win_stat(filename, &statbuf) < 0 || !S_ISREG(statbuf.st_mode)) {
        debug1("%s: DEBUG: Not a regular file, no diff for '%s'.", ARGV0, filename);
        return (NULL);
    }
#endif

    old_location[OS_MAXSTR] = '\0';
    tmp_location[OS_MAXSTR] = '\0';
    diff_location[OS_MAXSTR] = '\0';
#ifndef WIN32
    old_tmp[OS_MAXSTR] = '\0';
    new_tmp[OS_MAXSTR] = '\0';
    diff_tmp[OS_MAXSTR] = '\0';
    diff_cmd[OS_MAXSTR] = '\0';
#endif
    sha256_new[0] = '\0';
    sha256_old[0] = '\0';

#ifndef WIN32
    snprintf(
        old_location,
        OS_MAXSTR,
        "%s/local/%s/%s",
        DIFF_DIR_PATH,
        filename + 1,
        DIFF_LAST_FILE
    );
#else
    snprintf(
        old_location,
        OS_MAXSTR,
        "%s/local/%s/%s",
        DIFF_DIR_PATH,
        win_key,
        DIFF_LAST_FILE
    );
#endif

    /* Everything below writes to the store by path name: make sure it is ours first */
    seechanges_ensure_store();
    if (!seechanges_createpath(old_location, filename,
                               seechanges_entry_cost(&statbuf))) {
        return (NULL);
    }

    /* Diff copies use a smaller cap than checksums, so one sparse file
     * cannot write a gigabyte of zeros into queue/diff (ANT-2026-J8XF7LCX).
     * st_size 0 still reaches the copy loop, which counts bytes.
     * Drop an already-expanded snapshot so a pre-cap copy does not stay
     * on disk while the live file remains over the limit. */
    if (syscheck.diff_max_size > 0 && statbuf.st_size > 0 &&
            (size_t)statbuf.st_size > syscheck.diff_max_size) {
        seechanges_reclaim_snapshot(old_location);
        seechanges_rmdir_parents(old_location);
        debug1("%s: DEBUG: '%s' is over the diff size limit.", ARGV0, filename);
        return (NULL);
    }

    /* Hash the stored snapshot with the same byte cap. A last-entry
     * written before the cap (or a sparse one) must not be read to EOF. */
#ifndef WIN32
    if (OS_SHA256_File_nofollow_max(old_location, sha256_old, OS_BINARY,
                                    syscheck.diff_max_size) != 0) {
#else
    if (OS_SHA256_File_max(old_location, sha256_old, OS_BINARY,
                           syscheck.diff_max_size) != 0) {
#endif
        if (errno == EFBIG) {
            /* Drop the oversized snapshot so the next scan does not
             * re-read it up to the cap. A st_size of 0 would not match
             * the reclaim size check, so unlink here as well. */
            seechanges_unlink_counted(old_location);
        } else {
            /* Symlink last-entry (ELOOP): remove the link before the
             * copy, which must not truncate the link target. */
            seechanges_reclaim_snapshot(old_location);
        }
        if (!seechanges_quota_allow(filename, seechanges_entry_cost(&statbuf), 0)) {
            seechanges_rmdir_parents(old_location);
            return (NULL);
        }
        if (seechanges_dupfile(filename, old_location) != 1) {
            merror("%s: ERROR: Unable to create snapshot for %s", ARGV0, filename);
            seechanges_rmdir_parents(old_location);
            return (NULL);
        }
        /* Book the bytes actually written. The file can grow during the copy. */
        new_sz = seechanges_snapshot_size(old_location);
        if (!seechanges_quota_allow(filename, new_sz, 0)) {
            (void)unlink(old_location);
            seechanges_rmdir_parents(old_location);
            return (NULL);
        }
        seechanges_note_added(new_sz);
        return (NULL);
    }

    /* Hash the live path the same way we snapshot it (nofollow). */
#ifndef WIN32
    if (OS_SHA256_File_nofollow_max(filename, sha256_new, OS_BINARY,
                                    syscheck.diff_max_size) != 0) {
#else
    if (OS_SHA256_File_max(filename, sha256_new, OS_BINARY,
                           syscheck.diff_max_size) != 0) {
#endif
        if (errno == EFBIG) {
            merror("%s: ERROR: '%s' is over the diff size limit.",
                   ARGV0, filename);
        }
        return (NULL);
    }

    /* If they match, keep the old file and remove the new */
    if (strcmp(sha256_new, sha256_old) == 0) {
        return (NULL);
    }

    /* Save the old file at timestamp and rename new to last */
    old_date_of_change = File_DateofChange(old_location);
    {
        struct stat oldst;

#ifndef WIN32
        if (lstat(old_location, &oldst) == 0 && S_ISREG(oldst.st_mode)) {
#else
        if (stat(old_location, &oldst) == 0 && S_ISREG(oldst.st_mode)) {
#endif
            old_sz = seechanges_entry_cost(&oldst);
        }
    }
    seechanges_quota_prune(seechanges_entry_cost(&statbuf), old_sz);
    if (!seechanges_quota_allow(filename, seechanges_entry_cost(&statbuf), old_sz)) {
        return (NULL);
    }

#ifndef WIN32
    snprintf(
        tmp_location,
        OS_MAXSTR,
        "%s/local/%s/state.%d",
        DIFF_DIR_PATH,
        filename + 1,
        (int)old_date_of_change
    );
#else
    snprintf(
        tmp_location,
        OS_MAXSTR,
        "%s/local/%s/state.%d",
        DIFF_DIR_PATH,
        win_key,
        (int)old_date_of_change
    );
    (void)unlink(tmp_location);
#endif

    if (rename(old_location, tmp_location) < 0) {
        merror("%s: ERROR rename of %s failed: %s", ARGV0, old_location, strerror(errno));
        return (NULL);
    }

    if (seechanges_dupfile(filename, old_location) != 1) {
        merror("%s: ERROR: Unable to create snapshot for %s", ARGV0, filename);
        /* Restore last-entry so a nofollow refusal does not strand the store.
         * If the rename back fails, drop the stranded state file so the
         * quota counter does not keep counting it. */
#ifdef WIN32
        (void)unlink(old_location);
#endif
        if (rename(tmp_location, old_location) < 0) {
            merror("%s: ERROR: Unable to restore %s after failed snapshot: %s",
                   ARGV0, old_location, strerror(errno));
            seechanges_unlink_counted(tmp_location);
        }
        return (NULL);
    }
    new_sz = seechanges_snapshot_size(old_location);
    if (!seechanges_quota_allow(filename, new_sz, old_sz)) {
        (void)unlink(old_location);
        if (rename(tmp_location, old_location) < 0) {
            merror("%s: ERROR: Unable to restore %s after quota refusal: %s",
                   ARGV0, old_location, strerror(errno));
            seechanges_unlink_counted(tmp_location);
        }
        return (NULL);
    }
    replaced = 1;

    new_date_of_change = File_DateofChange(old_location);

#ifndef WIN32
    /* Create file names. They end up on the diff command line, which every
     * local user can read in the process list, so they must not be derived
     * from the file content (the sha256 sums). The process id is enough to
     * keep them unique: only this daemon creates entries in the tmp dir.
     */
    snprintf(
        old_tmp,
        OS_MAXSTR,
        "%s/%s/syscheck-changes-%d-old",
        DEFAULTDIR,
        TMP_DIR,
        (int)getpid()
    );

    snprintf(
        new_tmp,
        OS_MAXSTR,
        "%s/%s/syscheck-changes-%d-new",
        DEFAULTDIR,
        TMP_DIR,
        (int)getpid()
    );

    snprintf(
        diff_tmp,
        OS_MAXSTR,
        "%s/%s/syscheck-changes-%d-diff",
        DEFAULTDIR,
        TMP_DIR,
        (int)getpid()
    );

    /* Remove leftovers of a killed process that had the same pid */
    unlink(old_tmp);
    unlink(new_tmp);
    unlink(diff_tmp);

    /* Create diff location */
    snprintf(
        diff_location,
        OS_MAXSTR,
        "%s/local/%s/diff.%d",
        DIFF_DIR_PATH,
        filename + 1,
        (int)new_date_of_change
    );

    /* Create symlinks. Targets must be absolute: a relative target is
     * resolved against tmp/, not the process cwd. */
    {
        char abs_old[OS_MAXSTR + 1];
        char abs_new[OS_MAXSTR + 1];
        char abs_diff[OS_MAXSTR + 1];

        seechanges_abs_path(old_location, abs_old, sizeof(abs_old));
        seechanges_abs_path(tmp_location, abs_new, sizeof(abs_new));
        seechanges_abs_path(diff_location, abs_diff, sizeof(abs_diff));

        if (symlink(abs_old, old_tmp) == -1) {
            merror(LINK_ERROR, ARGV0, abs_old, old_tmp, errno, strerror(errno));
            goto cleanup;
        }

        if (symlink(abs_new, new_tmp) == -1) {
            merror(LINK_ERROR, ARGV0, abs_new, new_tmp, errno, strerror(errno));
            goto cleanup;
        }

        if (symlink(abs_diff, diff_tmp) == -1) {
            merror(LINK_ERROR, ARGV0, abs_diff, diff_tmp, errno, strerror(errno));
            goto cleanup;
        }
    }
#else
    snprintf(
        diff_location,
        OS_MAXSTR,
        "%s/local/%s/diff.%d",
        DIFF_DIR_PATH,
        win_key,
        (int)new_date_of_change
    );
#endif

    if (is_nodiff(filename)) {
        /* Dont leak sensible data with a diff hanging around */
        FILE *fdiff;
        char *nodiff_message = "<Diff truncated because nodiff option>";
        fdiff = fopen(diff_location, "w");
        if (!fdiff) {
            merror("%s: ERROR: Unable to open file for writing `%s`", ARGV0, diff_location);
            goto cleanup;
        }
        fwrite(nodiff_message, strlen(nodiff_message) + 1, 1, fdiff);
        fclose(fdiff);
        /* Success */
        status = 0;
    } else {
        /* OK, run diff / fc.exe with per-minute time budget (ANT-2026-VQ0DF7OJ) */
#ifndef WIN32
        (void)diff_cmd;
        if (seechanges_run_diff(filename, new_tmp, old_tmp, diff_tmp) != 0) {
            goto cleanup;
        }
#else
        if (seechanges_run_diff(filename, tmp_location, old_location, diff_location) != 0) {
            goto cleanup;
        }
        is_fc_output = 1;
#endif

        /* Success */
        status = 0;
    }

cleanup:
#ifndef WIN32
    if ((unlink(old_tmp)) < 0) {
        merror("%s: ERROR: Unable to unlink %s (old_tmp): %s", ARGV0, old_tmp, strerror(errno));
    }
    if ((unlink(new_tmp)) < 0) {
        merror("%s: ERROR: Unable to unlink %s (new_tmp): %s", ARGV0, new_tmp, strerror(errno));
    }
    if ((unlink(diff_tmp)) < 0) {
        merror("%s: ERROR: Unable to unlink %s (diff_tmp): %s", ARGV0, diff_tmp, strerror(errno));
    }
#endif

    if (status == 0) {
#ifndef WIN32
        alert = gen_diff_alert(diff_location, 0);
#else
        alert = gen_diff_alert(diff_location, is_fc_output);
#endif
    }
    /* Keep only last-entry. When the caller passed txn_out and a diff alert
     * was produced, keep state.* until the caller commits or rolls back
     * after send_syscheck_msg() so a transient send failure does not lose
     * the content diff on retry. diff.* is always removed immediately. */
    if (replaced) {
        if (txn_out && alert) {
            struct stat dst;
            seechanges_txn_t *txn = NULL;

#ifndef WIN32
            if (lstat(diff_location, &dst) == 0) {
#else
            if (stat(diff_location, &dst) == 0) {
#endif
                size_t dn = S_ISREG(dst.st_mode) ? seechanges_entry_cost(&dst) : 0;
                if (unlink(diff_location) != 0 && dn > 0) {
                    seechanges_note_added(dn);
                }
            }
            os_calloc(1, sizeof(*txn), txn);
            os_strdup(old_location, txn->old_location);
            os_strdup(tmp_location, txn->tmp_location);
            txn->old_sz = old_sz;
            txn->new_sz = new_sz;
            *txn_out = txn;
        } else {
            seechanges_drop_replaced(tmp_location, diff_location, old_sz, new_sz);
        }
    }
    return (alert);
}

char *seechanges_addfile(const char *filename)
{
    return (seechanges_addfile_txn(filename, NULL));
}
