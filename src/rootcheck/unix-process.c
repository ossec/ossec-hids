/* Copyright (C) 2009 Trend Micro Inc.
 * All right reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#include "shared.h"
#include "rootcheck.h"


#ifndef WIN32

#include <time.h>

/* One captured line. netstat -an lines are far shorter than this. */
#define RK_EXEC_LINE 4096

/* A ps(1) that returns in under this many milliseconds is the normal
 * case and does not spend the per-scan budget. A stall does, including
 * the ones that return just after the threshold (ANT-2026-A2E6NWZB).
 */
#define RK_PS_FREE_MS 200

/* ps or netstat left behind in uninterruptible sleep. Nothing else is
 * started until it has gone: waitpid on a D-state child does not return.
 */
static pid_t rk_stuck_child = 0;

int rk_ps_left_ms = RK_PS_BUDGET_MS;

void rk_ps_budget_reset(void)
{
    rk_ps_left_ms = RK_PS_BUDGET_MS;
}

static long long rk_mono_ms(void)
{
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) < 0) {
        return (-1);
    }
    return ((long long)ts.tv_sec * 1000) + (ts.tv_nsec / 1000000);
}

static void rk_sleep_ms(int ms)
{
    struct timeval tv;

    if (ms <= 0) {
        return;
    }
    tv.tv_sec = ms / 1000;
    tv.tv_usec = (ms % 1000) * 1000;
    (void)select(0, NULL, NULL, NULL, &tv);
}

static void rk_reap_stuck(void)
{
    int status;

    if (rk_stuck_child <= 0) {
        return;
    }
    if (waitpid(rk_stuck_child, &status, WNOHANG) == 0) {
        return;
    }
    rk_stuck_child = 0;
}

static void rk_take_bytes(char *acc, size_t *acc_n,
                          char *out, size_t *got, size_t out_size,
                          const char *buf, ssize_t n,
                          void (*on_line)(const char *line, void *ctx),
                          void *ctx)
{
    ssize_t i;

    for (i = 0; i < n; i++) {
        char c = buf[i];

        if (out != NULL && *got + 1 < out_size) {
            out[*got] = c;
            (*got)++;
            out[*got] = '\0';
        }
        if (c == '\n' || *acc_n + 1 >= RK_EXEC_LINE) {
            acc[*acc_n] = '\0';
            if (on_line != NULL && acc[0] != '\0') {
                on_line(acc, ctx);
            }
            *acc_n = 0;
            if (c == '\n') {
                continue;
            }
        }
        if (c != '\n' && *acc_n + 1 < RK_EXEC_LINE) {
            acc[*acc_n] = c;
            (*acc_n)++;
        }
    }
}

/* Run argv[0] with no shell. timeout_ms bounds this one process.
 * Returns 0 if it exited, -1 if it was killed or a previous child is
 * still stuck, -2 if it could not be started. *status is the wait
 * status when the return is 0.
 */
static int rk_fork_read(char *const argv[], int timeout_ms,
                        char *out, size_t out_size,
                        void (*on_line)(const char *line, void *ctx),
                        void *ctx, int *elapsed_ms, int *status)
{
    int pipefd[2];
    int child_status = 0;
    int reaped = 0;
    int eof = 0;
    pid_t child;
    size_t got = 0;
    size_t acc_n = 0;
    char acc[RK_EXEC_LINE];
    long long start;
    long long deadline;

    if (elapsed_ms) {
        *elapsed_ms = 0;
    }
    if (out != NULL && out_size > 0) {
        out[0] = '\0';
    }
    if (argv == NULL || argv[0] == NULL || timeout_ms <= 0) {
        return (-1);
    }

    rk_reap_stuck();
    if (rk_stuck_child > 0) {
        return (-1);
    }

    if (pipe(pipefd) < 0) {
        return (-2);
    }

    child = fork();
    if (child < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        return (-2);
    }
    if (child == 0) {
        int devnull;

        if (dup2(pipefd[1], STDOUT_FILENO) < 0) {
            _exit(127);
        }
        if (pipefd[1] != STDOUT_FILENO) {
            close(pipefd[1]);
        }
        close(pipefd[0]);

        devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            (void)dup2(devnull, STDIN_FILENO);
            (void)dup2(devnull, STDERR_FILENO);
            if (devnull > STDERR_FILENO) {
                close(devnull);
            }
        }
        execv(argv[0], argv);
        _exit(127);
    }

    close(pipefd[1]);
    (void)fcntl(pipefd[0], F_SETFL, O_NONBLOCK);

    start = rk_mono_ms();
    if (start < 0) {
        kill(child, SIGKILL);
        deadline = 0;
    } else {
        deadline = start + timeout_ms;
    }

    while (!reaped && start >= 0) {
        long long now = rk_mono_ms();
        long long left;
        fd_set fds;
        struct timeval tv;
        char buf[512];
        ssize_t n;
        int sel;

        if (now < 0 || now >= deadline) {
            break;
        }
        left = deadline - now;

        if (eof) {
            if (waitpid(child, &child_status, WNOHANG) > 0) {
                reaped = 1;
                break;
            }
            rk_sleep_ms(left > 100 ? 100 : (int)left);
            continue;
        }

        FD_ZERO(&fds);
        FD_SET(pipefd[0], &fds);
        tv.tv_sec = (time_t)(left / 1000);
        tv.tv_usec = (suseconds_t)((left % 1000) * 1000);
        sel = select(pipefd[0] + 1, &fds, NULL, NULL, &tv);
        if (sel < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (sel == 0) {
            continue;
        }

        n = read(pipefd[0], buf, sizeof(buf));
        if (n > 0) {
            rk_take_bytes(acc, &acc_n, out, &got, out_size, buf, n,
                          on_line, ctx);
            continue;
        }
        if (n == 0) {
            eof = 1;
            continue;
        }
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
            continue;
        }
        break;
    }

    close(pipefd[0]);

    if (acc_n > 0 && on_line != NULL) {
        acc[acc_n] = '\0';
        on_line(acc, ctx);
    }

    if (!reaped && waitpid(child, &child_status, WNOHANG) > 0) {
        reaped = 1;
    }
    if (!reaped) {
        int spins = 0;

        kill(child, SIGKILL);
        while (spins < 10) {
            if (waitpid(child, &child_status, WNOHANG) > 0) {
                reaped = 1;
                break;
            }
            rk_sleep_ms(100);
            spins++;
        }
        if (!reaped) {
            rk_stuck_child = child;
        }
        return (-1);
    }

    if (elapsed_ms && start >= 0) {
        long long spent = rk_mono_ms() - start;
        if (spent < 0) {
            spent = 0;
        }
        if (spent > 2147483647LL) {
            spent = 2147483647LL;
        }
        *elapsed_ms = (int)spent;
    }
    if (status) {
        *status = child_status;
    }
    return (0);
}

int rk_run_ps(const char *ps, int pid, char *out, size_t out_size, int *budget_ms)
{
    char pidarg[32];
    char *argv[4];
    int elapsed = 0;
    int status = 0;
    int rc;

    if (budget_ms == NULL || *budget_ms <= 0 || ps == NULL || ps[0] == '\0') {
        return (-1);
    }

    snprintf(pidarg, sizeof(pidarg), "%d", pid);
    argv[0] = (char *)ps;
    argv[1] = "-p";
    argv[2] = pidarg;
    argv[3] = NULL;

    rc = rk_fork_read(argv, *budget_ms, out, out_size, NULL, NULL,
                      &elapsed, &status);
    if (rc != 0) {
        *budget_ms = 0;
        return (-1);
    }

    if (elapsed >= RK_PS_FREE_MS) {
        if (elapsed >= *budget_ms) {
            *budget_ms = 0;
        } else {
            *budget_ms -= elapsed;
        }
    }

    /* Exit 0: the pid is listed. Exit 1: procps ran and did not list it.
     * Exit 127 is our exec failure, and any other status means ps did
     * not answer. Those must not look like a hidden process.
     */
    if (WIFEXITED(status)) {
        if (WEXITSTATUS(status) == 0) {
            return (1);
        }
        if (WEXITSTATUS(status) == 1) {
            return (0);
        }
    }
    *budget_ms = 0;
    return (-1);
}

int rk_exec_lines(const char *path, char *const argv[], int timeout_ms,
                  void (*on_line)(const char *line, void *ctx), void *ctx)
{
    int status = 0;
    int rc;

    if (path == NULL || path[0] == '\0') {
        return (-1);
    }
    rc = rk_fork_read((char *const *)argv, timeout_ms, NULL, 0,
                      on_line, ctx, NULL, &status);
    if (rc != 0) {
        return (-1);
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        return (-1);
    }
    return (0);
}

static char *rk_ps_name(char *buf)
{
    char *save = NULL;
    char *line;

    for (line = strtok_r(buf, "\n", &save); line != NULL;
            line = strtok_r(NULL, "\n", &save)) {
        char *colon;
        char *sp;

        colon = strchr(line, ':');
        if (colon == NULL) {
            continue;
        }
        sp = strchr(colon, ' ');
        if (sp == NULL) {
            continue;
        }
        sp++;
        while (*sp == ' ') {
            sp++;
        }
        if (*sp == '\0') {
            continue;
        }
        return (strdup(sp));
    }
    return (NULL);
}

static char *_os_get_runps(const char *ps, int mpid, int *budget_ms, int *stopped)
{
    char out[OS_SIZE_2048 + 1];
    int saw;

    if (*stopped) {
        return (NULL);
    }

    saw = rk_run_ps(ps, mpid, out, sizeof(out), budget_ms);
    if (saw < 0) {
        *stopped = 1;
        merror("%s: WARN: ps(1) did not answer within the rootcheck limit. "
               "The process list is incomplete.", ARGV0);
        return (NULL);
    }
    if (saw == 0) {
        return (NULL);
    }
    return (rk_ps_name(out));
}

/* Get list of Unix processes */
OSList *os_get_process_list()
{
    int i = 1;
    int stopped = 0;
    pid_t max_pid = MAX_PID;
    OSList *p_list = NULL;
    char ps[OS_SIZE_1024 + 1];

    /* Check where ps is */
    memset(ps, '\0', OS_SIZE_1024 + 1);
    strncpy(ps, "/bin/ps", OS_SIZE_1024);
    if (!is_file(ps)) {
        strncpy(ps, "/usr/bin/ps", OS_SIZE_1024);
        if (!is_file(ps)) {
            merror("%s: ERROR: 'ps' not found.", ARGV0);
            return (NULL);
        }
    }

    /* Create process list */
    p_list = OSList_Create();
    if (!p_list) {
        merror(LIST_ERROR, ARGV0);
        return (NULL);
    }

    for (i = 1; i <= max_pid; i++) {
        /* Check if the pid is present */
        if ((!((getsid(i) == -1) && (errno == ESRCH))) &&
                (!((getpgid(i) == -1) && (errno == ESRCH)))) {
            Proc_Info *p_info;
            char *p_name;

            p_name = _os_get_runps(ps, (int)i, &rk_ps_left_ms, &stopped);
            if (!p_name) {
                continue;
            }

            os_calloc(1, sizeof(Proc_Info), p_info);
            p_info->p_path = p_name;
            p_info->p_name = NULL;
            OSList_AddData(p_list, p_info);
        }
    }

    return (p_list);
}

#endif /* WIN32 */
