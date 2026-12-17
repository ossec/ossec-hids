/* Copyright (C) 2009 Trend Micro Inc.
 * All right reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#include "shared.h"
#include "logcollector.h"

#ifndef WIN32
#include <fcntl.h>
#include <poll.h>
#include <sys/wait.h>
#include <time.h>

typedef struct _cmd_run_state {
    pid_t pid;
    int fd;
    time_t started;
    int warned;
    int eof;
    char buf[OS_MAXSTR + 1];
    size_t len;
} cmd_run_state;

static long long cmd_now_ms(void)
{
#ifdef CLOCK_MONOTONIC
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        return (long long)ts.tv_sec * 1000LL + (long long)(ts.tv_nsec / 1000000L);
    }
#endif
    return (long long)time(NULL) * 1000LL;
}

static void cmd_send_line(int pos, const char *prefix, size_t cmd_size,
                          const char *line, int drop_it)
{
    char str[OS_MAXSTR + 1];
    size_t max_body = (OS_MAXSTR - OS_LOG_HEADER > cmd_size)
                      ? (OS_MAXSTR - OS_LOG_HEADER - cmd_size) : 0;

    if (!line || line[0] == '\0') {
        return;
    }

    memcpy(str, prefix, cmd_size);
    if (max_body > 0) {
        snprintf(str + cmd_size, max_body + 1, "%s", line);
    } else {
        str[cmd_size] = '\0';
    }

    debug2("%s: DEBUG: Reading command message: '%s'", ARGV0, str);

    if (drop_it == 0) {
        if (SendMSG(logr_queue, str,
                    (NULL != logff[pos].alias) ? logff[pos].alias : logff[pos].command,
                    LOCALFILE_MQ) < 0) {
            merror(QUEUE_SEND, ARGV0);
            if ((logr_queue = StartMQ(DEFAULTQPATH, WRITE)) < 0) {
                ErrorExit(QUEUE_FATAL, ARGV0, DEFAULTQPATH);
            }
        }
    }
}

static void cmd_finish_if_reaped(int pos, cmd_run_state *st)
{
    int status;
    pid_t wp;

    if (!st->eof) {
        return;
    }
    if (st->fd >= 0) {
        close(st->fd);
        st->fd = -1;
    }
    if (st->pid > 0) {
        wp = waitpid(st->pid, &status, WNOHANG);
        if (wp == 0) {
            /* Child still exiting; retry on next poll without blocking. */
            return;
        }
        st->pid = -1;
    }
    free(st);
    logff[pos].ptr = NULL;
}

/* Read Output of commands without blocking the logcollector loop
 * (ANT-2026-2AZ70DGC, ANT-2026-3781RH59). */
void *read_command(int pos, int *rc, int drop_it)
{
    cmd_run_state *st;
    char prefix[256];
    size_t cmd_size;
    int wait_ms;
    long long deadline_ms;
    char chunk[1024];

    *rc = 0;

    snprintf(prefix, sizeof(prefix), "ossec: output: '%s': ",
             (NULL != logff[pos].alias) ? logff[pos].alias : logff[pos].command);
    cmd_size = strlen(prefix);

    st = (cmd_run_state *)logff[pos].ptr;
    if (st == NULL) {
        int pfd[2];
        pid_t pid;
        int flags;

        debug2("%s: DEBUG: Running command '%s'", ARGV0, logff[pos].command);

        if (pipe(pfd) < 0) {
            merror("%s: ERROR: Unable to execute command: '%s' due to [(%d)-(%s)].",
                   ARGV0, logff[pos].command, errno, strerror(errno));
            return (NULL);
        }

        flags = fcntl(pfd[0], F_GETFL, 0);
        if (flags >= 0) {
            (void)fcntl(pfd[0], F_SETFL, flags | O_NONBLOCK);
        }
#ifdef FD_CLOEXEC
        (void)fcntl(pfd[0], F_SETFD, FD_CLOEXEC);
#endif

        pid = fork();
        if (pid < 0) {
            int saved = errno;
            close(pfd[0]);
            close(pfd[1]);
            merror("%s: ERROR: Unable to execute command: '%s' due to [(%d)-(%s)].",
                   ARGV0, logff[pos].command, saved, strerror(saved));
            return (NULL);
        }
        if (pid == 0) {
            close(pfd[0]);
            if (pfd[1] != STDOUT_FILENO) {
                (void)dup2(pfd[1], STDOUT_FILENO);
                close(pfd[1]);
            }
            execl("/bin/sh", "sh", "-c", logff[pos].command, (char *)NULL);
            _exit(127);
        }

        close(pfd[1]);
        os_calloc(1, sizeof(cmd_run_state), st);
        st->pid = pid;
        st->fd = pfd[0];
        st->started = time(NULL);
        logff[pos].ptr = st;

        /* On initial launch, wait up to loop_timeout (default 2s) so fast
         * commands finish in a single visit. */
        wait_ms = (loop_timeout > 0 ? loop_timeout : 2) * 1000;
    } else {
        /* Follow-up visit: never block the daemon loop. */
        wait_ms = 0;
        if (!st->warned && logff[pos].ign > 0 &&
                (time(NULL) - st->started) >= logff[pos].ign) {
            st->warned = 1;
            merror("%s: WARN: Command '%s' is still running after %ld seconds.",
                   ARGV0, logff[pos].command, (long)(time(NULL) - st->started));
        }
    }

    deadline_ms = cmd_now_ms() + (long long)wait_ms;

    while (!st->eof && st->fd >= 0) {
        struct pollfd p;
        long long rem;
        int rv;
        ssize_t n;
        ssize_t k;

        if (logr_budget_exhausted()) {
            break;
        }

        rem = deadline_ms - cmd_now_ms();
        if (rem < 0) {
            rem = 0;
        }

        p.fd = st->fd;
        p.events = POLLIN;
        p.revents = 0;
        rv = poll(&p, 1, (int)rem);
        if (rv < 0) {
            if (errno == EINTR) {
                continue;
            }
            st->eof = 1;
            break;
        }
        if (rv == 0) {
            break;
        }

        n = read(st->fd, chunk, sizeof(chunk));
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                if (rem == 0) {
                    break;
                }
                continue;
            }
            st->eof = 1;
            break;
        }
        if (n == 0) {
            st->eof = 1;
            break;
        }

        for (k = 0; k < n; k++) {
            char c = (chunk[k] == '\0') ? ' ' : chunk[k];

            if (c == '\n') {
                st->buf[st->len] = '\0';
                if (st->len > 0 && st->buf[st->len - 1] == '\r') {
                    st->buf[--st->len] = '\0';
                }
                if (st->len > 0) {
                    if (!logr_consume_line(drop_it)) {
                        /* Budget reached; drop remaining lines this visit. */
                        st->len = 0;
                        break;
                    }
                    cmd_send_line(pos, prefix, cmd_size, st->buf, drop_it);
                }
                st->len = 0;
            } else if (st->len < OS_MAXSTR - OS_LOG_HEADER - 256) {
                st->buf[st->len++] = c;
            }
        }
    }

    if (st->eof) {
        if (st->len > 0) {
            st->buf[st->len] = '\0';
            if (st->buf[st->len - 1] == '\r') {
                st->buf[--st->len] = '\0';
            }
            if (st->len > 0) {
                cmd_send_line(pos, prefix, cmd_size, st->buf, drop_it);
            }
            st->len = 0;
        }
        cmd_finish_if_reaped(pos, st);
    }

    return (NULL);
}

#else /* WIN32 */

/* Read Output of commands */
void *read_command(int pos, int *rc, int drop_it)
{
    size_t cmd_size = 0;
    char *p;
    char str[OS_MAXSTR + 1];
    FILE *cmd_output;

    str[OS_MAXSTR] = '\0';
    *rc = 0;

    debug2("%s: DEBUG: Running command '%s'", ARGV0, logff[pos].command);

    cmd_output = popen(logff[pos].command, "r");
    if (!cmd_output) {
        merror("%s: ERROR: Unable to execute command: '%s' due to [(%d)-(%s)].",
               ARGV0, logff[pos].command, errno, strerror(errno));
        return (NULL);
    }

    snprintf(str, 256, "ossec: output: '%s': ",
             (NULL != logff[pos].alias)
             ? logff[pos].alias
             : logff[pos].command);
    cmd_size = strlen(str);

    while (fgets_no_nul(str + cmd_size, OS_MAXSTR - OS_LOG_HEADER - 256, cmd_output) != NULL) {
        if ((p = strrchr(str, '\n')) != NULL) {
            *p = '\0';
        }
        if (str[0] == '\r' && str[1] == '\0') {
            continue;
        }
        if (str[0] == '\0') {
            continue;
        }

        debug2("%s: DEBUG: Reading command message: '%s'", ARGV0, str);

        if (drop_it == 0) {
            if (SendMSG(logr_queue, str,
                        (NULL != logff[pos].alias) ? logff[pos].alias : logff[pos].command,
                        LOCALFILE_MQ) < 0) {
                merror(QUEUE_SEND, ARGV0);
                if ((logr_queue = StartMQ(DEFAULTQPATH, WRITE)) < 0) {
                    ErrorExit(QUEUE_FATAL, ARGV0, DEFAULTQPATH);
                }
            }
        }
    }

    pclose(cmd_output);
    return (NULL);
}
#endif
