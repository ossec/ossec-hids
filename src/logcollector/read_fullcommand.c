/* Copyright (C) 2010 Trend Micro Inc.
 * All right reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#include "shared.h"
#include "logcollector.h"
#include "os_crypto/sha256/sha256.h"

#define FULLCMD_MAX_BODY (OS_MAXSTR - OS_LOG_HEADER - 256)
#define FULLCMD_NOTE_SIZE 128
#ifndef FULLCMD_MAX_REST
/* Cap extra bytes hashed beyond the event buffer (16 MB) so an endless
 * command cannot hold the daemon (ANT-2026-K3UFLDDI). */
#define FULLCMD_MAX_REST (16U * 1024U * 1024U)
#endif

static void fullcmd_emit(int pos, const char *header, size_t cmd_size,
                         char *body, size_t body_len, int truncated,
                         size_t total_bytes, int rest_capped,
                         const char *sha_hex, int drop_it)
{
    char str[OS_MAXSTR + 1];
    char strfinal[OS_MAXSTR + 1];
    char *p;
    size_t n = 0;
    const char *loc = (NULL != logff[pos].alias)
                      ? logff[pos].alias : logff[pos].command;

    str[OS_MAXSTR] = '\0';
    strfinal[OS_MAXSTR] = '\0';

    if (body_len == 0 && !truncated) {
        /* Report empty output as the header alone (without trailing '\n') so
         * check_diff rules learn the "no output" state (ANT-2026-KVHSG29T). */
        size_t hlen = cmd_size;
        if (hlen > 0 && header[hlen - 1] == '\n') {
            hlen--;
        }
        memcpy(strfinal, header, hlen);
        strfinal[hlen] = '\0';
    } else {
        if (truncated) {
            size_t overhead = 3 + strlen(loc) + cmd_size + FULLCMD_NOTE_SIZE;
            size_t room = (overhead < (size_t)(OS_MAXSTR - OS_HEADER_SIZE))
                          ? ((size_t)(OS_MAXSTR - OS_HEADER_SIZE) - overhead) : 0;
            if (body_len > room) {
                body_len = room;
            }
        }

        memcpy(str, header, cmd_size);
        if (body_len > 0) {
            memcpy(str + cmd_size, body, body_len);
        }
        str[cmd_size + body_len] = '\0';

        /* Trim trailing partial line at last newline */
        if ((p = strrchr(str, '\n')) != NULL) {
            *p = '\0';
        }

        /* Remove CR and collapse blank lines */
        p = str;
        while (*p != '\0' && n < OS_MAXSTR - 1) {
            if (p[0] == '\r') {
                p++;
                continue;
            }
            if (p[0] == '\n' && p[1] == '\n') {
                p++;
            }
            strfinal[n++] = *p++;
        }
        strfinal[n] = '\0';

        if (truncated) {
            char note[FULLCMD_NOTE_SIZE];
            size_t note_len;

            snprintf(note, sizeof(note),
                     "\n... output was truncated: %s%zu bytes, SHA256 %s ...",
                     rest_capped ? "over " : "", total_bytes, sha_hex);
            note_len = strlen(note);
            if (n + note_len < OS_MAXSTR) {
                memcpy(strfinal + n, note, note_len + 1);
            }
            merror("%s: WARN: Full command '%s' output truncated (%s%zu bytes, SHA256 %s).",
                   ARGV0, loc, rest_capped ? "over " : "", total_bytes, sha_hex);
        }
    }

    debug2("%s: DEBUG: Reading full command message: '%s'", ARGV0, strfinal);

    if (drop_it == 0) {
        if (SendMSG(logr_queue, strfinal, loc, LOCALFILE_MQ) < 0) {
            merror(QUEUE_SEND, ARGV0);
            if ((logr_queue = StartMQ(DEFAULTQPATH, WRITE)) < 0) {
                ErrorExit(QUEUE_FATAL, ARGV0, DEFAULTQPATH);
            }
        }
    }
}

#ifndef WIN32
#include <fcntl.h>
#include <poll.h>
#include <sys/wait.h>
#include <time.h>

typedef struct _fullcmd_run_state {
    pid_t pid;
    int fd;
    time_t started;
    int warned;
    int eof;
    int read_err;
    int truncated;
    int rest_capped;
    size_t body_len;
    size_t total_bytes;
    SHA256_CTX sha;
    char body[FULLCMD_MAX_BODY + 1];
} fullcmd_run_state;

static long long fullcmd_now_ms(void)
{
#ifdef CLOCK_MONOTONIC
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        return (long long)ts.tv_sec * 1000LL + (long long)(ts.tv_nsec / 1000000L);
    }
#endif
    return (long long)time(NULL) * 1000LL;
}

static void fullcmd_finish_if_reaped(int pos, fullcmd_run_state *st)
{
    int status;
    pid_t wp;

    if (st->fd >= 0) {
        close(st->fd);
        st->fd = -1;
    }
    if (st->pid > 0) {
        wp = waitpid(st->pid, &status, WNOHANG);
        if (wp == 0) {
            return;
        }
        st->pid = -1;
    }
    free(st);
    logff[pos].ptr = NULL;
}

/* Read Output of full commands without blocking the daemon loop, reporting
 * empty output and hashing truncated output (ANT-2026-2AZ70DGC,
 * ANT-2026-K3UFLDDI, ANT-2026-KVHSG29T, ANT-2026-3781RH59). */
void *read_fullcommand(int pos, int *rc, int drop_it)
{
    fullcmd_run_state *st;
    char header[256];
    size_t cmd_size;
    int wait_ms;
    long long deadline_ms;
    unsigned char chunk[4096];

    *rc = 0;

    snprintf(header, sizeof(header), "ossec: output: '%s':\n",
             (NULL != logff[pos].alias) ? logff[pos].alias : logff[pos].command);
    cmd_size = strlen(header);

    st = (fullcmd_run_state *)logff[pos].ptr;
    if (st == NULL) {
        int pfd[2];
        pid_t pid;
        int flags;

        debug2("%s: DEBUG: Running full command '%s'", ARGV0, logff[pos].command);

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
        os_calloc(1, sizeof(fullcmd_run_state), st);
        st->pid = pid;
        st->fd = pfd[0];
        st->started = time(NULL);
        os_SHA256_Init(&st->sha);
        logff[pos].ptr = st;

        wait_ms = (loop_timeout > 0 ? loop_timeout : 2) * 1000;
    } else {
        wait_ms = 0;
        if (!st->warned && logff[pos].ign > 0 &&
                (time(NULL) - st->started) >= logff[pos].ign) {
            st->warned = 1;
            merror("%s: WARN: Full command '%s' is still running after %ld seconds.",
                   ARGV0, logff[pos].command, (long)(time(NULL) - st->started));
        }
    }

    deadline_ms = fullcmd_now_ms() + (long long)wait_ms;

    while (!st->eof && st->fd >= 0) {
        struct pollfd p;
        long long rem;
        int rv;
        ssize_t n;

        rem = deadline_ms - fullcmd_now_ms();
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
            st->read_err = 1;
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
            st->read_err = 1;
            st->eof = 1;
            break;
        }
        if (n == 0) {
            st->eof = 1;
            break;
        }

        os_SHA256_Update(&st->sha, chunk, (size_t)n);
        st->total_bytes += (size_t)n;

        if (st->body_len < FULLCMD_MAX_BODY) {
            size_t avail = FULLCMD_MAX_BODY - st->body_len;
            size_t take = ((size_t)n < avail) ? (size_t)n : avail;
            size_t k;

            for (k = 0; k < take; k++) {
                st->body[st->body_len++] = (chunk[k] == 0) ? ' ' : (char)chunk[k];
            }
            if ((size_t)n > take) {
                st->truncated = 1;
            }
        } else {
            st->truncated = 1;
        }

        if (st->total_bytes >= (size_t)FULLCMD_MAX_BODY + FULLCMD_MAX_REST) {
            st->rest_capped = 1;
            st->eof = 1;
            break;
        }
    }

    if (st->eof) {
        if (st->fd >= 0) {
            close(st->fd);
            st->fd = -1;
            if (!st->read_err) {
                unsigned char md[32];
                char sha_hex[65];
                size_t k;

                os_SHA256_Final(md, &st->sha);
                for (k = 0; k < 32; k++) {
                    snprintf(sha_hex + (k * 2), 3, "%02x", md[k]);
                }
                fullcmd_emit(pos, header, cmd_size, st->body, st->body_len,
                             st->truncated, st->total_bytes, st->rest_capped,
                             sha_hex, drop_it);
            }
        }
        fullcmd_finish_if_reaped(pos, st);
    }

    return (NULL);
}

#else /* WIN32 */

void *read_fullcommand(int pos, int *rc, int drop_it)
{
    size_t n = 0;
    size_t cmd_size = 0;
    char header[256];
    char body[FULLCMD_MAX_BODY + 1];
    unsigned char extra[4096];
    size_t total_bytes = 0;
    int truncated = 0;
    int rest_capped = 0;
    SHA256_CTX sha;
    unsigned char md[32];
    char sha_hex[65];
    size_t k;
    FILE *cmd_output;

    *rc = 0;

    debug2("%s: DEBUG: Running full command '%s'", ARGV0, logff[pos].command);

    cmd_output = popen(logff[pos].command, "r");
    if (!cmd_output) {
        merror("%s: ERROR: Unable to execute command: '%s' due to [(%d)-(%s)].",
               ARGV0, logff[pos].command, errno, strerror(errno));
        return (NULL);
    }

    snprintf(header, sizeof(header), "ossec: output: '%s':\n",
             (NULL != logff[pos].alias) ? logff[pos].alias : logff[pos].command);
    cmd_size = strlen(header);

    os_SHA256_Init(&sha);
    n = fread(body, 1, FULLCMD_MAX_BODY, cmd_output);
    if (n > 0) {
        os_SHA256_Update(&sha, (const unsigned char *)body, n);
        total_bytes = n;
        for (k = 0; k < n; k++) {
            if (body[k] == '\0') {
                body[k] = ' ';
            }
        }
        if (n == FULLCMD_MAX_BODY) {
            size_t r;
            while ((r = fread(extra, 1, sizeof(extra), cmd_output)) > 0) {
                truncated = 1;
                os_SHA256_Update(&sha, extra, r);
                total_bytes += r;
                if (total_bytes >= (size_t)FULLCMD_MAX_BODY + FULLCMD_MAX_REST) {
                    rest_capped = 1;
                    break;
                }
            }
        }
    }

    if (n > 0 || !ferror(cmd_output)) {
        os_SHA256_Final(md, &sha);
        for (k = 0; k < 32; k++) {
            snprintf(sha_hex + (k * 2), 3, "%02x", md[k]);
        }
        fullcmd_emit(pos, header, cmd_size, body, n, truncated,
                     total_bytes, rest_capped, sha_hex, drop_it);
    }

    pclose(cmd_output);
    return (NULL);
}
#endif
