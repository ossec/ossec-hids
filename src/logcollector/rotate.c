/* Copyright (C) 2026 OSSEC Project
 * All rights reserved.
 *
 * A renamed log is not finished just because its name moved. Keep the
 * stream that was replaced and keep looking at the name on every poll.
 */

#include "shared.h"
#include "logcollector.h"

/* How long a parked file may sit with no new line before it is closed. */
#define ROTATED_KEEP 3600

void logcollector_read_remaining(int i)
{
    struct stat st;
    off_t limit = 0;
    long prev;
    long now;
    int rc = 0;
    int spins;
    int cap;
    int have_limit = 0;

    if (!logff[i].fp || !logff[i].read) {
        return;
    }

    /* Stop at the size from this moment. A file that keeps growing would
     * hold the daemon here. max_lines is the same per-visit cap.
     */
    if (fstat(fileno(logff[i].fp), &st) == 0) {
        limit = st.st_size;
        have_limit = 1;
    }

    clearerr(logff[i].fp);
    logr_begin_read();
    prev = ftell(logff[i].fp);
    cap = (max_lines > 0) ? max_lines : 100000;
    for (spins = 0; spins < cap; spins++) {
        if (prev < 0 || (have_limit && (off_t)prev >= limit)) {
            break;
        }
        logff[i].read(i, &rc, 0);
        if (logr_budget_exhausted()) {
            break;
        }
        now = ftell(logff[i].fp);
        if (now < 0 || now <= prev || (have_limit && (off_t)now >= limit)) {
            break;
        }
        prev = now;
    }

    logff[i].skip_to_nl = 0;
}

#ifndef WIN32

static int is_syslog_pipe(int i)
{
    return (logff[i].logformat &&
            strcmp(logff[i].logformat, "syslog-pipe") == 0);
}

void logcollector_park_stream(int i)
{
    FILE *cur;
    char cur_skip;

    if (is_syslog_pipe(i)) {
        if (logff[i].fp) {
            fclose(logff[i].fp);
            logff[i].fp = NULL;
        }
        return;
    }

    /* Only one parked stream. Drain the previous one before dropping it,
     * so a second rotation does not discard a file that still had lines.
     */
    if (logff[i].rotated_fp) {
        cur = logff[i].fp;
        cur_skip = logff[i].skip_to_nl;
        logff[i].fp = logff[i].rotated_fp;
        logff[i].skip_to_nl = logff[i].rotated_skip;
        logcollector_read_remaining(i);
        fclose(logff[i].fp);
        logff[i].fp = cur;
        logff[i].skip_to_nl = cur_skip;
        logff[i].rotated_fp = NULL;
    }

    if (!logff[i].fp) {
        return;
    }

    logff[i].rotated_fp = logff[i].fp;
    logff[i].rotated_skip = logff[i].skip_to_nl;
    logff[i].rotated_idle = time(NULL);
    logff[i].fp = NULL;
    logff[i].skip_to_nl = 0;
}

void logcollector_read_parked(int i)
{
    FILE *cur;
    char cur_skip;
    long before;
    long after;
    int rc = 0;
    time_t now;

    if (!logff[i].rotated_fp) {
        return;
    }

    cur = logff[i].fp;
    cur_skip = logff[i].skip_to_nl;
    logff[i].fp = logff[i].rotated_fp;
    logff[i].skip_to_nl = logff[i].rotated_skip;
    before = ftell(logff[i].fp);
    clearerr(logff[i].fp);
    if (logff[i].read) {
        logr_begin_read();
        logff[i].read(i, &rc, 0);
    }
    after = ftell(logff[i].fp);
    logff[i].rotated_skip = logff[i].skip_to_nl;
    logff[i].rotated_fp = logff[i].fp;
    logff[i].fp = cur;
    logff[i].skip_to_nl = cur_skip;

    now = time(NULL);
    if (before >= 0 && after > before) {
        logff[i].rotated_idle = now;
    } else if (logff[i].rotated_idle != 0 &&
               now - logff[i].rotated_idle >= ROTATED_KEEP) {
        fclose(logff[i].rotated_fp);
        logff[i].rotated_fp = NULL;
    }
}

int logcollector_name_replaced(int i)
{
    struct stat st;

    if (!logff[i].fp || !logff[i].file) {
        return (0);
    }
    if (stat(logff[i].file, &st) < 0) {
        return (0);
    }
    return (st.st_ino != logff[i].fd);
}

int logcollector_file_shrunk(int i)
{
    struct stat st;
    off_t pos;

    if (!logff[i].fp) {
        return (0);
    }
    if (fstat(fileno(logff[i].fp), &st) < 0) {
        return (0);
    }
    if (st.st_size < logff[i].size) {
        return (1);
    }
    /* The size recorded at the last slow check lags the read offset, so a
     * file cut and regrown past that size still looks unchanged. The
     * descriptor offset cannot sit past the end unless the file shrank
     * (ANT-2026-WMYZM11A). A pipe makes lseek fail.
     */
    pos = lseek(fileno(logff[i].fp), 0, SEEK_CUR);
    if (pos >= 0 && pos > st.st_size) {
        return (1);
    }
    return (0);
}

#endif /* !WIN32 */
