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

int logcollector_read_remaining(int i)
{
    struct stat st;
    off_t limit = 0;
    long prev;
    long now;
    int rc = 0;
    int spins;
    int cap;
    int have_limit = 0;
    int finished = 1;

    if (!logff[i].fp || !logff[i].read) {
        return (1);
    }

    /* One visit. A file that keeps growing must not hold the daemon here.
     * The caller keeps the stream when this returns 0 and tries again.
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
        now = ftell(logff[i].fp);
        if (logr_budget_exhausted()) {
            /* More captured bytes remain. A reader that rewound (now <= prev)
             * is not making progress; closing is the caller's choice then.
             */
            if (now > prev && (!have_limit || (off_t)now < limit)) {
                finished = 0;
            }
            break;
        }
        if (now < 0 || now <= prev || (have_limit && (off_t)now >= limit)) {
            break;
        }
        prev = now;
    }

    if (finished) {
        logff[i].skip_to_nl = 0;
        logff[i].ml_lines = 0;
        logff[i].ml_since = 0;
    }
    return (finished);
}

#ifndef WIN32

static int is_syslog_pipe(int i)
{
    return (logff[i].logformat &&
            strcmp(logff[i].logformat, "syslog-pipe") == 0);
}

/* Read hold_fp as this slot's file for one visit. The location is the
 * name saved when the stream was parked, not the name the slot has now.
 */
static void visit_hold(int i, FILE **hold_fp, char *hold_skip, time_t *hold_idle,
                       char **hold_name)
{
    FILE *cur;
    char cur_skip;
    char *cur_name;
    long before;
    long after;
    int rc = 0;
    time_t now;

    if (!hold_fp || !*hold_fp) {
        return;
    }

    cur = logff[i].fp;
    cur_skip = logff[i].skip_to_nl;
    cur_name = logff[i].file;
    logff[i].fp = *hold_fp;
    logff[i].skip_to_nl = *hold_skip;
    if (hold_name && *hold_name) {
        logff[i].file = *hold_name;
    }
    before = ftell(logff[i].fp);
    clearerr(logff[i].fp);
    if (logff[i].read) {
        logr_begin_read();
        logff[i].read(i, &rc, 0);
    }
    after = ftell(logff[i].fp);
    *hold_skip = logff[i].skip_to_nl;
    *hold_fp = logff[i].fp;
    logff[i].fp = cur;
    logff[i].skip_to_nl = cur_skip;
    logff[i].file = cur_name;

    now = time(NULL);
    if (before >= 0 && after > before) {
        *hold_idle = now;
    } else if (*hold_idle != 0 && now - *hold_idle >= ROTATED_KEEP) {
        fclose(*hold_fp);
        *hold_fp = NULL;
        if (hold_name && *hold_name) {
            os_free(*hold_name);
            *hold_name = NULL;
        }
    }
}

/* One visit of the oldest stream, under its saved name. Returns 1 when
 * that stream is caught up and has been closed. Returns 0 when a line
 * budget left bytes unread; the descriptor stays open for the next poll.
 */
static int drain_hold(int i, FILE **hold_fp, char *hold_skip, char **hold_name)
{
    FILE *cur;
    char cur_skip;
    char *cur_name;
    int done;

    if (!hold_fp || !*hold_fp) {
        return (1);
    }

    cur = logff[i].fp;
    cur_skip = logff[i].skip_to_nl;
    cur_name = logff[i].file;
    logff[i].fp = *hold_fp;
    logff[i].skip_to_nl = *hold_skip;
    if (hold_name && *hold_name) {
        logff[i].file = *hold_name;
    }
    done = logcollector_read_remaining(i);
    *hold_skip = logff[i].skip_to_nl;
    if (!done) {
        *hold_fp = logff[i].fp;
        logff[i].fp = cur;
        logff[i].skip_to_nl = cur_skip;
        logff[i].file = cur_name;
        return (0);
    }
    fclose(logff[i].fp);
    logff[i].fp = cur;
    logff[i].skip_to_nl = cur_skip;
    logff[i].file = cur_name;
    *hold_fp = NULL;
    *hold_skip = 0;
    if (hold_name && *hold_name) {
        os_free(*hold_name);
        *hold_name = NULL;
    }
    return (1);
}

int logcollector_park_stream(int i)
{
    if (is_syslog_pipe(i)) {
        if (logff[i].fp) {
            fclose(logff[i].fp);
            logff[i].fp = NULL;
        }
        return (1);
    }

    /* Two replaced files stay open. A third is closed only after the
     * bytes already in it have been read. Until then the open file stays.
     */
    if (!drain_hold(i, &logff[i].older_fp, &logff[i].older_skip,
                    &logff[i].older_name)) {
        return (0);
    }
    if (logff[i].rotated_fp) {
        logff[i].older_fp = logff[i].rotated_fp;
        logff[i].older_skip = logff[i].rotated_skip;
        logff[i].older_idle = logff[i].rotated_idle;
        logff[i].older_name = logff[i].rotated_name;
        logff[i].rotated_fp = NULL;
        logff[i].rotated_name = NULL;
        logff[i].rotated_skip = 0;
    }

    if (!logff[i].fp) {
        return (1);
    }

    if (logff[i].file) {
        os_strdup(logff[i].file, logff[i].rotated_name);
    }
    logff[i].rotated_fp = logff[i].fp;
    logff[i].rotated_skip = logff[i].skip_to_nl;
    logff[i].rotated_idle = time(NULL);
    logff[i].fp = NULL;
    logff[i].skip_to_nl = 0;
    return (1);
}

void logcollector_read_parked(int i)
{
    visit_hold(i, &logff[i].rotated_fp, &logff[i].rotated_skip,
               &logff[i].rotated_idle, &logff[i].rotated_name);
    visit_hold(i, &logff[i].older_fp, &logff[i].older_skip,
               &logff[i].older_idle, &logff[i].older_name);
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
