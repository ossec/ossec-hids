/* Copyright (C) 2026 OSSEC Project
 * All rights reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

/* Read variable-length multi-line logs matched by <multiline_regex>. */

#include "shared.h"
#include "logcollector.h"
#include "os_regex/os_regex.h"

typedef struct _ml_regex_state {
    OSPcre2 regex;
    int compiled;
    FILE *owner_fp;
    char owner_file[PATH_MAX + 1];
    char buf[OS_MAXSTR + 1];
    size_t buf_len;
    time_t last_append;
    int truncated;
} ml_regex_state;

static ml_regex_state *ml_regex_get_state(int pos)
{
    ml_regex_state *st;

    if (!logff || !logff[pos].multiline_regex) {
        return (NULL);
    }
    st = (ml_regex_state *)logff[pos].multiline_state;
    if (st) {
        return (st->compiled ? st : NULL);
    }

    os_calloc(1, sizeof(ml_regex_state), st);
    if (!OSPcre2_Compile(logff[pos].multiline_regex, &st->regex, 0)) {
        merror("%s: ERROR: Unable to compile multiline_regex '%s'.",
               ARGV0, logff[pos].multiline_regex);
        free(st);
        return (NULL);
    }
    st->compiled = 1;
    logff[pos].multiline_state = st;
    return (st);
}

static void ml_regex_send_str(const char *loc, const char *msg, int drop_it)
{
    if (drop_it != 0 || !msg || msg[0] == '\0' || !loc) {
        return;
    }
    if (SendMSG(logr_queue, msg, loc, LOCALFILE_MQ) < 0) {
        merror(QUEUE_SEND, ARGV0);
        if ((logr_queue = StartMQ(DEFAULTQPATH, WRITE)) < 0) {
            ErrorExit(QUEUE_FATAL, ARGV0, DEFAULTQPATH);
        }
    }
}

static void ml_regex_emit(int pos, ml_regex_state *st, int drop_it)
{
    const char *loc;

    if (!st || st->buf_len == 0) {
        return;
    }
    loc = st->owner_file[0] ? st->owner_file : logff[pos].file;
    ml_regex_send_str(loc, st->buf, drop_it);
    st->buf[0] = '\0';
    st->buf_len = 0;
    st->owner_fp = NULL;
    st->owner_file[0] = '\0';
    st->last_append = 0;
    st->truncated = 0;
}

static void ml_regex_append(int pos, ml_regex_state *st, const char *line,
                            char replace_mode, int overlong)
{
    size_t line_len;
    size_t room;

    if (!st || !line) {
        return;
    }

    if (st->buf_len == 0) {
        st->owner_fp = logff[pos].fp;
        snprintf(st->owner_file, sizeof(st->owner_file), "%s",
                 logff[pos].file ? logff[pos].file : "");
    } else {
        if (replace_mode == ML_REPLACE_WSPACE &&
                st->buf_len < sizeof(st->buf) - 1) {
            st->buf[st->buf_len++] = ' ';
            st->buf[st->buf_len] = '\0';
        } else if (replace_mode == ML_REPLACE_NO_REPLACE &&
                   st->buf_len < sizeof(st->buf) - 1) {
            st->buf[st->buf_len++] = '\n';
            st->buf[st->buf_len] = '\0';
        }
    }

    if (st->buf_len >= sizeof(st->buf) - 1) {
        if (!st->truncated && !overlong) {
            merror("%s: Large message size: '%s'", ARGV0, line);
            st->truncated = 1;
        }
        st->last_append = time(NULL);
        return;
    }

    room = sizeof(st->buf) - 1 - st->buf_len;
    line_len = strlen(line);
    if (line_len > room) {
        memcpy(st->buf + st->buf_len, line, room);
        st->buf_len += room;
        st->buf[st->buf_len] = '\0';
        if (!st->truncated && !overlong) {
            merror("%s: Large message size: '%s'", ARGV0, line);
        }
        st->truncated = 1;
    } else {
        memcpy(st->buf + st->buf_len, line, line_len + 1);
        st->buf_len += line_len;
    }
    st->last_append = time(NULL);
}

void logcollector_multiline_regex_flush_if_expired(int pos, time_t now)
{
    ml_regex_state *st;
    int timeout;

    if (!logff) {
        return;
    }
    st = (ml_regex_state *)logff[pos].multiline_state;
    if (!st || st->buf_len == 0) {
        return;
    }
    timeout = (logff[pos].multiline_timeout > 0)
                  ? logff[pos].multiline_timeout
                  : ML_DEFAULT_TIMEOUT;
    if (st->last_append > 0 && (now - st->last_append) >= timeout) {
        ml_regex_emit(pos, st, 0);
    }
}

void logcollector_multiline_regex_flush(int pos)
{
    ml_regex_state *st;

    if (!logff) {
        return;
    }
    st = (ml_regex_state *)logff[pos].multiline_state;
    if (!st || st->buf_len == 0) {
        return;
    }
    ml_regex_emit(pos, st, 0);
}

void logcollector_multiline_regex_free(int pos)
{
    ml_regex_state *st;

    if (!logff) {
        return;
    }
    st = (ml_regex_state *)logff[pos].multiline_state;
    if (!st) {
        return;
    }
    if (st->compiled) {
        OSPcre2_FreePattern(&st->regex);
    }
    free(st);
    logff[pos].multiline_state = NULL;
}

void *read_multiline_regex(int pos, int *rc, int drop_it)
{
    ml_regex_state *st;
    char *p;
    char str[OS_MAXSTR + 1];
    fpos_t fp_pos;

    str[OS_MAXSTR] = '\0';
    *rc = 0;

    st = ml_regex_get_state(pos);
    if (!st) {
        return (NULL);
    }

    /* If the caller switched streams (e.g. parked rotated stream vs active
     * stream), flush any buffered group under its original location first. */
    if (st->buf_len > 0 && st->owner_fp != logff[pos].fp) {
        ml_regex_emit(pos, st, drop_it);
    }

    if (logff[pos].skip_to_nl) {
        if (logr_fdrain_to_newline(pos, drop_it)) {
            logff[pos].skip_to_nl = 0;
        } else {
            return (NULL);
        }
    }

    for (;;) {
        int overlong = 0;
        int matched;

        fgetpos(logff[pos].fp, &fp_pos);
        if (logr_fgets(str, OS_MAXSTR - OS_LOG_HEADER, pos, drop_it) == NULL) {
            break;
        }

        if ((p = strrchr(str, '\n')) != NULL) {
            *p = '\0';
        } else if (strlen(str) >= (OS_MAXSTR - OS_LOG_HEADER - 2)) {
            overlong = 1;
            merror("%s: Large message size: '%s'", ARGV0, str);
            if (!logr_fdrain_to_newline(pos, drop_it)) {
                logff[pos].skip_to_nl = 1;
            }
        } else {
            debug1("%s: Message not complete. Trying again: '%s'", ARGV0, str);
            fsetpos(logff[pos].fp, &fp_pos);
            break;
        }

#ifdef WIN32
        if ((p = strrchr(str, '\r')) != NULL) {
            *p = '\0';
        }
#endif

        debug2("%s: DEBUG: Reading message: '%s'", ARGV0, str);

        matched = (OSPcre2_Execute(str, &st->regex) != NULL);

        if (logff[pos].multiline_match == ML_MATCH_START) {
            if (matched && st->buf_len > 0) {
                ml_regex_emit(pos, st, drop_it);
            }
            ml_regex_append(pos, st, str, logff[pos].multiline_replace, overlong);
        } else if (logff[pos].multiline_match == ML_MATCH_ALL) {
            if (matched) {
                ml_regex_append(pos, st, str, logff[pos].multiline_replace, overlong);
            } else {
                if (st->buf_len > 0) {
                    ml_regex_emit(pos, st, drop_it);
                }
                ml_regex_send_str(logff[pos].file, str, drop_it);
            }
        } else { /* ML_MATCH_END */
            ml_regex_append(pos, st, str, logff[pos].multiline_replace, overlong);
            if (matched) {
                ml_regex_emit(pos, st, drop_it);
            }
        }

        if (logff[pos].skip_to_nl) {
            break;
        }
    }

    if (drop_it != 0) {
        st->buf[0] = '\0';
        st->buf_len = 0;
        st->last_append = 0;
        st->truncated = 0;
    } else {
        logcollector_multiline_regex_flush_if_expired(pos, time(NULL));
    }

    return (NULL);
}
