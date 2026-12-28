/* Copyright (C) 2026 OSSEC Foundation
 * All rights reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

/* Read newline-delimited JSON object logs */

#include "shared.h"
#include "logcollector.h"
#include "external/cJSON/cJSON.h"

/* Max payload bytes one read can return (fgets-equivalent size minus NUL). */
#define JSON_CHUNK (OS_MAXSTR - OS_LOG_HEADER - 1)

static size_t read_json_line(char *str, size_t max_payload, FILE *fp)
{
    int c;
    char *p = str;
    size_t left = max_payload;

    while (left > 0 && (c = getc(fp)) != EOF) {
        *p++ = (c == '\0') ? ' ' : (char)c;
        left--;
        if (c == '\n') {
            break;
        }
    }
    *p = '\0';

    return (size_t)(p - str);
}

static int drain_json_to_newline(FILE *fp, int drop_it)
{
    char str[OS_MAXSTR + 1];
    size_t rbytes;

    str[OS_MAXSTR] = '\0';

    while (logr_consume_line(drop_it) &&
            (rbytes = read_json_line(str, (size_t)OS_MAXSTR - 2, fp)) > 0) {
        if (str[rbytes - 1] == '\n') {
            return 1;
        }
    }
    return 0;
}

static int json_line_blank(const char *s)
{
    while (*s != '\0') {
        if (*s != ' ' && *s != '\t' && *s != '\r') {
            return 0;
        }
        s++;
    }
    return 1;
}

/* Read JSON-formatted log files (one JSON object per line) */
void *read_json(int pos, int *rc, int drop_it)
{
    int __ms = 0;
    char *p;
    char *start;
    char *end;
    char str[OS_MAXSTR + 1];
    fpos_t fp_pos;
    size_t rbytes;
    cJSON *obj;

    str[OS_MAXSTR] = '\0';
    *rc = 0;

    if (logff[pos].skip_to_nl) {
        if (drain_json_to_newline(logff[pos].fp, drop_it)) {
            logff[pos].skip_to_nl = 0;
        } else {
            return (NULL);
        }
    }

    fgetpos(logff[pos].fp, &fp_pos);

    while (logr_consume_line(drop_it) &&
            (rbytes = read_json_line(str, (size_t)JSON_CHUNK,
                                     logff[pos].fp)) > 0) {
        if (str[rbytes - 1] == '\n') {
            str[rbytes - 1] = '\0';
            __ms = 0;
        } else if (rbytes == (size_t)JSON_CHUNK) {
            __ms = 1;
        } else {
            debug1("%s: Message not complete. Trying again: '%s'", ARGV0, str);
            fsetpos(logff[pos].fp, &fp_pos);
            break;
        }

        /* Strip trailing CR (Windows/CRLF logs) */
        if ((p = strrchr(str, '\r')) != NULL && p[1] == '\0') {
            *p = '\0';
        }

        if (__ms) {
            if (!drop_it) {
                char logbuf[4096 + 1];
                snprintf(logbuf, sizeof(logbuf), "%.4096s", str);
                merror("%s: Large JSON message size(length=%lu), skipping: '%s...'",
                       ARGV0, (unsigned long)strlen(str), logbuf);
            }
            if (!drain_json_to_newline(logff[pos].fp, drop_it)) {
                logff[pos].skip_to_nl = 1;
                return (NULL);
            }
            __ms = 0;
            fgetpos(logff[pos].fp, &fp_pos);
            continue;
        }

        if (json_line_blank(str)) {
            fgetpos(logff[pos].fp, &fp_pos);
            continue;
        }

        /* Require strict full-line JSON object parsing (no trailing garbage). */
        obj = cJSON_ParseWithOpts(str, NULL, 1);
        if (!obj || !cJSON_IsObject(obj)) {
            if (obj) {
                cJSON_Delete(obj);
            }
            debug1("%s: Line read from '%s' is not a JSON object, skipping.",
                   ARGV0, logff[pos].file);
            fgetpos(logff[pos].fp, &fp_pos);
            continue;
        }
        cJSON_Delete(obj);

        /* Forward the trimmed original validated line to preserve exact 64-bit
         * integer tokens and stay strictly within JSON_CHUNK / OS_MAXSTR. */
        start = str;
        while (*start == ' ' || *start == '\t') {
            start++;
        }
        end = start + strlen(start);
        while (end > start && (end[-1] == ' ' || end[-1] == '\t' || end[-1] == '\r')) {
            *--end = '\0';
        }

        debug2("%s: DEBUG: Reading json message: '%s'", ARGV0, start);

        if (drop_it == 0) {
            if (SendMSG(logr_queue, start, logff[pos].file, LOCALFILE_MQ) < 0) {
                merror(QUEUE_SEND, ARGV0);
                if ((logr_queue = StartMQ(DEFAULTQPATH, WRITE)) < 0) {
                    ErrorExit(QUEUE_FATAL, ARGV0, DEFAULTQPATH);
                }
                /* Retry the current record on the reconnected queue; if it
                 * still fails, rewind so the next poll retries it. */
                if (SendMSG(logr_queue, start, logff[pos].file, LOCALFILE_MQ) < 0) {
                    merror(QUEUE_SEND, ARGV0);
                    fsetpos(logff[pos].fp, &fp_pos);
                    break;
                }
            }
        }
        fgetpos(logff[pos].fp, &fp_pos);
    }

    return (NULL);
}
