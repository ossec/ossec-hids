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

/* Seconds to wait for an incomplete multi-line:N record at EOF before
 * dropping it so subsequent records recover alignment (ANT-2026-N9GI9MJA). */
#define MULTILINE_WAIT 10


/* Read multiline logs */
void *read_multiline(int pos, int *rc, int drop_it)
{
    int truncated = 0;
    int linecount;
    int linesgot = 0;
    size_t buffer_size = 0;
    char *p;
    char str[OS_MAXSTR + 1];
    char buffer[OS_MAXSTR + 1];
    fpos_t fp_pos;

    buffer[0] = '\0';
    buffer[OS_MAXSTR] = '\0';
    str[OS_MAXSTR] = '\0';
    *rc = 0;

    linecount = atoi(logff[pos].logformat);

    if (logff[pos].skip_to_nl) {
        if (logr_fdrain_to_newline(pos, drop_it)) {
            logff[pos].skip_to_nl = 0;
        } else {
            return (NULL);
        }
    }

    /* Get initial file location */
    fgetpos(logff[pos].fp, &fp_pos);

    while (logr_fgets(str, OS_MAXSTR - OS_LOG_HEADER, pos, drop_it) != NULL) {
        int overlong = 0;

        /* Get the last occurrence of \n */
        if ((p = strrchr(str, '\n')) != NULL) {
            *p = '\0';
        }

        /* If we didn't get the new line, because the
         * size is large, drain the remainder of this physical line
         * immediately so it counts as one line rather than many.
         */
        else if (strlen(str) >= (OS_MAXSTR - OS_LOG_HEADER - 2)) {
            /* Message size > maximum allowed */
            overlong = 1;
            merror("%s: Large message size: '%s'", ARGV0, str);
            if (!logr_fdrain_to_newline(pos, drop_it)) {
                logff[pos].skip_to_nl = 1;
            }
        } else {
            /* Message not complete. Return. */
            debug1("%s: Message not complete. Trying again: '%s'", ARGV0, str);
            fsetpos(logff[pos].fp, &fp_pos);
            break;
        }

        linesgot++;

#ifdef WIN32
        if ((p = strrchr(str, '\r')) != NULL) {
            *p = '\0';
        }
#endif

        debug2("%s: DEBUG: Reading message: '%s'", ARGV0, str);

        /* Append this line. buffer_size is a size_t, so
         * OS_MAXSTR - buffer_size - 2 wraps once the accumulated
         * text is near OS_MAXSTR and strncpy runs off the stack.
         * Copy only the bytes still free in buffer.
         */
        buffer_size = strlen(buffer);
        if (buffer[0] != '\0' && buffer_size < sizeof(buffer) - 1) {
            buffer[buffer_size] = ' ';
            buffer_size++;
            buffer[buffer_size] = '\0';
        }

        if (buffer_size >= sizeof(buffer) - 1) {
            if (!truncated && !overlong) {
                merror("%s: Large message size: '%s'", ARGV0, str);
                truncated = 1;
            }
        } else {
            size_t room = sizeof(buffer) - buffer_size - 1;
            size_t str_len = strlen(str);

            if (str_len > room) {
                memcpy(buffer + buffer_size, str, room);
                buffer[buffer_size + room] = '\0';
                if (!overlong) {
                    merror("%s: Large message size: '%s'", ARGV0, str);
                }
                truncated = 1;
            } else {
                memcpy(buffer + buffer_size, str, str_len + 1);
            }
        }

        if (linesgot < linecount) {
            if (logff[pos].skip_to_nl) {
                break;
            }
            continue;
        }

        /* Send message to queue */
        if (drop_it == 0) {
            if (SendMSG(logr_queue, buffer, logff[pos].file,
                        LOCALFILE_MQ) < 0) {
                merror(QUEUE_SEND, ARGV0);
                if ((logr_queue = StartMQ(DEFAULTQPATH, WRITE)) < 0) {
                    ErrorExit(QUEUE_FATAL, ARGV0, DEFAULTQPATH);
                }
            }
        }

        buffer[0] = '\0';
        truncated = 0;
        linesgot = 0;

        if (logff[pos].skip_to_nl) {
            break;
        }

        logff[pos].ml_lines = 0;
        logff[pos].ml_since = 0;
        fgetpos(logff[pos].fp, &fp_pos);
        continue;
    }

    /* Rewind an incomplete multiline group on budget exhaustion or while
     * waiting up to MULTILINE_WAIT seconds for remaining lines at EOF
     * (ANT-2026-N9GI9MJA). */
    if (!logff[pos].skip_to_nl && linesgot > 0 && linesgot < linecount) {
        if (logr_budget_exhausted()) {
            fsetpos(logff[pos].fp, &fp_pos);
        } else {
            time_t now = time(NULL);

            if (logff[pos].ml_lines != linesgot) {
                logff[pos].ml_lines = linesgot;
                logff[pos].ml_since = now;
                fsetpos(logff[pos].fp, &fp_pos);
            } else if ((now - logff[pos].ml_since) < MULTILINE_WAIT) {
                fsetpos(logff[pos].fp, &fp_pos);
            } else {
                logff[pos].ml_lines = 0;
                logff[pos].ml_since = 0;
            }
        }
    }

    return (NULL);
}

