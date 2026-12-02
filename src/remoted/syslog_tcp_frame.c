/* Copyright (C) 2026 Atomicorp, Inc.
 * All rights reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "shared.h"
#include "remoted.h"

#include <string.h>

/* Forward every complete TCP syslog line in storage_buffer. Strip a trailing
 * CR and a leading <PRI> on each line, leave any incomplete rest at the front,
 * and update *sb_used. send_fn returns <0 to abort. ANT-2026-2BEPXI8W.
 */
int syslog_tcp_drain_complete_lines(char *storage_buffer, size_t *sb_used,
                                    int (*send_fn)(const char *msg, void *ctx),
                                    void *ctx)
{
    char *line;
    char *line_end;
    char *buffer_pt;

    if (!storage_buffer || !sb_used || !send_fn) {
        return (-1);
    }

    line = storage_buffer;
    while ((line_end = strchr(line, '\n')) != NULL) {
        *line_end = '\0';

        /* Only the CR of a CRLF line end is framing; one inside the line
         * is the sender's text and must not end the line early. */
        if (line_end > line && line_end[-1] == '\r') {
            line_end[-1] = '\0';
        }

        if (line[0] == '<') {
            buffer_pt = strchr(line + 1, '>');
            if (buffer_pt) {
                buffer_pt++;
            } else {
                buffer_pt = line;
            }
        } else {
            buffer_pt = line;
        }

        if (send_fn(buffer_pt, ctx) < 0) {
            return (-1);
        }

        line = line_end + 1;
    }

    *sb_used = strlen(line);
    memmove(storage_buffer, line, *sb_used + 1);
    return (0);
}

/* Discard the rest of an over-long line whose start was already forwarded,
 * so it cannot become an event of its own. While *skip_to_nl is set,
 * storage_buffer holds only bytes of that line: drop them up to and including
 * the first newline, clear *skip_to_nl there, keep what follows at the front,
 * and update *sb_used.
 */
void syslog_tcp_skip_to_newline(char *storage_buffer, size_t *sb_used,
                                int *skip_to_nl)
{
    char *line_end;

    if (!storage_buffer || !sb_used || !skip_to_nl || !*skip_to_nl) {
        return;
    }

    line_end = strchr(storage_buffer, '\n');
    if (!line_end) {
        *sb_used = 0;
        storage_buffer[0] = '\0';
        return;
    }

    line_end++;
    *sb_used = strlen(line_end);
    memmove(storage_buffer, line_end, *sb_used + 1);
    *skip_to_nl = 0;
}
