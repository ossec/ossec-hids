/* Copyright (C) 2009 Trend Micro Inc.
 * All rights reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#include <stdbool.h>

#include "csyslogd.h"

/* Escape CEF messages according to the standards */
char *cefescape(const char *msg, const bool header)
{
    static char *buffer = NULL;
    const char *ptr;
    char *buffptr;
    size_t size;
    int needs_escape = 0;

    /* Recycle the buffer */
    if (buffer) {
        os_free(buffer);
        buffer = NULL;
    }

    /* Cleanup call */
    if (NULL == msg) {
        return NULL;
    }

    if (header && strchr(msg, '|')) {
        needs_escape = 1;
    }
    if (!header && strchr(msg, '=')) {
        needs_escape = 1;
    }
    if (strchr(msg, '\\') || strchr(msg, '\r') || strchr(msg, '\n')) {
        needs_escape = 1;
    }
    if (!needs_escape) {
        return (char *)msg;
    }

    /* Calculate the size of the escaped message
     *
     * In the header we replace \r and \n with a
     * space, so there's no change in size.
     */
    ptr = msg;
    size = 1;
    while (*ptr) {
        if (('\\' == *ptr) ||
            (header && ('|' == *ptr)) ||
            (!header && (
                ('=' == *ptr) ||
                ('\r' == *ptr) ||
                ('\n' == *ptr)
            )))
        {
            size += 2;
        } else {
            size += 1;
        }
        ptr++;
    }

    /* Allocate the new buffer and start escaping */
    buffer = (char*) malloc(size);
    buffer[size-1] = '\0';
    ptr = msg;
    buffptr = buffer;
    while (*ptr) {
        if ('\\' == *ptr) {
            *buffptr = '\\';
            *(buffptr + 1) = '\\';
            buffptr += 2;
        } else if ('\r' == *ptr) {
            *buffptr = header ? ' ' : '\\';
            buffptr++;
            if (!header) {
                *buffptr = 'r';
                buffptr++;
            }
        } else if ('\n' == *ptr) {
            *buffptr = header ? ' ' : '\\';
            buffptr++;
            if (!header) {
                *buffptr = 'n';
                buffptr++;
            }
        } else if (header && ('|' == *ptr)) {
            *buffptr = '\\';
            *(buffptr + 1) = '|';
            buffptr += 2;
        } else if (!header && ('=' == *ptr)) {
            *buffptr = '\\';
            *(buffptr + 1) = '=';
            buffptr += 2;
        } else {
            *buffptr = *ptr;
            buffptr++;
        }
        ptr++;
    }

    return buffer;
}

/* Escape Splunk key="value" fields: encode '"' as \x22 and double '\' so
 * attacker-controlled values cannot escape their closing quote or collide
 * with unquoted paths (ANT-2026-RXUWSL9Z, ANT-2026-9BZTQIGS). CR/LF become
 * spaces so a UDP syslog datagram cannot be split into further key=value lines.
 */
char *splunkescape(const char *msg)
{
    static char *buffer = NULL;
    const char *ptr;
    char *buffptr;

    /* Recycle the buffer */
    if (buffer) {
        os_free(buffer);
        buffer = NULL;
    }

    /* Cleanup call */
    if (NULL == msg) {
        return NULL;
    }

    if (!strchr(msg, '"') && !strchr(msg, '\\') &&
            !strchr(msg, '\r') && !strchr(msg, '\n')) {
        return (char *)msg;
    }

    /* Worst case every character is a double quote (\x22) */
    os_calloc(4 * strlen(msg) + 1, sizeof(char), buffer);
    ptr = msg;
    buffptr = buffer;
    while (*ptr) {
        if ('\\' == *ptr) {
            *buffptr = '\\';
            *(buffptr + 1) = '\\';
            buffptr += 2;
        } else if ('\r' == *ptr || '\n' == *ptr) {
            *buffptr = ' ';
            buffptr++;
        } else if ('"' == *ptr) {
            memcpy(buffptr, "\\x22", 4);
            buffptr += 4;
        } else {
            *buffptr = *ptr;
            buffptr++;
        }
        ptr++;
    }
    *buffptr = '\0';

    return buffer;
}

/* Escape default csyslog " name: value;" fields: ';' terminates the field in
 * OSSECAlert_Decoder_Exec() and allows later injected fields (e.g. "srcip:")
 * to overwrite earlier ones (ANT-2026-YDO8C31X). Replace ';' with ',' (matching
 * read_ossecalert()) and CR/LF with spaces on a copy so other output formats
 * see al_data unchanged.
 */
char *defaultescape(const char *msg)
{
    static char *buffer = NULL;
    char *buffptr;

    if (buffer) {
        os_free(buffer);
        buffer = NULL;
    }

    if (NULL == msg) {
        return NULL;
    }

    if (!strchr(msg, ';') && !strchr(msg, '\r') && !strchr(msg, '\n')) {
        return (char *)msg;
    }

    os_strdup(msg, buffer);
    for (buffptr = buffer; *buffptr != '\0'; buffptr++) {
        if (*buffptr == ';') {
            *buffptr = ',';
        } else if (*buffptr == '\r' || *buffptr == '\n') {
            *buffptr = ' ';
        }
    }

    return buffer;
}
