/* Copyright (C) 2026 Atomicorp, Inc.
 * All rights reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include <stdio.h>
#include <string.h>

#include "mail_utils.h"

int mail_address_has_crlf(const char *addr)
{
    if (!addr) {
        return (0);
    }

    return (strchr(addr, '\r') != NULL || strchr(addr, '\n') != NULL);
}

void mail_sanitize_header_value(const char *src, char *dst, size_t dst_size)
{
    size_t j = 0;

    if (!dst || dst_size == 0) {
        return;
    }

    if (!src) {
        dst[0] = '\0';
        return;
    }

    while (src[0] && j < dst_size - 1) {
        if (src[0] != '\r' && src[0] != '\n') {
            dst[j++] = src[0];
        }
        src++;
    }
    dst[j] = '\0';
}

int mail_append_header_line(char *buf, size_t cap, const char *line)
{
    size_t used;
    size_t room;
    size_t line_len;

    if (!buf || cap == 0 || !line) {
        return (-1);
    }

    used = strlen(buf);
    if (used >= cap - 1) {
        return (-1);
    }

    line_len = strlen(line);
    room = cap - used - 1;
    if (line_len > room) {
        /* Do not partially write; leave existing contents intact. */
        return (-1);
    }

    memcpy(buf + used, line, line_len + 1);
    return (0);
}

int mail_has_cc_recipients(char **to, int sms_only)
{
    if (sms_only || !to) {
        return (0);
    }

    return (to[1] != NULL);
}

int mail_append_address(char *buf, size_t cap, const char *addr)
{
    char piece[320];
    int n;

    if (!buf || cap == 0 || !addr || addr[0] == '\0' ||
        mail_address_has_crlf(addr)) {
        return (-1);
    }

    if (buf[0] != '\0') {
        n = snprintf(piece, sizeof(piece), ", <%s>", addr);
    } else {
        n = snprintf(piece, sizeof(piece), "<%s>", addr);
    }

    if (n < 0 || (size_t)n >= sizeof(piece)) {
        return (-1);
    }

    return mail_append_header_line(buf, cap, piece);
}

int mail_safe_envelope_value(const char *src, char *dst, size_t dst_size)
{
    if (!dst || dst_size == 0) {
        return (-1);
    }

    if (!src || mail_address_has_crlf(src)) {
        dst[0] = '\0';
        return (-1);
    }

    mail_sanitize_header_value(src, dst, dst_size);
    return (dst[0] != '\0') ? 0 : -1;
}

char *mail_subject_start(char *location)
{
    char *sep;
    const char *p;

    if (!location) {
        return (NULL);
    }

    /* For "hostname->(agent) addr->file", advance past "hostname->" so the
     * mail subject identifies the authenticated agent rather than the log
     * line's forged hostname. A hostname contains no spaces, distinguishing
     * it from "(agent) addr->..." (ANT-2026-AG6WLF3P). */
    sep = strstr(location, "->");
    if (sep && sep[2] == '(') {
        for (p = location; p < sep; p++) {
            if (*p == ' ' || *p == '\t') {
                return (location);
            }
        }
        return (sep + 2);
    }

    return (location);
}

char *mail_subject_host_cut(char *location)
{
    char *subject_host;

    if (!location) {
        return (NULL);
    }

    /* Cut at the "->" separator itself. Searching for '>' alone and stepping
     * back writes before the buffer when location starts with '>' (e.g. an ASL
     * [Host ...] value, or a forged ** Alert location line). ANT-2026-H2JMYHXZ */
    subject_host = strstr(location, "->");
    if (subject_host) {
        *subject_host = '\0';
    }

    return (subject_host);
}

void mail_subject_host_restore(char *cut)
{
    if (cut) {
        *cut = '-';
    }
}

void mail_escape_body_dots(const char *src, char *dst, size_t dst_size, int smtp)
{
    size_t j = 0;
    int line_start = 1;

    if (!dst || dst_size == 0) {
        return;
    }

    if (!src) {
        dst[0] = '\0';
        return;
    }

    while (src[0] && j < dst_size - 1) {
        if (line_start && src[0] == '.' &&
            (smtp || src[1] == '\r' || src[1] == '\n' || src[1] == '\0')) {
            /* Never emit the dot without its escape */
            if (j + 2 > dst_size - 1) {
                break;
            }
            dst[j++] = '.';
            dst[j++] = smtp ? '.' : ' ';
        } else {
            dst[j++] = src[0];
        }
        line_start = (src[0] == '\n');
        src++;
    }
    dst[j] = '\0';
}

void mail_fold_body_lines(const char *src, char *dst, size_t dst_size)
{
    size_t j = 0;
    size_t line_len = 0;

    if (!dst || dst_size == 0) {
        return;
    }

    if (!src) {
        dst[0] = '\0';
        return;
    }

    while (src[0] && j < dst_size - 1) {
        if (line_len >= MAIL_BODY_LINE_MAX && src[0] != '\n' &&
            !(src[0] == '\r' && src[1] == '\n')) {
            /* Never emit the fold break without the byte that follows it */
            if (j + 4 > dst_size - 1) {
                break;
            }
            dst[j++] = '\r';
            dst[j++] = '\n';
            dst[j++] = ' ';
            line_len = 1;
        }
        dst[j++] = src[0];
        line_len = (src[0] == '\n') ? 0 : line_len + 1;
        src++;
    }
    dst[j] = '\0';
}
