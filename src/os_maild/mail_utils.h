/* Copyright (C) 2026 Atomicorp, Inc.
 * All rights reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef MAIL_UTILS_H
#define MAIL_UTILS_H

#include <stddef.h>

/* RFC 5322: header lines must be at most 998 octets excluding CRLF. */
#define MAIL_HEADER_LINE_MAX 998
/* RFC 5321 4.5.3.1.6 / RFC 5322 2.1.1: body lines have the same 998-octet limit. */
#define MAIL_BODY_LINE_MAX   MAIL_HEADER_LINE_MAX
/* Buffer size (including NUL) for n octets after mail_fold_body_lines(). */
#define MAIL_FOLDED_SIZE(n)  ((n) + 3 * ((n) / (MAIL_BODY_LINE_MAX - 1)) + 1)
#define MAIL_CC_PREFIX_LEN   4 /* "Cc: " */
#define MAIL_CC_VALUE_MAX    (MAIL_HEADER_LINE_MAX - MAIL_CC_PREFIX_LEN)

/* True if address contains CR or LF (SMTP command injection risk). */
int mail_address_has_crlf(const char *addr);

/* Copy src into dst (size bytes), stripping CR/LF for safe SMTP headers. */
void mail_sanitize_header_value(const char *src, char *dst, size_t dst_size);

/* Append line to buf if space remains; returns 0 on success, -1 if full or error. */
int mail_append_header_line(char *buf, size_t cap, const char *line);

/* True when additional email_to CC recipients exist (not for SMS-only sends). */
int mail_has_cc_recipients(char **to, int sms_only);

/* Append "<addr>" or ", <addr>" to a comma-separated address list. */
int mail_append_address(char *buf, size_t cap, const char *addr);

/* Copy envelope field into dst; returns 0 on success, -1 if CRLF or empty. */
int mail_safe_envelope_value(const char *src, char *dst, size_t dst_size);

/* Return the start of the authenticated agent portion ("(agent) addr->...")
 * when location has a syslog hostname prefix ("host->(agent) addr->..."), or
 * location itself otherwise (ANT-2026-AG6WLF3P). */
char *mail_subject_start(char *location);

/* Temporarily NUL-terminate location at the hostname->"path" separator for the
 * mail subject. Returns a pointer that must be passed to
 * mail_subject_host_restore() (or NULL if no cut was made). */
char *mail_subject_host_cut(char *location);

/* Restore the byte cleared by mail_subject_host_cut() (the '-' of "->"). */
void mail_subject_host_restore(char *cut);

/* Copy a message body into dst (dst_size bytes; 2 * strlen(src) + 1 always
 * fits) so that no line of it can be taken for the end of the message.
 * smtp != 0: a line starting with '.' gets a second one, which the server
 * strips again (RFC 5321 4.5.2 transparency).
 * smtp == 0: pipe to a sendmail-like program, which stops reading at a line
 * holding only a '.' (unless run with -i) and strips nothing; that line
 * becomes ". ". */
void mail_escape_body_dots(const char *src, char *dst, size_t dst_size, int smtp);

/* Copy a message body into dst (dst_size bytes; MAIL_FOLDED_SIZE(strlen(src))
 * always fits) so no line exceeds MAIL_BODY_LINE_MAX octets (ANT-2026-QDLTHEIB).
 * Over-long lines continue on the next line after CRLF and a leading space. */
void mail_fold_body_lines(const char *src, char *dst, size_t dst_size);

#endif /* MAIL_UTILS_H */
