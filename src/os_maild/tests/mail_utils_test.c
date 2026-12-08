/* Copyright (C) 2026 Atomicorp, Inc.
 * All rights reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

/* Unit tests for mail_utils helpers (SMS header safety). */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>

#include "../mail_utils.h"

#ifndef ARGV0
#define ARGV0 "mail_utils_test"
#endif

static void test_cc_guard_sms_only_null_to(void)
{
    assert(mail_has_cc_recipients(NULL, 1) == 0);
    assert(mail_has_cc_recipients(NULL, 0) == 0);
}

static void test_cc_guard_with_recipients(void)
{
    char *one[] = { "a@example.com", NULL };
    char *two[] = { "a@example.com", "b@example.com", NULL };

    assert(mail_has_cc_recipients(one, 0) == 0);
    assert(mail_has_cc_recipients(two, 0) == 1);
    assert(mail_has_cc_recipients(two, 1) == 0);
}

static void test_append_header_line_bounds(void)
{
    char buf[512];
    char line[64];
    int i;

    buf[0] = '\0';
    for (i = 0; i < 40; i++) {
        snprintf(line, sizeof(line), "To: <sms%02d@example.com>\r\n", i);
        if (mail_append_header_line(buf, sizeof(buf), line) != 0) {
            break;
        }
    }

    assert(strlen(buf) < sizeof(buf));
    assert(mail_append_header_line(buf, sizeof(buf), line) == -1);
    assert(strlen(buf) < sizeof(buf));
}

static void test_safe_envelope_value(void)
{
    char dst[64];

    assert(mail_safe_envelope_value("user@example.com", dst, sizeof(dst)) == 0);
    assert(strcmp(dst, "user@example.com") == 0);
    assert(mail_safe_envelope_value("bad\ruser", dst, sizeof(dst)) == -1);
    assert(dst[0] == '\0');
}

static void test_append_header_line_no_underflow(void)
{
    char buf[128];
    char line[80];
    int i;

    buf[0] = '\0';
    snprintf(line, sizeof(line), "To: <%s>\r\n",
             "0123456789012345678901234567890123456789012345678901234567890");

    for (i = 0; i < 10; i++) {
        if (mail_append_header_line(buf, sizeof(buf), line) != 0) {
            break;
        }
    }

    assert(strlen(buf) < sizeof(buf));
}

static void test_append_address_comma_list(void)
{
    char buf[128];

    buf[0] = '\0';
    assert(mail_append_address(buf, sizeof(buf), "a@example.com") == 0);
    assert(strcmp(buf, "<a@example.com>") == 0);
    assert(mail_append_address(buf, sizeof(buf), "b@example.com") == 0);
    assert(strcmp(buf, "<a@example.com>, <b@example.com>") == 0);
    assert(mail_append_address(buf, sizeof(buf), "") == -1);
    assert(mail_append_address(buf, sizeof(buf), NULL) == -1);
}

static void test_append_address_bounds(void)
{
    char buf[24];

    buf[0] = '\0';
    assert(mail_append_address(buf, sizeof(buf), "a@b.co") == 0);
    /* Second address will not fit in 24 bytes once ", <...>" is added. */
    assert(mail_append_address(buf, sizeof(buf), "longer@example.com") == -1);
    assert(strcmp(buf, "<a@b.co>") == 0);
}

static void test_append_address_rejects_crlf(void)
{
    char buf[64];

    buf[0] = '\0';
    assert(mail_append_address(buf, sizeof(buf), "bad\r@ex.com") == -1);
    assert(buf[0] == '\0');
    assert(mail_append_address(buf, sizeof(buf), "bad\n@ex.com") == -1);
    assert(buf[0] == '\0');
}

static void test_escape_body_dots(void)
{
    char dst[64];
    char small[6];

    /* SMTP: every leading dot is doubled, also after a bare LF */
    mail_escape_body_dots(".\r\na.b\r\n.\r\n.x\n.", dst, sizeof(dst), 1);
    assert(strcmp(dst, "..\r\na.b\r\n..\r\n..x\n..") == 0);

    /* Pipe: only a line that is nothing but a dot changes */
    mail_escape_body_dots(".\r\na.b\r\n.\n.x\r\n..\r\n.", dst, sizeof(dst), 0);
    assert(strcmp(dst, ". \r\na.b\r\n. \n.x\r\n..\r\n. ") == 0);

    /* A dot that does not fit together with its escape is dropped */
    mail_escape_body_dots("ab\r\n.\r\n", small, sizeof(small), 1);
    assert(strcmp(small, "ab\r\n") == 0);

    mail_escape_body_dots(NULL, dst, sizeof(dst), 1);
    assert(dst[0] == '\0');
}

static void test_fold_body_lines(void)
{
    char src[3 * MAIL_BODY_LINE_MAX];
    char dst[MAIL_FOLDED_SIZE(sizeof(src))];
    char small[MAIL_BODY_LINE_MAX + 4];
    const char *line;
    size_t n;

    /* Lines within 998 octets are copied unchanged (CRLF or bare LF) */
    memset(src, 'a', MAIL_BODY_LINE_MAX);
    strcpy(src + MAIL_BODY_LINE_MAX, "\r\nb\n.\r\n");
    mail_fold_body_lines(src, dst, sizeof(dst));
    assert(strcmp(dst, src) == 0);

    /* Over-long lines continue after CRLF + space across multiple folds */
    memset(src, 'a', sizeof(src) - 1);
    strcpy(src + sizeof(src) - 3, "\r\n");
    mail_fold_body_lines(src, dst, sizeof(dst));
    assert(strlen(dst) == strlen(src) + 2 * 3);
    for (line = dst, n = 0; line[0]; line += strcspn(line, "\n") + 1, n++) {
        assert(strcspn(line, "\r") <= MAIL_BODY_LINE_MAX);
        assert(n == 0 || line[0] == ' ');
    }
    assert(n == 3);

    /* Bare CR counts toward line length like any other octet */
    memset(src, 'a', MAIL_BODY_LINE_MAX);
    strcpy(src + MAIL_BODY_LINE_MAX, "\rb\r\n");
    mail_fold_body_lines(src, dst, sizeof(dst));
    assert(strcmp(dst + MAIL_BODY_LINE_MAX, "\r\n \rb\r\n") == 0);

    /* Never emit a truncated fold sequence without its following byte */
    mail_fold_body_lines(src, small, sizeof(small));
    assert(strlen(small) == MAIL_BODY_LINE_MAX);

    mail_fold_body_lines(NULL, dst, sizeof(dst));
    assert(dst[0] == '\0');
}

int main(void)
{
    test_cc_guard_sms_only_null_to();
    test_cc_guard_with_recipients();
    test_append_header_line_bounds();
    test_safe_envelope_value();
    test_append_header_line_no_underflow();
    test_append_address_comma_list();
    test_append_address_bounds();
    test_append_address_rejects_crlf();
    test_escape_body_dots();
    test_fold_body_lines();

    printf("mail_utils_test: OK\n");
    return (0);
}
