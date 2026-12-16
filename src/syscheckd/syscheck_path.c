/* Copyright (C) 2026 Atomicorp, Inc.
 * All rights reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 *
 * Path join helpers for syscheck directory walks (ANT-2026-1UF4D24F).
 */

#include "shared.h"
#include "syscheck.h"

int OS_SyscheckEntryFits(size_t dir_size, size_t name_len, int needs_sep)
{
    /* Room for optional '/', entry name, and NUL. Rejects the old
     * PATH_MAX - dir_size - 2 wrap when dir_size is near PATH_MAX. */
    size_t need = dir_size + name_len + 1; /* name + NUL */

    if (needs_sep) {
        need++;
    }
    return (need <= (size_t)PATH_MAX);
}

int OS_SyscheckJoinEntryPath(char *f_name, size_t f_name_sz,
                             const char *dir_name, size_t dir_size,
                             const char *entry_name)
{
    char *s_name;
    size_t remain;
    size_t name_len;
    int needs_sep;

    if (!f_name || !dir_name || !entry_name || f_name_sz < 3) {
        return (-1);
    }

    name_len = strlen(entry_name);
    needs_sep = (dir_size > 0 && dir_name[dir_size - 1] != '/');
    if (!OS_SyscheckEntryFits(dir_size, name_len, needs_sep)) {
        return (-1);
    }

    if (dir_size >= f_name_sz) {
        return (-1);
    }

    memcpy(f_name, dir_name, dir_size);
    s_name = f_name + dir_size;

    if (needs_sep) {
        if ((size_t)(s_name - f_name) + 1 >= f_name_sz) {
            return (-1);
        }
        *s_name++ = '/';
    }
    *s_name = '\0';

    remain = f_name_sz - (size_t)(s_name - f_name);
    if (remain == 0) {
        return (-1);
    }

    /* snprintf with remaining room — never PATH_MAX - dir_size - 2. */
    if ((size_t)snprintf(s_name, remain, "%s", entry_name) >= remain) {
        return (-1);
    }
    return (0);
}

#ifndef WIN32
static int hex_nibble(unsigned char c)
{
    if (c >= '0' && c <= '9') {
        return (int)(c - '0');
    }
    if (c >= 'a' && c <= 'f') {
        return (int)(c - 'a' + 10);
    }
    if (c >= 'A' && c <= 'F') {
        return (int)(c - 'A' + 10);
    }
    return (-1);
}

/* True if p starts with "\xHH" where HH is one of the byte values we escape
 * (0x00..0x1f, 0x7f, or 0x5c). Escaping that leading '\' as "\x5c" makes
 * fim_msg_name() injective without altering ordinary backslash names. */
static int starts_with_escaped_seq(const unsigned char *p)
{
    int hi;
    int lo;
    int val;

    if (p[0] != '\\' || p[1] != 'x') {
        return (0);
    }
    hi = hex_nibble(p[2]);
    if (hi < 0) {
        return (0);
    }
    lo = hex_nibble(p[3]);
    if (lo < 0) {
        return (0);
    }
    val = (hi << 4) | lo;
    return (val < 0x20 || val == 0x7f || val == 0x5c);
}
#endif

/* Encode control characters (0x00..0x1f, 0x7f) in a file path as "\xHH"
 * before placing it into a syscheck wire message so newlines cannot split
 * the filename into a diff and stripped control bytes cannot collide with
 * another file's DB row (ANT-2026-9W43HKFK).
 *
 * Returns path unchanged when no escaping is needed; otherwise returns a
 * static buffer (syscheckd builds one message at a time).
 */
const char *fim_msg_name(const char *path)
{
    static const char hex[] = "0123456789abcdef";
    static char escaped[OS_MAXSTR + 1];
    const unsigned char *p;
    size_t out = 0;
    int need = 0;

    if (!path) {
        return ("");
    }

    for (p = (const unsigned char *)path; *p != '\0'; p++) {
        if (*p < 0x20 || *p == 0x7f) {
            need = 1;
            break;
        }
#ifndef WIN32
        if (*p == '\\' && starts_with_escaped_seq(p)) {
            need = 1;
            break;
        }
#endif
    }
    if (!need) {
        return (path);
    }

    for (p = (const unsigned char *)path; *p != '\0'; p++) {
        int esc = (*p < 0x20 || *p == 0x7f);
#ifndef WIN32
        if (!esc && *p == '\\' && starts_with_escaped_seq(p)) {
            esc = 1;
        }
#endif
        if (esc) {
            if (out + 4 > (size_t)OS_MAXSTR) {
                break;
            }
            escaped[out++] = '\\';
            escaped[out++] = 'x';
            escaped[out++] = hex[(*p >> 4) & 0x0f];
            escaped[out++] = hex[*p & 0x0f];
        } else {
            if (out + 1 > (size_t)OS_MAXSTR) {
                break;
            }
            escaped[out++] = (char)*p;
        }
    }
    escaped[out] = '\0';
    return (escaped);
}
