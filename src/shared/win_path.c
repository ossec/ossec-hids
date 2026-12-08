/* Copyright (C) 2026 Atomicorp
 * All rights reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#include <limits.h>
#include <stdlib.h>
#include <string.h>

#include "file_op.h"

#ifdef WIN32
#ifndef WC_ERR_INVALID_CHARS
#define WC_ERR_INVALID_CHARS 0x00000080
#endif
#endif

static int os_path_sep(char c)
{
    return (c == '\\' || c == '/');
}

static int os_drive_letter(char c)
{
    return ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'));
}

/* 1 when path has a ".." component */
static int os_has_dotdot(const char *p)
{
    for (; *p != '\0'; p++) {
        if (os_path_sep(p[0]) && p[1] == '.' && p[2] == '.' &&
                (p[3] == '\0' || os_path_sep(p[3]))) {
            return (1);
        }
    }
    return (0);
}

int os_win_network_path(const char *path)
{
    const char *p;

    if (path == NULL) {
        return (0);
    }

    p = path;
    while (*p == ' ') {
        p++;
    }

    /* \\server\share, \\?\UNC\..., \\.\pipe\..., and the // forms.
     * \\?\C:\ is a local extended path unless that drive is mapped.
     * Windows takes \??\ (back slashes only) for the same prefix as
     * \\?\, so \??\UNC\... is a server as well.
     */
    if ((os_path_sep(p[0]) && os_path_sep(p[1])) ||
            (p[0] == '\\' && p[1] == '?' && p[2] == '?' && p[3] == '\\')) {
        if (!(p[2] == '?' && os_path_sep(p[3]) &&
              os_drive_letter(p[4]) && p[5] == ':')) {
            return (1);
        }
        /* Unless the prefix is \\?\ with back slashes only, Windows
         * still resolves "..", and behind this prefix that can step off
         * the drive: //?/C:/../UNC/server/share.
         */
        if (os_has_dotdot(p + 6)) {
            return (1);
        }
#ifndef WIN32
        return (0);
#else
        p += 4;
#endif
    }

#ifdef WIN32
    if (os_drive_letter(p[0]) && p[1] == ':') {
        char root[4];

        root[0] = p[0];
        root[1] = ':';
        root[2] = '\\';
        root[3] = '\0';
        if (GetDriveType(root) == DRIVE_REMOTE) {
            return (1);
        }
    }
#endif

    return (0);
}

/* Case-insensitive match of a single path component at p. */
static int os_win_component_eq(const char *p, const char *name, size_t nlen)
{
    size_t i;

    for (i = 0; i < nlen; i++) {
        char a = p[i];
        char b = name[i];

        if (a >= 'A' && a <= 'Z') {
            a = (char)(a - 'A' + 'a');
        }
        if (b >= 'A' && b <= 'Z') {
            b = (char)(b - 'A' + 'a');
        }
        if (a != b) {
            return (0);
        }
    }
    return (p[nlen] == '\0' || os_path_sep(p[nlen]));
}

/* Pointer to the named component, or NULL. */
static const char *os_win_find_component(const char *path, const char *name)
{
    size_t nlen = strlen(name);
    const char *p = path;

    if (path == NULL || name == NULL || name[0] == '\0') {
        return (NULL);
    }

    if (os_win_component_eq(p, name, nlen)) {
        return (p);
    }
    while (*p != '\0') {
        if (os_path_sep(*p) && os_win_component_eq(p + 1, name, nlen)) {
            return (p + 1);
        }
        p++;
    }
    return (NULL);
}

int os_win_sysnative_rewrite(const char *in, char *out, size_t n)
{
    const char *hit;
    size_t prefix;
    size_t need;
    const char *rest;
    static const char sysnative[] = "Sysnative";

    if (in == NULL || out == NULL || n == 0) {
        return (0);
    }
    out[0] = '\0';

    /* Explicit 32-bit or already-native views stay as configured. */
    if (os_win_find_component(in, "Sysnative") != NULL ||
            os_win_find_component(in, "SysWOW64") != NULL) {
        return (0);
    }

    hit = os_win_find_component(in, "System32");
    if (hit == NULL) {
        return (0);
    }

    prefix = (size_t)(hit - in);
    rest = hit + strlen("System32");
    need = prefix + strlen(sysnative) + strlen(rest) + 1;
    if (need > n) {
        return (0);
    }

    memcpy(out, in, prefix);
    memcpy(out + prefix, sysnative, strlen(sysnative));
    memcpy(out + prefix + strlen(sysnative), rest, strlen(rest) + 1);
    return (1);
}

#ifdef WIN32
int os_win_is_wow64(void)
{
#ifdef _WIN64
    return (0);
#else
    {
        static int cached = -1;
        BOOL wow64 = FALSE;
        typedef BOOL (WINAPI *fn_IsWow64Process)(HANDLE, PBOOL);
        fn_IsWow64Process fn;
        FARPROC proc;

        if (cached != -1) {
            return (cached);
        }

        proc = GetProcAddress(GetModuleHandle("kernel32.dll"),
                              "IsWow64Process");
        fn = (fn_IsWow64Process)(void *)proc;
        if (fn && fn(GetCurrentProcess(), &wow64) && wow64) {
            cached = 1;
        } else {
            cached = 0;
        }
        return (cached);
    }
#endif
}

WCHAR *os_win_utf8_to_wide(const char *s)
{
    int need;
    WCHAR *wbuf;
    unsigned int cp = CP_UTF8;
    DWORD flags = MB_ERR_INVALID_CHARS;

    if (s == NULL) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return (NULL);
    }

    need = MultiByteToWideChar(cp, flags, s, -1, NULL, 0);
    if (need <= 0) {
        DWORD err = GetLastError();
        if (err != ERROR_NO_UNICODE_TRANSLATION) {
            SetLastError(err);
            return (NULL);
        }
        /* Legacy ANSI configuration path (e.g. CP1252/CP932 ossec.conf). */
        cp = CP_ACP;
        flags = 0;
        need = MultiByteToWideChar(cp, flags, s, -1, NULL, 0);
        if (need <= 0) {
            return (NULL);
        }
    }

    wbuf = (WCHAR *)malloc((size_t)need * sizeof(WCHAR));
    if (wbuf == NULL) {
        SetLastError(ERROR_NOT_ENOUGH_MEMORY);
        return (NULL);
    }

    if (MultiByteToWideChar(cp, flags, s, -1, wbuf, need) <= 0) {
        DWORD err = GetLastError();
        free(wbuf);
        SetLastError(err);
        return (NULL);
    }

    return (wbuf);
}

int os_win_wide_to_utf8(const WCHAR *w, int wlen, char *out, size_t out_sz)
{
    int n;
    int cap;

    if (w == NULL || out == NULL || out_sz == 0) {
        if (out != NULL && out_sz > 0) {
            out[0] = '\0';
        }
        SetLastError(ERROR_INVALID_PARAMETER);
        return (-1);
    }

    if (wlen == 0) {
        out[0] = '\0';
        return (0);
    }

    if (wlen > 0) {
        int i;

        /* Reject embedded NUL in counted buffers (e.g. ReadDirectoryChangesW). */
        for (i = 0; i < wlen; i++) {
            if (w[i] == 0) {
                out[0] = '\0';
                SetLastError(ERROR_INVALID_PARAMETER);
                return (-1);
            }
        }
        if (out_sz <= 1) {
            out[0] = '\0';
            SetLastError(ERROR_INSUFFICIENT_BUFFER);
            return (-1);
        }
        cap = (out_sz - 1 > (size_t)INT_MAX) ? INT_MAX : (int)(out_sz - 1);
        n = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS,
                                w, wlen, out, cap, NULL, NULL);
        if (n <= 0) {
            out[0] = '\0';
            return (-1);
        }
        out[n] = '\0';
        return (n);
    }

    cap = (out_sz > (size_t)INT_MAX) ? INT_MAX : (int)out_sz;
    n = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS,
                            w, -1, out, cap, NULL, NULL);
    if (n <= 0) {
        out[0] = '\0';
        return (-1);
    }
    out[n - 1] = '\0';
    return (n - 1);
}

char *os_win_ensure_utf8(const char *s)
{
    int wlen;
    WCHAR *wbuf;
    int ulen;
    char *ubuf;

    if (s == NULL) {
        return (NULL);
    }

    /* Already valid UTF-8 (including pure ASCII): keep as-is. */
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s, -1, NULL, 0) > 0) {
        size_t slen = strlen(s);
        ubuf = (char *)malloc(slen + 1);
        if (ubuf == NULL) {
            return (NULL);
        }
        memcpy(ubuf, s, slen + 1);
        return (ubuf);
    }

    wlen = MultiByteToWideChar(CP_ACP, 0, s, -1, NULL, 0);
    if (wlen <= 0) {
        return (NULL);
    }
    wbuf = (WCHAR *)malloc((size_t)wlen * sizeof(WCHAR));
    if (wbuf == NULL) {
        return (NULL);
    }
    if (MultiByteToWideChar(CP_ACP, 0, s, -1, wbuf, wlen) <= 0) {
        free(wbuf);
        return (NULL);
    }

    ulen = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS,
                               wbuf, -1, NULL, 0, NULL, NULL);
    if (ulen <= 0) {
        free(wbuf);
        return (NULL);
    }
    ubuf = (char *)malloc((size_t)ulen);
    if (ubuf == NULL) {
        free(wbuf);
        return (NULL);
    }
    if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS,
                            wbuf, -1, ubuf, ulen, NULL, NULL) <= 0) {
        free(wbuf);
        free(ubuf);
        return (NULL);
    }

    free(wbuf);
    return (ubuf);
}

int os_win_expand_env_utf8(const char *src, char *out, size_t out_sz)
{
    WCHAR *wsrc;
    WCHAR *wexp;
    DWORD need;
    DWORD written;

    if (src == NULL || out == NULL || out_sz == 0) {
        if (out != NULL && out_sz > 0) {
            out[0] = '\0';
        }
        return (-1);
    }

    wsrc = os_win_utf8_to_wide(src);
    if (wsrc == NULL) {
        out[0] = '\0';
        return (-1);
    }

    need = ExpandEnvironmentStringsW(wsrc, NULL, 0);
    if (need == 0) {
        free(wsrc);
        out[0] = '\0';
        return (-1);
    }

    wexp = (WCHAR *)malloc((size_t)need * sizeof(WCHAR));
    if (wexp == NULL) {
        free(wsrc);
        out[0] = '\0';
        return (-1);
    }

    written = ExpandEnvironmentStringsW(wsrc, wexp, need);
    free(wsrc);
    if (written == 0 || written > need) {
        free(wexp);
        out[0] = '\0';
        return (-1);
    }

    if (os_win_wide_to_utf8(wexp, -1, out, out_sz) < 0) {
        free(wexp);
        out[0] = '\0';
        return (-1);
    }

    free(wexp);
    return (0);
}
#endif /* WIN32 */
