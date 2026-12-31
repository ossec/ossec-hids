/* Copyright (C) 2026 OSSEC Project
 * All rights reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifdef WIN32

#include <stdlib.h>
#ifndef OSSEC_WIN_OPENSSL_TEST_STANDIN
#include <windows.h>
#endif

#include "win_openssl_init.h"

#ifdef LIBOPENSSL_ENABLED
#include <openssl/crypto.h>
#include <openssl/opensslv.h>
#endif

/* 0 = uninitialized, 1 = initializing, 2 = initialized */
static volatile LONG os_win_openssl_state = 0;
static int os_win_openssl_rc = 1;

/* Neutralize OpenSSL's compiled-in MinGW sysroot search paths (OPENSSLDIR,
 * MODULESDIR, ENGINESDIR — e.g. /usr/i686-w64-mingw32/..., which resolve to
 * user-writable C:\usr\... on Windows; CWE-427) before any OpenSSL call can
 * trigger lazy auto-initialization and load an attacker-planted openssl.cnf
 * or provider/engine DLL into a privileged process (OssecSvc / LocalSystem).
 */
int os_win_harden_openssl(void)
{
    if (InterlockedCompareExchange(&os_win_openssl_state, 2, 2) == 2) {
        return os_win_openssl_rc;
    }

    if (InterlockedCompareExchange(&os_win_openssl_state, 1, 0) == 0) {
        int rc = 1;

        /* Point OpenSSL config/module/engine environment overrides at the
         * reserved Windows DOS device "NUL" (cannot be created or written by
         * users and is not a directory) in both the Win32 environment block
         * and the MSVCRT _environ table.
         */
        (void)SetEnvironmentVariableA("OPENSSL_CONF", "NUL");
        (void)SetEnvironmentVariableA("OPENSSL_MODULES", "NUL");
        (void)SetEnvironmentVariableA("OPENSSL_ENGINES", "NUL");
        (void)_putenv("OPENSSL_CONF=NUL");
        (void)_putenv("OPENSSL_MODULES=NUL");
        (void)_putenv("OPENSSL_ENGINES=NUL");

#if defined(LIBOPENSSL_ENABLED) && defined(OPENSSL_INIT_NO_LOAD_CONFIG)
        /* Permanently disable OpenSSL's automatic openssl.cnf loading.
         * OpenSSL 3's built-in default provider does not require a config file.
         */
        rc = OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG, NULL);
#endif

        os_win_openssl_rc = rc;
        InterlockedExchange(&os_win_openssl_state, 2);
        return rc;
    }

    while (InterlockedCompareExchange(&os_win_openssl_state, 2, 2) != 2) {
        Sleep(1);
    }

    return os_win_openssl_rc;
}

#ifdef __GNUC__
__attribute__((constructor))
static void os_win_harden_openssl_ctor(void)
{
    (void)os_win_harden_openssl();
}
#endif

#endif /* WIN32 */
