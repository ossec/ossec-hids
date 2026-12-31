/* Copyright (C) 2026 OSSEC Project
 * All rights reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef __WIN_OPENSSL_INIT_H
#define __WIN_OPENSSL_INIT_H

#ifdef WIN32

/* Neutralize OpenSSL's compiled-in MinGW sysroot search paths (OPENSSLDIR,
 * MODULESDIR, ENGINESDIR) and disable automatic openssl.cnf loading before
 * any OpenSSL call can run in a privileged Windows process (CWE-427).
 *
 * Thread-safe and idempotent. Returns 1 on success, 0 if OpenSSL init failed.
 */
int os_win_harden_openssl(void);

#endif /* WIN32 */

#endif /* __WIN_OPENSSL_INIT_H */
