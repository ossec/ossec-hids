/* Copyright (C) 2026 Atomicorp, Inc.
 * All rights reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#include "shared.h"
#include "execd.h"

/* 1 if this execq address may be passed to an active-response script.
 * "-" is the placeholder analysisd sends when the command is not keyed on
 * an address. Anything else must be one literal address or one host name.
 * ip-customblock.sh uses the field as a single file name under /ipblock, and
 * a timeout stores it for a later delete, so a path has to be refused here
 * before either runs (GHSA-p82h-q6hf-cmc9). OS_IsValidIP() treats a leading
 * '!' as negation and would accept "!127.0.0.1", so the character check is first.
 */
int ExecdSafeSrcip(const char *ip)
{
    if (ip == NULL || ip[0] == '\0') {
        return (0);
    }
    if (strcmp(ip, "-") == 0) {
        return (1);
    }
    if (!ar_safe_argument(ip)) {
        return (0);
    }
    if (OS_IsValidIP(ip, NULL) == 1) {
        return (1);
    }
    return (ar_safe_hostname(ip));
}
