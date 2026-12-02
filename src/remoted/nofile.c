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

#include <sys/resource.h>

/* OS_StartCounter() keeps one queue/rids file open per agent and exits when
 * an open fails, at start-up and on every reload of client.keys. The keys
 * file may hold up to MAX_AGENTS entries (manage_agents and ossec-authd
 * write it while remoted runs), which is more than the usual soft limit of
 * 1024 open files. Raise the limit so that every agent OS_ReadKeys() accepts
 * fits next to the descriptors remoted uses for everything else. Call this
 * before Privsep_SetUser(): lifting the hard limit needs root.
 */
void remoted_raise_nofile(void)
{
    struct rlimit rl;
    rlim_t need = (rlim_t)MAX_AGENTS + REMOTED_NOFILE_RESERVE;
    rlim_t hard;
    int my_error;

    if (getrlimit(RLIMIT_NOFILE, &rl) < 0) {
        return;
    }
    if (rl.rlim_cur >= need) {
        return;
    }

    hard = rl.rlim_max;
    if (hard < need) {
        rl.rlim_max = need;
    }
    rl.rlim_cur = need;
    if (setrlimit(RLIMIT_NOFILE, &rl) == 0) {
        return;
    }
    my_error = errno;

    /* Stay inside the hard limit this process is allowed to use. */
    rl.rlim_cur = hard;
    rl.rlim_max = hard;
    (void)setrlimit(RLIMIT_NOFILE, &rl);

    merror("%s: WARN: Unable to raise the open-file limit to %llu (%s). "
           "Not all of the %d agents allowed may fit.",
           ARGV0, (unsigned long long)need, strerror(my_error), MAX_AGENTS);
}
