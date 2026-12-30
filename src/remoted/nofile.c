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

static unsigned int remoted_count_tcp_listeners(void)
{
    unsigned int count = 0;
    int i;

    if (!logr.conn || !logr.proto) {
        return 0;
    }

    for (i = 0; i < REMOTE_LISTENERS_MAX && logr.conn[i] != 0; i++) {
        if (logr.conn[i] != SECURE_CONN && logr.proto[i] == IPPROTO_TCP) {
            count++;
        }
    }

    return count;
}

static int remoted_has_secure_tcp(void)
{
    int i;

    if (!logr.conn || !logr.proto) {
        return 0;
    }

    for (i = 0; i < REMOTE_LISTENERS_MAX && logr.conn[i] != 0; i++) {
        if (logr.conn[i] == SECURE_CONN &&
                (logr.proto[i] == IPPROTO_TCP ||
                 logr.proto[i] == REMOTED_PROTO_BOTH)) {
            return 1;
        }
    }

    return 0;
}

rlim_t remoted_nofile_needed(void)
{
    rlim_t need = (rlim_t)MAX_AGENTS + REMOTED_NOFILE_RESERVE;
    unsigned int tcp_listeners = remoted_count_tcp_listeners();

    /* Secure TCP agents each hold one connected socket alongside their rids file. */
    if (remoted_has_secure_tcp()) {
        need += (rlim_t)MAX_AGENTS;
    }

    /* Each syslog TCP listener creates its own worker pool and task queue,
     * which can hold client sockets concurrently across all configured TCP
     * listeners. Budget for every configured TCP listener pool on top of
     * MAX_AGENTS + REMOTED_NOFILE_RESERVE.
     */
    if (tcp_listeners > 0) {
        int worker_pool = getDefine_Int("remoted", "syslog_tcp_worker_pool",
                                        REMOTED_SYSLOG_TCP_WORKERS_MIN,
                                        REMOTED_SYSLOG_TCP_WORKERS_MAX);
        int max_tasks = getDefine_Int("remoted", "syslog_tcp_max_tasks",
                                      REMOTED_SYSLOG_TCP_TASKS_MIN,
                                      REMOTED_SYSLOG_TCP_TASKS_MAX);
        rlim_t per_listener = (rlim_t)worker_pool + (rlim_t)max_tasks;

        need += (rlim_t)tcp_listeners * per_listener;
    }

    return need;
}

/* OS_StartCounter() keeps one queue/rids file open per agent and exits when
 * an open fails, at start-up and on every reload of client.keys. The keys
 * file may hold up to MAX_AGENTS entries (manage_agents and ossec-authd
 * write it while remoted runs), which is more than the usual soft limit of
 * 1024 open files. Raise the limit so that every agent OS_ReadKeys() accepts
 * fits next to any configured syslog TCP client pools and the descriptors
 * remoted uses for everything else. Call this before Privsep_SetUser():
 * lifting the hard limit needs root.
 */
void remoted_raise_nofile(void)
{
    struct rlimit rl;
    rlim_t need = remoted_nofile_needed();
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
