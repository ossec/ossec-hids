/* Copyright (C) 2009 Trend Micro Inc.
 * All rights reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

/* remote daemon
 * Listen to remote packets and forward them to the analysis system
 */

#include "shared.h"
#include "os_net/os_net.h"
#include "remoted.h"

/* Global variables */
keystore keys;
remoted logr;
remoted_listener remoted_listeners[REMOTE_LISTENERS_MAX];
__thread remoted_listener *remoted_self = NULL;
remoted_listener *remoted_secure_listener = NULL;
volatile sig_atomic_t remoted_shutting_down = 0;
volatile sig_atomic_t remoted_force_exit = 0;

static unsigned int remoted_queue_drops = 0;
static pthread_mutex_t remoted_drops_mu = PTHREAD_MUTEX_INITIALIZER;

void remoted_request_shutdown(int sig)
{
    (void)sig;

    if (!remoted_shutting_down) {
        remoted_shutting_down = 1;
        remoted_close_listeners();
        return;
    }

    remoted_force_exit = 1;
}

void remoted_close_listeners(void)
{
    int i;
    int j;

    for (i = 0; i < REMOTE_LISTENERS_MAX; i++) {
        remoted_listener *listener = &remoted_listeners[i];

        if (listener->netinfo != NULL) {
            for (j = 0; j < listener->netinfo->fdcnt; j++) {
                if (listener->netinfo->fds[j] >= 0) {
                    close(listener->netinfo->fds[j]);
                }
            }
        }
        if (listener->tcp_netinfo != NULL) {
            for (j = 0; j < listener->tcp_netinfo->fdcnt; j++) {
                if (listener->tcp_netinfo->fds[j] >= 0) {
                    close(listener->tcp_netinfo->fds[j]);
                }
            }
        }
    }
}

static int remoted_pools_active(void)
{
    int i;
    int total = 0;

    for (i = 0; i < REMOTE_LISTENERS_MAX; i++) {
        if (remoted_listeners[i].syslog_tcp_pool) {
            total += thread_pool_active(remoted_listeners[i].syslog_tcp_pool);
        }
    }

    return total;
}

int remoted_wait_for_shutdown(void)
{
    /* Syslog TCP pools only; see src/remoted/README (Shutdown). */
    time_t start = 0;
    time_t now;

    /* Listeners are closed: store the agent receive counters so a restart
     * does not rewind them past messages already accepted. The key lock
     * is only initialized once the secure listener is up.
     */
    if (remoted_secure_listener) {
        key_lock_write();
        OS_StoreAgentCounters(&keys);
        key_unlock();
    }

    while (1) {
        if (remoted_force_exit) {
            merror("%s: Forced shutdown; dropping queued syslog TCP work.", ARGV0);
            remoted_destroy_tcp_pools();
            DeletePID(ARGV0);
            return 1;
        }

        if (remoted_pools_active() == 0) {
            verbose("%s: Shutdown complete (no active syslog TCP workers).", ARGV0);
            remoted_destroy_tcp_pools();
            DeletePID(ARGV0);
            return 0;
        }

        now = time(NULL);
        if (start == 0) {
            start = now;
            merror("%s: Shutdown requested; closing listeners.", ARGV0);
        }

        if ((now - start) >= REMOTED_SHUTDOWN_POOL_TIMEOUT) {
            merror("%s: Shutdown timeout (%d s) with syslog TCP work still active.",
                   ARGV0, REMOTED_SHUTDOWN_POOL_TIMEOUT);
            remoted_destroy_tcp_pools();
            DeletePID(ARGV0);
            return 1;
        }

        sleep(1);
    }
}

void remoted_destroy_tcp_pools(void)
{
    int i;

    for (i = 0; i < REMOTE_LISTENERS_MAX; i++) {
        if (remoted_listeners[i].syslog_tcp_pool) {
            thread_pool_destroy(remoted_listeners[i].syslog_tcp_pool);
            remoted_listeners[i].syslog_tcp_pool = NULL;
        }
    }
}


/* Bind one listener (called from main before setuid and before listener threads) */
int remoted_bind_listener(int position)
{
    remoted_listener *listener;

    if (position < 0 || position >= REMOTE_LISTENERS_MAX) {
        ErrorExit("%s: Invalid listener position %d", ARGV0, position);
    }

    listener = &remoted_listeners[position];
    listener->sock = 0;
    listener->netinfo = NULL;
    listener->tcp_netinfo = NULL;
    listener->m_queue = -1;
    listener->peer_size = 0;
    listener->syslog_tcp_pool = NULL;
    listener->reject_last = 0;
    listener->reject_count = 0;
    os_mutex_init(&listener->mq_mutex, NULL);

    /* If syslog connection and allowips is not defined, exit */
    if (logr.conn[position] == SYSLOG_CONN) {
        if (logr.allowips == NULL) {
            ErrorExit(NO_SYSLOG, ARGV0);
        } else {
            os_ip **tmp_ips;

            tmp_ips = logr.allowips;
            while (*tmp_ips) {
                verbose("%s: Remote syslog allowed from: '%s'",
                        ARGV0, (*tmp_ips)->ip);
                tmp_ips++;
            }
        }
    }

    int ipv6_flag;

    /* Bind UDP and/or TCP sockets */
    ipv6_flag = (logr.ipv6) ? logr.ipv6[position] : OS_BIND_IPV6_DEFAULT;
    if (logr.conn[position] == SECURE_CONN) {
        if (logr.proto[position] == IPPROTO_UDP ||
                logr.proto[position] == REMOTED_PROTO_BOTH) {
            listener->netinfo = OS_Bindportudp(logr.port[position],
                                               logr.lip[position], ipv6_flag);
            if (listener->netinfo->status < 0) {
                ErrorExit(BIND_ERROR, ARGV0, logr.port[position]);
            }
        }
        if (logr.proto[position] == IPPROTO_TCP ||
                logr.proto[position] == REMOTED_PROTO_BOTH) {
            listener->tcp_netinfo = OS_Bindporttcp(logr.port[position],
                                                   logr.lip[position], ipv6_flag);
            if (listener->tcp_netinfo->status < 0) {
                ErrorExit(BIND_ERROR, ARGV0, logr.port[position]);
            }
        }
    } else if (logr.proto[position] == IPPROTO_TCP) {
        listener->netinfo = OS_Bindporttcp(logr.port[position], logr.lip[position],
                                           ipv6_flag);
        if (listener->netinfo->status < 0) {
            ErrorExit(BIND_ERROR, ARGV0, logr.port[position]);
        }
    } else {
        listener->netinfo = OS_Bindportudp(logr.port[position], logr.lip[position],
                                           ipv6_flag);
        if (listener->netinfo->status < 0) {
            ErrorExit(BIND_ERROR, ARGV0, logr.port[position]);
        }
    }

    /* Put secure sockets in nonblocking mode so send_msg() cannot block
     * under sendmsg_mutex even on platforms where MSG_DONTWAIT is 0 (HP-UX),
     * and so a spurious poll() wakeup in HandleSecure() cannot park
     * recvfrom() or accept().
     */
    if (logr.conn[position] == SECURE_CONN) {
        OSNetInfo *sets[2];
        int s, j;

        sets[0] = listener->netinfo;
        sets[1] = listener->tcp_netinfo;
        for (s = 0; s < 2; s++) {
            if (!sets[s]) {
                continue;
            }
            for (j = 0; j < sets[s]->fdcnt; j++) {
                int fd = sets[s]->fds[j];
                int flags;

                if (fd < 0) {
                    continue;
                }
                flags = fcntl(fd, F_GETFL, 0);
                if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
                    ErrorExit("%s: ERROR: Unable to set secure socket nonblocking: %s",
                              ARGV0, strerror(errno));
                }
            }
        }
    }

    return (0);
}

/* Handle remote connections */
void HandleRemote(int position)
{
    if (position < 0 || position >= REMOTE_LISTENERS_MAX) {
        ErrorExit("%s: Invalid listener position %d", ARGV0, position);
    }

    remoted_self = &remoted_listeners[position];
    if (remoted_self->netinfo == NULL && remoted_self->tcp_netinfo == NULL) {
        ErrorExit("%s: Listener %d is not bound.", ARGV0, position);
    }

    /* Start up message */
    verbose(STARTUP_MSG, ARGV0, (int)getpid());

    /* If secure connection, deal with it */
    if (logr.conn[position] == SECURE_CONN) {
        HandleSecure();
    }

    else if (logr.proto[position] == IPPROTO_TCP)
    {
        HandleSyslogTCP();
    }

    /* If not, deal with syslog */
    else {
        HandleSyslog();
    }
}

int remoted_send_mq_msg(remoted_listener *listener, const char *msg,
                        const char *srcip, char loc)
{
    if (!listener || !msg || !srcip) {
        return -1;
    }

    os_mutex_lock(&listener->mq_mutex);

    if (SendMSG(listener->m_queue, msg, srcip, loc) < 0) {
        merror(QUEUE_ERROR, ARGV0, DEFAULTQUEUE, strerror(errno));

        listener->m_queue = StartMQ(DEFAULTQUEUE, WRITE);
        if (listener->m_queue < 0) {
            unsigned int drops;

            os_mutex_lock(&remoted_drops_mu);
            remoted_queue_drops++;
            drops = remoted_queue_drops;
            os_mutex_unlock(&remoted_drops_mu);

            if (drops == 1 || (drops % 100) == 0) {
                merror("%s: WARN: Queue send failures (%u messages dropped).",
                       ARGV0, drops);
            }

            os_mutex_unlock(&listener->mq_mutex);
            return -1;
        }

        if (SendMSG(listener->m_queue, msg, srcip, loc) < 0) {
            unsigned int drops;

            os_mutex_lock(&remoted_drops_mu);
            remoted_queue_drops++;
            drops = remoted_queue_drops;
            os_mutex_unlock(&remoted_drops_mu);

            if (drops == 1 || (drops % 100) == 0) {
                merror("%s: WARN: Queue send failures (%u messages dropped).",
                       ARGV0, drops);
            }

            os_mutex_unlock(&listener->mq_mutex);
            return -1;
        }
    }

    os_mutex_unlock(&listener->mq_mutex);
    return 0;
}

int remoted_send_syslog_msg(remoted_listener *listener, const char *msg,
                            const char *srcip)
{
    return remoted_send_mq_msg(listener, msg, srcip, SYSLOG_MQ);
}

