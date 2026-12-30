/* Copyright (C) 2009 Trend Micro Inc.
 * All right reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#include "shared.h"
#include "agentd.h"
#include "os_net/os_net.h"
#ifndef WIN32
#include <netinet/tcp.h>
#endif


/* A datagram the agent rejects needs no key to send, only the server's
 * address as its source. Logging every one lets the sender flood ossec.log,
 * and waiting after one holds up the server's own messages queued behind
 * it. So the receivers read on, and log a small burst per interval, then
 * count the rest and report the skipped total when the window rolls (#1944).
 */
int agent_log_reject(void)
{
    static time_t reject_last = 0;
    static unsigned int reject_count = 0;
    time_t now = time(NULL);

    /* Backward clock jumps restart the window */
    if (reject_last == 0 || now < reject_last ||
        now - reject_last >= AGENT_REJECT_LOG_INTERVAL) {
        if (reject_count > AGENT_REJECT_LOG_BURST) {
            merror("%s: WARN: %u more lines about rejected messages were "
                   "not logged (limit %d every %d seconds).",
                   ARGV0,
                   reject_count - AGENT_REJECT_LOG_BURST,
                   AGENT_REJECT_LOG_BURST,
                   AGENT_REJECT_LOG_INTERVAL);
        }
        reject_last = now;
        reject_count = 0;
    }

    reject_count++;
    if (reject_count <= AGENT_REJECT_LOG_BURST) {
        return (1);
    }
    return (0);
}

/* Attempt to connect to all configured servers */
int connect_server(int initial_id)
{
    unsigned int attempts = 2;

    extern agent *agt;

    int rc = initial_id;

    /* Checking if the initial is zero, meaning we have to
     * rotate to the beginning
     */
    if (agt->rip[initial_id] == NULL) {
        rc = 0;
    }

    /* Close socket if available */
    if (agt->sock >= 0) {
        sleep(1);
        CloseSocket(agt->sock);
        agt->sock = -1;

        if (agt->rip[1]) {
            verbose("%s: INFO: Closing connection to server %s, port %s.",
                    ARGV0,
                    agt->rip[rc],
                    agt->port);
        }

    }

    while (agt->rip[rc]) {

        /* Connect to any useable address of the server */
        verbose("%s: INFO: Trying to connect to server %s, port %s (%s).", ARGV0,
                agt->rip[rc],
                agt->port,
                (agt->protocol == IPPROTO_TCP) ? "TCP" : "UDP");

        if (agt->protocol == IPPROTO_TCP) {
            agt->sock = OS_ConnectTCP(agt->port, agt->rip[rc]);
        } else {
            agt->sock = OS_ConnectUDP(agt->port, agt->rip[rc]);
        }

        if (agt->sock < 0) {
            agt->sock = -1;
            merror(CONNS_ERROR, ARGV0, agt->rip[rc]);
            rc++;

            if (agt->rip[rc] == NULL) {
                attempts += 10;

                /* Only log that if we have more than 1 server configured */
                if (agt->rip[1]) {
                    merror("%s: ERROR: Unable to connect to any server.", ARGV0);
                }

                sleep(attempts);
                rc = 0;
            }
        } else {
            if (agt->protocol == IPPROTO_TCP) {
                int one = 1;
                (void)setsockopt(agt->sock, IPPROTO_TCP, TCP_NODELAY,
                                 (const char *)&one, sizeof(one));
                (void)setsockopt(agt->sock, SOL_SOCKET, SO_KEEPALIVE,
                                 (const char *)&one, sizeof(one));
            }
#ifdef HPUX
            /* Set socket non-blocking on HPUX */
            // fcntl(agt->sock, O_NONBLOCK);
#endif

#ifdef WIN32
            int bmode = 1;

            /* Set socket to non-blocking */
            ioctlsocket(agt->sock, FIONBIO, (u_long FAR *) &bmode);
#endif

            agt->rip_id = rc;
            return (1);
        }
    }

    return (0);
}

/* Send synchronization message to the server and wait for the ack */
void start_agent(int is_startup)
{
    ssize_t recv_b = 0;
    unsigned int attempts = 0, g_attempts = 1;
    unsigned int rejected = 0;

    char *tmp_msg;
    char msg[OS_MAXSTR + 2];
    char buffer[OS_MAXSTR + 1];
    char cleartext[OS_MAXSTR + 1];
    char fmsg[OS_MAXSTR + 1];

    extern agent *agt;

    memset(msg, '\0', OS_MAXSTR + 2);
    memset(buffer, '\0', OS_MAXSTR + 1);
    memset(cleartext, '\0', OS_MAXSTR + 1);
    memset(fmsg, '\0', OS_MAXSTR + 1);
    snprintf(msg, OS_MAXSTR, "%s%s", CONTROL_HEADER, HC_STARTUP);

    /* Throttle the ReadSecMSG decrypt/format failure lines with the limiter
     * used for the receivers' own.
     */
    OS_SetSecMSGRejectLogFn(agent_log_reject);

#ifdef ONEWAY_ENABLED
    return;
#endif

    while (1) {
        /* Send start up message */
        send_msg(0, msg);
        attempts = 0;
        rejected = 0;

        /* Read until our reply comes back */
        while (1) {
            if (agt->protocol == IPPROTO_TCP) {
                recv_b = OS_RecvSecureTCP(agt->sock, buffer, OS_MAXSTR);
                if (recv_b == 0 || recv_b == -1) {
                    /* Server closed TCP connection or invalid frame: reconnect */
                    break;
                }
                if (recv_b == -2) {
                    recv_b = -1;
                }
            } else {
                recv_b = recv(agt->sock, buffer, OS_MAXSTR, MSG_DONTWAIT);
            }

            if (recv_b < 0) {
                /* No reply yet. Bound the wait so we still reach server
                 * failover (#1944).
                 */
                attempts++;
                if (attempts > 5) {
                    break;
                }
                sleep(attempts);

                /* Send message again (after three attempts) */
                if (attempts >= 3) {
                    send_msg(0, msg);
                }

                continue;
            }

            buffer[recv_b] = '\0';

            /* Id of zero -- only one key allowed */
            size_t final_size = 0;
            tmp_msg = NULL;
            if (recv_b > 0) {
                tmp_msg = ReadSecMSG(&keys, buffer, sizeof(buffer), cleartext, 0, recv_b - 1, &final_size, agt->rip[agt->rip_id]);
            }
            if (tmp_msg == NULL) {
                if (agent_log_reject()) {
                    merror(MSG_ERROR, ARGV0, agt->rip[agt->rip_id]);
                }
                /* Empty or undecryptable reply (bad/missing key, noise).
                 * Anyone can send these without the key, so do not sleep
                 * between reads: the ack may be queued right behind them
                 * and would be dropped by a full buffer. A continuous flood
                 * still hits the cap below and reaches server failover (#1944).
                 */
                rejected++;
                if (rejected >= 4096) {
                    break;
                }
                continue;
            }

            /* Check for commands */
            if (IsValidHeader(tmp_msg)) {
                /* If it is an ack reply */
                if (strcmp(tmp_msg, HC_ACK) == 0) {
                    available_server = time(0);

                    verbose(AG_CONNECTED, ARGV0, agt->rip[agt->rip_id],
                            agt->port);

                    if (is_startup) {
                        /* Send log message about start up */
                        snprintf(msg, OS_MAXSTR, OS_AG_STARTED,
                                 keys.keyentries[0]->name,
                                 keys.keyentries[0]->ip->ip);
                        snprintf(fmsg, OS_MAXSTR, "%c:%s:%s", LOCALFILE_MQ,
                                 "ossec", msg);
                        send_msg(0, fmsg);
                    }
                    return;
                }
            }
        }

        /* Wait for server reply */
        merror(AG_WAIT_SERVER, ARGV0, agt->rip[agt->rip_id]);

        /* If we have more than one server, try all */
        if (agt->rip[1]) {
            int curr_rip = agt->rip_id;
            merror("%s: INFO: Trying next server in the line: '%s'.", ARGV0,
                   agt->rip[agt->rip_id + 1] != NULL ? agt->rip[agt->rip_id + 1] : agt->rip[0]);
            connect_server(agt->rip_id + 1);

            if (agt->rip_id == curr_rip) {
                sleep(g_attempts);
                g_attempts += (attempts * 3);
            } else {
                g_attempts += 5;
                sleep(g_attempts);
            }
        } else {
            sleep(g_attempts);
            g_attempts += (attempts * 3);

            connect_server(0);
        }
    }

    return;
}

