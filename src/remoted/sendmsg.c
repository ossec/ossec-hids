/* Copyright (C) 2009 Trend Micro Inc.
 * All right reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#include "shared.h"
#include "remoted.h"
#include "os_net/os_net.h"

/* pthread send_msg mutex */
static pthread_mutex_t sendmsg_mutex;

/* Keystore rwlock: exclusive reload vs concurrent lookup/send */
static pthread_rwlock_t keyupdate_rwlock;


/* Initializes mutex */
void keyupdate_init()
{
    os_rwlock_init(&keyupdate_rwlock, NULL);
}

void key_lock_read(void)
{
    os_rwlock_read(&keyupdate_rwlock);
}

void key_lock_write(void)
{
    os_rwlock_write(&keyupdate_rwlock);
}

void key_unlock(void)
{
    os_rwlock_unlock(&keyupdate_rwlock);
}

/* Check for key updates */
int check_keyupdate()
{
    /* Check key for updates */
    if (!OS_CheckUpdateKeys(&keys)) {
        return (0);
    }

    key_lock_write();

    if (OS_UpdateKeys(&keys)) {
        /* Slots may have been renumbered: drop what manager.c cached per slot */
        manager_reset_agents();
        key_unlock();
        return (1);
    }

    key_unlock();

    return (0);
}

/* Initialize send_msg */
void send_msg_init()
{
    os_mutex_init(&sendmsg_mutex, NULL);
}

void sendmsg_lock(void)
{
    os_mutex_lock(&sendmsg_mutex);
}

void sendmsg_unlock(void)
{
    os_mutex_unlock(&sendmsg_mutex);
}


/*
 * Send message to an agent
 * Returns -1 on error
 * Caller must hold key_lock_read() (or write).
 */

int send_msg(remoted_listener *listener, unsigned int agentid, const char *msg)
{
    size_t msg_size, sa_size;
    char crypt_msg[OS_MAXSTR + 1];
    struct sockaddr * dest_sa;

    if (!listener || (!listener->netinfo && !listener->tcp_netinfo)) {
        merror("%s: send_msg called without a bound listener.", ARGV0);
        return (-1);
    }

    os_mutex_lock(&sendmsg_mutex);

    if (agentid >= keys.keysize || !keys.keyentries[agentid]) {
        os_mutex_unlock(&sendmsg_mutex);
        return (-1);
    }

    /* If we don't have the agent id, ignore it.
     * Use monitord.notify_time (not compile-time NOTIFY_TIME) so remoted
     * agrees with monitord / agent_control when that value is changed (#1022).
     */
    if (keys.keyentries[agentid]->rcvd < (time(0) - (2 * get_notify_time()))) {
        os_mutex_unlock(&sendmsg_mutex);
        return (-1);
    }

    msg_size = CreateSecMSG(&keys, msg, strlen(msg), crypt_msg, agentid);
    if (msg_size == 0) {
        merror(SEC_ERROR, ARGV0);
        os_mutex_unlock(&sendmsg_mutex);
        return (-1);
    }

    /* If this agent is connected over TCP, send a 4-byte LE length-prefixed frame */
    if (keys.keyentries[agentid]->sock >= 0) {
        int agent_sock = keys.keyentries[agentid]->sock;
        if (OS_SendSecureTCP(agent_sock, (uint32_t)msg_size, crypt_msg) < 0) {
            merror(SEND_ERROR, ARGV0, keys.keyentries[agentid]->id);
            /* Invalidate half-written TCP stream so HandleSecure closes it
             * and subsequent sends cannot corrupt framing. */
            (void)shutdown(agent_sock, SHUT_RDWR);
            keys.keyentries[agentid]->sock = -1;
            os_mutex_unlock(&sendmsg_mutex);
            return (-1);
        }
        os_mutex_unlock(&sendmsg_mutex);
        return (0);
    }

    if (!listener->netinfo) {
        os_mutex_unlock(&sendmsg_mutex);
        return (-1);
    }

    /* Send initial message over UDP */
    dest_sa = (struct sockaddr *)&keys.keyentries[agentid]->peer_info;
    sa_size = (dest_sa->sa_family == AF_INET) ?
              sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6);

   /*
    * Because we handle multiple IP addresses, we won't know what interfaces
    * are active for network communication until we receive something on one
    * of them.  This is a work around in the event we need to send before
    * we have identified the working interface in secure.c. (dgs - 2/26/18)
    */

    /* Never wait for room in the socket send buffer (MSG_DONTWAIT, backed by
     * O_NONBLOCK set in remoted_bind_listener() for platforms such as HP-UX
     * where MSG_DONTWAIT is 0): we hold sendmsg_mutex, which the receive loop
     * in secure.c takes for every datagram, and datagrams queued for a peer
     * that does not answer ARP keep the buffer full for seconds. A message
     * that does not fit is dropped, like any other lost UDP datagram.
     */

    if (listener->sock == 0) {
        int i, ok = 0, saw_eagain = 0;

        /* socket not established - try current sockets */
        for (i = 0; i < listener->netinfo->fdcnt; i++) {
            if (sendto(listener->netinfo->fds[i], crypt_msg, msg_size,
                       MSG_DONTWAIT, dest_sa, sa_size) < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    saw_eagain = 1;
                }
                continue;
            }

            ok = 1;
            break;
        }

        /* if we tried all the sockets and none of them worked, send an error */
        if (ok == 0 && !saw_eagain) {
            merror(SEND_ERROR, ARGV0, keys.keyentries[agentid]->id);
        }
    } else {
        /* working socket identified in secure.c */
        if (sendto(listener->sock, crypt_msg, msg_size, MSG_DONTWAIT,
                   dest_sa, sa_size) < 0 &&
                errno != EAGAIN && errno != EWOULDBLOCK) {
            merror(SEND_ERROR, ARGV0, keys.keyentries[agentid]->id);
        }
    }

    os_mutex_unlock(&sendmsg_mutex);

    return (0);
}
