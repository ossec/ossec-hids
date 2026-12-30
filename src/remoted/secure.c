/* Copyright (C) 2009 Trend Micro Inc.
 * All right reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#include "shared.h"
#include "os_net/os_net.h"
#include "remoted.h"

#include <netinet/tcp.h>
#include <poll.h>

#define SECURE_TCP_MAX_CLIENTS        (MAX_AGENTS + 64)
#define SECURE_TCP_POLL_MS            5000
#define SECURE_TCP_REAP_SEC           30
#define SECURE_TCP_MIN_IDLE           120
#define SECURE_TCP_AUTH_TIMEOUT       30
#define SECURE_TCP_MAX_REJECTS        5
#define SECURE_TCP_MAX_FRAMES_PER_POLL 32

typedef struct _secure_tcp_client {
    int fd;
    struct sockaddr_storage peer_info;
    socklen_t peer_size;
    char srcip[IPSIZE + 1];
    char buf[OS_MAXSTR + 4 + 1];
    size_t used;
    uint32_t expected_len;
    int agentid;
    int authenticated;
    unsigned int rejects;
    time_t connected_at;
    time_t last_activity;
} secure_tcp_client;

/* Decrypt, authenticate, and dispatch one complete secure message (UDP or TCP).
 * client_fd is >= 0 for TCP clients and -1 for UDP datagrams.
 */
static void secure_process_message(char *buffer, size_t buf_cap, ssize_t recv_b,
                                   const struct sockaddr_storage *peer_info,
                                   socklen_t peer_size, int client_fd,
                                   int *out_agentid)
{
    int agentid;
    char cleartext_msg[OS_MAXSTR + 1];
    char srcip[IPSIZE + 1];
    char srcmsg[OS_FLSIZE + 1];
    char *tmp_msg;
    size_t final_size = 0;

    if (recv_b <= 0 || (size_t)recv_b >= buf_cap) {
        return;
    }

    buffer[recv_b] = '\0';
    memset(cleartext_msg, '\0', sizeof(cleartext_msg));
    memset(srcmsg, '\0', sizeof(srcmsg));

    /* Set the source IP */
    satop((struct sockaddr *)peer_info, srcip, IPSIZE);
    srcip[IPSIZE] = '\0';

    /* Get a valid agent id. Hold a key read lock from lookup
     * through the last use of keyentries (send_msg does not lock).
     */
    key_lock_read();
    if (buffer[0] == '!') {
        tmp_msg = buffer;
        tmp_msg++;

        /* We need to make sure that we have a valid id
         * and that we reduce the recv buffer size
         */
        while (isdigit((unsigned char)*tmp_msg)) {
            tmp_msg++;
            recv_b--;
        }

        if (*tmp_msg != '!') {
            key_unlock();
            if (remoted_log_reject()) {
                merror(ENCFORMAT_ERROR, __local_name, srcip);
            }
            return;
        }

        *tmp_msg = '\0';
        tmp_msg++;
        recv_b -= 2;

        if (recv_b <= 0) {
            key_unlock();
            if (remoted_log_reject()) {
                merror(ENCFORMAT_ERROR, __local_name, srcip);
            }
            return;
        }

        agentid = OS_IsAllowedDynamicID(&keys, buffer + 1, srcip);
        if (agentid == -1) {
            key_unlock();
            if (check_keyupdate()) {
                key_lock_read();
                agentid = OS_IsAllowedDynamicID(&keys, buffer + 1, srcip);
                if (agentid == -1) {
                    key_unlock();
                    if (remoted_log_reject()) {
                        merror(ENC_IP_ERROR, ARGV0, buffer + 1, srcip);
                    }
                    return;
                }
            } else {
                if (remoted_log_reject()) {
                    merror(ENC_IP_ERROR, ARGV0, buffer + 1, srcip);
                }
                return;
            }
        }
    } else {
        agentid = OS_IsAllowedIP(&keys, srcip);
        if (agentid < 0) {
            key_unlock();
            if (check_keyupdate()) {
                key_lock_read();
                agentid = OS_IsAllowedIP(&keys, srcip);
                if (agentid == -1) {
                    key_unlock();
                    if (remoted_log_reject()) {
                        merror(DENYIP_WARN, ARGV0, srcip);
                    }
                    return;
                }
            } else {
                if (remoted_log_reject()) {
                    merror(DENYIP_WARN, ARGV0, srcip);
                }
                return;
            }
        }
        tmp_msg = buffer;
    }

    /* Enforce Encryption Policy (after stripping agent ID) */
    if (logr.crypto_accept == W_ACCEPT_BF) {
        if (strncmp(tmp_msg, "#AES:", 5) == 0) {
            static time_t last_aes_reject = 0;
            static unsigned int aes_reject_count = 0;
            time_t now = time(NULL);

            aes_reject_count++;
            if (now - last_aes_reject >= 60) {
                if (aes_reject_count > 1) {
                    merror("Rejected %u AES messages in last minute (Policy: Blowfish only)",
                           aes_reject_count);
                } else {
                    merror("Rejected AES message from %s (Policy: Blowfish only)", srcip);
                }
                last_aes_reject = now;
                aes_reject_count = 0;
            }
            key_unlock();
            return;
        }
    } else if (logr.crypto_accept == W_ACCEPT_AES) {
        if (strncmp(tmp_msg, "#AES:", 5) != 0) {
            static time_t last_bf_reject = 0;
            static unsigned int bf_reject_count = 0;
            time_t now = time(NULL);

            bf_reject_count++;
            if (now - last_bf_reject >= 60) {
                if (bf_reject_count > 1) {
                    merror("Rejected %u Blowfish messages in last minute (Policy: AES only)",
                           bf_reject_count);
                } else {
                    merror("Rejected Blowfish message from %s (Policy: AES only)", srcip);
                }
                last_bf_reject = now;
                bf_reject_count = 0;
            }
            key_unlock();
            return;
        }
    }

    /* Decrypt the message */
    tmp_msg = ReadSecMSG(&keys, tmp_msg, buf_cap - (size_t)(tmp_msg - buffer),
                         cleartext_msg, agentid, recv_b - 1, &final_size, srcip);
    if (tmp_msg == NULL) {
        /* If duplicated, a warning was already generated */
        key_unlock();
        return;
    }

    if (out_agentid) {
        *out_agentid = agentid;
    }

    /* Check if it is a control message */
    if (IsValidHeader(tmp_msg)) {
        /* Save peerinfo and transport socket (TCP fd or -1 for UDP) */
        sendmsg_lock();
        memcpy(&keys.keyentries[agentid]->peer_info, peer_info, peer_size);
        keys.keyentries[agentid]->sock = client_fd;
        keys.keyentries[agentid]->rcvd = time(0);
        sendmsg_unlock();
        save_controlmsg((unsigned)agentid, tmp_msg);
        key_unlock();
        return;
    }

    /* Keep agent transport socket up to date on data messages too */
    if (keys.keyentries[agentid]->sock != client_fd) {
        sendmsg_lock();
        keys.keyentries[agentid]->sock = client_fd;
        sendmsg_unlock();
    }

    /* Generate srcmsg */
    snprintf(srcmsg, OS_FLSIZE, "(%s) %s",
             keys.keyentries[agentid]->name,
             keys.keyentries[agentid]->ip->ip);
    key_unlock();

    if (remoted_send_mq_msg(remoted_self, tmp_msg, srcmsg, SECURE_MQ) < 0) {
        merror("%s: WARN: Unable to send message to queue %s",
               ARGV0, DEFAULTQUEUE);
    }
}

static void secure_tcp_client_close(secure_tcp_client *c)
{
    unsigned int i;

    if (!c) {
        return;
    }
    if (c->fd >= 0) {
        /* Clear any keyentry referencing this descriptor, even if a key reload
         * renumbered slots since c->agentid was recorded. */
        key_lock_read();
        sendmsg_lock();
        for (i = 0; i < keys.keysize; i++) {
            if (keys.keyentries[i] && keys.keyentries[i]->sock == c->fd) {
                keys.keyentries[i]->sock = -1;
            }
        }
        sendmsg_unlock();
        key_unlock();
        close(c->fd);
    }
    free(c);
}

/* Read available bytes from a non-blocking secure TCP client and dispatch up
 * to SECURE_TCP_MAX_FRAMES_PER_POLL complete 4-byte LE length-prefixed frames.
 * Returns 0 to keep client open, -1 to close and remove it.
 */
static int secure_tcp_client_read(secure_tcp_client *c)
{
    unsigned int frames = 0;

    while (frames < SECURE_TCP_MAX_FRAMES_PER_POLL) {
        size_t target;
        ssize_t n;

        if (c->used < 4) {
            target = 4;
        } else {
            if (c->expected_len == 0) {
                const unsigned char *hdr = (const unsigned char *)c->buf;
                c->expected_len = (uint32_t)hdr[0]
                                  | ((uint32_t)hdr[1] << 8)
                                  | ((uint32_t)hdr[2] << 16)
                                  | ((uint32_t)hdr[3] << 24);
                if (c->expected_len == 0 || c->expected_len > OS_MAXSTR) {
                    if (remoted_log_reject()) {
                        merror("%s: WARN: Invalid secure TCP frame length (%u) from %s",
                               ARGV0, (unsigned int)c->expected_len, c->srcip);
                    }
                    return (-1);
                }
            }
            target = 4 + (size_t)c->expected_len;
        }

        n = recv(c->fd, c->buf + c->used, target - c->used, MSG_DONTWAIT);
        if (n > 0) {
            c->used += (size_t)n;

            if (c->used == 4 && c->expected_len == 0) {
                const unsigned char *hdr = (const unsigned char *)c->buf;
                c->expected_len = (uint32_t)hdr[0]
                                  | ((uint32_t)hdr[1] << 8)
                                  | ((uint32_t)hdr[2] << 16)
                                  | ((uint32_t)hdr[3] << 24);
                if (c->expected_len == 0 || c->expected_len > OS_MAXSTR) {
                    if (remoted_log_reject()) {
                        merror("%s: WARN: Invalid secure TCP frame length (%u) from %s",
                               ARGV0, (unsigned int)c->expected_len, c->srcip);
                    }
                    return (-1);
                }
                continue;
            }

            if (c->expected_len > 0 && c->used == 4 + (size_t)c->expected_len) {
                int aid = -1;
                secure_process_message(c->buf + 4, sizeof(c->buf) - 4,
                                       (ssize_t)c->expected_len,
                                       &c->peer_info, c->peer_size,
                                       c->fd, &aid);
                c->used = 0;
                c->expected_len = 0;
                frames++;
                if (aid >= 0) {
                    c->agentid = aid;
                    c->authenticated = 1;
                    c->rejects = 0;
                    c->last_activity = time(NULL);
                } else {
                    c->rejects++;
                    if (c->rejects >= SECURE_TCP_MAX_REJECTS) {
                        return (-1);
                    }
                }
                continue;
            }
            continue;
        }

        if (n == 0) {
            return (-1);
        }

        if (errno == EINTR) {
            continue;
        }
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return (0);
        }
        return (-1);
    }

    return (0);
}

/* Handle secure connections (UDP, TCP, or simultaneous TCP+UDP) */
void HandleSecure()
{
    char buffer[OS_MAXSTR + 1];
    ssize_t recv_b;
    struct sockaddr_storage peer_info;
    socklen_t peer_size;
    secure_tcp_client **clients = NULL;
    size_t nclients = 0;
    size_t cap_clients = 0;
    struct pollfd *pfds = NULL;
    size_t cap_pfds = 0;
    time_t last_reap = time(NULL);

    /* Send msg init */
    send_msg_init();

    /* Initialize key mutex */
    keyupdate_init();

    /* Published after the key lock exists: the shutdown path takes it
     * to store the receive counters when this listener is set.
     */
    remoted_secure_listener = remoted_self;

    /* Throttle ReadSecMSG decrypt/format failure lines with the same
     * per-listener burst limiter used for DENYIP / bad-header rejects.
     */
    OS_SetSecMSGRejectLogFn(remoted_log_reject);

    /* Initialize manager */
    manager_init(0);

    /* Create Active Response forwarder thread */
    if (CreateThread(AR_Forward, (void *)NULL) != 0) {
        ErrorExit(THREAD_ERROR, ARGV0);
    }

    /* Create wait_for_msgs thread */
    if (CreateThread(wait_for_msgs, (void *)NULL) != 0) {
        ErrorExit(THREAD_ERROR, ARGV0);
    }

    /* Connect to the message queue. Exit if it fails. */
    if ((remoted_self->m_queue = StartMQ(DEFAULTQUEUE, WRITE)) < 0) {
        ErrorExit(QUEUE_FATAL, ARGV0, DEFAULTQUEUE);
    }

    verbose(AG_AX_AGENTS, ARGV0, MAX_AGENTS);

    /* Read authentication keys. Hold the key write lock across the load
     * so shutdown cannot store unloaded 0:0 counters over a live rids file
     * (ANT-2026-FBJ3LA25).
     */
    verbose(ENC_READ, ARGV0);

    key_lock_write();
    OS_ReadKeys(&keys);

    debug1("%s: DEBUG: OS_StartCounter.", ARGV0);
    OS_StartCounter(&keys);
    key_unlock();
    debug1("%s: DEBUG: OS_StartCounter completed.", ARGV0);

    remoted_self->peer_size = sizeof(peer_info);
    memset(buffer, '\0', sizeof(buffer));

    while (1) {
        size_t udp_cnt = remoted_self->netinfo ? (size_t)remoted_self->netinfo->fdcnt : 0;
        size_t tcp_cnt = remoted_self->tcp_netinfo ? (size_t)remoted_self->tcp_netinfo->fdcnt : 0;
        size_t nfds = udp_cnt + tcp_cnt + nclients;
        size_t idx = 0;
        size_t i;
        int ready;

        if (remoted_shutting_down) {
            break;
        }

        if (nfds > cap_pfds) {
            size_t next_cap = nfds + 64;
            struct pollfd *tmp = (struct pollfd *)realloc(pfds, next_cap * sizeof(struct pollfd));
            if (!tmp) {
                ErrorExit(MEM_ERROR, ARGV0, errno, strerror(errno));
            }
            pfds = tmp;
            cap_pfds = next_cap;
        }

        for (i = 0; i < udp_cnt; i++) {
            pfds[idx].fd = remoted_self->netinfo->fds[i];
            pfds[idx].events = POLLIN;
            pfds[idx].revents = 0;
            idx++;
        }
        for (i = 0; i < tcp_cnt; i++) {
            pfds[idx].fd = remoted_self->tcp_netinfo->fds[i];
            pfds[idx].events = POLLIN;
            pfds[idx].revents = 0;
            idx++;
        }
        for (i = 0; i < nclients; i++) {
            pfds[idx].fd = clients[i]->fd;
            pfds[idx].events = POLLIN;
            pfds[idx].revents = 0;
            idx++;
        }

        ready = poll(pfds, (nfds_t)nfds, SECURE_TCP_POLL_MS);
        if (ready < 0) {
            if (remoted_shutting_down || errno == EINTR || errno == EBADF) {
                if (remoted_shutting_down) {
                    break;
                }
                if (errno == EINTR) {
                    continue;
                }
                break;
            }
            ErrorExit("ERROR: Call to secure poll() failed, errno %d - %s",
                      errno, strerror(errno));
        }

        /* 1. Process UDP datagrams */
        for (i = 0; i < udp_cnt && ready > 0; i++) {
            if (pfds[i].revents & POLLIN) {
                int sock = pfds[i].fd;

                peer_size = sizeof(peer_info);
                recv_b = recvfrom(sock, buffer, OS_MAXSTR, 0,
                                  (struct sockaddr *)&peer_info, &peer_size);
                if (recv_b <= 0) {
                    continue;
                }

                sendmsg_lock();
                remoted_self->sock = sock;
                sendmsg_unlock();

                secure_process_message(buffer, sizeof(buffer), recv_b,
                                       &peer_info, peer_size, -1, NULL);
            }
        }

        /* 2. Accept new secure TCP agent connections */
        for (i = 0; i < tcp_cnt && ready > 0; i++) {
            if (pfds[udp_cnt + i].revents & POLLIN) {
                int lsock = pfds[udp_cnt + i].fd;

                for (;;) {
                    struct sockaddr_storage cpeer;
                    socklen_t cpeer_len = sizeof(cpeer);
                    int cfd = accept(lsock, (struct sockaddr *)&cpeer, &cpeer_len);
                    int flags;
                    int one = 1;
                    secure_tcp_client *c;

                    if (cfd < 0) {
                        break;
                    }

                    if (nclients >= SECURE_TCP_MAX_CLIENTS) {
                        if (remoted_log_reject()) {
                            merror("%s: WARN: Secure TCP client limit (%d) reached; dropping connection.",
                                   ARGV0, SECURE_TCP_MAX_CLIENTS);
                        }
                        close(cfd);
                        continue;
                    }

                    flags = fcntl(cfd, F_GETFL, 0);
                    if (flags < 0 || fcntl(cfd, F_SETFL, flags | O_NONBLOCK) < 0) {
                        close(cfd);
                        continue;
                    }
                    (void)setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
                    (void)setsockopt(cfd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one));

                    if (nclients >= cap_clients) {
                        size_t next_cap = cap_clients ? cap_clients * 2 : 64;
                        secure_tcp_client **tmp = (secure_tcp_client **)realloc(
                                                      clients, next_cap * sizeof(secure_tcp_client *));
                        if (!tmp) {
                            close(cfd);
                            continue;
                        }
                        clients = tmp;
                        cap_clients = next_cap;
                    }

                    os_calloc(1, sizeof(secure_tcp_client), c);
                    c->fd = cfd;
                    memcpy(&c->peer_info, &cpeer, cpeer_len);
                    c->peer_size = cpeer_len;
                    satop((struct sockaddr *)&cpeer, c->srcip, IPSIZE);
                    c->srcip[IPSIZE] = '\0';
                    c->agentid = -1;
                    c->authenticated = 0;
                    c->rejects = 0;
                    c->connected_at = time(NULL);
                    c->last_activity = c->connected_at;
                    clients[nclients++] = c;
                }
            }
        }

        /* 3. Read from active secure TCP clients (iterate backwards for O(1) swap-remove) */
        if (ready > 0) {
            size_t orig_nclients = nfds - udp_cnt - tcp_cnt;
            for (i = orig_nclients; i > 0; i--) {
                size_t ci = i - 1;
                short rev = pfds[udp_cnt + tcp_cnt + ci].revents;
                if (rev == 0) {
                    continue;
                }
                if ((rev & (POLLERR | POLLHUP | POLLNVAL)) && !(rev & POLLIN)) {
                    secure_tcp_client_close(clients[ci]);
                    clients[ci] = clients[--nclients];
                    continue;
                }
                if (rev & POLLIN) {
                    if (secure_tcp_client_read(clients[ci]) < 0) {
                        secure_tcp_client_close(clients[ci]);
                        clients[ci] = clients[--nclients];
                    }
                }
            }
        }

        /* 4. Periodically reap unauthenticated or idle secure TCP connections */
        if (nclients > 0) {
            time_t now = time(NULL);
            if (now - last_reap >= SECURE_TCP_REAP_SEC) {
                time_t idle_limit = (time_t)(2 * get_notify_time());
                if (idle_limit < SECURE_TCP_MIN_IDLE) {
                    idle_limit = SECURE_TCP_MIN_IDLE;
                }
                last_reap = now;
                for (i = nclients; i > 0; i--) {
                    size_t ci = i - 1;
                    if ((!clients[ci]->authenticated &&
                            (now - clients[ci]->connected_at) > SECURE_TCP_AUTH_TIMEOUT) ||
                            (now - clients[ci]->last_activity) > idle_limit) {
                        secure_tcp_client_close(clients[ci]);
                        clients[ci] = clients[--nclients];
                    }
                }
            }
        }
    }

    for (size_t i = 0; i < nclients; i++) {
        secure_tcp_client_close(clients[i]);
    }
    free(clients);
    free(pfds);
}
