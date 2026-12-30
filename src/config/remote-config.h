/* Copyright (C) 2009 Trend Micro Inc.
 * All right reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#ifndef __CLOGREMOTE_H
#define __CLOGREMOTE_H

#define SYSLOG_CONN 1
#define SECURE_CONN 2

/* Combined TCP + UDP protocol value (distinct from IPPROTO_TCP and IPPROTO_UDP) */
#define REMOTED_PROTO_BOTH (IPPROTO_TCP + IPPROTO_UDP)

#define W_ACCEPT_BF  0
#define W_ACCEPT_AES 1
#define W_ACCEPT_ANY 2

/* Must match remoted_listeners[] size in remoted.c */
#define REMOTE_LISTENERS_MAX 16

#include "shared.h"
#include "os_net/os_net.h"

/* socklen_t header */
typedef struct _remoted {
    int *proto;
    char **port;
    int *conn;
    int *ipv6; /* OS_BIND_IPV6_*: ignored when lip is set */

    char **lip;
    os_ip **allowips;
    os_ip **denyips;

    int m_queue;
    int sock;
    OSNetInfo *netinfo;
    socklen_t peer_size;
    int crypto_accept;
} remoted;

#endif /* __CLOGREMOTE_H */

