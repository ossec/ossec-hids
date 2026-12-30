/* Copyright (C) 2009 Trend Micro Inc.
 * All rights reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

/* OS_net Library
 * APIs for many network operations
 */

#include <errno.h>
#include "shared.h"
#include "os_net.h"
agent *os_net_agt;

/* Prototypes */
static OSNetInfo *OS_Bindport(char *_port, unsigned int _proto, const char *_ip, int ipv6);
static int OS_Connect(char *_port, unsigned int protocol, const char *_ip);
static int OS_DecodeAddrinfo (struct addrinfo *res);
static char *OS_DecodeSockaddr (struct sockaddr *sa);
static char *DecodeFamily (int val);
static char *DecodeSocktype (int val);
static char *DecodeProtocol (int val);
static int os_numeric_ip_family(const char *ip);

/* Unix socket -- not for windows */
#ifndef WIN32
/* UNIX SOCKET */
#ifndef SUN_LEN
#define SUN_LEN(ptr) ((size_t) (((struct sockaddr_un *) 0)->sun_path)        \
                     + strlen ((ptr)->sun_path))
#endif /* Sun_LEN */

#else /* WIN32 */
/*int ENOBUFS = 0;*/
#ifndef ENOBUFS
#define ENOBUFS 0
#endif

#endif /* WIN32*/

/* Return AF_INET / AF_INET6 for a numeric address, or AF_UNSPEC. */
static int os_numeric_ip_family(const char *ip)
{
    struct addrinfo hints, *res;
    int family;
    int s;

    if (ip == NULL || ip[0] == '\0') {
        return (AF_UNSPEC);
    }

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_flags = AI_NUMERICHOST;
    s = getaddrinfo(ip, NULL, &hints, &res);
    if (s != 0) {
        return (AF_UNSPEC);
    }

    family = res->ai_family;
    freeaddrinfo(res);
    return (family);
}


/* Bind all relevant ports */
OSNetInfo *OS_Bindport(char *_port, unsigned int _proto, const char *_ip, int ipv6)
{
    int ossock = 0, s;
    int ip_family;
    struct addrinfo hints, *result, *rp;
    OSNetInfo *ni;			/* return data */

    /* Allocate the return data structure and initialize it. */
    ni = malloc (sizeof (OSNetInfo));
    memset(ni, 0, sizeof (OSNetInfo));
    FD_ZERO (&(ni->fdset));
    ni->fdmax  = 0;
    ni->fdcnt  = 0;
    ni->status = 0;
    ni->retval = 0;

    /* init hints for getaddrinfo() */
    memset(&hints, 0, sizeof(struct addrinfo));

    ip_family = os_numeric_ip_family(_ip);

    if (ip_family == AF_INET || ip_family == AF_INET6) {
        /* <local_ip> is set: bind only that address, in its own family. */
        if (ipv6 != OS_BIND_IPV6_DEFAULT) {
            verbose("local_ip is set; ipv6 option ignored");
        }
        hints.ai_family = ip_family;
        hints.ai_flags = AI_PASSIVE | AI_NUMERICHOST;
    } else if (ipv6 == OS_BIND_IPV6_NO) {
        /* No local_ip, ipv6 disabled: IPv4 wildcard only.
         *
         * Do not set AI_ADDRCONFIG. glibc treats loopback as unconfigured for
         * that flag, so getaddrinfo(NULL, ...) fails with EAI_NONAME on
         * loopback-only / early-boot / many container hosts — remoted and
         * authd would never bind 0.0.0.0.
         */
        hints.ai_family = AF_INET;
        hints.ai_flags = AI_PASSIVE;
    } else {
       /*
        * No local_ip (or a non-numeric host): dual-stack wildcard.
        *
        * If you cannot bind both IPv4 and IPv6, the problem is likely due to the
        * AF_INET6 family with the AI_V4MAPPED flag. Alter your Makefile to use the
        * NOV4MAP define and it should work like a breeze. All of the *BSDs fall
        * into this category even though AI_V4MAPPED exists in netdb.h (true for
        * all modern OS's). This should work with all Linux versions too, but the
        * original code for AF_INET6 was left for Linux because it works.
        *
        * d. stoddard - 4/19/2018
        *
        * AI_PASSIVE only (no AI_ADDRCONFIG): same loopback-only trap as above.
        */

#if defined(__linux__) && !defined(NOV4MAP)
#if defined (AI_V4MAPPED)
        hints.ai_family = AF_INET6;		/* Allow IPv4 and IPv6 */
        hints.ai_flags  = AI_PASSIVE | AI_V4MAPPED;
#else
        /* handle as normal IPv4 and IPv6 multi request */
        hints.ai_family = AF_UNSPEC;	/* Allow IPv4 or IPv6 */
        hints.ai_flags  = AI_PASSIVE;
#endif /* AI_V4MAPPED */
#else
        /* FreeBSD, OpenBSD, NetBSD, and others */
        hints.ai_family = AF_UNSPEC;	/* Allow IPv4 or IPv6 */
        hints.ai_flags  = AI_PASSIVE;
#endif
    }

    hints.ai_protocol = _proto;
    if (_proto == IPPROTO_UDP) {
        hints.ai_socktype = SOCK_DGRAM;
    } else if (_proto == IPPROTO_TCP) {
        hints.ai_socktype = SOCK_STREAM;
    } else {
        ni->status = -1;
        ni->retval = OS_INVALID;
        return(ni);
    }

    /* get linked list of adresses */
    s = getaddrinfo(_ip, _port, &hints, &result);

    /* Try to support legacy ipv4 only hosts (dual-stack wildcard only). */
    if ((ip_family == AF_UNSPEC) && (ipv6 != OS_BIND_IPV6_NO) &&
        ((s == EAI_FAMILY) || (s == EAI_NONAME)
#ifdef EAI_SYSTEM
         || (s == EAI_SYSTEM)
#endif
        )) {
        hints.ai_family = AF_INET;
        hints.ai_flags  = AI_PASSIVE;
        s = getaddrinfo(_ip, _port, &hints, &result);
    }

    if (s != 0) {
        verbose("getaddrinfo: %s", gai_strerror(s));
        ni->status = -1;
        ni->retval = OS_INVALID;
        return(ni);
    }

    /* log the list of connections available */
    OS_DecodeAddrinfo (result);

   /*
    * getaddrinfo() returns a list of address structures.  We try each
    * address and attempt to connect to it.  If a socket(2) or bind(2) fails,
    * we close the socket and try the next address. We repeat this for every
    * address getaddrinfo() returns in the addrinfo linked list.
    */

    for (rp = result; rp != NULL; rp = rp->ai_next) {
        ossock = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (ossock == -1) {
            verbose ("socket error: family %s type %s protocol %s: %s",
                     DecodeFamily (rp->ai_family),
                     DecodeSocktype (rp->ai_socktype),
                     DecodeProtocol (rp->ai_protocol),
                     strerror(errno));
            continue;
        }

#ifdef IPV6_V6ONLY
        /* A specific IPv6 local_ip must not also accept IPv4-mapped traffic. */
        if (ip_family == AF_INET6 && rp->ai_family == AF_INET6) {
            int v6only = 1;
            if (setsockopt(ossock, IPPROTO_IPV6, IPV6_V6ONLY,
                           (char *)&v6only, sizeof(v6only)) < 0) {
                verbose ("setsockopt error: IPV6_V6ONLY: %s", strerror(errno));
                OS_CloseSocket(ossock);
                continue;
            }
        }
#endif

        if (_proto == IPPROTO_TCP) {
            int flag = 1;
            if (setsockopt(ossock, SOL_SOCKET, SO_REUSEADDR,
                          (char *)&flag, sizeof(flag)) < 0) {
                verbose ("setsockopt error: SO_REUSEADDR %d: %s",
                         errno, strerror(errno));
                if(ossock > 0) {
                    OS_CloseSocket(ossock);
                }
                continue;
            }
        }

        if (bind(ossock, rp->ai_addr, rp->ai_addrlen) == -1) {
           /*
            * Don't issue an error message if the address and port is already
            * bound.  This can happen when 0.0.0.0 or :: are bound in a
            * previous iteration of this loop.
            */
            if (errno == EADDRINUSE) {
                OS_CloseSocket(ossock);
                continue;
            }

            /* tell them why this address failed */
            verbose ("Bind failed on socket for %s: %s",
                     OS_DecodeSockaddr (rp->ai_addr), strerror (errno));
            OS_CloseSocket(ossock);
            continue;
        }

        if (_proto == IPPROTO_TCP) {
            if (listen(ossock, 32) < 0) {
                verbose ("Request to listen() failed on socket for %s: %s",
                          OS_DecodeSockaddr (rp->ai_addr), strerror (errno));
                OS_CloseSocket(ossock);
                continue;
            }
            verbose ("Request for TCP listen() succeeded.");
        }

        /* success - accumulate data for select call */
        verbose ("Socket bound for %s", OS_DecodeSockaddr (rp->ai_addr));

        if (ni->fdcnt >= (int)(sizeof(ni->fds) / sizeof(ni->fds[0]))) {
            verbose ("Too many bound sockets for select(); dropping %s",
                     OS_DecodeSockaddr (rp->ai_addr));
            OS_CloseSocket(ossock);
            break;
        }

        /* save bound socket info for select() */
        ni->fds[ni->fdcnt++] = ossock;  /* increment after use! */
        FD_SET (ossock, &(ni->fdset));
        if (ossock > ni->fdmax) {
          ni->fdmax = ossock;
        }
    }

    /* check to see if at least one address succeeded */
    if (ni->fdcnt == 0) {
        verbose ("Request to allocate and bind sockets failed.");
        ni->status = -1;
        ni->retval = OS_SOCKTERR;
        if(result) {
            freeaddrinfo(result);
        }
        return(ni);
    }

    freeaddrinfo(result);		/* No longer needed */
    ni->fdmax += 1;			/* prep for use with select() */
    return (ni);
}


/* Bind a TCP port, using the OS_Bindport */
OSNetInfo *OS_Bindporttcp(char *_port, const char *_ip, int ipv6)
{
    return (OS_Bindport(_port, IPPROTO_TCP, _ip, ipv6));
}

/* Bind a UDP port, using the OS_Bindport */
OSNetInfo *OS_Bindportudp(char *_port, const char *_ip, int ipv6)
{
    return (OS_Bindport(_port, IPPROTO_UDP, _ip, ipv6));
}

#ifndef WIN32
/* Bind to a Unix domain, using DGRAM sockets */
int OS_BindUnixDomain(const char *path, mode_t mode, int max_msg_size)
{
    struct sockaddr_un n_us;
    int len;
    int rc;
    int ossock = 0;
    mode_t old_umask;
    socklen_t optlen = sizeof(len);

    /* Make sure the path isn't there */
    if (unlink(path) < 0) {
        if (errno != ENOENT) {
            merror("ERROR: Cannot unlink file %s: %s", path, strerror(errno));
        }
    }

    memset(&n_us, 0, sizeof(n_us));
    n_us.sun_family = AF_UNIX;
    strncpy(n_us.sun_path, path, sizeof(n_us.sun_path) - 1);

    if ((ossock = socket(PF_UNIX, SOCK_DGRAM, 0)) < 0) {
        return (OS_SOCKTERR);
    }

    /* The bound queue stays with this process. A program it runs must not
     * inherit a socket that bypasses the path permissions.
     */
    if (fcntl(ossock, F_SETFD, FD_CLOEXEC) < 0) {
        OS_CloseSocket(ossock);
        return (OS_SOCKTERR);
    }

    /* Create the socket node with its final mode (ANT-2026-1EAZN37N).
     * chmod(path) after bind() follows symlinks; queue dirs are
     * group-writable and execd binds as root, so a raced link could
     * widen a root-owned file. fchmodat(..., AT_SYMLINK_NOFOLLOW) is
     * ENOTSUP on glibc < 2.32, and fchmod(sockfd) does not change the
     * filesystem node on Linux. Same umask save/set/restore as
     * monitord/manage_files.c; the window is one bind() syscall.
     */
    old_umask = umask(~mode & 0777);
    rc = bind(ossock, (struct sockaddr *)&n_us, SUN_LEN(&n_us));
    umask(old_umask);

    if (rc < 0) {
        OS_CloseSocket(ossock);
        return (OS_SOCKTERR);
    }

    /* Get current maximum size */
    if (getsockopt(ossock, SOL_SOCKET, SO_RCVBUF, &len, &optlen) == -1) {
        OS_CloseSocket(ossock);
        return (OS_SOCKTERR);
    }

    /* Set socket opt */
    if (len < max_msg_size) {
        len = max_msg_size;
        if (setsockopt(ossock, SOL_SOCKET, SO_RCVBUF, &len, optlen) < 0) {
            OS_CloseSocket(ossock);
            return (OS_SOCKTERR);
        }
    }

    return (ossock);
}

/* Open a client Unix domain socket
 * ("/tmp/lala-socket",0666));
 */
int OS_ConnectUnixDomain(const char *path, int max_msg_size)
{
    struct sockaddr_un n_us;
    int len;
    int ossock = 0;
    socklen_t optlen = sizeof(len);

    memset(&n_us, 0, sizeof(n_us));

    n_us.sun_family = AF_UNIX;

    /* Set up path */
    strncpy(n_us.sun_path, path, sizeof(n_us.sun_path) - 1);

    if ((ossock = socket(PF_UNIX, SOCK_DGRAM, 0)) < 0) {
        return (OS_SOCKTERR);
    }

    /* A connected datagram socket is usable whatever the permissions of
     * its path, including after the program has given up root. Command
     * monitors and other children must not inherit it (ANT-2026-V1ET38CA).
     */
    if (fcntl(ossock, F_SETFD, FD_CLOEXEC) < 0) {
        OS_CloseSocket(ossock);
        return (OS_SOCKTERR);
    }

    /* Connect to the UNIX domain */
    if (connect(ossock, (struct sockaddr *)&n_us, SUN_LEN(&n_us)) < 0) {
        OS_CloseSocket(ossock);
        return (OS_SOCKTERR);
    }

    /* Get current maximum size */
    if (getsockopt(ossock, SOL_SOCKET, SO_SNDBUF, &len, &optlen) == -1) {
        OS_CloseSocket(ossock);
        return (OS_SOCKTERR);
    }

    /* Set maximum message size */
    if (len < max_msg_size) {
        len = max_msg_size;
        if (setsockopt(ossock, SOL_SOCKET, SO_SNDBUF, &len, optlen) < 0) {
            OS_CloseSocket(ossock);
            return (OS_SOCKTERR);
        }
    }

    return (ossock);
}

int OS_getsocketsize(int ossock)
{
    int len = 0;
    socklen_t optlen = sizeof(len);

    /* Get current maximum size */
    if (getsockopt(ossock, SOL_SOCKET, SO_SNDBUF, &len, &optlen) == -1) {
        OS_CloseSocket(ossock);
        return(OS_SOCKTERR);
    }

    return (len);
}

#endif

/* Open a TCP/UDP client socket */
int OS_Connect(char *_port, unsigned int protocol, const char *_ip)
{
    int ossock = 0, s;
    struct addrinfo hints, *result = NULL, *rp, *local_ai = NULL;
    char tempaddr[INET6_ADDRSTRLEN];

    if ((_ip == NULL)||(_ip[0] == '\0')) {
        OS_CloseSocket(ossock);
        return(OS_INVALID);
    }

    if (os_net_agt) {
        if (os_net_agt->lip) {
            memset(&hints, 0, sizeof(struct addrinfo));
            hints.ai_flags = AI_NUMERICHOST;
            s = getaddrinfo(os_net_agt->lip, NULL, &hints, &result);
            if (s != 0) {
                verbose("getaddrinfo: %s", gai_strerror(s));
            }
            else {
                local_ai = result;
            }
        }
    }

    memset(&hints, 0, sizeof(struct addrinfo));
    /* Allow IPv4 or IPv6 if local_ip isn't specified */
    hints.ai_family = AF_UNSPEC;
    if (os_net_agt) {
        if (os_net_agt->lip) {
            hints.ai_family = local_ai->ai_family;
        }
    }
    hints.ai_protocol = protocol;
    if (protocol == IPPROTO_TCP) {
        hints.ai_socktype = SOCK_STREAM;
    } else if (protocol == IPPROTO_UDP) {
        hints.ai_socktype = SOCK_DGRAM;
    } else {
        return(OS_INVALID);
    }
    hints.ai_flags = 0;

    s = getaddrinfo(_ip, _port, &hints, &result);

    /* Retry with IPv4-only hints when dual-stack lookup fails. OS_Bindport()
     * has had this fallback since PR #1259; agents use OS_Connect() and hit
     * the same resolver failures on RHEL 8+ (issue #2046). */
    if (s == EAI_FAMILY || s == EAI_NONAME
#ifdef EAI_SYSTEM
        || s == EAI_SYSTEM
#endif
    ) {
        hints.ai_family = AF_INET;
        s = getaddrinfo(_ip, _port, &hints, &result);
    }

    /* getaddrinfo() does not set result when it fails: nothing to free */
    if (s != 0) {
        verbose("getaddrinfo: %s", gai_strerror(s));
        return(OS_INVALID);
    }

           /* getaddrinfo() returns a list of address structures.
              Try each address until we successfully connect(2).
              If socket(2) (or connect(2)) fails, we (close the socket
              and) try the next address. */

    for (rp = result; rp != NULL; rp = rp->ai_next) {
        ossock = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (ossock == -1) {
            continue;
        }

        if (os_net_agt) {
            if (os_net_agt->lip) {
                if (bind(ossock, local_ai->ai_addr, local_ai->ai_addrlen)) {
                    verbose("Unable to bind to local address %s.  Ignoring. (%s)",
                            os_net_agt->lip, strerror(errno));
                }
                else verbose("Connecting from local address %s", os_net_agt->lip);
            }
        }

        if (connect(ossock, rp->ai_addr, rp->ai_addrlen) != -1) {
            break;                  /* Success */
        }

        /* connect(2) failed: close this socket before trying the next address */
        OS_CloseSocket(ossock);
    }
    if (rp == NULL) {               /* No address succeeded */
        if(result) {
            freeaddrinfo(result);
        }
        return(OS_SOCKTERR);
    }
    satop(rp->ai_addr, tempaddr, sizeof tempaddr);
    verbose("INFO: Connected to %s at address %s, port %s", _ip,
            tempaddr, _port);

    freeaddrinfo(result);           /* No longer needed */

    #ifdef HPUX
    {
    int flags;
    flags = fcntl(ossock,F_GETFL,0);
    fcntl(ossock, F_SETFL, flags | O_NONBLOCK);
    }
    #endif

    return(ossock);
}


/* Open a TCP socket */
int OS_ConnectTCP(char *_port, const char *_ip)
{
    return (OS_Connect(_port, IPPROTO_TCP, _ip));
}

/* Open a UDP socket */
int OS_ConnectUDP(char *_port, const char *_ip)
{
    return (OS_Connect(_port, IPPROTO_UDP, _ip));
}

/* Send a TCP packet (through an open socket) */
int OS_SendTCP(int socket, const char *msg)
{
    if ((send(socket, msg, strlen(msg), 0)) <= 0) {
        return (OS_SOCKTERR);
    }

    return (0);
}

/* Send a TCP packet of a specific size (through a open socket) */
int OS_SendTCPbySize(int socket, int size, const char *msg)
{
    if ((send(socket, msg, size, 0)) < size) {
        return (OS_SOCKTERR);
    }

    return (0);
}

static int os_net_would_block(void)
{
#ifdef WIN32
    int err = WSAGetLastError();
    return (err == WSAEWOULDBLOCK);
#else
    return (errno == EAGAIN || errno == EWOULDBLOCK);
#endif
}

#ifndef WIN32
#include <poll.h>
#endif

static int os_net_wait_fd(int sock, int for_write, int timeout_ms)
{
    if (sock < 0) {
        return (-1);
    }
#ifndef WIN32
    {
        struct pollfd pfd;
        int rc;
        pfd.fd = sock;
        pfd.events = for_write ? POLLOUT : POLLIN;
        pfd.revents = 0;
        rc = poll(&pfd, 1, timeout_ms);
        return (rc > 0) ? 1 : ((rc == 0) ? 0 : -1);
    }
#else
    {
        fd_set fds;
        struct timeval tv;
        int rc;
        FD_ZERO(&fds);
        FD_SET(sock, &fds);
        tv.tv_sec = timeout_ms / 1000;
        tv.tv_usec = (timeout_ms % 1000) * 1000;
        rc = select(sock + 1, for_write ? NULL : &fds,
                    for_write ? &fds : NULL, NULL, &tv);
        return (rc > 0) ? 1 : ((rc == 0) ? 0 : -1);
    }
#endif
}

/* Send a 4-byte little-endian length-prefixed secure message over TCP. */
int OS_SendSecureTCP(int socket, uint32_t size, const char *msg)
{
    unsigned char frame[OS_MAXSTR + 4];
    size_t total;
    size_t sent = 0;
    int flags = 0;
    int retries = 0;

    if (socket < 0 || !msg || size == 0 || size > OS_MAXSTR) {
        return (OS_SOCKTERR);
    }

#ifdef MSG_NOSIGNAL
    flags |= MSG_NOSIGNAL;
#endif
#ifndef WIN32
    flags |= MSG_DONTWAIT;
#endif

    frame[0] = (unsigned char)(size & 0xFFU);
    frame[1] = (unsigned char)((size >> 8) & 0xFFU);
    frame[2] = (unsigned char)((size >> 16) & 0xFFU);
    frame[3] = (unsigned char)((size >> 24) & 0xFFU);
    memcpy(frame + 4, msg, size);
    total = (size_t)size + 4;

    while (sent < total) {
        ssize_t n = send(socket, (const char *)(frame + sent),
                         (int)(total - sent), flags);
        if (n > 0) {
            sent += (size_t)n;
            retries = 0;
            continue;
        }
        if (n == 0) {
            return (OS_SOCKTERR);
        }
#ifndef WIN32
        if (errno == EINTR) {
            continue;
        }
#endif
        if (os_net_would_block() && retries < 10) {
            retries++;
            if (os_net_wait_fd(socket, 1, 100) <= 0) {
                continue;
            }
            continue;
        }
        return (OS_SOCKTERR);
    }

    return (0);
}

/* Receive a 4-byte little-endian length-prefixed secure message over TCP.
 * Returns payload length (>0), 0 on clean EOF, -2 on EAGAIN/WSAEWOULDBLOCK
 * with no bytes read yet, or -1 on error / invalid frame.
 */
ssize_t OS_RecvSecureTCP(int socket, char *ret, uint32_t size)
{
    unsigned char hdr[4];
    size_t got = 0;
    uint32_t msg_len;
    int retries = 0;
    int recv_flags = 0;

    if (socket < 0 || !ret || size == 0) {
        return (-1);
    }

#ifndef WIN32
    recv_flags = MSG_DONTWAIT;
#endif

    /* Read 4-byte little-endian length header */
    while (got < 4) {
        ssize_t n = recv(socket, (char *)(hdr + got), (int)(4 - got), recv_flags);
        if (n > 0) {
            got += (size_t)n;
            retries = 0;
            continue;
        }
        if (n == 0) {
            return (got == 0) ? 0 : -1;
        }
#ifndef WIN32
        if (errno == EINTR) {
            continue;
        }
#endif
        if (os_net_would_block()) {
            if (got == 0) {
                return (-2);
            }
            if (retries < 50) {
                retries++;
                if (os_net_wait_fd(socket, 0, 100) < 0) {
                    return (-1);
                }
                continue;
            }
        }
        return (-1);
    }

    msg_len = (uint32_t)hdr[0]
              | ((uint32_t)hdr[1] << 8)
              | ((uint32_t)hdr[2] << 16)
              | ((uint32_t)hdr[3] << 24);
    if (msg_len == 0 || msg_len > size) {
        return (-1);
    }

    /* Read exact payload bytes */
    got = 0;
    retries = 0;
    while (got < msg_len) {
        ssize_t n = recv(socket, ret + got, (int)(msg_len - got), recv_flags);
        if (n > 0) {
            got += (size_t)n;
            retries = 0;
            continue;
        }
        if (n == 0) {
            return (-1);
        }
#ifndef WIN32
        if (errno == EINTR) {
            continue;
        }
#endif
        if (os_net_would_block() && retries < 50) {
            retries++;
            if (os_net_wait_fd(socket, 0, 100) < 0) {
                return (-1);
            }
            continue;
        }
        return (-1);
    }

    return ((ssize_t)msg_len);
}

/* Send a UDP packet of a specific size (through an open socket) */
int OS_SendUDPbySize(int socket, int size, const char *msg)
{
    unsigned int i = 0;

    /* Maximum attempts is 5 */
    while ((send(socket, msg, size, 0)) < 0) {
        if ((errno != ENOBUFS) || (i >= 5)) {
            return (OS_SOCKTERR);
        }

        i++;
        merror("%s: INFO: Remote socket busy, waiting %d s.", __local_name, i);
        sleep(i);
    }

    return (0);
}

/* Accept a TCP connection */
int OS_AcceptTCP(int socket, char *srcip, size_t addrsize)
{
    int clientsocket;
    struct sockaddr_storage _nc;
    socklen_t _ncl;

    memset(&_nc, 0, sizeof(_nc));
    _ncl = sizeof(_nc);

    if ((clientsocket = accept(socket, (struct sockaddr *) &_nc,
                               &_ncl)) < 0) {
        return (-1);
    }

    satop((struct sockaddr *) &_nc, srcip, addrsize -1);
    srcip[addrsize -1] = '\0';

    return (clientsocket);
}

/* Receive a TCP packet (from an open socket) */
char *OS_RecvTCP(int socket, int sizet)
{
    char *ret;

    ret = (char *) calloc((sizet), sizeof(char));
    if (ret == NULL) {
        return (NULL);
    }

    if (recv(socket, ret, sizet - 1, 0) <= 0) {
        free(ret);
        return (NULL);
    }

    return (ret);
}

/* Receive a TCP packet (from an open socket) */
int OS_RecvTCPBuffer(int socket, char *buffer, int sizet)
{
    int retsize;

    if ((retsize = recv(socket, buffer, sizet - 1, 0)) > 0) {
        buffer[retsize] = '\0';
        return (retsize);
    }
    return (-1);
}

/* Receive a UDP packet */
char *OS_RecvUDP(int socket, int sizet)
{
    char *ret;

    ret = (char *) calloc((sizet), sizeof(char));
    if (ret == NULL) {
        return (NULL);
    }

    if ((recv(socket, ret, sizet - 1, 0)) < 0) {
        free(ret);
        return (NULL);
    }

    return (ret);
}

/* Receives a message from a connected UDP socket */
int OS_RecvConnUDP(int socket, char *buffer, int buffer_size)
{
    int recv_b;

    recv_b = recv(socket, buffer, buffer_size, 0);
    if (recv_b < 0) {
        return (0);
    }

    buffer[recv_b] = '\0';

    return (recv_b);
}

#ifndef WIN32
/* Receive a message from a Unix socket */
int OS_RecvUnix(int socket, int sizet, char *ret)
{
    struct sockaddr_un n_us;
    socklen_t us_l = sizeof(n_us);
    ssize_t recvd;

    if ((recvd = recvfrom(socket, ret, sizet - 1, 0,
                          (struct sockaddr *)&n_us, &us_l)) < 0) {
        return (0);
    }

    ret[recvd] = '\0';
    return ((int)recvd);
}

/* Send a message using a Unix socket
 * Returns the OS_SOCKETERR if it fails
 */
int OS_SendUnix(int socket, const char *msg, int size)
{
    if (size == 0) {
        size = strlen(msg) + 1;
    }

    if (send(socket, msg, size, 0) < size) {
        if (errno == ENOBUFS) {
            return (OS_SOCKBUSY);
        }

        return (OS_SOCKTERR);
    }

    return (OS_SUCCESS);
}
#endif

/* Calls getaddrinfo (tries x attempts) */
char *OS_GetHost(const char *host, unsigned int attempts)
{
    unsigned int i = 0;
    int error;

    char *ip;
    struct addrinfo *hai, *result;

    if (host == NULL) {
        return (NULL);
    }

    while (i <= attempts) {
        if ((error = getaddrinfo(host, NULL, NULL, &result)) != 0) {
            sleep(i++);
            continue;
        }

        if ((ip = (char *) calloc(IPSIZE, sizeof(char))) == NULL) {
            if (result) {
                freeaddrinfo(result);
            }
            return (NULL);
        }

        hai = result;
        satop(hai->ai_addr, ip, IPSIZE);

        freeaddrinfo(result);
        return (ip);
    }

    return (NULL);
}

/* satop(struct sockaddr *sa, char *dst, socklen_t size)
 * Convert a sockaddr to a printable address.
 */
int satop(struct sockaddr *sa, char *dst, socklen_t size)
{
    sa_family_t af;
    struct sockaddr_in *sa4;
    struct sockaddr_in6 *sa6;
#ifdef WIN32
    int newlength;
#endif

    af = sa->sa_family;

    switch (af)
    {
    case AF_INET:
        sa4 = (struct sockaddr_in *) sa;
#ifdef WIN32
        newlength = size;
        WSAAddressToString((LPSOCKADDR) sa4, sizeof(struct sockaddr_in),
                           NULL, dst, (LPDWORD) &newlength);
#else
        inet_ntop(af, (const void *) &(sa4->sin_addr), dst, size);
#endif
        return(0);
    case AF_INET6:
        sa6 = (struct sockaddr_in6 *) sa;
#ifdef WIN32
        newlength = size;
        WSAAddressToString((LPSOCKADDR) sa6, sizeof(struct sockaddr_in6),
                           NULL, dst, (LPDWORD) &newlength);
#else
        inet_ntop(af, (const void *) &(sa6->sin6_addr), dst, size);
#endif
        if (IN6_IS_ADDR_V4MAPPED(&(sa6->sin6_addr)))
        {  /* extract the embedded IPv4 address */
            memmove(dst, dst+7, size-7);
        }
        return(0);
    default:
        *dst = '\0';
        return(-1);
    }
}

int OS_CloseSocket(int socket)
{
#ifdef WIN32
    return (closesocket(socket));
#else
    return (close(socket));
#endif /* WIN32 */
}


/*
 * OS_DecodeAddrinfo() will decode the contents of an addrinfo structure and
 * log the IP version, address, and port number for each item in the
 * linked list of addrinfo structs.
 */

int OS_DecodeAddrinfo (struct addrinfo *res) {
    struct addrinfo *p;			/* pointer to addrinfo structs */

    for (p = res; p != NULL; p = p->ai_next)
        verbose ("%s",OS_DecodeSockaddr (p->ai_addr));
    return 0;
}


/*
 * OS_DecodeSockaddr() will decode a socket address and return a string with
 * the IP version, address, and port number.
 */

char *OS_DecodeSockaddr (struct sockaddr *sa) {
    int rc;				/* return code */
    char ipaddr[INET6_ADDRSTRLEN];	/* printed address */
    char ipport[NI_MAXSERV];		/* printed port */
    static char buf[256];		/* message buffer */

#if defined(__linux__) || defined (WIN32) || defined (SOLARIS)
    /* most Linux systems do not have sa_len in the sockaddr struct */
    socklen_t slen = 0;
    switch(sa->sa_family) {
        case AF_INET:
            slen = sizeof(struct sockaddr_in);
            break;
        case AF_INET6:
            slen = sizeof(struct sockaddr_in6);
            break;
        default:
            // XXX WTF
            break;
    }
    rc = getnameinfo ((struct sockaddr *) sa, slen, ipaddr,
                      sizeof (ipaddr), ipport, sizeof (ipport),
                      NI_NUMERICHOST | NI_NUMERICSERV);
#else
    /* BSD systems require the value in sa->sa_len or error 4 occurs */
    rc = getnameinfo ((struct sockaddr *) sa, sa->sa_len, ipaddr,
                      sizeof (ipaddr), ipport, sizeof (ipport),
                      NI_NUMERICHOST | NI_NUMERICSERV);
#endif

    if (rc) {
        sprintf (buf, "Error %d on getnameinfo: %s", rc, gai_strerror (rc));
        return (buf);
    }

    sprintf (buf, "%s: %s on port %s",
             DecodeFamily (sa->sa_family), ipaddr, ipport);
    return buf;
}


/*
 * DecodeFamily() is used to convert the IP family into a string for info
 * and debugging purposes.
 */

char *DecodeFamily (int val) {
    static char buf[32];		/* response */

    switch (val) {
        case AF_INET:
            strcpy (buf,"IPv4");
            break;
        case AF_INET6:
            strcpy (buf,"IPv6");
            break;
        default:
            sprintf (buf, "Unknown Family %d", val);
            break;
    }

    return (buf);
}


/*
 * DecodeSocktype() is used to convert the IP socket type into a string for
 * info and debugging purposes.
 */

char *DecodeSocktype (int val) {
    static char buf[32];		/* response */

    switch (val) {
        case SOCK_STREAM:
            strcpy (buf,"STREAM");
            break;
        case SOCK_DGRAM:
            strcpy (buf,"DGRAM");
            break;
        case SOCK_RAW:
            strcpy (buf,"RAW");
            break;
        default:
            sprintf (buf, "Unknown Sock Type %d", val);
            break;
    }

    return (buf);
}


/*
 * DecodeProtocol() is used to convert the IP protocol into a string for info
 * and debugging purposes.
 */

char *DecodeProtocol (int val) {
    static char buf[32];		/* response */

    switch (val) {
        case IPPROTO_IP:
            strcpy (buf,"IP");
            break;
        case IPPROTO_ICMP:
            strcpy (buf,"ICMP");
            break;
        case IPPROTO_TCP:
            strcpy (buf,"TCP");
            break;
        case IPPROTO_UDP:
            strcpy (buf,"UDP");
            break;
        default:
            sprintf (buf, "Unknown Protocol %d", val);
            break;
    }

    return (buf);
}

#ifndef WIN32
/* Set a socket to be non-blocking */
int setnonblock(int fd) {
    int flags;

    flags = fcntl(fd, F_GETFL);
    if (flags < 0)
        return flags;
    flags |= O_NONBLOCK;
    if (fcntl(fd, F_SETFL, flags) < 0) {
        return -1;
    }

    return 0;
}

/* Bound blocking send()/recv() on a socket to 'seconds'.
 * A read or write that waits longer fails with EAGAIN, so callers that
 * already handle a failed OS_RecvTCP()/OS_SendTCP() are released.
 * Returns 0 on success, -1 if either option could not be set.
 */
int OS_SetSocketTimeout(int socket, int seconds)
{
    struct timeval tv;

    tv.tv_sec = seconds;
    tv.tv_usec = 0;
    if (setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) < 0 ||
            setsockopt(socket, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) < 0) {
        return (-1);
    }

    return (0);
}
#endif //WIN32

