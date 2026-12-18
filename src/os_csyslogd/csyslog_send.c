/* Copyright (C) 2026 Atomicorp LLC
 * All rights reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 *
 * Connect / send / reconnect helpers for syslog_output (UDP, TCP, TLS).
 */

#ifdef Linux
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#endif

#include "shared.h"
#include "csyslogd.h"
#include "csyslog_tls.h"
#include "os_net/os_net.h"

#include <sys/socket.h>
#include <sys/types.h>
#include <netinet/in.h>
#include <netdb.h>
#include <fcntl.h>
#include <poll.h>
#include <errno.h>
#include <time.h>
#include <unistd.h>

#ifndef CSYSLOG_SNDTIMEO_SEC
#define CSYSLOG_SNDTIMEO_SEC 10
#endif

#ifndef CSYSLOG_CONNECT_TIMEOUT_SEC
#define CSYSLOG_CONNECT_TIMEOUT_SEC CSYSLOG_SNDTIMEO_SEC
#endif

#ifndef CSYSLOG_RETRY_FACTOR
/* Wait this many times the failed connect duration before retrying (ANT-2026-Y0L7KZGS). */
#define CSYSLOG_RETRY_FACTOR 6
#endif

#ifndef CSYSLOG_RETRY_MIN_ELAPSED_MS
/* Only back off when a connect actually stalled (not on fast ECONNREFUSED). */
#define CSYSLOG_RETRY_MIN_ELAPSED_MS 500
#endif

#ifndef CSYSLOG_RETRY_MAX_MS
#define CSYSLOG_RETRY_MAX_MS 60000
#endif

static long long csyslog_monotonic_ms(void)
{
#ifdef CLOCK_MONOTONIC
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        return (long long)ts.tv_sec * 1000LL + (long long)(ts.tv_nsec / 1000000L);
    }
#endif
    return (long long)time(NULL) * 1000LL;
}

static void csyslog_set_tcp_opts(int sock)
{
    int on = 1;
    struct timeval tv;

    if (setsockopt(sock, SOL_SOCKET, SO_KEEPALIVE, &on, sizeof(on)) < 0) {
        merror("%s: WARN: Unable to set SO_KEEPALIVE on syslog_output socket: %s",
               ARGV0, strerror(errno));
    }

    tv.tv_sec = CSYSLOG_SNDTIMEO_SEC;
    tv.tv_usec = 0;
    /* Bound blocking TCP/TLS reads and writes; overall TLS handshake
     * deadline is enforced separately in csyslog_tls_handshake(). */
    if (setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) < 0) {
        merror("%s: WARN: Unable to set SO_SNDTIMEO on syslog_output socket: %s",
               ARGV0, strerror(errno));
    }
    if (setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) < 0) {
        merror("%s: WARN: Unable to set SO_RCVTIMEO on syslog_output socket: %s",
               ARGV0, strerror(errno));
    }
}

/* Resolve cfg->server:cfg->port and cache the addrinfo list in cfg->addrs
 * so post-chroot reconnects still succeed when /etc/hosts or DNS is not
 * reachable inside the chroot (ANT-2026-YPP5ORYD). */
static const struct addrinfo *csyslog_resolve(SyslogConfig *cfg)
{
    struct addrinfo hints;
    struct addrinfo *result = NULL;
    int s;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    if (cfg->protocol == CSYSLOG_TCP) {
        hints.ai_socktype = SOCK_STREAM;
        hints.ai_protocol = IPPROTO_TCP;
    } else {
        hints.ai_socktype = SOCK_DGRAM;
        hints.ai_protocol = IPPROTO_UDP;
    }

    s = getaddrinfo(cfg->server, cfg->port, &hints, &result);
    if (s != 0) {
        hints.ai_family = AF_INET;
        s = getaddrinfo(cfg->server, cfg->port, &hints, &result);
    }
    if (s == 0 && result) {
        if (cfg->addrs) {
            freeaddrinfo((struct addrinfo *)cfg->addrs);
        }
        cfg->addrs = result;
    }

    return (const struct addrinfo *)cfg->addrs;
}

/* Non-blocking TCP connect with a hard deadline so a blackholed SIEM does
 * not stall the single-threaded csyslogd loop during SYN retries.
 */
static int csyslog_connect_tcp(SyslogConfig *cfg)
{
    const struct addrinfo *result;
    const struct addrinfo *rp;
    int sock = -1;
    int flags;

    result = csyslog_resolve(cfg);
    if (!result) {
        return -1;
    }

    for (rp = result; rp != NULL; rp = rp->ai_next) {
        int rv;
        struct pollfd pfd;
        int soerr = 0;
        socklen_t soerr_len = sizeof(soerr);

        sock = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (sock < 0) {
            continue;
        }

        flags = fcntl(sock, F_GETFL, 0);
        if (flags < 0 || fcntl(sock, F_SETFL, flags | O_NONBLOCK) < 0) {
            close(sock);
            sock = -1;
            continue;
        }

        rv = connect(sock, rp->ai_addr, rp->ai_addrlen);
        if (rv != 0) {
            if (errno != EINPROGRESS) {
                close(sock);
                sock = -1;
                continue;
            }

            pfd.fd = sock;
            pfd.events = POLLOUT;
            pfd.revents = 0;
            rv = poll(&pfd, 1, CSYSLOG_CONNECT_TIMEOUT_SEC * 1000);
            if (rv <= 0) {
                close(sock);
                sock = -1;
                continue;
            }
            if (getsockopt(sock, SOL_SOCKET, SO_ERROR, &soerr, &soerr_len) < 0 ||
                    soerr != 0) {
                close(sock);
                sock = -1;
                continue;
            }
        }

        /* Back to blocking for SSL_connect / send with SO_*TIMEO. */
        flags = fcntl(sock, F_GETFL, 0);
        if (flags >= 0) {
            fcntl(sock, F_SETFL, flags & ~O_NONBLOCK);
        }
        break;
    }

    if (sock < 0) {
        return -1;
    }

    csyslog_set_tcp_opts(sock);
    return sock;
}

/* Connected UDP socket using cached addrinfo fallback (ANT-2026-YPP5ORYD). */
static int csyslog_connect_udp(SyslogConfig *cfg)
{
    const struct addrinfo *result;
    const struct addrinfo *rp;
    int sock = -1;

    result = csyslog_resolve(cfg);
    if (!result) {
        return -1;
    }

    for (rp = result; rp != NULL; rp = rp->ai_next) {
        sock = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (sock < 0) {
            continue;
        }
        if (connect(sock, rp->ai_addr, rp->ai_addrlen) == 0) {
            break;
        }
        close(sock);
        sock = -1;
    }

    return sock;
}

/* TCP can return short writes; loop until complete or error. */
static int csyslog_send_tcp(int sock, const char *buf, size_t len)
{
    size_t off = 0;

    while (off < len) {
        ssize_t n = send(sock, buf + off, len - off, 0);

        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            return -1;
        }
        off += (size_t)n;
    }

    return 0;
}

void csyslog_close(SyslogConfig *cfg)
{
    if (!cfg) {
        return;
    }

#ifdef LIBOPENSSL_ENABLED
    if (cfg->ssl) {
        SSL *ssl = (SSL *)cfg->ssl;
        csyslog_tls_close(&ssl);
        cfg->ssl = NULL;
    }
    /* Keep ssl_ctx across reconnects; freed only on shutdown if ever needed. */
#endif

    if (cfg->socket >= 0) {
        OS_CloseSocket(cfg->socket);
        cfg->socket = -1;
    }
}

int csyslog_connect(SyslogConfig *cfg)
{
    int sock;

    if (!cfg || !cfg->server || !cfg->port) {
        return -1;
    }

    csyslog_close(cfg);

    if (cfg->protocol == CSYSLOG_TCP) {
        /* Load CA / build SSL_CTX before connect (and before chroot) so a
         * failed first connect still leaves a usable ctx for post-chroot
         * reconnects. */
        if (cfg->tls) {
#ifdef LIBOPENSSL_ENABLED
            if (!cfg->ssl_ctx) {
                cfg->ssl_ctx = csyslog_tls_ctx_create((int)cfg->tls_verify,
                                                     cfg->tls_ca);
                if (!cfg->ssl_ctx) {
                    return -1;
                }
            }
#else
            merror("%s: ERROR: syslog_output tls requested but OpenSSL is not enabled.",
                   ARGV0);
            return -1;
#endif
        }

        sock = csyslog_connect_tcp(cfg);
        if (sock < 0) {
            return -1;
        }
        cfg->socket = sock;

        if (cfg->tls) {
#ifdef LIBOPENSSL_ENABLED
            SSL *ssl = csyslog_tls_connect((SSL_CTX *)cfg->ssl_ctx, sock,
                                           cfg->server, (int)cfg->tls_verify);
            if (!ssl) {
                csyslog_close(cfg);
                return -1;
            }
            cfg->ssl = ssl;
#endif
        }
    } else {
        sock = csyslog_connect_udp(cfg);
        if (sock < 0) {
            return -1;
        }
        cfg->socket = sock;
    }

    return 0;
}

/* Check whether the remote peer has already closed a kept TCP/TLS connection
 * (e.g. sitting in CLOSE_WAIT after FIN). Returns 1 if closed/errored, 0 if
 * still open or has unread non-EOF data (ANT-2026-XMPYSK17).
 */
static int csyslog_peer_closed(int sock)
{
    struct pollfd pfd;
    int rc;

    if (sock < 0) {
        return 0;
    }

    pfd.fd = sock;
    pfd.events = POLLIN
#ifdef POLLRDHUP
        | POLLRDHUP
#endif
        ;
    pfd.revents = 0;

    do {
        rc = poll(&pfd, 1, 0);
    } while (rc < 0 && errno == EINTR);

    if (rc <= 0) {
        return 0;
    }

    if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL
#ifdef POLLRDHUP
                       | POLLRDHUP
#endif
                       )) {
        return 1;
    }

    if (pfd.revents & POLLIN) {
        char byte;
        ssize_t n;

        do {
            n = recv(sock, &byte, 1, MSG_PEEK | MSG_DONTWAIT);
        } while (n < 0 && errno == EINTR);

        if (n == 0) {
            return 1;
        }
        if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
            return 1;
        }
    }

    return 0;
}

/* Send one framed alert. Every transport flattens embedded CR/LF so one
 * alert cannot be split into extra records. TCP/TLS append a trailing
 * newline (RFC 6587). UDP does not: the datagram is the record.
 * On failure, reconnect once and retry. Returns 0 on success, -1 on failure.
 */
int csyslog_send(SyslogConfig *cfg, const char *msg, size_t len)
{
    char framed[OS_CSYSLOG_MAX + 2];
    const char *out;
    size_t out_len;
    size_t i;
    int attempt;

    if (!cfg || !msg) {
        return -1;
    }

    if (len >= OS_CSYSLOG_MAX) {
        merror("%s: WARN: syslog_output message truncated from %zu to %d bytes.",
               ARGV0, len, OS_CSYSLOG_MAX - 1);
        len = OS_CSYSLOG_MAX - 1;
    }
    memcpy(framed, msg, len);
    for (i = 0; i < len; i++) {
        if (framed[i] == '\n' || framed[i] == '\r') {
            framed[i] = ' ';
        }
    }
    if (cfg->protocol == CSYSLOG_TCP) {
        framed[len++] = '\n';
    }
    framed[len] = '\0';
    out = framed;
    out_len = len;

    if (cfg->protocol == CSYSLOG_TCP && cfg->socket >= 0 &&
            csyslog_peer_closed(cfg->socket)) {
        merror("%s: WARN: syslog_output '%s:%s' closed the connection; reconnecting.",
               ARGV0, cfg->server, cfg->port);
        csyslog_close(cfg);
    }

    for (attempt = 0; attempt < 2; attempt++) {
        if (cfg->socket < 0) {
            long long t0;

            if (!cfg->no_backoff && cfg->retry_at_ms > 0) {
                long long now_ms = csyslog_monotonic_ms();
                if (now_ms < cfg->retry_at_ms) {
                    return -1;
                }
                cfg->retry_at_ms = 0;
            }

            t0 = csyslog_monotonic_ms();
            if (csyslog_connect(cfg) < 0) {
                long long elapsed = csyslog_monotonic_ms() - t0;

                merror("%s: ERROR: Unable to connect syslog_output to '%s:%s'.",
                       ARGV0, cfg->server, cfg->port);
                if (!cfg->no_backoff && elapsed >= CSYSLOG_RETRY_MIN_ELAPSED_MS) {
                    long long wait_ms = elapsed * CSYSLOG_RETRY_FACTOR;
                    if (wait_ms > CSYSLOG_RETRY_MAX_MS) {
                        wait_ms = CSYSLOG_RETRY_MAX_MS;
                    }
                    cfg->retry_at_ms = csyslog_monotonic_ms() + wait_ms;
                    merror("%s: WARN: syslog_output to '%s:%s' timed out; pausing retries for %lld s.",
                           ARGV0, cfg->server, cfg->port, (wait_ms + 500) / 1000);
                }
                /* Do not repeat a failed connect in the same call (ANT-2026-Y0L7KZGS). */
                return -1;
            }
            cfg->retry_at_ms = 0;
        }

        if (cfg->protocol == CSYSLOG_UDP) {
            if (OS_SendUDPbySize(cfg->socket, (int)out_len, out) == 0) {
                return 0;
            }
        } else if (cfg->tls) {
#ifdef LIBOPENSSL_ENABLED
            if (cfg->ssl &&
                    csyslog_tls_write((SSL *)cfg->ssl, out, out_len) == 0) {
                return 0;
            }
#else
            merror("%s: ERROR: syslog_output tls send without OpenSSL.", ARGV0);
#endif
        } else {
            if (csyslog_send_tcp(cfg->socket, out, out_len) == 0) {
                return 0;
            }
        }

        merror("%s: WARN: syslog_output send to '%s:%s' failed; reconnecting.",
               ARGV0, cfg->server, cfg->port);
        csyslog_close(cfg);
    }

    return -1;
}
