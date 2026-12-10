/* Copyright (C) 2009 Trend Micro Inc.
 * All right reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#ifndef WIN32

#include "shared.h"
#include "rootcheck.h"

/* One netstat -an for the scan, not one pipeline per port. A local user
 * who can slow the pipeline otherwise holds ossec-syscheckd for every
 * bound port (ANT-2026-UIRCCEZ0). system()'s wait status is not an exit
 * code, so the old `ret == 1` branch never meant "not shown"
 * (ANT-2026-FSFM9P5T). A failed or timed-out listing does not alert.
 */
#define RK_PORT_SLOTS 65536

static char rk_ns_tcp[RK_PORT_SLOTS];
static char rk_ns_udp[RK_PORT_SLOTS];
static char rk_cf_tcp[RK_PORT_SLOTS];
static char rk_cf_udp[RK_PORT_SLOTS];
static char rk_sus_tcp[RK_PORT_SLOTS];
static char rk_sus_udp[RK_PORT_SLOTS];

struct rk_ns_out {
    char *tcp;
    char *udp;
};

#if defined(sun) || defined(__sun__)
struct rk_ns_one {
    char *ports;
};
#endif

static int conn_port(int proto, int port);
static int rk_collect_suspects(int proto, const char *seen, char *sus,
                               int listed_ok, int *total);
static void rk_alert_hidden(int proto, const char *sus, const char *confirm,
                            int *errors);

static void rk_ns_line(const char *line, void *ctx)
{
    struct rk_ns_out *out = (struct rk_ns_out *)ctx;

    rk_netstat_note(line, "tcp", out->tcp);
    rk_netstat_note(line, "udp", out->udp);
}

#if defined(sun) || defined(__sun__)
static void rk_ns_sun_line(const char *line, void *ctx)
{
    struct rk_ns_one *one = (struct rk_ns_one *)ctx;

    rk_netstat_note_local(line, one->ports);
}
#endif

static const char *rk_netstat_bin(char *path, size_t path_sz)
{
    const char *cands[] = {"/bin/netstat", "/usr/bin/netstat",
                           "/usr/sbin/netstat", NULL};
    int i;

    for (i = 0; cands[i] != NULL; i++) {
        strncpy(path, cands[i], path_sz - 1);
        path[path_sz - 1] = '\0';
        if (is_file(path)) {
            return (path);
        }
    }
    return (NULL);
}

/* 0 when a listing was captured into tcp_dst and udp_dst. A failure
 * leaves those buffers alone, so a TCP confirmation cannot replace
 * the UDP snapshot the first pass still needs.
 */
static int rk_list_netstat(char *tcp_dst, char *udp_dst)
{
    char path[OS_SIZE_1024 + 1];
    char *tcp;
    char *udp;
    struct rk_ns_out out;
    char *argv[6];
    int rc;

    if (rk_netstat_bin(path, sizeof(path)) == NULL) {
        merror("%s: ERROR: 'netstat' not found. Hidden-port check skipped.",
               ARGV0);
        return (-1);
    }

    tcp = (char *)calloc(RK_PORT_SLOTS, 1);
    udp = (char *)calloc(RK_PORT_SLOTS, 1);
    if (tcp == NULL || udp == NULL) {
        free(tcp);
        free(udp);
        merror("%s: ERROR: netstat listing skipped (out of memory).", ARGV0);
        return (-1);
    }
    out.tcp = tcp;
    out.udp = udp;

    argv[0] = path;
    argv[1] = "-an";
#if defined(sun) || defined(__sun__)
    {
        struct rk_ns_one one;

        /* Solaris `netstat -P` puts the protocol in a section header.
         * Rows start with the local endpoint, not "tcp" or "udp".
         */
        argv[2] = "-P";
        argv[3] = "tcp";
        argv[4] = NULL;
        one.ports = tcp;
        rc = rk_exec_lines(path, argv, RK_PS_BUDGET_MS, rk_ns_sun_line, &one);
        if (rc == 0) {
            argv[3] = "udp";
            one.ports = udp;
            rc = rk_exec_lines(path, argv, RK_PS_BUDGET_MS, rk_ns_sun_line, &one);
        }
    }
#else
    argv[2] = NULL;
    rc = rk_exec_lines(path, argv, RK_PS_BUDGET_MS, rk_ns_line, &out);
#endif
    if (rc == 0) {
        memcpy(tcp_dst, tcp, RK_PORT_SLOTS);
        memcpy(udp_dst, udp, RK_PORT_SLOTS);
    } else {
        merror("%s: ERROR: netstat did not finish. Hidden-port check skipped.",
               ARGV0);
    }
    free(tcp);
    free(udp);
    return (rc);
}

static int conn_port(int proto, int port)
{
    int rc = 0;
    int ossock;
    struct sockaddr_in server;
    struct sockaddr_in6 server6;

    if (proto == IPPROTO_UDP) {
        if ((ossock = socket(PF_INET, SOCK_DGRAM, IPPROTO_UDP)) < 0) {
            return (0);
        }
    } else if (proto == IPPROTO_TCP) {
        if ((ossock = socket(PF_INET, SOCK_STREAM, IPPROTO_TCP)) < 0) {
            return (0);
        }
    } else {
        return (0);
    }

    memset(&server, 0, sizeof(server));
    server.sin_family = AF_INET;
    server.sin_port = htons(port);
    server.sin_addr.s_addr = htonl(INADDR_ANY);

    /* If we can't bind, it means the port is open */
    if (bind(ossock, (struct sockaddr *) &server, sizeof(server)) < 0) {
        rc = 1;
    }

    /* Setting if port is open or closed */
    if (proto == IPPROTO_TCP) {
        total_ports_tcp[port] = (char) rc;
    } else {
        total_ports_udp[port] = (char) rc;
    }

    close(ossock);

    /* repeat for IPv6 */
    if (proto == IPPROTO_UDP) {
        if ((ossock = socket(PF_INET6, SOCK_DGRAM, IPPROTO_UDP)) < 0) {
            return(0);
        }
    } else if (proto == IPPROTO_TCP) {
        if ((ossock = socket(PF_INET6, SOCK_STREAM, IPPROTO_TCP)) < 0) {
            return(0);
        }
    }


    memset(&server6, 0, sizeof(server6));
    server6.sin6_family = AF_INET6;
    server6.sin6_port = htons( port );
    memcpy(&server6.sin6_addr.s6_addr, &in6addr_any, sizeof in6addr_any);


    /* If we can't bind, it means the port is open */
    if(bind(ossock, (struct sockaddr *) &server6, sizeof(server6)) < 0) {
        rc = 1;
    }

    /* Setting if port is open or closed */
    if(proto == IPPROTO_TCP) {
        total_ports_tcp[port] = rc;
    } else {
        total_ports_udp[port] = rc;
    }

    close(ossock);

    return (rc);
}

static int rk_collect_suspects(int proto, const char *seen, char *sus,
                               int listed_ok, int *total)
{
    int i;
    int nsus = 0;

    memset(sus, 0, RK_PORT_SLOTS);
    for (i = 0; i <= 65535; i++) {
        (*total)++;
        if (!conn_port(proto, i)) {
            continue;
        }
        /* No listing, or the port is in the first snapshot: not hidden.
         * Bound-but-not-listening sockets are in `netstat -an`.
         */
        if (!listed_ok || seen[i]) {
            continue;
        }
        sus[i] = 1;
        nsus++;
    }
    return (nsus);
}

static void rk_alert_hidden(int proto, const char *sus, const char *confirm,
                            int *errors)
{
    int i;
    const char *pname = (proto == IPPROTO_UDP) ? "udp" : "tcp";

    for (i = 0; i <= 65535; i++) {
        char op_msg[OS_SIZE_1024 + 1];

        if (!sus[i] || confirm[i]) {
            continue;
        }
        if (!conn_port(proto, i)) {
            continue;
        }

        (*errors)++;
        snprintf(op_msg, OS_SIZE_1024, "Port '%d'(%s) hidden. "
                 "Kernel-level rootkit or trojaned "
                 "version of netstat.", i, pname);
        notify_rk(ALERT_ROOTKIT_FOUND, op_msg);

        if ((*errors) > 20) {
            snprintf(op_msg, OS_SIZE_1024, "Excessive number of '%s' ports "
                     "hidden. It maybe a false-positive or "
                     "something really bad is going on.", pname);
            notify_rk(ALERT_SYSTEM_CRIT, op_msg);
            return;
        }
    }
}

void check_rc_ports()
{
    int _errors = 0;
    int _total = 0;

    int i = 0;

    while (i <= 65535) {
        total_ports_tcp[i] = 0;
        total_ports_udp[i] = 0;
        i++;
    }

    /* Test both TCP and UDP ports. Suspects are taken from the first
     * listing for both protocols before any confirmation listing, so a
     * TCP retry cannot hide a UDP port that was missing at the start.
     */
    {
        int listed = (rk_list_netstat(rk_ns_tcp, rk_ns_udp) == 0);
        int ntcp = rk_collect_suspects(IPPROTO_TCP, rk_ns_tcp, rk_sus_tcp,
                                       listed, &_total);
        int nudp = rk_collect_suspects(IPPROTO_UDP, rk_ns_udp, rk_sus_udp,
                                       listed, &_total);

        if (listed && (ntcp > 0 || nudp > 0)) {
#ifdef OSSECHIDS
            debug1("%s: DEBUG: pause for %u", ARGV0, rootcheck.tsleep);
            sleep(rootcheck.tsleep);
#endif
            if (rk_list_netstat(rk_cf_tcp, rk_cf_udp) == 0) {
                rk_alert_hidden(IPPROTO_TCP, rk_sus_tcp, rk_cf_tcp, &_errors);
                if (_errors <= 20) {
                    rk_alert_hidden(IPPROTO_UDP, rk_sus_udp, rk_cf_udp,
                                    &_errors);
                }
            }
        }
    }

    if (_errors == 0) {
        char op_msg[OS_SIZE_1024 + 1];

        snprintf(op_msg, OS_SIZE_1024, "No kernel-level rootkit hiding any port."
                 "\n      Netstat is acting correctly."
                 " Analyzed %d ports.", _total);
        notify_rk(ALERT_OK, op_msg);
    }

    return;
}

#else /* WIN32 */

/* Not implemented on Windows */
void check_rc_ports()
{
    return;
}

#endif /* WIN32 */

