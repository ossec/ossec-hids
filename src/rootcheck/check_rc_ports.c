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
static char rk_suspect[RK_PORT_SLOTS];

struct rk_ns_out {
    char *tcp;
    char *udp;
};

static int conn_port(int proto, int port);
static void test_ports(int proto, int *_errors, int *_total, int listed_ok);

static void rk_ns_line(const char *line, void *ctx)
{
    struct rk_ns_out *out = (struct rk_ns_out *)ctx;

    rk_netstat_note(line, "tcp", out->tcp);
    rk_netstat_note(line, "udp", out->udp);
}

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

/* 0 when a listing was captured. The static snapshots change only then,
 * so a failed second listing does not wipe the first.
 */
static int rk_list_netstat(void)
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
    argv[2] = "-P";
    argv[3] = "tcp";
    argv[4] = NULL;
    rc = rk_exec_lines(path, argv, RK_PS_BUDGET_MS, rk_ns_line, &out);
    if (rc == 0) {
        argv[3] = "udp";
        rc = rk_exec_lines(path, argv, RK_PS_BUDGET_MS, rk_ns_line, &out);
    }
#else
    argv[2] = NULL;
    rc = rk_exec_lines(path, argv, RK_PS_BUDGET_MS, rk_ns_line, &out);
#endif
    if (rc == 0) {
        memcpy(rk_ns_tcp, tcp, RK_PORT_SLOTS);
        memcpy(rk_ns_udp, udp, RK_PORT_SLOTS);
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

static void test_ports(int proto, int *_errors, int *_total, int listed_ok)
{
    char *seen = (proto == IPPROTO_TCP) ? rk_ns_tcp : rk_ns_udp;
    int i;
    int nsus = 0;
    const char *pname = (proto == IPPROTO_UDP) ? "udp" : "tcp";

    memset(rk_suspect, 0, sizeof(rk_suspect));

    for (i = 0; i <= 65535; i++) {
        (*_total)++;
        if (!conn_port(proto, i)) {
            continue;
        }
        /* No listing, or the port is in it: not a hidden-port alert.
         * Bound-but-not-listening sockets are in `netstat -an`.
         */
        if (!listed_ok || seen[i]) {
            continue;
        }
        rk_suspect[i] = 1;
        nsus++;
    }

    if (!listed_ok || nsus == 0) {
        return;
    }

#ifdef OSSECHIDS
    /* One pause for the ports that were in use and absent, then a
     * second listing. Not one netstat per port.
     */
    debug1("%s: DEBUG: pause for %u", ARGV0, rootcheck.tsleep);
    sleep(rootcheck.tsleep);
#endif

    if (rk_list_netstat() != 0) {
        return;
    }

    for (i = 0; i <= 65535; i++) {
        char op_msg[OS_SIZE_1024 + 1];

        if (!rk_suspect[i] || seen[i]) {
            continue;
        }
        if (!conn_port(proto, i)) {
            continue;
        }

        (*_errors)++;
        snprintf(op_msg, OS_SIZE_1024, "Port '%d'(%s) hidden. "
                 "Kernel-level rootkit or trojaned "
                 "version of netstat.", i, pname);
        notify_rk(ALERT_ROOTKIT_FOUND, op_msg);

        if ((*_errors) > 20) {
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

    /* Test both TCP and UDP ports */
    {
        int listed = (rk_list_netstat() == 0);

        test_ports(IPPROTO_TCP, &_errors, &_total, listed);
        test_ports(IPPROTO_UDP, &_errors, &_total, listed);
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

