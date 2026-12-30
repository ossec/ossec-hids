/* Copyright (C) 2009 Trend Micro Inc.
 * All rights reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#include "shared.h"
#include "remote-config.h"
#include "config.h"


/* Parse comma-separated protocol list: "udp", "tcp", "tcp,udp", "udp,tcp".
 * Returns IPPROTO_UDP, IPPROTO_TCP, REMOTED_PROTO_BOTH, or -1 on invalid input.
 */
static int parse_remote_protocol(const char *val)
{
    int has_udp = 0;
    int has_tcp = 0;
    const char *p = val;

    if (!p || *p == '\0') {
        return (-1);
    }

    while (*p != '\0') {
        const char *start;
        const char *end;
        size_t len;

        while (*p == ' ' || *p == '\t') {
            p++;
        }
        start = p;
        while (*p != '\0' && *p != ',') {
            p++;
        }
        end = p;
        while (end > start && (end[-1] == ' ' || end[-1] == '\t')) {
            end--;
        }
        len = (size_t)(end - start);
        if (len == 3 && strncasecmp(start, "tcp", 3) == 0) {
            has_tcp = 1;
        } else if (len == 3 && strncasecmp(start, "udp", 3) == 0) {
            has_udp = 1;
        } else {
            return (-1);
        }

        if (*p == ',') {
            p++;
            if (*p == '\0') {
                return (-1);
            }
        }
    }

    if (has_tcp && has_udp) {
        return (REMOTED_PROTO_BOTH);
    }
    if (has_tcp) {
        return (IPPROTO_TCP);
    }
    if (has_udp) {
        return (IPPROTO_UDP);
    }
    return (-1);
}

/* Reads remote config */
int Read_Remote(XML_NODE node, void *d1, __attribute__((unused)) void *d2)
{
    int i = 0;
    unsigned int pl = 0;
    unsigned int allow_size = 1;
    unsigned int deny_size = 1;
    int portnum;
    int secure_count = 0;
    remoted *logr;

    /*** XML Definitions ***/

    /* Allowed and denied IPS */
    const char *xml_allowips = "allowed-ips";
    const char *xml_denyips = "denied-ips";

    /* Remote options */
    const char *xml_remote_port = "port";
    const char *xml_remote_proto = "protocol";
    const char *xml_remote_ipv6 = "ipv6";
    const char *xml_remote_connection = "connection";
    const char *xml_remote_lip = "local_ip";
    const char *xml_crypto_accept = "crypto_accept";

    logr = (remoted *)d1;

    /* Default to accept both AES and Blowfish for backward compatibility */
    logr->crypto_accept = W_ACCEPT_ANY;

    /* Getting allowed-ips */
    if (logr->allowips) {
        while (logr->allowips[allow_size - 1]) {
            allow_size++;
        }
    }

    /* Getting denied-ips */
    if (logr->denyips) {
        while (logr->denyips[deny_size - 1]) {
            deny_size++;
        }
    }

    /* conn and port must not be null */
    if (!logr->conn) {
        os_calloc(1, sizeof(int), logr->conn);
        logr->conn[0] = 0;
    }
    if(!logr->port) {
        os_calloc(1, sizeof(char *), logr->port);
        logr->port[0] = NULL;
    }
    if (!logr->proto) {
        os_calloc(1, sizeof(int), logr->proto);
        logr->proto[0] = 0;
    }
    if (!logr->ipv6) {
        os_calloc(1, sizeof(int), logr->ipv6);
        logr->ipv6[0] = 0;
    }
    if (!logr->lip) {
        os_calloc(1, sizeof(char *), logr->lip);
        logr->lip[0] = NULL;
    }

    /* Clean */
    while (logr->conn[pl] != 0) {
        pl++;
    }

    if (pl >= REMOTE_LISTENERS_MAX) {
        merror("%s: Too many remoted connections (max %d).",
               __local_name, REMOTE_LISTENERS_MAX);
        return (OS_INVALID);
    }

    /* Add space for the last null connection/port */
    logr->port = (char **) realloc(logr->port, sizeof(char *) * (pl + 2));
    logr->conn = (int *) realloc(logr->conn, sizeof(int) * (pl + 2));
    logr->proto = (int *) realloc(logr->proto, sizeof(int) * (pl + 2));
    logr->ipv6 = (int *) realloc(logr->ipv6, sizeof(int) * (pl + 2));
    logr->lip = (char **) realloc(logr->lip, sizeof(char *) * (pl + 2));
    if (!logr->port || !logr->conn || !logr->proto || !logr->ipv6 || !logr->lip) {
        ErrorExit(MEM_ERROR, __local_name, errno, strerror(errno));
    }

    logr->port[pl] = NULL;
    logr->conn[pl] = 0;
    logr->proto[pl] = 0;
    logr->ipv6[pl] = 0;
    logr->lip[pl] = NULL;

    logr->port[pl + 1] = NULL;
    logr->conn[pl + 1] = 0;
    logr->proto[pl + 1] = 0;
    logr->ipv6[pl + 1] = 0;
    logr->lip[pl + 1] = NULL;

    while (node[i]) {
        if (!node[i]->element) {
            merror(XML_ELEMNULL, __local_name);
            return (OS_INVALID);
        } else if (!node[i]->content) {
            merror(XML_VALUENULL, __local_name, node[i]->element);
            return (OS_INVALID);
        } else if (strcasecmp(node[i]->element, xml_remote_connection) == 0) {
            if (strcmp(node[i]->content, "syslog") == 0) {
                logr->conn[pl] = SYSLOG_CONN;
            } else if (strcmp(node[i]->content, "secure") == 0) {
                secure_count++;
                if (secure_count > 1) {
                    merror("%s: Only one <connection>secure</connection> is supported.",
                           __local_name);
                    return (OS_INVALID);
                }
                logr->conn[pl] = SECURE_CONN;
            } else {
                merror(XML_VALUEERR, __local_name, node[i]->element, node[i]->content);
                return (OS_INVALID);
            }
        } else if (strcasecmp(node[i]->element, xml_remote_port) == 0) {
            if (!OS_StrIsNum(node[i]->content)) {
                merror(XML_VALUEERR, __local_name, node[i]->element, node[i]->content);
                return (OS_INVALID);
            }
            os_strdup(node[i]->content,logr->port[pl]);
            portnum = atoi(node[i]->content);

            if (portnum <= 0 || portnum > 65535) {
                merror(PORT_ERROR, __local_name, portnum);
                return (OS_INVALID);
            }
        } else if (strcasecmp(node[i]->element, xml_remote_proto) == 0) {
            int parsed = parse_remote_protocol(node[i]->content);
            if (parsed < 0) {
                merror(XML_VALUEERR, __local_name, node[i]->element,
                       node[i]->content);
                return (OS_INVALID);
            }
            logr->proto[pl] = parsed;
        } else if (strcasecmp(node[i]->element, xml_remote_ipv6) == 0) {
            if (strcasecmp(node[i]->content, "yes") == 0) {
                logr->ipv6[pl] = OS_BIND_IPV6_YES;
            } else if (strcasecmp(node[i]->content, "no") == 0) {
                logr->ipv6[pl] = OS_BIND_IPV6_NO;
            } else {
                merror(XML_VALUEERR, __local_name, node[i]->element,
                       node[i]->content);
                return (OS_INVALID);
            }
        } else if (strcasecmp(node[i]->element, xml_remote_lip) == 0) {
            os_strdup(node[i]->content, logr->lip[pl]);
            if (OS_IsValidIP(logr->lip[pl], NULL) != 1) {
                merror(INVALID_IP, __local_name, node[i]->content);
                return (OS_INVALID);
            }
        } else if (strcasecmp(node[i]->element, xml_crypto_accept) == 0) {
            if (strcasecmp(node[i]->content, "blowfish") == 0) {
                logr->crypto_accept = W_ACCEPT_BF;
            } else if (strcasecmp(node[i]->content, "aes") == 0) {
                logr->crypto_accept = W_ACCEPT_AES;
            } else if (strcasecmp(node[i]->content, "both") == 0 ||
                       strcasecmp(node[i]->content, "any") == 0) {
                logr->crypto_accept = W_ACCEPT_ANY;
            } else {
                 merror(XML_VALUEERR, __local_name, node[i]->element, node[i]->content);
                 return (OS_INVALID);
            }
        } else if (strcmp(node[i]->element, xml_allowips) == 0) {
            allow_size++;
            logr->allowips = (os_ip **) realloc(logr->allowips, sizeof(os_ip *)*allow_size);
            if (!logr->allowips) {
                merror(MEM_ERROR, __local_name, errno, strerror(errno));
                return (OS_INVALID);
            }

            os_calloc(1, sizeof(os_ip), logr->allowips[allow_size - 2]);
            logr->allowips[allow_size - 1] = NULL;

            if (!OS_IsValidIP(node[i]->content, logr->allowips[allow_size - 2])) {
                merror(INVALID_IP, __local_name, node[i]->content);
                return (OS_INVALID);
            }
        } else if (strcmp(node[i]->element, xml_denyips) == 0) {
            deny_size++;
            logr->denyips = (os_ip **) realloc(logr->denyips, sizeof(os_ip *)*deny_size);
            if (!logr->denyips) {
                merror(MEM_ERROR, __local_name, errno, strerror(errno));
                return (OS_INVALID);
            }

            os_calloc(1, sizeof(os_ip), logr->denyips[deny_size - 2]);
            logr->denyips[deny_size - 1] = NULL;
            if (!OS_IsValidIP(node[i]->content, logr->denyips[deny_size - 2])) {
                merror(INVALID_IP, __local_name, node[i]->content);
                return (OS_INVALID);
            }
        } else {
            merror(XML_INVELEM, __local_name, node[i]->element);
            return (OS_INVALID);
        }
        i++;
    }

    /* conn must be set */
    if (logr->conn[pl] == 0) {
        merror(CONN_ERROR, __local_name);
        return (OS_INVALID);
    }

    /* Set port in here */
    if (logr->port[pl] == NULL) {
        if (logr->conn[pl] == SECURE_CONN) {
            logr->port[pl] = DEFAULT_SECURE;
        } else {
            logr->port[pl] = DEFAULT_SYSLOG;
        }
    }

    /* Set default protocol */
    if (logr->proto[pl] == 0) {
        logr->proto[pl] = IPPROTO_UDP;
    }

    /* For syslog with tcp,udp, expand into two listener slots (UDP + TCP)
     * so HandleSyslog() and HandleSyslogTCP() each run in their own thread.
     * Secure connections handle TCP+UDP simultaneously in one listener.
     */
    if ((logr->conn[pl] == SYSLOG_CONN) && (logr->proto[pl] == REMOTED_PROTO_BOTH)) {
        if (pl + 1 >= REMOTE_LISTENERS_MAX) {
            merror("%s: Too many remoted connections (max %d).",
                   __local_name, REMOTE_LISTENERS_MAX);
            return (OS_INVALID);
        }

        logr->port = (char **) realloc(logr->port, sizeof(char *) * (pl + 3));
        logr->conn = (int *) realloc(logr->conn, sizeof(int) * (pl + 3));
        logr->proto = (int *) realloc(logr->proto, sizeof(int) * (pl + 3));
        logr->ipv6 = (int *) realloc(logr->ipv6, sizeof(int) * (pl + 3));
        logr->lip = (char **) realloc(logr->lip, sizeof(char *) * (pl + 3));
        if (!logr->port || !logr->conn || !logr->proto || !logr->ipv6 || !logr->lip) {
            ErrorExit(MEM_ERROR, __local_name, errno, strerror(errno));
        }

        logr->proto[pl] = IPPROTO_UDP;

        os_strdup(logr->port[pl], logr->port[pl + 1]);
        logr->conn[pl + 1] = SYSLOG_CONN;
        logr->proto[pl + 1] = IPPROTO_TCP;
        logr->ipv6[pl + 1] = logr->ipv6[pl];
        if (logr->lip[pl]) {
            os_strdup(logr->lip[pl], logr->lip[pl + 1]);
        } else {
            logr->lip[pl + 1] = NULL;
        }

        logr->port[pl + 2] = NULL;
        logr->conn[pl + 2] = 0;
        logr->proto[pl + 2] = 0;
        logr->ipv6[pl + 2] = 0;
        logr->lip[pl + 2] = NULL;
    }

    return (0);
}

