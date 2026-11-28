/* Copyright (C) 2009 Trend Micro Inc.
 * All right reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#include "shared.h"
#include "logcollector.h"

#define NMAPG_HOST  "Host: "
#define NMAPG_PORT  "Ports:"
#define NMAPG_OPEN  "open/"
#define NMAPG_STAT  "Status:"

/* Prototypes */
static char *__go_after(char *x, const char *y);
static char *__get_port(char *str, char *proto, char *port, size_t msize);


/* Get port and protocol */
static char *__get_port(char *str, char *proto, char *port, size_t msize)
{
    int filtered = 0;
    int i;
    char *p, *q;

    /* Remov whitespace */
    while (*str == ' ') {
        str++;
    }

    /* Get port */
    p = strchr(str, '/');
    if (!p) {
        return (NULL);
    }
    *p = '\0';
    p++;

    /* Get port */
    strncpy(port, str, msize);
    port[msize - 1] = '\0';

    /* Check if the port is open */
    q = __go_after(p, NMAPG_OPEN);
    if (!q) {
        /* Port is not open */
        filtered = 1;
        q = p;

        /* Going to the start of protocol field */
        p = strchr(q, '/');
        if (!p) {
            return (NULL);
        }
        p++;
    } else {
        p = q;
    }

    /* Get protocol */
    str = p;
    p = strchr(str, '/');
    if (!p) {
        return (NULL);
    }
    *p = '\0';
    p++;

    strncpy(proto, str, msize);
    proto[msize - 1] = '\0';

    /* Set proto to null if port is not open */
    if (filtered) {
        proto[0] = '\0';
    }

    /* Remove slashes */
    if (*p == '/') {
        p++;
        q = p;

        /* Skip the service, rpc info and version fields by their closing
         * slashes. Nmap rewrites a '/' inside them as '|' but leaves a ','
         * alone (the version comes from the scanned service's banner), so
         * only what follows the last field can be the entry separator.
         */
        for (i = 0; i < 3; i++) {
            p = strchr(p, '/');
            if (!p) {
                return (q);
            }
            p++;
        }

        return (p);
    }

    return (NULL);
}

/* Check if the string matches */
static char *__go_after(char *x, const char *y)
{
    size_t x_s;
    size_t y_s;

    /* X and Y must be not null */
    if (!x || !y) {
        return (NULL);
    }

    x_s = strlen(x);
    y_s = strlen(y);

    if (x_s <= y_s) {
        return (NULL);
    }

    /* String does not match */
    if (strncmp(x, y, y_s) != 0) {
        return (NULL);
    }

    x += y_s;

    return (x);
}

/* Read Nmap grepable files */
void *read_nmapg(int pos, int *rc, int drop_it)
{
    int final_msg_s;
    int need_clear = 0;
    int clear_was_full = 0;
    fpos_t fp_pos;

    char str[OS_MAXSTR + 1];
    char final_msg[OS_MAXSTR + 1];
    char buffer[OS_MAXSTR + 1];
    char port[17];
    char proto[17];

    char *ip = NULL;
    char *p;
    char *q;

    *rc = 0;
    str[OS_MAXSTR] = '\0';
    final_msg[OS_MAXSTR] = '\0';
    buffer[OS_MAXSTR] = '\0';

    port[16] = '\0';
    proto[16] = '\0';

    if (logff[pos].skip_to_nl) {
        if (logr_fdrain_to_newline(pos, drop_it)) {
            logff[pos].skip_to_nl = 0;
        } else {
            return (NULL);
        }
    }

    while (1) {
        fgetpos(logff[pos].fp, &fp_pos);
        if (logr_fgets(str, OS_MAXSTR - OS_LOG_HEADER, pos, drop_it) == NULL) {
            break;
        }
        /* If need clear is set, we need to clear the line */
        if (need_clear) {
            if ((q = strchr(str, '\n')) != NULL) {
                need_clear = 0;
                clear_was_full = 0;
            }
            continue;
        }

        /* Remove \n at the end of the string */
        if ((q = strchr(str, '\n')) != NULL) {
            *q = '\0';
        } else if (strlen(str) == (size_t)(OS_MAXSTR - OS_LOG_HEADER - 1)) {
            need_clear = 1;
            clear_was_full = 1;
            continue;
        } else {
            /* Short incomplete line — wait for the writer. */
            fsetpos(logff[pos].fp, &fp_pos);
            break;
        }

        /* Do not get commented lines */
        if ((str[0] == '#') || (str[0] == '\0')) {
            continue;
        }

        /* Get host */
        q = __go_after(str, NMAPG_HOST);
        if (!q) {
            goto file_error;
        }

        /* Get ip/hostname */
        p = strchr(q, ')');
        if (!p) {
            goto file_error;
        }

        /* Setting the valid ip */
        ip = q;

        /* Get the ports */
        q = strchr(p, '\t');
        if (!q) {
            goto file_error;
        }
        q++;

        /* Now fixing p, to have the closing parenthesis */
        p++;
        *p = '\0';

        /* q now should point to the ports */
        p = __go_after(q, NMAPG_PORT);
        if (!p) {
            /* Check if no port is available */
            p = __go_after(q, NMAPG_STAT);
            if (p) {
                continue;
            }

            goto file_error;
        }

        /* Generate final msg */
        snprintf(final_msg, OS_MAXSTR, "Host: %s, open ports:",
                 ip);
        final_msg_s = OS_MAXSTR - ((strlen(final_msg) + 3));

        /* Get port and protocol */
        do {
            /* Avoid filling the buffer (3*port size) */
            if (final_msg_s < 27) {
                break;
            }

            p = __get_port(p, proto, port, 9);
            if (!p) {
                debug1("%s: Bad formatted nmap grepable file (port).", ARGV0);
                break;
            }

            /* Port not open */
            if (proto[0] == '\0') {
                continue;
            }

            /* Add ports */
            snprintf(buffer, OS_MAXSTR, " %s(%s)", port, proto);
            strncat(final_msg, buffer, final_msg_s);
            final_msg_s -= (strlen(buffer) + 2);

        } while (*p == ',' && (p++));

        if (drop_it == 0) {
            /* Send message to queue */
            if (SendMSG(logr_queue, final_msg, logff[pos].file,
                        HOSTINFO_MQ) < 0) {
                merror(QUEUE_SEND, ARGV0);
                if ((logr_queue = StartMQ(DEFAULTQPATH, WRITE)) < 0) {
                    ErrorExit(QUEUE_FATAL, ARGV0, DEFAULTQPATH);
                }
            }
        }

        /* Get next */
        continue;

        /* Handle errors */
file_error:

        merror("%s: Bad formatted nmap grepable file.", ARGV0);
        *rc = -1;
        return (NULL);

    }

    /* Visit ended mid-discard of an over-long line. */
    if (need_clear && clear_was_full) {
        logff[pos].skip_to_nl = 1;
    }

    return (NULL);
}

