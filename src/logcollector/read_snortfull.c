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


static inline void snort_append(char *dst, const char *src, size_t dst_max)
{
    size_t len = strlen(dst);
    if (len < dst_max) {
        snprintf(dst + len, dst_max + 1 - len, "%s", src);
    }
}

/* Snort alert_full date line: MM/DD-HH:MM:SS… or with -y / show_year MM/DD/YY-HH:MM:SS… */
static int snort_full_date_line(char *str, char **after_ts)
{
    size_t n;
    char *q;

    if (str == NULL) {
        return (0);
    }

    n = strlen(str);
    if (n < 6 || str[2] != '/') {
        return (0);
    }

    if (str[5] == '-') {
        /* MM/DD-… */
    } else if (n >= 9 && str[5] == '/' && str[8] == '-') {
        /* MM/DD/YY-… */
    } else {
        return (0);
    }

    q = strchr(str, ' ');
    if (q == NULL) {
        return (0);
    }

    if (after_ts != NULL) {
        *after_ts = q;
    }
    return (1);
}

/* Read snort_full files */
void *read_snortfull(int pos, int *rc, int drop_it)
{
    const char *one = "one";
    const char *two = "two";
    const char *p = NULL;
    char *q;
    char str[OS_MAXSTR + 1];
    char f_msg[OS_MAXSTR + 1];
    fpos_t alert_start;
    int have_alert_start = 0;

    *rc = 0;
    str[OS_MAXSTR] = '\0';
    f_msg[OS_MAXSTR] = '\0';

    while (1) {
        fpos_t line_start;

        fgetpos(logff[pos].fp, &line_start);
        if (logr_fgets(str, OS_MAXSTR, pos, drop_it) == NULL) {
            if (logr_budget_exhausted() && have_alert_start) {
                fsetpos(logff[pos].fp, &alert_start);
            }
            break;
        }
        /* Remove \n at the end of the string */
        if ((q = strrchr(str, '\n')) != NULL) {
            *q = '\0';
        } else {
            goto file_error;
        }

        /* First part of the message */
        if (p == NULL) {
            if (strncmp(str, "[**] [", 6) == 0) {
                alert_start = line_start;
                have_alert_start = 1;
                strncpy(f_msg, str, OS_MAXSTR);
                f_msg[OS_MAXSTR] = '\0';
                p = one;
            }
        } else {
            if (p == one) {
                /* Second line has the [Classification: */
                if (strncmp(str, "[Classification: ", 16) == 0) {
                    snort_append(f_msg, str, OS_MAXSTR);
                    p = two;
                } else if (strncmp(str, "[Priority: ", 10) == 0) {
                    snort_append(f_msg, "[Classification: Preprocessor] "
                            "[Priority: 3] ", OS_MAXSTR);
                    p = two;
                }

                /* If it is a preprocessor message, it will not have
                 * the classification.
                 */
                else if (snort_full_date_line(str, &q)) {
                    snort_append(f_msg, "[Classification: Preprocessor] "
                            "[Priority: 3] ", OS_MAXSTR);
                    snort_append(f_msg, ++q, OS_MAXSTR);

                    /* Clean for next event */
                    p = NULL;
                    have_alert_start = 0;

                    /* Send the message */
                    if (drop_it == 0) {
                        if (SendMSG(logr_queue, f_msg, logff[pos].file,
                                    LOCALFILE_MQ) < 0) {
                            merror(QUEUE_SEND, ARGV0);
                            if ((logr_queue = StartMQ(DEFAULTQPATH, WRITE)) < 0) {
                                ErrorExit(QUEUE_FATAL, ARGV0, DEFAULTQPATH);
                            }
                        }
                    }

                    f_msg[0] = '\0';
                    str[0] = '\0';
                } else {
                    goto file_error;
                }
            } else if (p == two) {
                /* Third line has the 01/13-15 (date), or 01/13/26-15 with year */
                if (snort_full_date_line(str, &q)) {
                    snort_append(f_msg, ++q, OS_MAXSTR);
                    p = NULL;
                    have_alert_start = 0;

                    /* Send the message */
                    if (drop_it == 0) {
                        if (SendMSG(logr_queue, f_msg, logff[pos].file,
                                    LOCALFILE_MQ) < 0) {
                            merror(QUEUE_SEND, ARGV0);
                            if ((logr_queue = StartMQ(DEFAULTQPATH, WRITE)) < 0) {
                                ErrorExit(QUEUE_FATAL, ARGV0, DEFAULTQPATH);
                            }
                        }
                    }

                    f_msg[0] = '\0';
                    str[0] = '\0';
                } else {
                    goto file_error;
                }

            }
        }

        continue;

file_error:

        merror("%s: Bad formatted snort full file.", ARGV0);
        *rc = -1;
        return (NULL);

    }

    return (NULL);
}

