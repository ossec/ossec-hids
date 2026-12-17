/* Copyright (C) 2009 Trend Micro Inc.
 * All rights reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "shared.h"
#include "csyslogd.h"
#include "json-queue.h"

/* Global variables */
char __shost[512];
char __shost_long[512];

typedef struct alert_source_t {
    int alert_log;
    int alert_json;
} alert_source_t;

/* Drain this many JSON objects before reading alerts.log so a JSON flood
 * cannot starve default/CEF/Splunk destinations, and log waits cannot
 * leave JSON one-alert-per-timeout. */
#define JSON_DRAIN_MAX 64

static alert_source_t get_alert_sources(SyslogConfig **syslog_config)
{
    alert_source_t sources = {0, 0};
    int i;

    if (!syslog_config) {
        return sources;
    }

    for (i = 0; syslog_config[i]; i++) {
        if (syslog_config[i]->format == JSON_CSYSLOG) {
            sources.alert_json = 1;
        } else {
            sources.alert_log = 1;
        }
    }

    return sources;
}

static void send_json_alert(cJSON *json_data, SyslogConfig **syslog_config)
{
    int s = 0;

    if (!json_data || !syslog_config) {
        return;
    }

    while (syslog_config[s]) {
        if (syslog_config[s]->format == JSON_CSYSLOG) {
            OS_Alert_SendSyslog_JSON(json_data, syslog_config[s]);
        }
        s++;
    }
}

/* Monitor the alerts and send them via syslog
 * Only return in case of error
 */
void OS_CSyslogD(SyslogConfig **syslog_config)
{
    int s = 0;
    time_t tm;
    struct tm tm_buf;
    struct tm *p;
    int tries = 0;
    int drained;
    unsigned int log_timeout;
    alert_source_t sources;
    file_queue *fileq = NULL;
    file_queue jfileq;
    alert_data *al_data = NULL;
    cJSON *json_data = NULL;

    if (!syslog_config) {
        merror("%s: ERROR: No syslog_output configurations available. Exiting.", ARGV0);
        exit(1);
    }

    sources = get_alert_sources(syslog_config);

    if (sources.alert_log) {
        tm = time(NULL);
        p = localtime_r(&tm, &tm_buf);
        if (!p) {
            merror("%s: ERROR: localtime_r failed while opening alerts.log queue.", ARGV0);
            exit(1);
        }

        os_calloc(1, sizeof(file_queue), fileq);
        while ((Init_FileQueue(fileq, p, 0)) < 0) {
            tries++;
            if (tries > OS_CSYSLOGD_MAX_TRIES) {
                merror("%s: ERROR: Could not open alerts.log queue after %d tries, exiting!",
                       ARGV0, tries);
                exit(1);
            }
            sleep(1);
        }
        debug1("%s: INFO: File queue connected.", ARGV0);
    }

    if (sources.alert_json) {
        jqueue_init(&jfileq);
        tries = 0;
        while (jqueue_open(&jfileq, 1) < 0) {
            tries++;
            if (tries > OS_CSYSLOGD_MAX_TRIES) {
                merror("%s: ERROR: Could not open alerts.json after %d tries; "
                       "JSON syslog_output will retry (enable jsonout_output / wait for first alert).",
                       ARGV0, tries);
                break;
            }
            sleep(1);
        }
        if (jfileq.fp) {
            debug1("%s: INFO: JSON file queue connected.", ARGV0);
        }
    }

    if (!sources.alert_log && !sources.alert_json) {
        merror("%s: ERROR: No syslog_output configurations available. Exiting.", ARGV0);
        exit(1);
    }

    /* UDP sockets were opened in main() before chroot (#1744).
     * When only one destination is configured, do not back off on connect
     * timeouts so outages delay rather than drop alerts (ANT-2026-Y0L7KZGS). */
    if (syslog_config[0] && !syslog_config[1]) {
        syslog_config[0]->no_backoff = 1;
    }

    /* Infinite loop reading the alerts and inserting them */
    while (1) {
        al_data = NULL;
        drained = 0;

        if (sources.alert_json) {
            while (drained < JSON_DRAIN_MAX &&
                   (json_data = jqueue_next(&jfileq)) != NULL) {
                send_json_alert(json_data, syslog_config);
                cJSON_Delete(json_data);
                drained++;
            }
        }

        if (sources.alert_log) {
            tm = time(NULL);
            p = localtime_r(&tm, &tm_buf);
            if (p && fileq) {
                /* Mixed JSON+log: one FileMon wait instead of five, so JSON
                 * catch-up is not delayed up to 25s. When a JSON batch is still
                 * draining, poll alerts.log without blocking. */
                if (!sources.alert_json) {
                    log_timeout = 5;
                } else if (drained >= JSON_DRAIN_MAX) {
                    log_timeout = 0;
                } else {
                    log_timeout = 1;
                }
                al_data = Read_FileMon(fileq, p, log_timeout);
            }
        }

        if (al_data) {
            s = 0;
            while (syslog_config[s]) {
                if (syslog_config[s]->format != JSON_CSYSLOG) {
                    OS_Alert_SendSyslog(al_data, syslog_config[s]);
                }
                s++;
            }
            FreeAlertData(al_data);
        }

        /* JSON-only (or mixed with no log event this pass) needs a wait
         * when FileMon is not sleeping for us. */
        if (!sources.alert_log && drained == 0) {
            sleep(1);
        }
    }
}

/* Values the decoders write when a field is unset. Match the whole string:
 * a character-by-character test also dropped real users and hosts such as
 * anna and inn.example.org, and read past a short value.
 */
static int field_is_placeholder(const char *value)
{
    if (value == NULL) {
        return 1;
    }

    return (strcmp(value, "(none)") == 0 ||
            strcmp(value, "(no user)") == 0);
}

/* Back up cut so truncation never splits an escape sequence produced by
 * splunkescape() or cefescape() (\\, \=, \x22) (ANT-2026-3L4VCBLB). */
static size_t csyslog_safe_cut(const char *val, size_t cut)
{
    size_t bs = 0;
    size_t i;

    if (cut == 0) {
        return 0;
    }

    i = cut;
    while (i > 0 && val[i - 1] == '\\') {
        bs++;
        i--;
    }
    if (bs & 1) {
        return cut - 1;
    }

    if (cut >= 2 && val[cut - 2] == '\\' && val[cut - 1] == 'x') {
        bs = 0;
        i = cut - 2;
        while (i > 0 && val[i - 1] == '\\') {
            bs++;
            i--;
        }
        if ((bs & 1) == 0) {
            return cut - 2;
        }
    }

    if (cut >= 3 && val[cut - 3] == '\\' && val[cut - 2] == 'x' &&
            val[cut - 1] == '2') {
        bs = 0;
        i = cut - 3;
        while (i > 0 && val[i - 1] == '\\') {
            bs++;
            i--;
        }
        if ((bs & 1) == 0) {
            return cut - 3;
        }
    }

    return cut;
}

/* Format Field for output. Shorten values via field_add_truncated() capped to
 * at most half of the remaining space so one over-long field cannot strip its
 * own closing delimiter or starve the log message (ANT-2026-3L4VCBLB). */
int field_add_string(char *dest, size_t size, const char *format, const char *value )
{
    size_t dest_len;
    size_t avail;
    size_t cap;

    if (!dest || !format || size == 0) {
        return -1;
    }

    dest_len = strlen(dest);
    if (dest_len >= size) {
        return -1;
    }

    avail = size - dest_len - 1;
    if (avail < 1) {
        return -1;
    }

    if (field_is_placeholder(value)) {
        return 0;
    }

    cap = avail / 2;
    if (cap < 1) {
        return -1;
    }

    return field_add_truncated(dest, dest_len + cap + 1, format, value, 2);
}

/* Add a field, but truncate if too long */
int field_add_truncated(char *dest, size_t size, const char *format, const char *value, int fmt_size )
{
    char buffer[OS_CSYSLOG_MAX];
    size_t dest_len;
    size_t available_sz;
    size_t total_sz;
    size_t field_sz;
    size_t lim;
    int len = 0;
    char trailer[] = "...";
    char *truncated = NULL;

    if (!dest || !format || !value || size == 0) {
        return -1;
    }

    dest_len = strlen(dest);
    if (dest_len >= size) {
        return -1;
    }

    /* Characters that still fit: the last byte of dest is reserved for NUL
     * (ANT-2026-ESVUMIBL). */
    available_sz = size - dest_len - 1;
    if (available_sz < 1) {
        return -1;
    }

    total_sz = strlen(value);
    {
        size_t fmt_len = strlen(format);
        size_t fmt_overhead;

        if (fmt_size < 0 || (size_t)fmt_size > fmt_len) {
            return -1;
        }
        fmt_overhead = fmt_len - (size_t)fmt_size;
        total_sz += fmt_overhead;
        if (available_sz < fmt_overhead) {
            return -1;
        }
        field_sz = available_sz - fmt_overhead;
    }

    if (!field_is_placeholder(value)) {

        if ( (truncated = (char *) malloc(field_sz + 1)) != NULL ) {
            if ( total_sz > available_sz ) {
                size_t trailer_len = strlen(trailer);
                size_t cut;

                /* field_sz is size_t; subtracting trailer_len without a
                 * guard underflows and lets os_substr overrun truncated. */
                if (field_sz <= trailer_len) {
                    free(truncated);
                    return -1;
                }
                cut = csyslog_safe_cut(value, field_sz - trailer_len);
                os_substr(truncated, value, 0, cut);
                strcat(truncated, trailer);
            } else {
                strncpy(truncated, value, field_sz);
                truncated[field_sz] = '\0';
            }

            lim = sizeof(buffer);
            if (lim > available_sz + 1) {
                lim = available_sz + 1;
            }
            len = snprintf(buffer, lim, format, truncated);
            if (len < 0 || (size_t)len > available_sz) {
                free(truncated);
                return -1;
            }
            strncat(dest, buffer, available_sz);
        } else {
            /* Memory Error */
            len = -3;
        }
    }
    /* Free the temporary pointer */
    free(truncated);

    return len;
}

/* Handle integers in the second position */
int field_add_int(char *dest, size_t size, const char *format, const int value )
{
    char buffer[255];
    int len = 0;
    size_t dest_len;
    size_t dest_sz;

    if (!dest || size == 0) {
        return -1;
    }

    dest_len = strlen(dest);
    if (dest_len >= size) {
        return -1;
    }

    /* Not enough room in the buffer? strncat() appends a terminator
     * after the copied bytes, so leave one byte for it. */
    dest_sz = size - dest_len;
    if (dest_sz <= 1) {
        return -1;
    }

    if ( value > 0 ) {
        len = snprintf(buffer, sizeof(buffer), format, value);
        strncat(dest, buffer, dest_sz - 1);
    }

    return len;
}

