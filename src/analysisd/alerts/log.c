/* Copyright (C) 2009 Trend Micro Inc.
 * All right reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#include "shared.h"
#include "log.h"
#include "alerts.h"
#include "getloglocation.h"
#include "rules.h"
#include "eventinfo.h"
#include "config.h"


/* Drop/allow patterns */
static OSMatch FWDROPpm;
static OSMatch FWALLOWpm;

/* Allow custom alert output tokens */
typedef enum e_custom_alert_tokens_id {
    CUSTOM_ALERT_TOKEN_TIMESTAMP = 0,
    CUSTOM_ALERT_TOKEN_FTELL,
    CUSTOM_ALERT_TOKEN_RULE_ALERT_OPTIONS,
    CUSTOM_ALERT_TOKEN_HOSTNAME,
    CUSTOM_ALERT_TOKEN_LOCATION,
    CUSTOM_ALERT_TOKEN_RULE_ID,
    CUSTOM_ALERT_TOKEN_RULE_LEVEL,
    CUSTOM_ALERT_TOKEN_RULE_COMMENT,
    CUSTOM_ALERT_TOKEN_SRC_IP,
    CUSTOM_ALERT_TOKEN_DST_USER,
    CUSTOM_ALERT_TOKEN_FULL_LOG,
    CUSTOM_ALERT_TOKEN_RULE_GROUP,
    CUSTOM_ALERT_TOKEN_LAST
} CustomAlertTokenID;

static const char CustomAlertTokenName[CUSTOM_ALERT_TOKEN_LAST][15] = {
    { "$TIMESTAMP" },
    { "$FTELL" },
    { "$RULEALERT" },
    { "$HOSTNAME" },
    { "$LOCATION" },
    { "$RULEID" },
    { "$RULELEVEL" },
    { "$RULECOMMENT" },
    { "$SRCIP" },
    { "$DSTUSER" },
    { "$FULLLOG" },
    { "$RULEGROUP" },
};

/* Write the event text of an alert record, line by line.
 * GetAlertData() ends a record at the first empty line, and the text may
 * have several lines (syscheck report_changes keeps its newlines): an
 * empty line inside it is written as " ", so that what follows stays in
 * this record and is not read as the next alert (ANT-2026-8HZWLW94).
 */
static void log_event_text(FILE *fp, const char *text)
{
    size_t len;

    if (!text) {
        text = "";
    }

    while (1) {
        len = strcspn(text, "\n");
        if (len == 0) {
            fputc(' ', fp);
        } else {
            fwrite(text, 1, len, fp);
        }
        fputc('\n', fp);

        /* A newline at the end of the text only ends its last line */
        text += len;
        if (text[0] == '\0' || text[1] == '\0') {
            break;
        }
        text++;
    }
}

/* Store the events in a file
 * The string must be null terminated and contain
 * any necessary new lines, tabs, etc.
 */
void OS_Store(const Eventinfo *lf)
{
    if (strcmp(lf->location, "ossec-keepalive") == 0) {
        return;
    }
    if (strstr(lf->location, "->ossec-keepalive") != NULL) {
        return;
    }

    analysisd_log_io_lock();
    fprintf(_eflog,
            "%d %s %02d %s %s%s%s %s\n",
            lf->year,
            lf->mon,
            lf->day,
            lf->hour,
            lf->hostname != lf->location ? lf->hostname : "",
            lf->hostname != lf->location ? "->" : "",
            lf->location,
            lf->full_log);

    fflush(_eflog);
    analysisd_log_io_unlock();
    return;
}

void OS_LogOutput(Eventinfo *lf)
{
    const char *rule_comment;

    /* GeoIP fields are filled at decode time (DecodeEvent / SrcIP_FP / DstIP_FP). */
    rule_comment = EventRuleComment(lf);
    if (!rule_comment) {
        rule_comment = "";
    }

    printf(
        "** Alert %ld.%ld:%s - %s\n"
        "%d %s %02d %s %s%s%s\nRule: %d (level %d) -> '%s'"
        "%s%s%s%s%s%s%s%s%s%s%s%s%s%s\n",
        (long int)lf->time,
        lf->alert_id ? lf->alert_id : __crt_ftell,
        lf->generated_rule->alert_opts & DO_MAILALERT ? " mail " : "",
        lf->generated_rule->group,
        lf->year,
        lf->mon,
        lf->day,
        lf->hour,
        lf->hostname != lf->location ? lf->hostname : "",
        lf->hostname != lf->location ? "->" : "",
        lf->location,
        lf->generated_rule->sigid,
        lf->generated_rule->level,
        rule_comment,

        lf->srcip == NULL ? "" : "\nSrc IP: ",
        lf->srcip == NULL ? "" : lf->srcip,

#ifdef LIBGEOIP_ENABLED
        lf->srcgeoip == NULL ? "" : "\nSrc Location: ",
        lf->srcgeoip == NULL ? "" : lf->srcgeoip,
#else
        "",
        "",
#endif



        lf->srcport == NULL ? "" : "\nSrc Port: ",
        lf->srcport == NULL ? "" : lf->srcport,

        lf->dstip == NULL ? "" : "\nDst IP: ",
        lf->dstip == NULL ? "" : lf->dstip,

#ifdef LIBGEOIP_ENABLED
        lf->dstgeoip == NULL ? "" : "\nDst Location: ",
        lf->dstgeoip == NULL ? "" : lf->dstgeoip,
#else
        "",
        "",
#endif



        lf->dstport == NULL ? "" : "\nDst Port: ",
        lf->dstport == NULL ? "" : lf->dstport,

        lf->dstuser == NULL ? "" : "\nUser: ",
        lf->dstuser == NULL ? "" : lf->dstuser);

    log_event_text(stdout, lf->full_log);

    /* Print the last events if present */
    {
        char **lasts;

        /* logtest has no async snapshot step: claim any leftover rule
         * context onto the event under rule->mutex before printing. */
        if (!lf->alert_last_events && lf->generated_rule) {
            os_mutex_lock(&lf->generated_rule->mutex);
            OS_MoveRuleLastEvents(lf->generated_rule, lf);
            os_mutex_unlock(&lf->generated_rule->mutex);
        }
        lasts = lf->alert_last_events;

        if (lasts) {
            while (*lasts) {
                log_event_text(stdout, *lasts);
                lasts++;
            }
        }
    }

    printf("\n");
    fflush(stdout);
    return;
}

void OS_Log(Eventinfo *lf)
{
    const char *rule_comment;

    /* GeoIP fields are filled at decode time (DecodeEvent / SrcIP_FP / DstIP_FP). */
    rule_comment = EventRuleComment(lf);
    if (!rule_comment) {
        rule_comment = "";
    }

    /* Writing to the alert log file */
    {
        long alert_id = lf->alert_id ? lf->alert_id : __crt_ftell;
        /* Print only the event-owned snapshot. rule->last_events is shared
         * with the matching threads, which free and refill it under
         * rule->mutex; whatever belongs to this alert was already moved
         * onto lf->alert_last_events by the Search functions, doDiff()
         * or analysisd_snapshot_rule_last_events(). */
        char **lasts = lf->alert_last_events;

        analysisd_log_io_lock();
        if (!_aflog) {
            analysisd_log_io_unlock();
            return;
        }
        fprintf(_aflog,
                "** Alert %ld.%ld:%s - %s\n"
                "%d %s %02d %s %s%s%s\nRule: %d (level %d) -> '%s'"
                "%s%s%s%s%s%s%s%s%s%s%s%s%s%s\n",
                (long int)lf->time,
                alert_id,
                lf->generated_rule->alert_opts & DO_MAILALERT ? " mail " : "",
                lf->generated_rule->group,
                lf->year,
                lf->mon,
                lf->day,
                lf->hour,
                lf->hostname != lf->location ? lf->hostname : "",
                lf->hostname != lf->location ? "->" : "",
                lf->location,
        lf->generated_rule->sigid,
        lf->generated_rule->level,
        rule_comment,

        lf->srcip == NULL ? "" : "\nSrc IP: ",
        lf->srcip == NULL ? "" : lf->srcip,

#ifdef LIBGEOIP_ENABLED
        lf->srcgeoip == NULL ? "" : "\nSrc Location: ",
        lf->srcgeoip == NULL ? "" : lf->srcgeoip,
#else
        "",
        "",
#endif


        lf->srcport == NULL ? "" : "\nSrc Port: ",
                lf->srcport == NULL ? "" : lf->srcport,

                lf->dstip == NULL ? "" : "\nDst IP: ",
                lf->dstip == NULL ? "" : lf->dstip,

#ifdef LIBGEOIP_ENABLED
                lf->dstgeoip == NULL ? "" : "\nDst Location: ",
                lf->dstgeoip == NULL ? "" : lf->dstgeoip,
#else
                "",
                "",
#endif



                lf->dstport == NULL ? "" : "\nDst Port: ",
                lf->dstport == NULL ? "" : lf->dstport,

                lf->dstuser == NULL ? "" : "\nUser: ",
                lf->dstuser == NULL ? "" : lf->dstuser);

        /* Never emit an empty line inside a record: GetAlertData
         * treats a blank line as end-of-alert (ANT-2026-8HZWLW94). */
        log_event_text(_aflog, lf->full_log);

        /* Print the last events if present */
        if (lasts) {
            while (*lasts) {
                log_event_text(_aflog, *lasts);
                lasts++;
            }
        }

        fprintf(_aflog, "\n");
        fflush(_aflog);
        analysisd_log_io_unlock();
    }

    return;
}

void OS_CustomLog(const Eventinfo *lf, const char *format)
{
    const char *value[CUSTOM_ALERT_TOKEN_LAST];
    const char *p;
    char timestamp[32];
    char alert_id[32];
    char rule_id[32];
    char rule_level[32];
    char *escaped_log;
    size_t name_len;
    int i;

    snprintf(timestamp, sizeof(timestamp), "%ld", (long int)lf->time);
    snprintf(alert_id, sizeof(alert_id), "%ld", lf->alert_id ? lf->alert_id : __crt_ftell);
    snprintf(rule_id, sizeof(rule_id), "%d", lf->generated_rule->sigid);
    snprintf(rule_level, sizeof(rule_level), "%d", lf->generated_rule->level);
    escaped_log = escape_newlines(lf->full_log ? lf->full_log : "");
    {
        const char *rule_comment = EventRuleComment(lf);

        value[CUSTOM_ALERT_TOKEN_RULE_COMMENT] = rule_comment ? rule_comment : "";
    }

    value[CUSTOM_ALERT_TOKEN_TIMESTAMP] = timestamp;
    value[CUSTOM_ALERT_TOKEN_FTELL] = alert_id;
    value[CUSTOM_ALERT_TOKEN_RULE_ALERT_OPTIONS] = (lf->generated_rule->alert_opts & DO_MAILALERT) ? "mail " : "";
    value[CUSTOM_ALERT_TOKEN_HOSTNAME] = lf->hostname ? lf->hostname : "None";
    value[CUSTOM_ALERT_TOKEN_LOCATION] = lf->location ? lf->location : "None";
    value[CUSTOM_ALERT_TOKEN_RULE_ID] = rule_id;
    value[CUSTOM_ALERT_TOKEN_RULE_LEVEL] = rule_level;
    value[CUSTOM_ALERT_TOKEN_SRC_IP] = lf->srcip ? lf->srcip : "None";
    value[CUSTOM_ALERT_TOKEN_DST_USER] = lf->dstuser ? lf->dstuser : "None";
    value[CUSTOM_ALERT_TOKEN_FULL_LOG] = escaped_log;
    value[CUSTOM_ALERT_TOKEN_RULE_GROUP] = lf->generated_rule->group ? lf->generated_rule->group : "";

    /* Replace all the tokens in one pass over the format. The values
     * come from the event and are written as they are: a token name
     * inside a value must not be expanded again.
     */
    analysisd_log_io_lock();
    if (!_aflog) {
        analysisd_log_io_unlock();
        if (escaped_log) {
            free(escaped_log);
        }
        return;
    }
    p = format;
    while (*p != '\0') {
        if (*p == '$') {
            for (i = 0; i < CUSTOM_ALERT_TOKEN_LAST; i++) {
                name_len = strlen(CustomAlertTokenName[i]);
                if (strncmp(p, CustomAlertTokenName[i], name_len) == 0) {
                    break;
                }
            }

            if (i < CUSTOM_ALERT_TOKEN_LAST) {
                fprintf(_aflog, "%s", value[i]);
                p += name_len;
                continue;
            }
        }

        fputc(*p, _aflog);
        p++;
    }
    fprintf(_aflog, "\n");
    fflush(_aflog);
    analysisd_log_io_unlock();

    if (escaped_log) {
        os_free(escaped_log);
        escaped_log = NULL;
    }

    return;
}

void OS_InitFwLog()
{
    /* Initialize fw log regexes */
    if (!OSMatch_Compile(FWDROP, &FWDROPpm, 0)) {
        ErrorExit(REGEX_COMPILE, ARGV0, FWDROP,
                  FWDROPpm.error);
    }

    if (!OSMatch_Compile(FWALLOW, &FWALLOWpm, 0)) {
        ErrorExit(REGEX_COMPILE, ARGV0, FWALLOW,
                  FWALLOWpm.error);
    }
}

void FW_NormalizeAction(Eventinfo *lf)
{
    if (!lf || !lf->action) {
        return;
    }

    /* Set the actions */
    switch (*lf->action) {
        /* discard, drop, deny, */
        case 'd':
        case 'D':
        /* reject, */
        case 'r':
        case 'R':
        /* block */
        case 'b':
        case 'B':
            os_free(lf->action);
            os_strdup("DROP", lf->action);
            break;
        /* Closed */
        case 'c':
        case 'C':
        /* Teardown */
        case 't':
        case 'T':
            os_free(lf->action);
            os_strdup("CLOSED", lf->action);
            break;
        /* allow, accept, */
        case 'a':
        case 'A':
        /* pass/permitted */
        case 'p':
        case 'P':
        /* open */
        case 'o':
        case 'O':
            os_free(lf->action);
            os_strdup("ALLOW", lf->action);
            break;
        default:
            if (OSMatch_Execute(lf->action, strlen(lf->action), &FWDROPpm)) {
                os_free(lf->action);
                os_strdup("DROP", lf->action);
            } else if (OSMatch_Execute(lf->action, strlen(lf->action), &FWALLOWpm)) {
                os_free(lf->action);
                os_strdup("ALLOW", lf->action);
            } else {
                os_free(lf->action);
                os_strdup("UNKNOWN", lf->action);
            }
            break;
    }
}

int FW_Log(Eventinfo *lf)
{
    /* If we don't have the srcip or the
     * action, there is no point in going
     * forward over here
     */
    if (!lf->action || !lf->srcip || !lf->dstip || !lf->protocol) {
        return (0);
    }

    FW_NormalizeAction(lf);

    /* Log to file */
    analysisd_log_io_lock();
    fprintf(_fflog,
            "%d %s %02d %s %s%s%s %s %s %s:%s->%s:%s\n",
            lf->year,
            lf->mon,
            lf->day,
            lf->hour,
            lf->hostname != lf->location ? lf->hostname : "",
            lf->hostname != lf->location ? "->" : "",
            lf->location,
            lf->action,
            lf->protocol,
            lf->srcip,
            lf->srcport ? lf->srcport : "0",
            lf->dstip,
            lf->dstport ? lf->dstport : "0");

    fflush(_fflog);
    analysisd_log_io_unlock();

    return (1);
}

