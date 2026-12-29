/* Copyright (C) 2026 Atomicorp, Inc.
 * All rights reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef WIN32
#include "queue_op.h"
#endif

#include "shared.h"
#include "alerts/alerts.h"
#include "alerts/getloglocation.h"
#include "active-response.h"
#include "config.h"
#include "rules.h"
#include "stats.h"
#include "eventinfo.h"
#include "accumulator.h"
#include "analysisd.h"
#include "fts.h"
#include "cleanevent.h"
#include "output/jsonout.h"
#include "pipeline.h"
#include "state.h"
#include "alerts/log.h"

#ifdef PRELUDE_OUTPUT_ENABLED
#include "output/prelude.h"
#endif

#ifdef ZEROMQ_OUTPUT_ENABLED
#include "output/zeromq.h"
#endif

extern int analysisd_execdq;
extern int analysisd_arq;
extern RuleInfo *analysisd_stats_rule;
extern int hourly_events;
extern int hourly_syscheck;
extern int hourly_firewall;

#ifndef WIN32
extern os_queue *writer_queue_log;
extern os_queue *writer_queue_statistical;
extern os_queue *writer_queue_archive;
extern os_queue *writer_queue_firewall;
static time_t archive_drop_last_warn = 0;
static pthread_mutex_t hour_rollover_mutex = PTHREAD_MUTEX_INITIALIZER;

#define ANALYSISD_ARCHIVE_DROP_WARN_INTERVAL_SEC 30

static void analysisd_warn_archive_dropped(void)
{
    time_t now = time(NULL);

    if (archive_drop_last_warn != 0 &&
        (now - archive_drop_last_warn) < ANALYSISD_ARCHIVE_DROP_WARN_INTERVAL_SEC) {
        return;
    }
    archive_drop_last_warn = now;
    merror("%s: WARN: Dropping archive events: archive queue full "
           "(logall best-effort under backlog).", ARGV0);
}

/* Snapshot leftover rule->last_events onto the async alert copy (fallback if
 * Search/doDiff already moved context onto the live event). Then clear the
 * live RuleInfo buffer under rule->mutex. */
static void analysisd_snapshot_rule_last_events(Eventinfo *dst, RuleInfo *rule)
{
    if (!dst || !rule) {
        return;
    }

    /* Already claimed onto the live event and deep-copied onto dst. */
    if (dst->alert_last_events) {
        return;
    }

    if (!rule->last_events) {
        return;
    }

    os_mutex_lock(&rule->mutex);
    if (!rule->last_events || !rule->last_events_copied) {
        os_mutex_unlock(&rule->mutex);
        return;
    }

    OS_MoveRuleLastEvents(rule, dst);
    os_mutex_unlock(&rule->mutex);
}
#endif

extern void DecodeEvent(Eventinfo *lf, regex_matching *decoder_match);
extern int DecodeSyscheck(Eventinfo *lf);
extern int DecodeRootcheck(Eventinfo *lf);
extern int DecodeHostinfo(Eventinfo *lf);
extern RuleInfo *OS_CheckIfRuleMatch(Eventinfo *lf, RuleNode *curr_node);
extern void DumpLogstats(void);

Eventinfo *analysisd_event_alloc(void)
{
    Eventinfo *lf = (Eventinfo *)calloc(1, sizeof(Eventinfo));

    if (!lf) {
        ErrorExit(MEM_ERROR, ARGV0, errno, strerror(errno));
    }

    os_calloc(Config.decoder_order_size, sizeof(char *), lf->fields);
    return lf;
}

void analysisd_set_time_context(Eventinfo *lf)
{
    struct tm tm_buf;
    struct tm *p;

    c_time = lf->time;
    p = localtime_r(&c_time, &tm_buf);
    if (!p) {
        /* Invalid sentinels so callers do not reuse a prior event's time. */
        __crt_hour = -1;
        __crt_wday = -1;
        return;
    }
    __crt_hour = p->tm_hour;
    __crt_wday = p->tm_wday;
}

int analysisd_handle_hour_rollover(Eventinfo *lf)
{
    /* Event time and wall clock of the last successful rollover. Keep them
     * separate: lf->time can be slightly ahead of time(NULL), and comparing
     * wall clock to event time would look like a setback and re-open rollback.
     */
    static time_t last_rollover_event = 0;
    static time_t last_rollover_wall = 0;
    time_t now;

#ifndef WIN32
    os_mutex_lock(&hour_rollover_mutex);
#endif
    /* lf->time is stamped at decode and the match shards drain independently,
     * so an event older than the one that rolled the logs last can get here
     * after it. Never roll back for such a late event (that would unlink the
     * still empty file of the new day); only follow the clock if it was
     * itself set back. Cap the stored event time so a far-future stamp cannot
     * block later legitimate rollovers. */
    now = time(NULL);
    /* Ignore tiny NTP/VM jitter: only treat a real setback (>= 60s) as a
     * clock rewind that may roll logs for an older lf->time. */
    if (thishour != __crt_hour &&
        (lf->time >= last_rollover_event ||
         (last_rollover_wall > 0 && now + 60 < last_rollover_wall))) {
        last_rollover_event = (lf->time <= now) ? lf->time : now;
        last_rollover_wall = now;
        DumpLogstats();
        thishour = __crt_hour;

        if (today != lf->day) {
            if (Config.stats) {
                Update_Hour();
            }

            if (OS_GetLogLocation(lf) < 0) {
#ifndef WIN32
                os_mutex_unlock(&hour_rollover_mutex);
#endif
                ErrorExit("%s: Error allocating log files", ARGV0);
            }

            today = lf->day;
            strncpy(prev_month, lf->mon, 3);
            prev_year = lf->year;
        }
    }
#ifndef WIN32
    os_mutex_unlock(&hour_rollover_mutex);
#endif

    return 0;
}

Eventinfo *analysisd_decode_event(Eventinfo *lf, char mq_prefix, regex_matching *decoder_match)
{
    if (mq_prefix == SYSCHECK_MQ) {
        analysisd_inc_hourly_syscheck();

        if (!DecodeSyscheck(lf)) {
            Free_Eventinfo(lf);
            return NULL;
        }

        lf->size = strlen(lf->log);
    } else if (mq_prefix == ROOTCHECK_MQ) {
        if (!DecodeRootcheck(lf)) {
            Free_Eventinfo(lf);
            return NULL;
        }
        lf->size = strlen(lf->log);
    } else if (mq_prefix == HOSTINFO_MQ) {
        if (!DecodeHostinfo(lf)) {
            Free_Eventinfo(lf);
            return NULL;
        }
        lf->size = strlen(lf->log);
    } else {
        lf->size = strlen(lf->log);
        DecodeEvent(lf, decoder_match);
    }

    if (lf->decoder_info && lf->decoder_info->type == FIREWALL) {
        analysisd_inc_hourly_firewall();
        if (Config.logfw) {
            /* Incomplete firewall events are dropped (same as FW_Log). */
            if (!lf->action || !lf->srcip || !lf->dstip || !lf->protocol) {
                Free_Eventinfo(lf);
                return NULL;
            }

            /* Normalize on the live event so rule matching sees DROP/ALLOW. */
            FW_NormalizeAction(lf);
#ifndef WIN32
            if (writer_queue_firewall) {
                Eventinfo *fw_copy = analysisd_copy_event_for_log(lf);

                if (fw_copy && os_queue_push_ex_block(writer_queue_firewall, fw_copy) != 0) {
                    Free_Eventinfo(fw_copy);
                    FW_Log(lf);
                }
            } else
#endif
            {
                FW_Log(lf);
            }
        }
    }

    return lf;
}

int analysisd_analyze_event(Eventinfo *lf)
{
    RuleNode *rulenode_pt;
    int owned_by_writer = 0;

    if (!lf || !lf->decoder_info) {
        return 0;
    }

    /* Flood window is TLS per process/match shard (no global lastmsg_mutex). */
    if (lf->decoder_info->type == SYSLOG) {
        if (LastMsg_Stats(lf->full_log, lf->location) == 1) {
            return 0;
        }
        LastMsg_Change(lf->full_log, lf->location);
    }

    if (lf->decoder_info->accumulate == 1) {
        lf = Accumulate(lf);
        if (!lf || !lf->decoder_info) {
            return 0;
        }
    }

    analysisd_set_time_context(lf);
    currently_rule = NULL;
    analysisd_handle_hour_rollover(lf);

    /* Check_Hour excessive-events alerts use a dedicated statistical writer so
     * they do not contend with the normal alerts queue (Nested parity). */
    {
        char stats_comment[192];

        if (Config.stats && Check_Hour(stats_comment, sizeof(stats_comment)) == 1 &&
            analysisd_stats_rule) {
            RuleInfo *saved_rule = lf->generated_rule;
            char *saved_log = lf->full_log;

            lf->generated_rule = analysisd_stats_rule;
            lf->full_log = stats_comment;

            if (analysisd_stats_rule->alert_opts & DO_LOGALERT) {
#ifndef WIN32
                if (writer_queue_statistical) {
                    Eventinfo *alert_copy;

                    lf->alert_id = analysisd_claim_alert_id();
                    alert_copy = analysisd_copy_event_for_log(lf);
                    if (alert_copy) {
                        analysisd_snapshot_rule_last_events(alert_copy, analysisd_stats_rule);
                        if (analysisd_enqueue_statistical(alert_copy) != 0) {
                            Free_Eventinfo(alert_copy);
                            analysisd_inc_alerts_dropped();
                        }
                    } else {
                        analysisd_inc_alerts_dropped();
                    }
                } else
#endif
                {
#ifndef WIN32
                    if (!lf->alert_id) {
                        lf->alert_id = analysisd_claim_alert_id();
                    }
                    __crt_ftell = lf->alert_id;
#else
                    analysisd_log_io_lock();
                    __crt_ftell = _aflog ? ftell(_aflog) : 0;
                    lf->alert_id = __crt_ftell;
                    analysisd_log_io_unlock();
#endif
                    if (Config.alerts_log) {
                        if (Config.custom_alert_output) {
                            OS_CustomLog(lf, Config.custom_alert_output_format);
                        } else {
                            OS_Log(lf);
                        }
                    }
                    if (Config.jsonout_output) {
                        jsonout_output_event(lf);
                    }
                }
            }

            lf->generated_rule = saved_rule;
            lf->full_log = saved_log;
        }
    }

    DEBUG_MSG("%s: DEBUG: Checking the rules - %d ", ARGV0, lf->decoder_info->type);

    rulenode_pt = OS_GetFirstRule();
    if (!rulenode_pt) {
        ErrorExit("%s: Rules in an inconsistent state. Exiting.", ARGV0);
    }

    do {
        if (lf->decoder_info->type == OSSEC_ALERT) {
            if (!lf->generated_rule) {
                return 0;
            }
            /* Decoder may set generated_rule before matching; EventList
             * ownership is EF_LIST_RETAINED (set only in OS_AddEvent), so
             * leave the pointer for archive metadata on level-0 / ignore
             * exits that never reach OS_AddEvent. */
            currently_rule = lf->generated_rule;
        } else if (rulenode_pt->ruleinfo->category != lf->decoder_info->type) {
            continue;
        } else if ((currently_rule = OS_CheckIfRuleMatch(lf, rulenode_pt)) == NULL) {
            continue;
        }

        if (currently_rule->level == 0) {
            break;
        }

        if (currently_rule->ignore_time) {
            int skip_ignore = 0;

            os_mutex_lock(&currently_rule->mutex);
            if (currently_rule->time_ignored == 0) {
                currently_rule->time_ignored = lf->time;
            } else if ((lf->time - currently_rule->time_ignored) < currently_rule->ignore_time) {
                skip_ignore = 1;
            } else {
                currently_rule->time_ignored = lf->time;
            }
            os_mutex_unlock(&currently_rule->mutex);
            if (skip_ignore) {
                break;
            }
        }

        lf->generated_rule = currently_rule;

        if (currently_rule->ckignore && IGnore(lf)) {
            lf->generated_rule = NULL;
            break;
        }

        if (currently_rule->ignore) {
            AddtoIGnore(lf);
        }

        /* Fill $(field) for this alert. The rule template is left as written. */
        EventExpandComment(lf);

        if (currently_rule->alert_opts & DO_LOGALERT) {
#ifndef WIN32
            if (writer_queue_log) {
                Eventinfo *alert_copy;

                lf->alert_id = analysisd_claim_alert_id();
                alert_copy = analysisd_copy_event_for_log(lf);
                if (alert_copy) {
                    analysisd_snapshot_rule_last_events(alert_copy, currently_rule);
                    if (analysisd_enqueue_alert(alert_copy) != 0) {
                        Free_Eventinfo(alert_copy);
                        analysisd_inc_alerts_dropped();
                    }
                } else {
                    analysisd_inc_alerts_dropped();
                    merror("%s: WARN: Dropping alert: failed to copy event for async write.",
                           ARGV0);
                }
            } else
#endif
            {
#ifndef WIN32
                if (!lf->alert_id) {
                    lf->alert_id = analysisd_claim_alert_id();
                }
                __crt_ftell = lf->alert_id;
#else
                analysisd_log_io_lock();
                __crt_ftell = _aflog ? ftell(_aflog) : 0;
                lf->alert_id = __crt_ftell;
                analysisd_log_io_unlock();
#endif
                if (Config.alerts_log) {
                    if (Config.custom_alert_output) {
                        OS_CustomLog(lf, Config.custom_alert_output_format);
                    } else {
                        OS_Log(lf);
                    }
                }
                if (Config.jsonout_output) {
                    jsonout_output_event(lf);
                }
#ifndef WIN32
                analysisd_inc_alerts_written();
#endif
            }
        }

#ifdef PRELUDE_OUTPUT_ENABLED
        if (Config.prelude && Config.prelude_log_level <= currently_rule->level) {
            OS_PreludeLog(lf);
        }
#endif

#ifdef ZEROMQ_OUTPUT_ENABLED
        if (Config.zeromq_output) {
            zeromq_output_event(lf);
        }
#endif

        if (currently_rule->ar) {
            active_response **rule_ar = currently_rule->ar;

#ifndef WIN32
            /* AR-only rules never claimed an ID on the log path. */
            if (!lf->alert_id) {
                lf->alert_id = analysisd_claim_alert_id();
            }
#endif

            while (*rule_ar) {
                int do_ar = 1;

                if ((*rule_ar)->ar_cmd->expect & USERNAME) {
                    const char *uname = OS_ARUsername(lf);
                    int has_srcip = ((*rule_ar)->ar_cmd->expect & SRCIP) != 0;
                    int has_raw_user = ((lf->dstuser && lf->dstuser[0]) ||
                                        (lf->srcuser && lf->srcuser[0]));

                    if (!uname) {
                        /* For srcip,user commands, a decoded "-" must not
                         * cancel the IP block (ANT-2026-196RVVV9). */
                        if (!has_srcip || !has_raw_user) {
                            do_ar = 0;
                        }
                    } else if (!OS_PRegex(uname, "^[a-zA-Z._0-9@?-]*$")) {
                        merror(CRAFTED_USER, ARGV0, uname);
                        /* Only cancel if this response does not also block
                         * srcip; OS_Exec() replaces unsafe names with '-'. */
                        if (!has_srcip) {
                            do_ar = 0;
                        }
                    }
                }
                if ((*rule_ar)->ar_cmd->expect & SRCIP) {
                    char ip_buf[128];
                    const char *clean_ip = ar_clean_srcip(lf->srcip, ip_buf, sizeof(ip_buf));

                    if (!clean_ip || !OS_PRegex(clean_ip, "^[a-zA-Z.:_0-9-]*$")) {
                        if (lf->srcip) {
                            merror(CRAFTED_IP, ARGV0, lf->srcip);
                        }
                        do_ar = 0;
                    }
                }
                if ((*rule_ar)->ar_cmd->expect & FILENAME) {
                    if (!lf->filename) {
                        do_ar = 0;
                    }
                }

                if (do_ar && (analysisd_execdq > 0 || analysisd_arq > 0)) {
                    OS_Exec(analysisd_execdq, analysisd_arq, lf, *rule_ar);
                }
                rule_ar++;
            }
        }

        if (currently_rule->sid_prev_matched) {
            os_mutex_lock(&prev_matched_mutex);
            if (!OSList_AddData(currently_rule->sid_prev_matched, lf)) {
                merror("%s: Unable to add data to sig list.", ARGV0);
            } else {
                lf->sid_node_to_delete = currently_rule->sid_prev_matched->last_node;
            }
            os_mutex_unlock(&prev_matched_mutex);
        }
        /* Also feed group lists when present. Do not use else-if: rules like
         * 5710/5716 are watched by if_matched_sid (5712/5720) AND must still
         * appear in if_matched_group histories (40111, geoip_rules, etc.). */
        if (currently_rule->group_prev_matched) {
            unsigned int j = 0;

            os_calloc(currently_rule->group_prev_matched_sz, sizeof(OSListNode *),
                      lf->group_nodes_to_delete);
            os_mutex_lock(&prev_matched_mutex);
            while (j < currently_rule->group_prev_matched_sz) {
                if (!OSList_AddData(currently_rule->group_prev_matched[j], lf)) {
                    merror("%s: Unable to add data to grp list.", ARGV0);
                } else {
                    lf->group_nodes_to_delete[j] =
                        currently_rule->group_prev_matched[j]->last_node;
                }
                j++;
            }
            os_mutex_unlock(&prev_matched_mutex);
        }

        OS_AddEvent(lf);
        break;
    } while ((rulenode_pt = rulenode_pt->next) != NULL);

    if (Config.logall) {
#ifndef WIN32
        if (writer_queue_archive) {
            /* EventList did not retain lf — transfer ownership to the archive
             * writer instead of deep-copying. Matched events keep a deep copy
             * because OS_AddEvent still owns the live Eventinfo. */
            if (!(lf->flags & EF_LIST_RETAINED)) {
                if (os_queue_push_ex(writer_queue_archive, lf) == 0) {
                    owned_by_writer = 1;
                } else {
                    analysisd_inc_archives_dropped();
                    analysisd_warn_archive_dropped();
                }
            } else {
                Eventinfo *arch_copy = analysisd_copy_event_for_log(lf);

                if (arch_copy && os_queue_push_ex(writer_queue_archive, arch_copy) != 0) {
                    Free_Eventinfo(arch_copy);
                    analysisd_inc_archives_dropped();
                    analysisd_warn_archive_dropped();
                } else if (!arch_copy) {
                    analysisd_inc_archives_dropped();
                    analysisd_warn_archive_dropped();
                }
            }
        } else
#endif
        {
            OS_Store(lf);
            if (Config.logall_json) {
                jsonout_output_archive(lf);
            }
        }
    } else if (Config.logall_json) {
        jsonout_output_archive(lf);
    }

    return owned_by_writer;
}
