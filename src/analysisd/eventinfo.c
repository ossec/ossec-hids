/* Copyright (C) 2009 Trend Micro Inc.
 * All rights reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "config.h"
#include "analysisd.h"
#include "eventinfo.h"
#include "os_regex/os_regex.h"
#include "correlation_shard.h"

/* Global definitions */
#ifdef TESTRULE
int full_output;
int alert_only;
#endif


/* Free heap-owned frequency context log lines */
void OS_FreeRuleLastEvents(RuleInfo *rule)
{
    int ii;

    if (!rule || !rule->last_events || !rule->last_events_copied) {
        return;
    }

    for (ii = 0; ii <= MAX_LAST_EVENTS; ii++) {
        if (rule->last_events[ii]) {
            free(rule->last_events[ii]);
            rule->last_events[ii] = NULL;
        }
    }

    rule->last_events_copied = 0;
}

/* Store a copy of a log line in the rule frequency context buffer */
void OS_SetRuleLastEvent(RuleInfo *rule, int idx, const char *log)
{
    if (!rule || !rule->last_events || !log) {
        return;
    }

    if (idx < 0 || idx > MAX_LAST_EVENTS) {
        return;
    }

    if (rule->last_events_copied && rule->last_events[idx]) {
        free(rule->last_events[idx]);
        rule->last_events[idx] = NULL;
    }

    os_strdup(log, rule->last_events[idx]);
    rule->last_events_copied = 1;

    if (idx < MAX_LAST_EVENTS) {
        rule->last_events[idx + 1] = NULL;
    }
}

/* Move rule frequency/diff context onto the firing event (caller holds mutex). */
void OS_MoveRuleLastEvents(RuleInfo *rule, Eventinfo *lf)
{
    int i;

    if (!rule || !lf || !rule->last_events || !rule->last_events_copied) {
        return;
    }

    if (lf->alert_last_events) {
        for (i = 0; lf->alert_last_events[i]; i++) {
            free(lf->alert_last_events[i]);
        }
        free(lf->alert_last_events);
        lf->alert_last_events = NULL;
    }

    os_calloc(MAX_LAST_EVENTS + 1, sizeof(char *), lf->alert_last_events);
    for (i = 0; i <= MAX_LAST_EVENTS; i++) {
        lf->alert_last_events[i] = rule->last_events[i];
        rule->last_events[i] = NULL;
    }
    rule->last_events_copied = 0;
}


/* The if_matched_sid / if_matched_group lists are shared between rules: the
 * rule that fires appends to them (and trims the oldest node), the rules that
 * watch it walk them and Free_Eventinfo unlinks from them, each from any
 * rule-matching thread. No single rule->mutex covers all of that, so the
 * lists have one lock of their own. Taken after rule->mutex, never before it.
 */
pthread_mutex_t prev_matched_mutex = PTHREAD_MUTEX_INITIALIZER;

/* Search last times a signature fired
 * Will look for only that specific signature.
 */
Eventinfo *Search_LastSids(Eventinfo *my_lf, RuleInfo *rule)
{
    Eventinfo *lf;
    Eventinfo *first_lf;
    Eventinfo *ret = NULL;
    OSListNode *lf_node;

    os_mutex_lock(&rule->mutex);
    os_mutex_lock(&prev_matched_mutex);

    /* Set frequency to 0 */
    rule->__frequency = 0;
    OS_FreeRuleLastEvents(rule);

    /* Checking if sid search is valid */
    if (!rule->sid_search) {
        merror("%s: ERROR: No sid search.", ARGV0);
        goto out;
    }

    /* Get last node */
    lf_node = OSList_GetLastNode(rule->sid_search);
    if (!lf_node) {
        goto out;
    }
    first_lf = NULL;

    do {
        lf = (Eventinfo *)lf_node->data;

        /* Check for same ID */
        if (rule->context_opts & SAME_ID) {
            if ((!lf->id) || (!my_lf->id)) {
                continue;
            }

            if (strcmp(lf->id, my_lf->id) != 0) {
                continue;
            }
        }

        /* Check for repetitions from same src_ip */
        if (rule->context_opts & SAME_SRCIP) {
            if ((!lf->srcip) || (!my_lf->srcip)) {
                continue;
            }

            if (strcmp(lf->srcip, my_lf->srcip) != 0) {
                continue;
            }
        }

        /* Grouping of additional data */
        if (rule->alert_opts & SAME_EXTRAINFO) {
            /* Check for same source port */
            if (rule->context_opts & SAME_SRCPORT) {
                if ((!lf->srcport) || (!my_lf->srcport)) {
                    continue;
                }

                if (strcmp(lf->srcport, my_lf->srcport) != 0) {
                    continue;
                }
            }

            /* Check for same dst port */
            if (rule->context_opts & SAME_DSTPORT) {
                if ((!lf->dstport) || (!my_lf->dstport)) {
                    continue;
                }

                if (strcmp(lf->dstport, my_lf->dstport) != 0) {
                    continue;
                }
            }

            /* Check for repetitions on user error */
            if (rule->context_opts & SAME_USER) {
                if ((!lf->dstuser) || (!my_lf->dstuser)) {
                    continue;
                }

                if (strcmp(lf->dstuser, my_lf->dstuser) != 0) {
                    continue;
                }
            }

            /* Check for same location (log path / channel, not device hostname). */
            if (rule->context_opts & SAME_LOCATION) {
                if (!lf->location || !my_lf->location) {
                    continue;
                }
                if (strcmp(lf->location, my_lf->location) != 0) {
                    continue;
                }
            }
        }

        /* We avoid multiple triggers for the same rule
         * or rules with a lower level. Checked only here:
         * an event of another id, source, port, user or
         * location must not end the search for this one.
         */
        if (lf->matched >= rule->level) {
            goto out;
        }

        /* Skip out-of-timeframe entries instead of stopping the search:
         * shards append in match order, not lf->time order (ANT-2026-U1XN3P4W). */
        if ((my_lf->time - lf->time) > rule->timeframe) {
            continue;
        }

        /* Newest of these events: marked when the rule fires */
        if (!first_lf) {
            first_lf = lf;
        }

        if (rule->alert_opts & SAME_EXTRAINFO) {
            /* Check for different URLs */
            if (rule->context_opts & DIFFERENT_URL) {
                if ((!lf->url) || (!my_lf->url)) {
                    continue;
                }

                if (strcmp(lf->url, my_lf->url) == 0) {
                    continue;
                }
            }

            /* Prefer ISO country codes when available (stable across City vs display strings). */
            if (rule->context_opts & DIFFERENT_SRCGEOIP) {
                const char *a = lf->src_country ? lf->src_country : lf->srcgeoip;
                const char *b = my_lf->src_country ? my_lf->src_country : my_lf->srcgeoip;
                if ((!a) || (!b)) {
                    continue;
                }

                if (strcmp(a, b) == 0) {
                    continue;
                }
            }


        }



        /* Check if the number of matches worked */
        if (rule->__frequency <= 10) {
            OS_SetRuleLastEvent(rule, rule->__frequency, lf->full_log);
        }

        if (rule->__frequency < rule->frequency) {
            rule->__frequency++;
            continue;
        }
        rule->__frequency++;


        /* If reached here, we matched */
        my_lf->matched = rule->level;
        lf->matched = rule->level;
        first_lf->matched = rule->level;

        ret = lf;
        goto out;

    } while ((lf_node = lf_node->prev) != NULL);

out:
    os_mutex_unlock(&prev_matched_mutex);
    if (ret) {
        OS_MoveRuleLastEvents(rule, my_lf);
    }
    os_mutex_unlock(&rule->mutex);
    return ret;
}

/* Search last times a group fired
 * Will look for only that specific group on that rule.
 */
Eventinfo *Search_LastGroups(Eventinfo *my_lf, RuleInfo *rule)
{
    Eventinfo *lf;
    Eventinfo *first_lf;
    Eventinfo *ret = NULL;
    OSListNode *lf_node;

    os_mutex_lock(&rule->mutex);
    os_mutex_lock(&prev_matched_mutex);

    /* Set frequency to 0 */
    rule->__frequency = 0;
    OS_FreeRuleLastEvents(rule);

    /* Check if sid search is valid */
    if (!rule->group_search) {
        merror("%s: No group search!", ARGV0);
        goto out;
    }

    /* Get last node */
    lf_node = OSList_GetLastNode(rule->group_search);
    if (!lf_node) {
        goto out;
    }
    first_lf = NULL;

    do {
        lf = (Eventinfo *)lf_node->data;

        /* Check for same ID */
        if (rule->context_opts & SAME_ID) {
            if ((!lf->id) || (!my_lf->id)) {
                continue;
            }

            if (strcmp(lf->id, my_lf->id) != 0) {
                continue;
            }
        }

        /* Check for repetitions from same src_ip */
        if (rule->context_opts & SAME_SRCIP) {
            if ((!lf->srcip) || (!my_lf->srcip)) {
                continue;
            }

            if (strcmp(lf->srcip, my_lf->srcip) != 0) {
                continue;
            }
        }

        /* Grouping of additional data */
        if (rule->alert_opts & SAME_EXTRAINFO) {
            /* Check for same source port */
            if (rule->context_opts & SAME_SRCPORT) {
                if ((!lf->srcport) || (!my_lf->srcport)) {
                    continue;
                }

                if (strcmp(lf->srcport, my_lf->srcport) != 0) {
                    continue;
                }
            }

            /* Check for same dst port */
            if (rule->context_opts & SAME_DSTPORT) {
                if ((!lf->dstport) || (!my_lf->dstport)) {
                    continue;
                }

                if (strcmp(lf->dstport, my_lf->dstport) != 0) {
                    continue;
                }
            }

            /* Check for repetitions on user error */
            if (rule->context_opts & SAME_USER) {
                if ((!lf->dstuser) || (!my_lf->dstuser)) {
                    continue;
                }

                if (strcmp(lf->dstuser, my_lf->dstuser) != 0) {
                    continue;
                }
            }

            /* Check for same location (log path / channel, not device hostname). */
            if (rule->context_opts & SAME_LOCATION) {
                if (!lf->location || !my_lf->location) {
                    continue;
                }
                if (strcmp(lf->location, my_lf->location) != 0) {
                    continue;
                }
            }
        }

        /* We avoid multiple triggers for the same rule
         * or rules with a lower level. Checked only here:
         * an event of another id, source, port, user or
         * location must not end the search for this one.
         */
        if (lf->matched >= rule->level) {
            goto out;
        }

        /* Skip out-of-timeframe entries instead of stopping the search:
         * shards append in match order, not lf->time order (ANT-2026-U1XN3P4W). */
        if ((my_lf->time - lf->time) > rule->timeframe) {
            continue;
        }

        /* Newest of these events: marked when the rule fires */
        if (!first_lf) {
            first_lf = lf;
        }

        if (rule->alert_opts & SAME_EXTRAINFO) {
            /* Check for different URLs */
            if (rule->context_opts & DIFFERENT_URL) {
                if ((!lf->url) || (!my_lf->url)) {
                    continue;
                }

                if (strcmp(lf->url, my_lf->url) == 0) {
                    continue;
                }
            }


            /* Check for different from same srcgeoip */
            if (rule->context_opts & DIFFERENT_SRCGEOIP) {
                const char *a = lf->src_country ? lf->src_country : lf->srcgeoip;
                const char *b = my_lf->src_country ? my_lf->src_country : my_lf->srcgeoip;
                if ((!a) || (!b)) {
                    continue;
                }

                if (strcmp(a, b) == 0) {
                    continue;
                }
            }


        }


        /* Check if the number of matches worked */
        if (rule->__frequency < rule->frequency) {
            if (rule->__frequency <= 10) {
                OS_SetRuleLastEvent(rule, rule->__frequency, lf->full_log);
            }

            rule->__frequency++;
            continue;
        }


        /* If reached here, we matched */
        my_lf->matched = rule->level;
        lf->matched = rule->level;
        first_lf->matched = rule->level;

        ret = lf;
        goto out;


    } while ((lf_node = lf_node->prev) != NULL);

out:
    os_mutex_unlock(&prev_matched_mutex);
    if (ret) {
        OS_MoveRuleLastEvents(rule, my_lf);
    }
    os_mutex_unlock(&rule->mutex);
    return ret;
}


/* Look if any of the last events (inside the timeframe)
 * match the specified rule
 */
Eventinfo *Search_LastEvents(Eventinfo *my_lf, RuleInfo *rule)
{
    EventNode *eventnode_pt;
    Eventinfo *lf;
    Eventinfo *first_lf;
    EventList *elist;

    os_mutex_lock(&rule->mutex);
    rule->__frequency = 0;
    OS_FreeRuleLastEvents(rule);

    /* Last events */
    elist = analysisd_get_event_list();
    os_mutex_lock(&elist->mutex);
    eventnode_pt = OS_GetLastEvent_List(elist);
    if (!eventnode_pt) {
        os_mutex_unlock(&elist->mutex);
        os_mutex_unlock(&rule->mutex);
        return (NULL);
    }

    first_lf = NULL;

    /* Search all previous events */
    do {
        lf = eventnode_pt->event;

        /* If time is outside the timeframe, return */
        if ((my_lf->time - lf->time) > rule->timeframe) {
            os_mutex_unlock(&elist->mutex);
            os_mutex_unlock(&rule->mutex);
            return (NULL);
        }

        /* The category must be the same */
        else if (lf->decoder_info->type != my_lf->decoder_info->type) {
            continue;
        }

        /* If regex does not match, go to next */
        if (rule->if_matched_regex) {
            if (!OSRegex_Execute(lf->log, rule->if_matched_regex)) {
                /* Didn't match */
                continue;
            }
        }

        /* Check for repetitions on user error */
        if (rule->context_opts & SAME_USER) {
            if ((!lf->dstuser) || (!my_lf->dstuser)) {
                continue;
            }

            if (strcmp(lf->dstuser, my_lf->dstuser) != 0) {
                continue;
            }
        }

        /* Check for same ID */
        if (rule->context_opts & SAME_ID) {
            if ((!lf->id) || (!my_lf->id)) {
                continue;
            }

            if (strcmp(lf->id, my_lf->id) != 0) {
                continue;
            }
        }

        /* Check for repetitions from same src_ip */
        if (rule->context_opts & SAME_SRCIP) {
            if ((!lf->srcip) || (!my_lf->srcip)) {
                continue;
            }

            if (strcmp(lf->srcip, my_lf->srcip) != 0) {
                continue;
            }
        }

        /* We avoid multiple triggers for the same rule
         * or rules with a lower level. Checked only here:
         * an event of another category, user, id or source
         * must not end the search for this one.
         */
        if (lf->matched >= rule->level) {
            os_mutex_unlock(&elist->mutex);
            os_mutex_unlock(&rule->mutex);
            return (NULL);
        }

        /* Newest of these events: marked when the rule fires */
        if (!first_lf) {
            first_lf = lf;
        }

        /* Check for different urls */
        if (rule->context_opts & DIFFERENT_URL) {
            if ((!lf->url) || (!my_lf->url)) {
                continue;
            }

            if (strcmp(lf->url, my_lf->url) == 0) {
                continue;
            }
        }

        /* Check for different from same srcgeoip */
        if (rule->context_opts & DIFFERENT_SRCGEOIP) {
            const char *a = lf->src_country ? lf->src_country : lf->srcgeoip;
            const char *b = my_lf->src_country ? my_lf->src_country : my_lf->srcgeoip;
            if ((!a) || (!b)) {
                continue;
            }

            if (strcmp(a, b) == 0) {
                continue;
            }
        }




        /* Check if the number of matches worked */
        if (rule->__frequency < rule->frequency) {
            if (rule->__frequency <= 10) {
                OS_SetRuleLastEvent(rule, rule->__frequency, lf->full_log);
            }

            rule->__frequency++;
            continue;
        }

        /* If reached here, we matched */
        my_lf->matched = rule->level;
        lf->matched = rule->level;
        first_lf->matched = rule->level;

        OS_MoveRuleLastEvents(rule, my_lf);
        os_mutex_unlock(&elist->mutex);
        os_mutex_unlock(&rule->mutex);
        return (lf);

    } while ((eventnode_pt = eventnode_pt->next) != NULL);

    os_mutex_unlock(&elist->mutex);
    os_mutex_unlock(&rule->mutex);
    return (NULL);
}

/* Known <order> names that are stored on the event, not in lf->fields.
 * Returns 1 when name is one of those, and *out is the value (possibly NULL). */
static int event_static_field(const Eventinfo *lf, const char *name, const char **out)
{
    if (strcasecmp(name, "srcip") == 0) {
        *out = lf->srcip;
    } else if (strcasecmp(name, "dstip") == 0) {
        *out = lf->dstip;
    } else if (strcasecmp(name, "srcport") == 0) {
        *out = lf->srcport;
    } else if (strcasecmp(name, "dstport") == 0) {
        *out = lf->dstport;
    } else if (strcasecmp(name, "protocol") == 0) {
        *out = lf->protocol;
    } else if (strcasecmp(name, "action") == 0) {
        *out = lf->action;
    } else if (strcasecmp(name, "id") == 0) {
        *out = lf->id;
    } else if (strcasecmp(name, "url") == 0) {
        *out = lf->url;
    } else if (strcasecmp(name, "data") == 0 || strcasecmp(name, "extra_data") == 0) {
        *out = lf->data;
    } else if (strcasecmp(name, "status") == 0) {
        *out = lf->status;
    } else if (strcasecmp(name, "srcuser") == 0) {
        *out = lf->srcuser;
    } else if (strcasecmp(name, "dstuser") == 0 || strcasecmp(name, "user") == 0) {
        *out = lf->dstuser;
    } else if (strcasecmp(name, "system_name") == 0 || strcasecmp(name, "systemname") == 0) {
        *out = lf->systemname;
    } else if (strcasecmp(name, "filename") == 0) {
        *out = lf->filename;
    } else {
        return 0;
    }
    return 1;
}

static const char *event_dynamic_field(const Eventinfo *lf, const char *name)
{
    int i;

    if (!lf->decoder_info || !lf->decoder_info->fields || !lf->fields) {
        return NULL;
    }

    for (i = 0; i < (int)Config.decoder_order_size; i++) {
        if (lf->decoder_info->fields[i] &&
                strcasecmp(lf->decoder_info->fields[i], name) == 0) {
            return lf->fields[i];
        }
    }
    return NULL;
}

const char *EventFieldByName(const Eventinfo *lf, const char *name)
{
    const char *val = NULL;

    if (!lf || !name || name[0] == '\0') {
        return NULL;
    }
    if (event_static_field(lf, name, &val)) {
        return val;
    }
    return event_dynamic_field(lf, name);
}

static int comment_append(char *out, size_t *n, const char *src, size_t len)
{
    if (len >= OS_MAXSTR - *n) {
        return 0;
    }
    if (len > 0) {
        memcpy(out + *n, src, len);
        *n += len;
    }
    return 1;
}

/* Same as comment_append, but a CR or LF in the field becomes a space. */
static int comment_append_field(char *out, size_t *n, const char *src)
{
    size_t len = strlen(src);
    size_t i;
    size_t start;

    if (!comment_append(out, n, src, len)) {
        return 0;
    }
    start = *n - len;
    for (i = start; i < *n; i++) {
        if (out[i] == '\n' || out[i] == '\r') {
            out[i] = ' ';
        }
    }
    return 1;
}

char *ExpandRuleComment(const Eventinfo *lf, const char *tmpl)
{
    char out[OS_MAXSTR];
    size_t n = 0;
    const char *p;
    int filled = 0;

    if (!lf || !tmpl || strstr(tmpl, "$(") == NULL) {
        return NULL;
    }

    for (p = tmpl; *p != '\0'; ) {
        const char *tok = strstr(p, "$(");
        const char *name;
        const char *end;
        const char *val;
        char key[OS_SIZE_256];
        size_t klen;
        size_t lit;

        if (!tok) {
            if (!comment_append(out, &n, p, strlen(p))) {
                return NULL;
            }
            break;
        }

        lit = (size_t)(tok - p);
        if (!comment_append(out, &n, p, lit)) {
            return NULL;
        }

        name = tok + 2;
        end = strchr(name, ')');
        if (!end) {
            /* Unclosed token: keep the rest of the template as written. */
            if (!comment_append(out, &n, tok, strlen(tok))) {
                return NULL;
            }
            break;
        }

        klen = (size_t)(end - name);
        if (klen == 0 || klen >= sizeof(key)) {
            lit = (size_t)(end + 1 - tok);
            if (!comment_append(out, &n, tok, lit)) {
                return NULL;
            }
            p = end + 1;
            continue;
        }

        memcpy(key, name, klen);
        key[klen] = '\0';
        val = EventFieldByName(lf, key);
        if (!val) {
            lit = (size_t)(end + 1 - tok);
            if (!comment_append(out, &n, tok, lit)) {
                return NULL;
            }
        } else {
            /* Copy the value as text. Do not scan it for further tokens.
             * CR/LF become spaces: the description is one line of the alert
             * record, and a blank line ends that record. */
            if (!comment_append_field(out, &n, val)) {
                return NULL;
            }
            filled = 1;
        }
        p = end + 1;
    }

    if (!filled) {
        return NULL;
    }

    out[n] = '\0';
    {
        char *expanded;

        os_strdup(out, expanded);
        return expanded;
    }
}

void EventExpandComment(Eventinfo *lf)
{
    if (!lf) {
        return;
    }

    free(lf->comment);
    lf->comment = NULL;
    if (lf->generated_rule) {
        lf->comment = ExpandRuleComment(lf, lf->generated_rule->comment);
    }
}

/* Zero the loginfo structure */
void Zero_Eventinfo(Eventinfo *lf)
{
    /* Free flagged allocations first to prevent memory leaks */
    if (lf->flags & EF_FREE_PNAME) {
        free(lf->program_name);
    }
    if (lf->flags & EF_FREE_HNAME) {
        free(lf->hostname);
    }
    if (lf->flags & EF_FREE_AGENT_NAME) {
        free(lf->agent_name);
    }

    lf->log = NULL;
    lf->full_log = NULL;
    lf->hostname = NULL;
    lf->agent_name = NULL;
    lf->program_name = NULL;
    lf->location = NULL;

    lf->srcip = NULL;
    lf->srcgeoip = NULL;
    lf->src_country = NULL;
    lf->src_region = NULL;
    lf->src_city = NULL;
    lf->srcasn = NULL;
    lf->srcas_org = NULL;
    lf->dstip = NULL;
    lf->dstgeoip = NULL;
    lf->dst_country = NULL;
    lf->dst_region = NULL;
    lf->dst_city = NULL;
    lf->dstasn = NULL;
    lf->dstas_org = NULL;
    lf->srcport = NULL;
    lf->dstport = NULL;
    lf->protocol = NULL;
    lf->action = NULL;
    lf->srcuser = NULL;
    lf->dstuser = NULL;
    lf->id = NULL;
    lf->status = NULL;
    lf->command = NULL;
    lf->url = NULL;
    lf->data = NULL;
    lf->systemname = NULL;

    lf->flags = 0;

    if (lf->fields) {
        int i;
        for (i = 0; i < Config.decoder_order_size; i++) {
            free(lf->fields[i]);
        }
    }

    lf->time = 0;
    lf->matched = 0;

    lf->year = 0;
    lf->mon[3] = '\0';
    lf->hour[9] = '\0';
    lf->day = 0;

    /* Callers pass a zeroed event (calloc or analysisd_event_alloc) or one
     * this function already reset, so comment is NULL or a string we own. */
    free(lf->comment);
    lf->comment = NULL;
    lf->generated_rule = NULL;
    lf->sid_node_to_delete = NULL;
    lf->group_nodes_to_delete = NULL;
    lf->decoder_info = NULL_Decoder;
    lf->alert_last_events = NULL;
    lf->alert_id = 0;
    lf->tid = 0;
    memset(&lf->queue_in_time, 0, sizeof(lf->queue_in_time));

    lf->filename = NULL;
    lf->perm_before = 0;
    lf->perm_after = 0;
    lf->md5_before = NULL;
    lf->md5_after = NULL;
    lf->sha1_before = NULL;
    lf->sha1_after = NULL;
    lf->sha256_before = NULL;
    lf->sha256_after = NULL;
    lf->size_before = NULL;
    lf->size_after = NULL;
    lf->owner_before = NULL;
    lf->owner_after = NULL;
    lf->gowner_before = NULL;
    lf->gowner_after = NULL;
    lf->uname_before = NULL;
    lf->uname_after = NULL;
    lf->gname_before = NULL;
    lf->gname_after = NULL;
    lf->mtime_before = NULL;
    lf->mtime_after = NULL;
    lf->inode_before = NULL;
    lf->inode_after = NULL;
    lf->changed_content = NULL;

    return;
}

/* Free the loginfo structure */
void Free_Eventinfo(Eventinfo *lf)
{
    if (!lf) {
        merror("%s: Trying to free NULL event. Inconsistent..", ARGV0);
        return;
    }

    /* Correlation list maintenance belongs to the live event only — async
     * alert/archive/fw copies must not prune shared group/sid lists.
     * Unlink before anything else is freed: another rule-matching thread
     * may still be reading this event through those lists.
     * sid_node_to_delete is read under the list lock because the sid list
     * clears it (Mark_EventNodeDelete) when it trims the oldest node. */
    if (!(lf->flags & EF_ASYNC_COPY)) {
        if (lf->sid_node_to_delete || lf->group_nodes_to_delete) {
            os_mutex_lock(&prev_matched_mutex);
            if (lf->sid_node_to_delete) {
                if (lf->generated_rule) {
                    OSList_DeleteThisNode(lf->generated_rule->sid_prev_matched,
                                          lf->sid_node_to_delete);
                }
                lf->sid_node_to_delete = NULL;
            }
            /* Not else-if: the event can be on the sid list and on the group
             * lists. Delete our own nodes; the oldest node of a group list may
             * belong to an event that is still alive in another shard. */
            if (lf->group_nodes_to_delete) {
                if (lf->generated_rule) {
                    unsigned int i = 0;

                    while (i < lf->generated_rule->group_prev_matched_sz) {
                        OSList_DeleteThisNode(lf->generated_rule->group_prev_matched[i],
                                              lf->group_nodes_to_delete[i]);
                        i++;
                    }
                }
                free(lf->group_nodes_to_delete);
                lf->group_nodes_to_delete = NULL;
            }
            os_mutex_unlock(&prev_matched_mutex);
        }
    }

    /* full_log is the owned allocation. log usually aliases into it
     * (CleanMSG dual buffer or syscheck log==full_log). Only free log when
     * EF_SEPARATE_LOG marks a distinct malloc. */
    if (lf->log && (lf->flags & EF_SEPARATE_LOG)) {
        free(lf->log);
        lf->flags &= ~EF_SEPARATE_LOG;
    }
    if (lf->full_log) {
        free(lf->full_log);
    }
    lf->full_log = NULL;
    lf->log = NULL;
    if (lf->location) {
        free(lf->location);
    }

    if (lf->srcip) {
        free(lf->srcip);
    }

    if(lf->srcgeoip) {
        free(lf->srcgeoip);
        lf->srcgeoip = NULL;
    }

    if (lf->src_country) {
        free(lf->src_country);
        lf->src_country = NULL;
    }
    if (lf->src_region) {
        free(lf->src_region);
        lf->src_region = NULL;
    }
    if (lf->src_city) {
        free(lf->src_city);
        lf->src_city = NULL;
    }
    if (lf->srcasn) {
        free(lf->srcasn);
        lf->srcasn = NULL;
    }
    if (lf->srcas_org) {
        free(lf->srcas_org);
        lf->srcas_org = NULL;
    }

    if (lf->dstip) {
        free(lf->dstip);
    }

    if(lf->dstgeoip) {
        free(lf->dstgeoip);
        lf->dstgeoip = NULL;
    }

    if (lf->dst_country) {
        free(lf->dst_country);
        lf->dst_country = NULL;
    }
    if (lf->dst_region) {
        free(lf->dst_region);
        lf->dst_region = NULL;
    }
    if (lf->dst_city) {
        free(lf->dst_city);
        lf->dst_city = NULL;
    }
    if (lf->dstasn) {
        free(lf->dstasn);
        lf->dstasn = NULL;
    }
    if (lf->dstas_org) {
        free(lf->dstas_org);
        lf->dstas_org = NULL;
    }

    if (lf->srcport) {
        free(lf->srcport);
    }
    if (lf->dstport) {
        free(lf->dstport);
    }
    if (lf->protocol) {
        free(lf->protocol);
    }
    if (lf->action) {
        free(lf->action);
    }
    if (lf->status) {
        free(lf->status);
    }
    if (lf->srcuser) {
        free(lf->srcuser);
    }
    if (lf->dstuser) {
        free(lf->dstuser);
    }
    if (lf->id) {
        free(lf->id);
    }
    if (lf->command) {
        free(lf->command);
    }
    if (lf->url) {
        free(lf->url);
    }

    if (lf->data) {
        free(lf->data);
    }
    if (lf->systemname) {
        free(lf->systemname);
    }

    if (lf->fields) {
        int i;
        for (i = 0; i < Config.decoder_order_size; i++) {
            free(lf->fields[i]);
        }
        free(lf->fields);
    }

    if (lf->filename) {
        free(lf->filename);
    }
    if (lf->md5_before) {
        free(lf->md5_before);
    }
    if (lf->md5_after) {
        free(lf->md5_after);
    }
    if (lf->sha1_before) {
        free(lf->sha1_before);
    }
    if (lf->sha1_after) {
        free(lf->sha1_after);
    }
    if (lf->sha256_before) {
        free(lf->sha256_before);
    }
    if (lf->sha256_after) {
        free(lf->sha256_after);
    }
    if (lf->size_before) {
        free(lf->size_before);
    }
    if (lf->size_after) {
        free(lf->size_after);
    }
    if (lf->owner_before) {
        free(lf->owner_before);
    }
    if (lf->owner_after) {
        free(lf->owner_after);
    }
    if (lf->gowner_before) {
        free(lf->gowner_before);
    }
    if (lf->gowner_after) {
        free(lf->gowner_after);
    }
    if (lf->uname_before) {
        free(lf->uname_before);
    }
    if (lf->uname_after) {
        free(lf->uname_after);
    }
    if (lf->gname_before) {
        free(lf->gname_before);
    }
    if (lf->gname_after) {
        free(lf->gname_after);
    }
    if (lf->mtime_before) {
        free(lf->mtime_before);
    }
    if (lf->mtime_after) {
        free(lf->mtime_after);
    }
    if (lf->inode_before) {
        free(lf->inode_before);
    }
    if (lf->inode_after) {
        free(lf->inode_after);
    }
    if (lf->changed_content) {
        free(lf->changed_content);
    }

    if (lf->alert_last_events) {
        int i;
        for (i = 0; lf->alert_last_events[i]; i++) {
            free(lf->alert_last_events[i]);
        }
        free(lf->alert_last_events);
        lf->alert_last_events = NULL;
    }

    /* Check if we need to free program_name */
    if (lf->flags & EF_FREE_PNAME) {
        free(lf->program_name);
        lf->program_name = NULL;
        lf->flags &= ~EF_FREE_PNAME;
    }

    /* Check if we need to free hostname */
    if (lf->flags & EF_FREE_HNAME) {
        free(lf->hostname);
        lf->hostname = NULL;
        lf->flags &= ~EF_FREE_HNAME;
    }

    if (lf->flags & EF_FREE_AGENT_NAME) {
        free(lf->agent_name);
        lf->agent_name = NULL;
        lf->flags &= ~EF_FREE_AGENT_NAME;
    }

    /* generated_rule->comment is the shared template. lf->comment is the
     * filled copy for this event. */
    free(lf->comment);
    lf->comment = NULL;

    free(lf);
    lf = NULL;
    return;
}

/* Drop an event after analyze unless EventList retained it.
 * Do not key ownership off generated_rule: the ossec-alert decoder sets
 * that before matching, so level-0 / ignore exits would otherwise leak. */
void analysisd_finish_event(Eventinfo *lf)
{
    if (lf && !(lf->flags & EF_LIST_RETAINED)) {
        Free_Eventinfo(lf);
    }
}

