/* Copyright (C) 2009 Trend Micro Inc.
 * All right reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#ifndef _EVTINFO__H
#define _EVTINFO__H

#include <pthread.h>

#include "rules.h"
#include "decoders/decoder.h"

#include <time.h>

/* Event Information structure */
typedef struct _Eventinfo {
    /* Extracted from the event */
    char *log;
    char *full_log;
    char *location;
    char *hostname;
    /* OSSEC agent name extracted from "(agent) ip->path" locations (#1668). */
    char *agent_name;
    char *program_name;

    /* Extracted from the decoders */
    char *srcip;
    char *srcgeoip;
    char *src_country;
    char *src_region;
    char *src_city;
    char *srcasn;
    char *srcas_org;
    char *dstip;
    char *dstgeoip;
    char *dst_country;
    char *dst_region;
    char *dst_city;
    char *dstasn;
    char *dstas_org;
    char *srcport;
    char *dstport;
    char *protocol;
    char *action;
    char *srcuser;
    char *dstuser;
    char *id;
    char *status;
    char *command;
    char *url;
    char *data;
    char *systemname;
    char **fields;
    /* Optional per-event dynamic field names (used by JSON_Decoder so match
     * threads never mutate shared OSDecoderInfo->fields). */
    char **field_names;



    /* Pointer to the rule that generated it */
    RuleInfo *generated_rule;

    /* Filled <description> for this alert. NULL means print the rule
     * template (generated_rule->comment). Owned by this event when set.
     * The template stays on the rule: rules are shared across events and
     * match threads, so the filled text cannot be written back there. */
    char *comment;

    /* Async alert writer: snapshot of rule->last_events (owned by this event). */
    char **alert_last_events;
    /* Ticket-based alert id (0 = use ftell under writer lock). */
    long alert_id;

    /* Match-shard / process-thread index */
    int tid;

    /* Pointer to the decoder that matched */
    OSDecoderInfo *decoder_info;

    /* Sid node to delete */
    OSListNode *sid_node_to_delete;

    /* Group nodes to delete (one per generated_rule->group_prev_matched) */
    OSListNode **group_nodes_to_delete;

    /* Extract when the event fires a rule */
    size_t size;
    size_t p_name_size;

    /* Memory management flags */
    unsigned int flags;
    #define EF_FREE_PNAME 0x001
    #define EF_FREE_HNAME 0x002
    /* log was separately allocated (not an alias into full_log). */
    #define EF_SEPARATE_LOG 0x004
    /* Async alert/archive/fw copy — skip sid/group list maintenance on free. */
    #define EF_ASYNC_COPY 0x008
    /* agent_name was allocated (always owned when non-NULL). */
    #define EF_FREE_AGENT_NAME 0x010
    /* EventList holds this Eventinfo (set by OS_AddEvent). finish_event
     * must not free when this is set — do not key ownership off
     * generated_rule (ossec-alert decoder sets that before matching). */
    #define EF_LIST_RETAINED 0x020

    /* Other internal variables */
    int matched;

    time_t time;
    int day;
    int year;
    char hour[10];
    char mon[4];

    /* Enqueue timestamp for queue-wait sampling (CLOCK_MONOTONIC). */
    struct timespec queue_in_time;

    /* SYSCHECK Results variables */
    char *filename;
    int perm_before;
    int perm_after;
    char *md5_before;
    char *md5_after;
    char *sha1_before;
    char *sha1_after;
    char *sha256_before;
    char *sha256_after;
    char *size_before;
    char *size_after;
    char *owner_before;
    char *owner_after;
    char *gowner_before;
    char *gowner_after;
} Eventinfo;

/* Events List structure */
typedef struct _EventNode {
    Eventinfo *event;
    struct _EventNode *next;
    struct _EventNode *prev;
} EventNode;

/* Frequency / correlation ring (one per match shard). */
typedef struct _EventList {
    EventNode *first;
    EventNode *last;
    int memoryused;
    int memorymaxsize;
    pthread_mutex_t mutex;
} EventList;

#ifdef TESTRULE
extern int full_output;
extern int alert_only;
#endif

/* Types of events (from decoders) */
#define UNKNOWN         0   /* Unknown */
#define SYSLOG          1   /* syslog messages */
#define IDS             2   /* IDS alerts */
#define FIREWALL        3   /* Firewall events */
#define WEBLOG          7   /* Apache logs */
#define SQUID           8   /* Squid logs */
#define DECODER_WINDOWS 9   /* Windows logs */
#define HOST_INFO       10  /* Host information logs (from nmap or similar) */
#define OSSEC_RL        11  /* OSSEC rules */
#define OSSEC_ALERT     12  /* OSSEC alerts */

/* FTS allowed values */
#define FTS_NAME        001000
#define FTS_SRCUSER     002000
#define FTS_DSTUSER     004000
#define FTS_SRCIP       000100
#define FTS_DSTIP       000200
#define FTS_LOCATION    000400
#define FTS_ID          000010
#define FTS_DATA        000020
#define FTS_SYSTEMNAME  000040
#define FTS_DONE        010000

/** Functions for events **/

/* Return the name of dynamic field slot i (per-event name first, then
 * static decoder <order> name). */
static inline const char *Eventinfo_FieldName(const Eventinfo *lf, int i)
{
    if (!lf || i < 0) {
        return NULL;
    }
    if (lf->field_names && lf->field_names[i]) {
        return lf->field_names[i];
    }
    if (lf->decoder_info && lf->decoder_info->fields) {
        return lf->decoder_info->fields[i];
    }
    return NULL;
}

/* Search for matches in the last events */
Eventinfo *Search_LastEvents(Eventinfo *lf, RuleInfo *currently_rule);
Eventinfo *Search_LastSids(Eventinfo *my_lf, RuleInfo *currently_rule);
Eventinfo *Search_LastGroups(Eventinfo *my_lf, RuleInfo *currently_rule);

/* Protects every sid_prev_matched / group_prev_matched list (all rules).
 * Taken after rule->mutex, never before it. */
extern pthread_mutex_t prev_matched_mutex;

/* Frequency rule context log samples (heap-owned copies) */
void OS_SetRuleLastEvent(RuleInfo *rule, int idx, const char *log);
void OS_FreeRuleLastEvents(RuleInfo *rule);
/* Transfer rule->last_events ownership onto lf->alert_last_events.
 * Caller must already hold rule->mutex. */
void OS_MoveRuleLastEvents(RuleInfo *rule, Eventinfo *lf);

/* Value of a decoded field. Static decoder names (srcip, user, ...) are
 * checked first, then names from the decoder <order> list.
 * NULL when this event has no value for that name. */
const char *EventFieldByName(const Eventinfo *lf, const char *name);

/* Expand $(field) in a rule description. Returns a new string when at
 * least one field is filled in. Returns NULL when the template should be
 * used unchanged: no $(field) tokens, nothing filled, or the result would
 * not fit in OS_MAXSTR. An unknown name is left as the literal $(name). */
char *ExpandRuleComment(const Eventinfo *lf, const char *tmpl);

/* Store ExpandRuleComment() on lf->comment. Clears any previous fill. */
void EventExpandComment(Eventinfo *lf);

/* Description to print: the filled copy, otherwise the rule template.
 * NULL when neither is set. Inline so alert writers can be linked without
 * the rest of eventinfo.c. */
static inline const char *EventRuleComment(const Eventinfo *lf)
{
    if (!lf) {
        return NULL;
    }
    if (lf->comment) {
        return lf->comment;
    }
    if (lf->generated_rule) {
        return lf->generated_rule->comment;
    }
    return NULL;
}

/* Zero the eventinfo structure */
void Zero_Eventinfo(Eventinfo *lf);

/* Free the eventinfo structure */
void Free_Eventinfo(Eventinfo *lf);

/* Free unless EventList retained the event (EF_LIST_RETAINED). */
void analysisd_finish_event(Eventinfo *lf);

/* Add and event to the list of previous events */
void OS_AddEvent(Eventinfo *lf);
void OS_AddEvent_List(Eventinfo *lf, EventList *list);

/* Return the last event from the Event list */
EventNode *OS_GetLastEvent(void);
EventNode *OS_GetLastEvent_List(EventList *list);

/* Create the event list. Maxsize must be specified */
void OS_CreateEventList(int maxsize);
EventList *OS_EventList_Create(int maxsize);
void OS_EventList_Destroy(EventList *list);

/* Pointers to the event decoders */
void *SrcUser_FP(Eventinfo *lf, char *field, int order);
void *DstUser_FP(Eventinfo *lf, char *field, int order);
void *SrcIP_FP(Eventinfo *lf, char *field, int order);
void *DstIP_FP(Eventinfo *lf, char *field, int order);
void *SrcPort_FP(Eventinfo *lf, char *field, int order);
void *DstPort_FP(Eventinfo *lf, char *field, int order);
void *Protocol_FP(Eventinfo *lf, char *field, int order);
void *Action_FP(Eventinfo *lf, char *field, int order);
void *ID_FP(Eventinfo *lf, char *field, int order);
void *Url_FP(Eventinfo *lf, char *field, int order);
void *Data_FP(Eventinfo *lf, char *field, int order);
void *Status_FP(Eventinfo *lf, char *field, int order);
void *SystemName_FP(Eventinfo *lf, char *field, int order);
void *FileName_FP(Eventinfo *lf, char *field, int order);
void *DynamicField_FP(Eventinfo *lf, char *field, int order);
void *None_FP(Eventinfo *lf, char *field, int order);


#endif /* _EVTINFO__H */

