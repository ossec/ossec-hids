/*
 * Regression test: one agent must not push the events of the others out of
 * an if_matched_sid history.
 *
 * OS_MarkID used to cap the sid_prev_matched list at sid_prev_matched_max
 * (128) events. There is one list per watched rule for all agents, so a few
 * hundred 31101 events from one agent evicted the seconds-old 31101 events
 * of another and 31151 (same_source_ip) never fired for them.
 *
 * Build (from src/):
 *   make -f tests/regressions/Makefile issue_sid_list_noisy_agent
 *
 * Run:
 *   ./issue_sid_list_noisy_agent
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>

#include "shared.h"
#include "analysisd/eventinfo.h"
#include "analysisd/config.h"
#include "analysisd/rules.h"

#define SCANNER_EVENTS  13
#define NOISE_EVENTS    1000

/* Globals required by analysisd code */
_Config Config;
__thread time_t c_time;
OSDecoderInfo *NULL_Decoder = NULL;

static RuleInfo rule31101;
static RuleInfo rule31151;

/* Same bookkeeping as analysisd_analyze_event() */
static void fire_31101(const char *location, const char *srcip)
{
    Eventinfo *lf;

    os_calloc(1, sizeof(Eventinfo), lf);
    os_strdup("GET / HTTP/1.1 404", lf->full_log);
    lf->log = lf->full_log;
    os_strdup(location, lf->location);
    os_strdup(srcip, lf->srcip);
    lf->time = c_time;
    lf->generated_rule = &rule31101;

    if (!OSList_AddData(rule31101.sid_prev_matched, lf)) {
        ErrorExit(MEM_ERROR, ARGV0, errno, strerror(errno));
    }
    lf->sid_node_to_delete = rule31101.sid_prev_matched->last_node;

    OS_AddEvent(lf);
}

int main(void)
{
    Eventinfo *probe;
    char srcip[32];
    int i;

    memset(&Config, 0, sizeof(_Config));
    c_time = time(NULL);

    os_mutex_init(&rule31101.mutex, NULL);
    rule31101.sigid = 31101;
    rule31101.level = 5;

    os_mutex_init(&rule31151.mutex, NULL);
    rule31151.sigid = 31151;
    rule31151.level = 10;
    rule31151.frequency = 12;
    rule31151.timeframe = 90;
    rule31151.context = 1;
    rule31151.context_opts = SAME_SRCIP;
    rule31151.if_matched_sid = 31101;
    os_calloc(MAX_LAST_EVENTS + 1, sizeof(char *), rule31151.last_events);

    OS_CreateEventList(8192);
    OS_CreateRuleList();
    OS_AddRule(&rule31101);
    OS_MarkID(NULL, &rule31151);
    if (!rule31151.sid_search || rule31151.sid_search != rule31101.sid_prev_matched) {
        fprintf(stderr, "ERROR: OS_MarkID did not set up the sid list\n");
        return (1);
    }

    /* The scanner, then noise of another agent, all within the timeframe */
    for (i = 0; i < SCANNER_EVENTS; i++) {
        fire_31101("(victim) 10.0.0.5->/var/log/nginx/access.log", "192.0.2.7");
    }
    for (i = 0; i < NOISE_EVENTS; i++) {
        snprintf(srcip, sizeof(srcip), "198.18.%d.%d", i >> 8, i & 255);
        fire_31101("(evil) 10.0.0.9->/var/log/access.log", srcip);
    }

    os_calloc(1, sizeof(Eventinfo), probe);
    os_strdup("192.0.2.7", probe->srcip);
    probe->time = c_time;
    if (!Search_LastSids(probe, &rule31151)) {
        fprintf(stderr, "ERROR: events inside the timeframe were evicted from the sid list\n");
        return (1);
    }
    Free_Eventinfo(probe);

    /* memory_size is what bounds the list */
    for (i = 0; i < 3 * 8192; i++) {
        fire_31101("(evil) 10.0.0.9->/var/log/access.log", "198.18.0.1");
    }
    if (rule31101.sid_prev_matched->currently_size > 8192) {
        fprintf(stderr, "ERROR: sid list grew past memory_size\n");
        return (1);
    }

    printf("PASS: if_matched_sid history keeps every event inside the timeframe\n");
    return (0);
}
