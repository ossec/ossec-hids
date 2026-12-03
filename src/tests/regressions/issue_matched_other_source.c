/*
 * Regression: a composite rule that fired for one source must not end the
 * history search of another source.
 *
 * Search_LastSids / Search_LastGroups / Search_LastEvents stop at an event
 * that already took part in a composite alert ("avoid multiple triggers").
 * That test used to run before the same_source_ip / same_user / same_id
 * checks and the mark went to the newest event of the shared list, so one
 * source's alert hid the same alert for every other source.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "shared.h"
#include "analysisd/eventinfo.h"
#include "analysisd/config.h"
#include "analysisd/rules.h"
#include "analysisd/correlation_shard.h"

_Config Config;
__thread time_t c_time;
OSDecoderInfo null_decoder_storage;
OSDecoderInfo *NULL_Decoder = &null_decoder_storage;
const char *__local_name = "issue_matched_other_source";

#define SRC_A "198.51.100.7"
#define SRC_B "203.0.113.9"

typedef Eventinfo *(*search_fn)(Eventinfo *, RuleInfo *);

int getDefine_Int(const char *section, const char *key, int min, int max)
{
    (void)section;
    (void)key;
    (void)max;
    return min;
}

static Eventinfo *make_event(const char *srcip, const char *url, time_t when)
{
    Eventinfo *lf;

    os_calloc(1, sizeof(Eventinfo), lf);
    os_strdup("(001) web1->/var/log/auth.log", lf->location);
    lf->hostname = lf->location;
    os_strdup("Failed password", lf->full_log);
    lf->log = lf->full_log;
    os_strdup(srcip, lf->srcip);
    if (url) {
        os_strdup(url, lf->url);
    }
    lf->time = when;
    lf->decoder_info = NULL_Decoder;

    return lf;
}

static void init_rule(RuleInfo *rule, int different_url)
{
    memset(rule, 0, sizeof(*rule));
    os_mutex_init(&rule->mutex, NULL);
    rule->sigid = 5720;
    rule->level = 10;
    rule->timeframe = 300;
    rule->frequency = 1; /* two previous events of the same source */
    rule->context = 1;
    rule->context_opts = SAME_SRCIP;
    if (different_url) {
        rule->context_opts |= DIFFERENT_URL;
        rule->alert_opts |= SAME_EXTRAINFO;
    }
    os_calloc(MAX_LAST_EVENTS + 1, sizeof(char *), rule->last_events);
}

/* Put the history, oldest first, where the search looks for it */
static int load_history(search_fn search, RuleInfo *rule, time_t now,
                        const char *const *srcip, const char *const *url,
                        int count)
{
    OSList *list = NULL;
    int i;

    if (search == Search_LastEvents) {
        EventList *events = OS_EventList_Create(Config.memorysize);

        if (!events) {
            fprintf(stderr, "ERROR: OS_EventList_Create failed\n");
            return 1;
        }
        analysisd_set_event_list(events);
    } else {
        list = OSList_Create();
        if (!list) {
            fprintf(stderr, "ERROR: OSList_Create failed\n");
            return 1;
        }
        if (search == Search_LastGroups) {
            rule->group_search = list;
        } else {
            rule->sid_search = list;
        }
    }

    for (i = 0; i < count; i++) {
        Eventinfo *lf = make_event(srcip[i], url ? url[i] : NULL, now + i);

        if (list) {
            if (!OSList_AddData(list, lf)) {
                fprintf(stderr, "ERROR: OSList_AddData failed\n");
                return 1;
            }
        } else {
            lf->generated_rule = rule;
            OS_AddEvent(lf);
        }
    }

    return 0;
}

/* History A A B B: each source has enough events of its own. */
static int test_sources_apart(const char *name, search_fn search)
{
    static const char *const history[] = { SRC_A, SRC_A, SRC_B, SRC_B };
    static const char *const order[] = { SRC_A, SRC_B, SRC_A, SRC_B };
    RuleInfo rule;
    Eventinfo *found;
    time_t now = time(NULL);
    int i;

    c_time = now;
    init_rule(&rule, 0);
    if (load_history(search, &rule, now, history, NULL, 4) != 0) {
        return 1;
    }

    for (i = 0; i < 4; i++) {
        found = search(make_event(order[i], NULL, now + 10 + i), &rule);

        /* First probe of each source fires, on an event of that source */
        if (i < 2 && (!found || strcmp(found->srcip, order[i]) != 0)) {
            fprintf(stderr, "ERROR: %s: no match for %s after %s fired\n",
                    name, order[i], i ? SRC_A : "nothing");
            return 1;
        }

        /* Second probe does not: the source's own newest event is marked */
        if (i >= 2 && found) {
            fprintf(stderr, "ERROR: %s: %s fired twice on the same events\n",
                    name, order[i]);
            return 1;
        }
    }

    printf("PASS: %s keeps sources apart\n", name);
    return 0;
}

/* History of A with B's events in between. After A fired, A's own marked
 * events still end A's next search, also when different_url would skip them.
 */
static int test_own_mark_ends_search(const char *name, search_fn search)
{
    static const char *const history[] = {
        SRC_A, SRC_A, SRC_B, SRC_A, SRC_B, SRC_A, SRC_B
    };
    static const char *const url[] = {
        "/c", "/d", "/b", "/a", "/b", "/a", "/b"
    };
    RuleInfo rule;
    time_t now = time(NULL);

    c_time = now;
    init_rule(&rule, 1);
    if (load_history(search, &rule, now, history, url, 7) != 0) {
        return 1;
    }

    if (!search(make_event(SRC_A, "/x", now + 10), &rule)) {
        fprintf(stderr, "ERROR: %s: no match for %s behind %s\n",
                name, SRC_A, SRC_B);
        return 1;
    }

    if (search(make_event(SRC_A, "/a", now + 11), &rule)) {
        fprintf(stderr, "ERROR: %s: %s fired again past its own alert\n",
                name, SRC_A);
        return 1;
    }

    printf("PASS: %s stops at the source's own alert\n", name);
    return 0;
}

int main(void)
{
    static const struct {
        const char *name;
        search_fn search;
    } searches[] = {
        { "Search_LastSids", Search_LastSids },
        { "Search_LastGroups", Search_LastGroups },
        { "Search_LastEvents", Search_LastEvents },
    };
    size_t i;

    memset(&Config, 0, sizeof(Config));
    memset(&null_decoder_storage, 0, sizeof(null_decoder_storage));
    null_decoder_storage.type = SYSLOG;
    Config.decoder_order_size = 8;
    Config.memorysize = 8192;

    for (i = 0; i < sizeof(searches) / sizeof(searches[0]); i++) {
        if (test_sources_apart(searches[i].name, searches[i].search) != 0) {
            return 1;
        }
        if (test_own_mark_ends_search(searches[i].name,
                                      searches[i].search) != 0) {
            return 1;
        }
    }

    return 0;
}
