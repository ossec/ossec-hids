/*
 * Regression suite for the 7 analysisd bugs from bugs-not-security/:
 *
 *  1. ANT-2026-5GLNJN2M: OS_CleanMSG_ex() rejects short/NUL-truncated queue
 *                        messages before advancing msg += 2.
 *  2. ANT-2026-HOUYZGR5: Accumulate() updates stored fields last-wins so a
 *                        re-BIND updates dstuser.
 *  3. ANT-2026-2PO6JBIQ: FTS() similarity counts bytes after decoder name so
 *                        long names (checkpoint-syslog) do not fold all IDS alerts.
 *  4. ANT-2026-597S261G: OS_AddEvent_List() trims by _max_timeframe, not frequency.
 *  5. ANT-2026-U1XN3P4W: Search_LastSids() / Search_LastGroups() skip late
 *                        out-of-timeframe entries from another shard.
 *  6. ANT-2026-BVCFKTAO: analysisd_msg_lane() matches analysisd_shard_id() for
 *                        both local and agent "(name) ip->file" messages.
 *  7. ANT-2026-06TFL8S8: Update_Hour() counts learned weekdays in _RWHour[i][24].
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "shared.h"
#include "analysisd/eventinfo.h"
#include "analysisd/rules.h"
#include "analysisd/accumulator.h"
#include "analysisd/fts.h"
#include "analysisd/correlation_shard.h"
#include "analysisd/stats.h"
#include "analysisd/config.h"

/* Globals required by analysisd units */
_Config Config;
int today = 1;
int thishour = 10;
int prev_year = 2026;
char prev_month[4] = "Dec";
__thread int __crt_hour = 10;
__thread int __crt_wday = 0;
__thread time_t c_time = 1700000000;
char __shost[512] = "test-manager";
int test_config = 0;
int hourly_events = 0;
EventList *last_events = NULL;
OSDecoderInfo *NULL_Decoder = NULL;

/* Stubs for external analysisd functions referenced by stats.c / fts.c */
int OS_CleanMSG_ex(char *msg, Eventinfo *lf, time_t recv_time, int update_time_globals);
int OS_ReadMSG(__attribute__((unused)) int m_queue) { return (0); }
void analysisd_fts_enqueue(__attribute__((unused)) char *line) { free(line); }

int getDefine_Int(const char *high_name, const char *low_name,
                  int min, int max)
{
    (void)high_name;
    (void)min;
    (void)max;
    if (strcmp(low_name, "fts_list_size") == 0) {
        return (32);
    }
    if (strcmp(low_name, "fts_min_size_for_str") == 0) {
        return (8);
    }
    if (strcmp(low_name, "fts_store_size") == 0) {
        return (1024);
    }
    if (strcmp(low_name, "ig_list_size") == 0) {
        return (128);
    }
    if (strcmp(low_name, "stats_maxdiff") == 0) {
        return (999999);
    }
    if (strcmp(low_name, "stats_mindiff") == 0) {
        return (1250);
    }
    if (strcmp(low_name, "stats_percent_diff") == 0) {
        return (150);
    }
    return (min);
}

static int failures = 0;

#define CHECK(cond, msg) do { \
        if (cond) { printf("  ok:   %s\n", msg); } \
        else { printf("  FAIL: %s\n", msg); failures++; } \
    } while (0)

/* 1. ANT-2026-5GLNJN2M */
static void test_cleanevent_short_msg(void)
{
    Eventinfo *lf;
    char *s0 = strdup("");
    char *s1 = strdup("1");
    char *s2 = strdup("1xloc:body");
    char *s3 = strdup("1:loc:body");

    lf = (Eventinfo *)calloc(1, sizeof(Eventinfo));
    Zero_Eventinfo(lf);
    CHECK(OS_CleanMSG_ex(s0, lf, 1700000000, 0) < 0,
          "ANT-2026-5GLNJN2M: empty message rejected");
    Free_Eventinfo(lf);

    lf = (Eventinfo *)calloc(1, sizeof(Eventinfo));
    Zero_Eventinfo(lf);
    CHECK(OS_CleanMSG_ex(s1, lf, 1700000000, 0) < 0,
          "ANT-2026-5GLNJN2M: 1-byte NUL-truncated message rejected");
    Free_Eventinfo(lf);

    lf = (Eventinfo *)calloc(1, sizeof(Eventinfo));
    Zero_Eventinfo(lf);
    CHECK(OS_CleanMSG_ex(s2, lf, 1700000000, 0) < 0,
          "ANT-2026-5GLNJN2M: missing ':' separator after id rejected");
    Free_Eventinfo(lf);

    lf = (Eventinfo *)calloc(1, sizeof(Eventinfo));
    Zero_Eventinfo(lf);
    CHECK(OS_CleanMSG_ex(s3, lf, 1700000000, 0) == 0,
          "ANT-2026-5GLNJN2M: valid id:location:message accepted");
    Free_Eventinfo(lf);

    free(s0);
    free(s1);
    free(s2);
    free(s3);
}

/* 2. ANT-2026-HOUYZGR5 */
static void test_accumulator_last_wins(void)
{
    OSHash *store = Accumulate_CreateStore();
    OSDecoderInfo dec;
    Eventinfo *lf1 = (Eventinfo *)calloc(1, sizeof(Eventinfo));
    Eventinfo *lf2 = (Eventinfo *)calloc(1, sizeof(Eventinfo));
    Eventinfo *lf3 = (Eventinfo *)calloc(1, sizeof(Eventinfo));

    memset(&dec, 0, sizeof(dec));
    dec.name = "openldap";
    dec.accumulate = 1;
    analysisd_set_acm_store(store);

    /* First BIND: uid=bob */
    Zero_Eventinfo(lf1);
    lf1->decoder_info = &dec;
    lf1->time = 1700000000;
    lf1->id = strdup("conn=5000");
    lf1->location = strdup("/var/log/slapd.log");
    lf1->hostname = strdup("ldap1");
    lf1->dstuser = strdup("bob");
    Accumulate(lf1);

    /* Second BIND on same connection: uid=admin */
    Zero_Eventinfo(lf2);
    lf2->decoder_info = &dec;
    lf2->time = 1700000001;
    lf2->id = strdup("conn=5000");
    lf2->location = strdup("/var/log/slapd.log");
    lf2->hostname = strdup("ldap1");
    lf2->dstuser = strdup("admin");
    Accumulate(lf2);

    /* RESULT line (no dstuser): must inherit "admin", not stale "bob" */
    Zero_Eventinfo(lf3);
    lf3->decoder_info = &dec;
    lf3->time = 1700000002;
    lf3->id = strdup("conn=5000");
    lf3->location = strdup("/var/log/slapd.log");
    lf3->hostname = strdup("ldap1");
    Accumulate(lf3);

    CHECK(lf3->dstuser != NULL && strcmp(lf3->dstuser, "admin") == 0,
          "ANT-2026-HOUYZGR5: accumulator updates stored dstuser last-wins (bob -> admin)");

    Free_Eventinfo(lf1);
    Free_Eventinfo(lf2);
    Free_Eventinfo(lf3);
    analysisd_set_acm_store(NULL);
    OSHash_Free(store);
}

/* 3. ANT-2026-2PO6JBIQ */
static void test_fts_long_decoder_name(void)
{
    OSDecoderInfo dec;
    Eventinfo *lf;
    const char *sigs[5] = { "Port Scan", "LAND", "Teardrop", "Malformed HTTP", "Worm Catcher" };
    const char *ips[5] = { "198.51.100.1", "192.0.2.44", "100.64.9.9", "172.31.4.4", "203.0.113.66" };
    int i;
    int fifth_fts;

    memset(&dec, 0, sizeof(dec));
    dec.name = "checkpoint-syslog"; /* 17 bytes > fts_min_size_for_str (8) */
    dec.type = IDS;
    dec.fts = FTS_SRCIP | FTS_DATA;

    for (i = 0; i < 4; i++) {
        lf = (Eventinfo *)calloc(1, sizeof(Eventinfo));
        Zero_Eventinfo(lf);
        lf->decoder_info = &dec;
        lf->srcip = strdup(ips[i]);
        lf->data = strdup(sigs[i]);
        lf->location = strdup("fw02");
        (void)FTS(lf);
        Free_Eventinfo(lf);
    }

    lf = (Eventinfo *)calloc(1, sizeof(Eventinfo));
    Zero_Eventinfo(lf);
    lf->decoder_info = &dec;
    lf->srcip = strdup(ips[4]);
    lf->data = strdup(sigs[4]);
    lf->location = strdup("fw01");
    fifth_fts = FTS(lf);
    Free_Eventinfo(lf);

    CHECK(fifth_fts == 1,
          "ANT-2026-2PO6JBIQ: 5th distinct checkpoint-syslog IDS event still triggers FTS");
}

/* 4. ANT-2026-597S261G */
static void test_event_list_trim_timeframe(void)
{
    EventList *el = OS_EventList_Create(20);
    int i;

    _max_timeframe = 240;

    /* Fill list to capacity (20) with events at t=1000 */
    for (i = 0; i < 20; i++) {
        Eventinfo *e = (Eventinfo *)calloc(1, sizeof(Eventinfo));
        Zero_Eventinfo(e);
        e->time = 1000;
        OS_AddEvent_List(e, el);
    }
    CHECK(el->memoryused == 20, "event list filled to memorymaxsize (20)");

    /* Add 21st event 18 seconds later (> old _max_freq=16, < _max_timeframe=240).
     * Only the 10 oldest should be trimmed, leaving 11 events (not 1!). */
    {
        Eventinfo *e = (Eventinfo *)calloc(1, sizeof(Eventinfo));
        Zero_Eventinfo(e);
        e->time = 1018;
        OS_AddEvent_List(e, el);
    }

    CHECK(el->memoryused == 11,
          "ANT-2026-597S261G: overflow trims 10 oldest, keeping 18s-old events within timeframe");

    OS_EventList_Destroy(el);
}

/* 5. ANT-2026-U1XN3P4W */
static void test_matched_late_event_skip(void)
{
    RuleInfo rule;
    OSList *list = OSList_Create();
    Eventinfo *e1 = (Eventinfo *)calloc(1, sizeof(Eventinfo));
    Eventinfo *e2 = (Eventinfo *)calloc(1, sizeof(Eventinfo));
    Eventinfo *late = (Eventinfo *)calloc(1, sizeof(Eventinfo));
    Eventinfo *cur = (Eventinfo *)calloc(1, sizeof(Eventinfo));
    Eventinfo *hit;

    memset(&rule, 0, sizeof(rule));
    os_mutex_init(&rule.mutex, NULL);
    rule.level = 8;
    rule.frequency = 1;
    rule.timeframe = 30;
    rule.context_opts = SAME_SRCIP;
    rule.sid_search = list;
    rule.group_search = list;

    /* Two recent victim events at t=1000, t=1001 */
    Zero_Eventinfo(e1);
    e1->time = 1000;
    e1->srcip = strdup("203.0.113.5");
    OSList_AddData(list, e1);

    Zero_Eventinfo(e2);
    e2->time = 1001;
    e2->srcip = strdup("203.0.113.5");
    OSList_AddData(list, e2);

    /* One late event from a lagging shard appended last (t=950, 52s old > 30s) */
    Zero_Eventinfo(late);
    late->time = 950;
    late->srcip = strdup("198.51.100.9");
    OSList_AddData(list, late);

    /* Current victim event at t=1002 */
    Zero_Eventinfo(cur);
    cur->time = 1002;
    cur->srcip = strdup("203.0.113.5");

    hit = Search_LastSids(cur, &rule);
    CHECK(hit != NULL,
          "ANT-2026-U1XN3P4W: Search_LastSids skips late out-of-timeframe tail entry");

    /* Reset matched flags and verify Search_LastGroups too */
    e1->matched = 0;
    e2->matched = 0;
    cur->matched = 0;
    hit = Search_LastGroups(cur, &rule);
    CHECK(hit != NULL,
          "ANT-2026-U1XN3P4W: Search_LastGroups skips late out-of-timeframe tail entry");

    Free_Eventinfo(e1);
    Free_Eventinfo(e2);
    Free_Eventinfo(late);
    Free_Eventinfo(cur);
    free(list);
}

/* 6. ANT-2026-BVCFKTAO */
static void test_msg_lane_matches_shard_id(void)
{
    Eventinfo *lf;
    const char *local_msg = "1:/var/log/secure:Jan 1 00:00:00 host sshd[1]: Failed";
    const char *agent_msg = "1:(web1) 10.0.0.1->/var/log/auth.log:Jan 1 00:00:00 web1 sshd[1]: Failed";
    unsigned int n;

    lf = (Eventinfo *)calloc(1, sizeof(Eventinfo));
    Zero_Eventinfo(lf);
    lf->location = strdup("/var/log/secure");
    for (n = 2; n <= 8; n++) {
        CHECK(analysisd_msg_lane(local_msg, n) == analysisd_shard_id(lf, n),
              "ANT-2026-BVCFKTAO: local msg lane matches shard_id");
    }
    Free_Eventinfo(lf);

    lf = (Eventinfo *)calloc(1, sizeof(Eventinfo));
    Zero_Eventinfo(lf);
    lf->location = strdup("(web1) 10.0.0.1->/var/log/auth.log");
    for (n = 2; n <= 8; n++) {
        CHECK(analysisd_msg_lane(agent_msg, n) == analysisd_shard_id(lf, n),
              "ANT-2026-BVCFKTAO: agent msg lane matches shard_id");
    }
    Free_Eventinfo(lf);
}

/* 7. ANT-2026-06TFL8S8 */
static void test_weekly_stats_day_counter(void)
{
    char comment[256];
    int week, i;
    int fired_sunday = 0;

    __crt_hour = 10;
    Start_Hour();

    /* Simulate 4 weeks: 3000 events on Mon..Fri, 100 events on Sun.
     * Pre-fix, _RWHour[0][24] stayed 0 so the Sunday check in Check_Hour()
     * was never reached. */
    for (week = 0; week < 4; week++) {
        int d;
        for (d = 0; d <= 6; d++) {
            int n = (d == 0 || d == 6) ? 100 : 3000;
            __crt_wday = d;
            for (i = 0; i < n; i++) {
                (void)Check_Hour(comment, sizeof(comment));
            }
            Update_Hour();
        }
    }

    /* 5th Sunday: advance hour once so _fired resets, then send 2000 events
     * at hour 10 (< all-days threshold, > Sunday threshold ~1370).
     * Must fire the per-weekday "on Sunday" alert! */
    __crt_wday = 0;
    __crt_hour = 1;
    (void)Check_Hour(comment, sizeof(comment));
    __crt_hour = 10;
    comment[0] = '\0';
    for (i = 0; i < 2000; i++) {
        if (Check_Hour(comment, sizeof(comment)) == 1) {
            if (strstr(comment, "on Sunday") != NULL) {
                fired_sunday = 1;
            }
            break;
        }
    }

    CHECK(fired_sunday == 1,
          "ANT-2026-06TFL8S8: per-weekday stats alert fires 'on Sunday' after 4 learned Sundays");
}

int main(void)
{
    char ftstmp[] = "/tmp/ossec-fts-XXXXXX";
    char orig_cwd[512];

    printf("analysisd 7-bug regression suite\n");

    if (getcwd(orig_cwd, sizeof(orig_cwd)) != NULL && mkdtemp(ftstmp) != NULL) {
        if (chdir(ftstmp) == 0) {
            (void)mkdir("queue", 0755);
            (void)mkdir("queue/fts", 0755);
            FTS_Init();
            test_fts_long_decoder_name();
            (void)chdir(orig_cwd);
        }
    }

    test_cleanevent_short_msg();
    test_accumulator_last_wins();
    test_event_list_trim_timeframe();
    test_matched_late_event_skip();
    test_msg_lane_matches_shard_id();
    test_weekly_stats_day_counter();

    if (failures) {
        printf("%d failure(s)\n", failures);
        return (1);
    }
    printf("all checks passed\n");
    return (0);
}
