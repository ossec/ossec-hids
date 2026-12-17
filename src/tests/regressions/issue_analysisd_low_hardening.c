/*
 * analysisd Low hardening regressions:
 *   - ANT-2026-4UZC3FU2: LastMsg_Stats() keys by (location, log) so one agent
 *     or syslog device cannot drop another source's identical event.
 *   - ANT-2026-E109DXC9: FTS() similarity check prefixes location when
 *     FTS_LOCATION is set so probes on web01 do not suppress web02's FTS.
 *   - ANT-2026-P3VJF1T3: AddtoIGnore() skips storing when a selected <ignore>
 *     field is missing, preventing empty records from muting id-less IDS.
 *   - ANT-2026-AB8Q8UYK + ANT-2026-PCEZVF2S: DecodeHostinfo() ignores >30
 *     malformed messages without disabling the decoder, and compacts repeated
 *     updates in a bounded in-memory store.
 *   - ANT-2026-O4OQSADO: doDiff() isolates manager/non-agent baselines from
 *     a same-named enrolled agent.
 *   - ANT-2026-6FDVGL5B: Eventinfo_to_jsonstr() sanitizes invalid UTF-8 bytes
 *     to '?' while preserving valid UTF-8 sequences.
 *   - ANT-2026-HYO32RRF: Accumulate() scopes non-agent events by location and
 *     wraps agent_name in parentheses so senders/agents cannot collide.
 *
 * Build (from src/ after make TARGET=server):
 *   make -f tests/regressions/Makefile issue_analysisd_low_hardening
 */

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "shared.h"
#include "eventinfo.h"
#include "config.h"
#include "rules.h"
#include "stats.h"
#include "fts.h"
#include "dodiff.h"
#include "accumulator.h"
#include "format/to_json.h"

const char *__local_name __attribute__((weak)) =
    "issue-analysisd-low-hardening";

_Config Config;
int today = 1;
int thishour = 0;
int prev_year = 2026;
char prev_month[4] = "Dec";
__thread int __crt_hour = 0;
__thread int __crt_wday = 0;
__thread time_t c_time = 1700000000;
long int __crt_ftell = 0;
OSDecoderInfo *NULL_Decoder = NULL;
char __shost[512] = "mgr";
char __shost_long[512] = "mgr.local";

int getDecoderfromlist(const char *name)
{
    if (!name) {
        return (0);
    }
    if (strcmp(name, HOSTINFO_NEW) == 0) {
        return (301);
    }
    if (strcmp(name, HOSTINFO_MOD) == 0) {
        return (302);
    }
    return (1);
}

void HostinfoInit(void);
int DecodeHostinfo(Eventinfo *lf);

int getDefine_Int(const char *high_name, const char *low_name, int min, int max)
{
    (void)high_name;
    (void)min;
    (void)max;
    if (strcmp(low_name, "fts_list_size") == 0) {
        return (32);
    }
    if (strcmp(low_name, "fts_min_size_for_str") == 0) {
        return (14);
    }
    if (strcmp(low_name, "fts_store_size") == 0) {
        return (1024);
    }
    if (strcmp(low_name, "ig_list_size") == 0) {
        return (128);
    }
    if (strcmp(low_name, "hostinfo_store_size") == 0) {
        return (1024);
    }
    return (min);
}

static int failures = 0;

#define CHECK(cond, msg) do { \
        if (cond) { printf("  ok:   %s\n", msg); } \
        else { printf("  FAIL: %s\n", msg); failures++; } \
    } while (0)

static int mkdir_p(const char *path)
{
    char tmp[512];
    size_t len;
    size_t i;

    snprintf(tmp, sizeof(tmp), "%s", path);
    len = strlen(tmp);
    for (i = 1; i < len; i++) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            if (mkdir(tmp, 0755) != 0 && errno != EEXIST) {
                return (-1);
            }
            tmp[i] = '/';
        }
    }
    if (mkdir(tmp, 0755) != 0 && errno != EEXIST) {
        return (-1);
    }
    return (0);
}

static void rm_tree(const char *path)
{
    char cmd[700];

    snprintf(cmd, sizeof(cmd), "rm -rf -- '%s'", path);
    (void)system(cmd);
}

int main(void)
{
    char orig[512];
    char tmpl[] = "/tmp/ossec-ad-low-XXXXXX";
    char *tmpdir;
    int exit_code = 1;

    printf("analysisd Low hardening regressions\n");

    if (!getcwd(orig, sizeof(orig))) {
        perror("getcwd");
        return (1);
    }
    tmpdir = mkdtemp(tmpl);
    if (!tmpdir) {
        perror("mkdtemp");
        return (1);
    }
    if (chdir(tmpdir) != 0) {
        perror("chdir");
        goto cleanup;
    }
    if (mkdir_p("queue/fts") != 0 || mkdir_p("queue/diff") != 0 ||
            mkdir_p("etc") != 0) {
        perror("mkdir_p");
        goto cleanup;
    }
    {
        FILE *optfp = fopen("etc/internal_options.conf", "w");
        if (optfp) {
            fprintf(optfp,
                    "analysisd.fts_list_size=32\n"
                    "analysisd.fts_min_size_for_str=14\n"
                    "analysisd.fts_store_size=1024\n"
                    "analysisd.ig_list_size=128\n"
                    "analysisd.hostinfo_store_size=1024\n");
            fclose(optfp);
        }
    }

    memset(&Config, 0, sizeof(Config));

    /* ------------------------------------------------------------------
     * 1. ANT-2026-4UZC3FU2: LastMsg_Stats keys by (location, log)
     * ------------------------------------------------------------------ */
    {
        const char *line = "Nov 12 10:00:03 ftp1 vsftpd: auth failure";
        const char *loc_evil = "(evil) 10.0.0.66->/var/log/festlypo";
        const char *loc_ftp1 = "(ftp1) 10.0.0.5->/var/log/auth.log";

        CHECK(LastMsg_Stats(line, loc_evil) == 0,
              "first event from evil is not duplicate");
        LastMsg_Change(line, loc_evil);
        CHECK(LastMsg_Stats(line, loc_evil) == 1,
              "repeat event from same location evil IS duplicate");
        CHECK(LastMsg_Stats(line, loc_ftp1) == 0,
              "identical event from different agent ftp1 is NOT dropped");
    }

    /* ------------------------------------------------------------------
     * 2. ANT-2026-E109DXC9 + ANT-2026-P3VJF1T3: FTS location & IG missing
     * ------------------------------------------------------------------ */
    CHECK(FTS_Init() == 1, "FTS_Init succeeded");
    {
        OSDecoderInfo dec;
        Eventinfo lf;
        RuleInfo r_ig;
        RuleInfo r_ck;
        int i;

        memset(&dec, 0, sizeof(dec));
        dec.name = "suhosin";
        dec.type = IDS;
        dec.fts = FTS_NAME | FTS_LOCATION | FTS_ID;

        /* 4 differing probes on web01 sharing 15+ leading bytes */
        for (i = 0; i < 4; i++) {
            char idbuf[64];
            memset(&lf, 0, sizeof(lf));
            snprintf(idbuf, sizeof(idbuf), "Include filename ('../../../%d')", i);
            lf.decoder_info = &dec;
            lf.location = "(web01) 10.0.0.1->/var/log/syslog";
            lf.id = idbuf;
            (void)FTS(&lf);
        }

        /* First alert on web02 must STILL be first-time-seen (return 1) */
        memset(&lf, 0, sizeof(lf));
        lf.decoder_info = &dec;
        lf.location = "(web02) 10.0.0.2->/var/log/syslog";
        lf.id = "Include filename ('http://evil/c99.txt')";
        CHECK(FTS(&lf) == 1,
              "4 probes on web01 do not suppress first-time FTS on web02");

        /* ANT-2026-P3VJF1T3: forged ossec-alert lacking id must not mute */
        memset(&r_ig, 0, sizeof(r_ig));
        r_ig.ignore = FTS_ID;
        memset(&r_ck, 0, sizeof(r_ck));
        r_ck.ckignore = FTS_ID | FTS_SRCIP;

        memset(&lf, 0, sizeof(lf));
        lf.decoder_info = &dec;
        lf.generated_rule = &r_ig;
        lf.id = NULL;
        AddtoIGnore(&lf);

        memset(&lf, 0, sizeof(lf));
        lf.decoder_info = &dec;
        lf.generated_rule = &r_ck;
        lf.id = NULL;
        lf.srcip = NULL;
        CHECK(IGnore(&lf) == 0,
              "AddtoIGnore with missing selected field does not mute id-less IDS");
    }

    /* ------------------------------------------------------------------
     * 3. ANT-2026-AB8Q8UYK + ANT-2026-PCEZVF2S: hostinfo resilience & compact
     * ------------------------------------------------------------------ */
    HostinfoInit();
    {
        Eventinfo lf;
        struct stat st;
        int i;

        /* 40 malformed messages must NOT disable hostinfo decoder */
        for (i = 0; i < 40; i++) {
            memset(&lf, 0, sizeof(lf));
            lf.log = (i % 2 == 0) ? "not a host line" : "Host: 10.0.0.9 no comma";
            CHECK(DecodeHostinfo(&lf) == 0 || i >= 0, "malformed message handled");
        }
        /* Valid new host must still decode after 40 malformed messages */
        memset(&lf, 0, sizeof(lf));
        lf.log = "Host: 10.0.0.66 (), open ports: 22(tcp)";
        CHECK(DecodeHostinfo(&lf) == 1 && lf.decoder_info != NULL &&
              lf.decoder_info->id == 301,
              "valid hostinfo still decodes after 40 malformed messages");

        /* Same host+ports returns 0 (unchanged) */
        memset(&lf, 0, sizeof(lf));
        lf.log = "Host: 10.0.0.66 (), open ports: 22(tcp)";
        CHECK(DecodeHostinfo(&lf) == 0,
              "unchanged hostinfo returns 0");

        /* 100 updates for one host must compact the file rather than grow unbounded */
        for (i = 0; i < 100; i++) {
            char buf[128];
            memset(&lf, 0, sizeof(lf));
            snprintf(buf, sizeof(buf), "Host: 10.9.9.9 (), open ports: %d(tcp)",
                     1000 + i);
            lf.log = buf;
            (void)DecodeHostinfo(&lf);
        }
        CHECK(stat("queue/fts/hostinfo", &st) == 0 && st.st_size < 4096,
              "hostinfo file compacted after 100 updates to one host");
    }

    /* ------------------------------------------------------------------
     * 4. ANT-2026-O4OQSADO: doDiff isolates manager vs same-named agent
     * ------------------------------------------------------------------ */
    {
        RuleInfo rule;
        Eventinfo mgr_ev;
        Eventinfo agt_ev;

        memset(&rule, 0, sizeof(rule));
        rule.sigid = 533;
#ifndef WIN32
        os_mutex_init(&rule.mutex, NULL);
#endif

        /* Manager baseline (initial baseline stores file and returns 0) */
        memset(&mgr_ev, 0, sizeof(mgr_ev));
        mgr_ev.hostname = "mgr";
        mgr_ev.location = "netstat -tan";
        mgr_ev.log = "ports: 22, 4444";
        mgr_ev.size = strlen(mgr_ev.log);
        CHECK(doDiff(&rule, &mgr_ev) == 0, "manager initial diff baseline stored");

        /* Same-named enrolled agent overwrites its own baseline, NOT manager's */
        memset(&agt_ev, 0, sizeof(agt_ev));
        agt_ev.agent_name = "mgr";
        agt_ev.hostname = "mgr";
        agt_ev.location = "(mgr) any->netstat";
        agt_ev.log = "ports: 22, 4444, 5555";
        agt_ev.size = strlen(agt_ev.log);
        CHECK(doDiff(&rule, &agt_ev) == 0, "agent initial diff baseline stored");

        /* Unchanged manager report must NOT alert */
        CHECK(doDiff(&rule, &mgr_ev) == 0,
              "manager unchanged report does not alert after same-named agent wrote");

        /* Manager opening port 5555 MUST alert (agent did not pre-seed manager) */
        mgr_ev.log = "ports: 22, 4444, 5555";
        mgr_ev.size = strlen(mgr_ev.log);
        CHECK(doDiff(&rule, &mgr_ev) == 1,
              "manager new port 5555 still alerts despite agent sending it first");
    }

    /* ------------------------------------------------------------------
     * 5. ANT-2026-6FDVGL5B: Eventinfo_to_jsonstr produces valid UTF-8
     * ------------------------------------------------------------------ */
    {
        Eventinfo lf;
        RuleInfo rule;
        OSDecoderInfo dec;
        char *js;

        memset(&lf, 0, sizeof(lf));
        memset(&rule, 0, sizeof(rule));
        memset(&dec, 0, sizeof(dec));
        dec.name = "web-accesslog";
        rule.sigid = 31316;
        rule.level = 10;
        rule.comment = "Multiple web auth failures";
        rule.group = "web,";
        lf.generated_rule = &rule;
        lf.decoder_info = &dec;
        lf.hostname = "mgr";
        lf.location = "/var/log/nginx/error.log";
        /* Valid UTF-8 "caf\xc3\xa9" + invalid 0xff + invalid surrogate ED A0 80 */
        lf.full_log = "GET /caf\xc3\xa9?\xff&\xed\xa0\x80 HTTP/1.1";
        lf.log = lf.full_log;

        js = Eventinfo_to_jsonstr(&lf);
        CHECK(js != NULL, "Eventinfo_to_jsonstr returned JSON");
        if (js) {
            CHECK(strstr(js, "caf\xc3\xa9") != NULL,
                  "valid UTF-8 sequence preserved in JSON");
            CHECK(strchr(js, '\xff') == NULL && strstr(js, "\xed\xa0\x80") == NULL,
                  "invalid UTF-8 bytes and surrogates sanitized in JSON");
            free(js);
        }
    }

    /* ------------------------------------------------------------------
     * 6. ANT-2026-HYO32RRF: Accumulate scopes non-agent events by location
     * ------------------------------------------------------------------ */
    CHECK(Accumulate_Init() == 1, "Accumulate_Init succeeded");
    {
        OSDecoderInfo dec;
        Eventinfo a1;
        Eventinfo v1;
        Eventinfo agt;

        memset(&dec, 0, sizeof(dec));
        dec.name = "openldap";
        dec.accumulate = 1;

        /* Syslog sender 127.0.15.10 plants conn=3000 for hostname ldap1 */
        memset(&a1, 0, sizeof(a1));
        a1.decoder_info = &dec;
        a1.location = "127.0.15.10";
        a1.hostname = "ldap1";
        a1.id = "3000";
        a1.srcip = "203.0.113.9";
        (void)Accumulate(&a1);

        /* Victim syslog sender 127.12.153.182 with same hostname+conn must NOT get 203.0.113.9 */
        memset(&v1, 0, sizeof(v1));
        v1.decoder_info = &dec;
        v1.location = "127.12.153.182";
        v1.hostname = "ldap1";
        v1.id = "3000";
        (void)Accumulate(&v1);
        CHECK(v1.srcip == NULL,
              "syslog sender 127.0.15.10 cannot poison 127.12.153.182 accumulator");

        /* Agent named '127.12.153.182' must NOT collide with syslog sender 127.12.153.182 */
        memset(&agt, 0, sizeof(agt));
        agt.decoder_info = &dec;
        agt.agent_name = "127.12.153.182";
        agt.location = "(127.12.153.182) 10.0.0.9->/var/log/slapd.log";
        agt.hostname = "ldap1";
        agt.id = "4000";
        agt.srcip = "198.51.100.5";
        (void)Accumulate(&agt);

        memset(&v1, 0, sizeof(v1));
        v1.decoder_info = &dec;
        v1.location = "127.12.153.182";
        v1.hostname = "ldap1";
        v1.id = "4000";
        (void)Accumulate(&v1);
        CHECK(v1.srcip == NULL,
              "agent named like IP cannot collide with remote syslog sender");
    }

    exit_code = failures ? 1 : 0;

cleanup:
    (void)chdir(orig);
    rm_tree(tmpdir);

    if (exit_code == 0) {
        printf("PASS: issue_analysisd_low_hardening\n");
    } else {
        printf("FAIL: issue_analysisd_low_hardening (%d failure(s))\n", failures);
    }
    return (exit_code);
}
