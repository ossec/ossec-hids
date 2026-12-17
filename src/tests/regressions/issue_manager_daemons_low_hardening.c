/* Regression suite for Manager & Support Daemons Low hardening batch:
 * - ANT-2026-ZXG2POO3: ossec-maild Subject CRLF preservation (115/116/117/126 chars)
 * - ANT-2026-LSDKP724: ossec-maild MAIL_MSG_REFUSED + OS_RequeueMailBatch FIFO order
 * - ANT-2026-AG6WLF3P: ossec-maild mail_subject_start() authenticated agent
 * - ANT-2026-M98UL20X: analysisd cleanevent agent filename '->' & ASL Host validation
 * - ANT-2026-1SPTWHEW: ossec-dbd location.name capped to VARCHAR(128)
 * - ANT-2026-0KJ6QZN2: ossec-dbd location_hash bounded flush
 * - ANT-2026-FEVHFLHS: ossec-dbd location(server_id, name) index in schemas/upgrades/spec
 * - ANT-2026-SMTULW5O: OS_WriteKeyEntry() ENOSPC/EFBIG rollback via ftruncate
 * - ANT-2026-7H490OG8: ossec-execd filename-only dup check & ExecdRepeatedKey
 * - ANT-2026-JTORBUCS: ossec-monitord OS_CompressLog() keeps log on compression failure
 * - ANT-2026-80ZCP6U9: rootcheck dynamic NULL-terminated alert_msg + per-owner cap
 */

#include "shared.h"
#include "os_maild/maild.h"
#include "os_maild/mail_list.h"
#include "os_maild/mail_utils.h"
#include "os_execd/execd.h"
#include "monitord/monitord.h"
#include "rootcheck/rootcheck.h"
#include "addagent/manage_agents.h"
#include "os_dbd/dbd.h"
#undef SYSLOG
#include "analysisd/eventinfo.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

/* Symbols required by linked modules */
int repeated_offenders_timeout[] = { 10, 30, 0 };
monitor_config mond;
rkconfig rootcheck;
int rk_notify_count = 0;

/* Stubs for rootcheck */
int notify_rk(int rk_type, const char *msg)
{
    (void)rk_type;
    (void)msg;
    rk_notify_count++;
    return (0);
}

/* Stubs for os_dbd */
static char last_select_sql[OS_SIZE_8192 + 1];
static int db_select_calls = 0;
static int db_insert_calls = 0;
static int db_next_loc_id = 1;

static int stub_query_insert(void *db_conn, const char *query)
{
    (void)db_conn;
    (void)query;
    db_insert_calls++;
    return (1);
}

static int stub_query_select(void *db_conn, const char *query)
{
    (void)db_conn;
    db_select_calls++;
    snprintf(last_select_sql, sizeof(last_select_sql), "%s", query ? query : "");
    return (db_next_loc_id++);
}

/* Stub for cleanevent.c */
int OS_CleanMSG(char *msg, Eventinfo *lf);
__thread int __crt_hour = 0;
__thread int __crt_wday = 0;
__thread time_t c_time = 0;
char __shost[512] = "manager";
OSList *OS_GetListByType(void) { return NULL; }

static int failures = 0;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL: %s\n", (msg)); \
        failures++; \
    } \
} while (0)

/* -------------------------------------------------------------------------
 * 1. ANT-2026-ZXG2POO3: Subject CRLF preserved for 115/116/117/126-char subjects
 * ------------------------------------------------------------------------- */
static void test_maild_subject_crlf(void)
{
    static const size_t lens[] = { 115, 116, 117, 126 };
    size_t i;
    char tmpdir[] = "/tmp/ossec-mdlow-XXXXXX";
    char outpath[256];
    char cmd[320];

    if (!mkdtemp(tmpdir)) {
        CHECK(0, "ZXG2POO3: mkdtemp");
        return;
    }

    for (i = 0; i < sizeof(lens) / sizeof(lens[0]); i++) {
        MailConfig mc;
        MailNode *node;
        MailMsg *m;
        struct tm tm_now;
        time_t t = time(NULL);
        char *to_list[2] = { "ops@example.com", NULL };
        FILE *fp;
        char buf[4096];
        size_t n;
        char *subj_line;
        char *eol;

        snprintf(outpath, sizeof(outpath), "%s/mail-%zu.txt", tmpdir, lens[i]);
        snprintf(cmd, sizeof(cmd), "/bin/sh -c 'cat > %s'", outpath);

        memset(&mc, 0, sizeof(mc));
        mc.smtpserver = cmd;
        mc.from = "ossec@example.com";
        mc.to = to_list;

        os_calloc(1, sizeof(MailMsg), m);
        os_calloc(lens[i] + 1, 1, m->subject);
        memset(m->subject, 'X', lens[i]);
        m->subject[lens[i]] = '\0';
        os_strdup("Alert body\r\n", m->body);
        m->level = 12;

        os_calloc(1, sizeof(MailNode), node);
        node->mail = m;
        node->next = NULL;

        localtime_r(&t, &tm_now);
        CHECK(OS_Sendmail(&mc, &tm_now, node, NULL, m->subject, m->level) == 0,
              "ZXG2POO3: OS_Sendmail via pipe succeeds");
        OS_FreeMailBatch(node);

        fp = fopen(outpath, "rb");
        CHECK(fp != NULL, "ZXG2POO3: output mail written");
        if (fp) {
            n = fread(buf, 1, sizeof(buf) - 1, fp);
            buf[n] = '\0';
            fclose(fp);
            subj_line = strstr(buf, "Subject: ");
            CHECK(subj_line != NULL, "ZXG2POO3: Subject header present");
            if (subj_line) {
                eol = strstr(subj_line, "\r\n");
                CHECK(eol != NULL && strstr(subj_line, "\r\r\n") == NULL,
                      "ZXG2POO3: Subject ends with clean CRLF (no bare CR)");
                CHECK(eol != NULL && (size_t)(eol - (subj_line + 9)) == lens[i],
                      "ZXG2POO3: Subject not truncated");
            }
        }
        unlink(outpath);
    }
    rmdir(tmpdir);
}

/* -------------------------------------------------------------------------
 * 2. ANT-2026-LSDKP724: OS_RequeueMailBatch FIFO order
 * ------------------------------------------------------------------------- */
static void test_mail_requeue_fifo(void)
{
    MailMsg *m1, *m2, *m3;
    MailNode *b1, *b2;

    OS_CreateMailList(10);

    os_calloc(1, sizeof(MailMsg), m1);
    os_strdup("oldest", m1->subject);
    os_strdup("b1", m1->body);
    OS_AddMailtoList(m1);

    b1 = OS_DrainMailList();
    CHECK(b1 != NULL && strcmp(b1->mail->subject, "oldest") == 0,
          "LSDKP724: drained oldest alert");

    /* New alert arrives while b1 is being sent */
    os_calloc(1, sizeof(MailMsg), m2);
    os_strdup("newer", m2->subject);
    os_strdup("b2", m2->body);
    OS_AddMailtoList(m2);

    os_calloc(1, sizeof(MailMsg), m3);
    os_strdup("newest", m3->subject);
    os_strdup("b3", m3->body);
    OS_AddMailtoList(m3);

    /* Requeue b1: must be placed at the oldest end so oldest drains first */
    OS_MailListLock();
    OS_RequeueMailBatch(b1);
    OS_MailListUnlock();

    b2 = OS_DrainMailList();
    CHECK(b2 != NULL && b2->next != NULL && b2->next->next != NULL,
          "LSDKP724: all 3 alerts present after requeue");
    if (b2 && b2->next && b2->next->next) {
        CHECK(strcmp(b2->mail->subject, "oldest") == 0,
              "LSDKP724: requeued batch drains first (oldest)");
        CHECK(strcmp(b2->next->mail->subject, "newer") == 0,
              "LSDKP724: second alert preserves order");
        CHECK(strcmp(b2->next->next->mail->subject, "newest") == 0,
              "LSDKP724: newest alert drains last");
    }
    OS_FreeMailBatch(b2);
}

/* -------------------------------------------------------------------------
 * 3. ANT-2026-AG6WLF3P: mail_subject_start() authenticated agent
 * ------------------------------------------------------------------------- */
static void test_mail_subject_start(void)
{
    char loc1[] = "dc01->(db01) any->/var/log/auth.log";
    char loc2[] = "(db01) any->(dc01) any->/var/log/auth.log";
    char loc3[] = "manager->/var/log/auth.log";
    char *start;
    char *cut;

    start = mail_subject_start(loc1);
    cut = mail_subject_host_cut(start);
    CHECK(strcmp(start, "(db01) any") == 0,
          "AG6WLF3P: subject uses authenticated (db01) any instead of forged dc01");
    mail_subject_host_restore(cut);

    start = mail_subject_start(loc2);
    cut = mail_subject_host_cut(start);
    CHECK(strcmp(start, "(db01) any") == 0,
          "AG6WLF3P: file containing ->(dc01) does not trick mail_subject_start");
    mail_subject_host_restore(cut);

    start = mail_subject_start(loc3);
    cut = mail_subject_host_cut(start);
    CHECK(strcmp(start, "manager") == 0,
          "AG6WLF3P: non-agent location unchanged");
    mail_subject_host_restore(cut);
}

/* -------------------------------------------------------------------------
 * 4. ANT-2026-M98UL20X: cleanevent neutralizes '->' in agent file & ASL Host
 * ------------------------------------------------------------------------- */
static void test_cleanevent_location_spoof(void)
{
    Eventinfo lf;
    char msg1[512];
    char msg2[512];

    memset(&lf, 0, sizeof(lf));
    snprintf(msg1, sizeof(msg1),
             "1:(db01) any->/var/log/(dc01) any->/var/log/auth.log:"
             "Oct 12 10:00:00 db01 sshd[10]: test");
    CHECK(OS_CleanMSG(msg1, &lf) == 0,
          "M98UL20X: clean agent message with -> in filename");
    CHECK(lf.location != NULL && strstr(lf.location, "(dc01) any->") == NULL,
          "M98UL20X: '->' in agent filename neutralized");
    free(lf.location);
    free(lf.full_log);
    if (lf.flags & EF_FREE_HNAME) {
        free(lf.hostname);
    }
    if (lf.flags & EF_FREE_AGENT_NAME) {
        free(lf.agent_name);
    }

    memset(&lf, 0, sizeof(lf));
    snprintf(msg2, sizeof(msg2),
             "1:(db01) any->/var/log/system.log:"
             "[Time 2006.12.28 15:53:55 UTC] [Facility auth] [Sender sshd] "
             "[PID 483] [Message test] [Level 3] [Host dc01->(dc01) any->/x]");
    CHECK(OS_CleanMSG(msg2, &lf) == 0,
          "M98UL20X: clean ASL message with spoofed Host");
    CHECK(lf.hostname != NULL && strcmp(lf.hostname, "db01") == 0,
          "M98UL20X/AG6WLF3P: invalid ASL Host rejected and fell back to agent name");
    free(lf.location);
    free(lf.full_log);
    if (lf.flags & EF_FREE_HNAME) {
        free(lf.hostname);
    }
    if (lf.flags & EF_FREE_AGENT_NAME) {
        free(lf.agent_name);
    }
}

/* -------------------------------------------------------------------------
 * 5 & 6. ANT-2026-1SPTWHEW & ANT-2026-0KJ6QZN2: ossec-dbd cap + bounded cache
 * ------------------------------------------------------------------------- */
static void test_dbd_location_cap_and_bound(void)
{
    DBConfig dbc;
    alert_data al;
    char *logs[2] = { "sample log line", NULL };
    char long_loc[1024];
    int i;
    unsigned int entries = 0;
    unsigned int row;

    osdb_query_insert = stub_query_insert;
    osdb_query_select = stub_query_select;

    memset(&dbc, 0, sizeof(dbc));
    dbc.server_id = 1;
    dbc.conn = (void *)1;
    dbc.location_hash = OSHash_Create();

    /* 1000-char location must be capped to 128 chars so SQL closes its quote */
    memset(long_loc, 'h', 1000);
    long_loc[1000] = '\0';

    memset(&al, 0, sizeof(al));
    al.location = long_loc;
    al.log = logs;
    al.rule = 5710;
    al.level = 5;
    al.alertid = "1700000000.1";

    CHECK(OS_Alert_InsertDB(&al, &dbc) == 1,
          "1SPTWHEW: long location insert succeeds");
    CHECK(strlen(long_loc) == 128,
          "1SPTWHEW: location capped to VARCHAR(128)");
    CHECK(strstr(last_select_sql, "LIMIT 1") != NULL,
          "1SPTWHEW: SELECT query is complete and not truncated");

    /* Insert 100 distinct locations with MAX_CACHED_LOCATIONS=32 -> must flush */
    for (i = 0; i < 100; i++) {
        char loc_buf[64];
        snprintf(loc_buf, sizeof(loc_buf), "host-%d->10.0.0.1", i);
        al.location = loc_buf;
        CHECK(OS_Alert_InsertDB(&al, &dbc) == 1,
              "0KJ6QZN2: unique location insert succeeds");
    }

    for (row = 0; row <= dbc.location_hash->rows; row++) {
        OSHashNode *n = dbc.location_hash->table[row];
        while (n) {
            entries++;
            free(n->data);
            n = n->next;
        }
    }
    CHECK(entries <= 32,
          "0KJ6QZN2: location_hash stayed within MAX_CACHED_LOCATIONS bound");
    OSHash_Free(dbc.location_hash);
}

/* -------------------------------------------------------------------------
 * 7. ANT-2026-FEVHFLHS: schema & upgrade index check
 * ------------------------------------------------------------------------- */
static int file_contains(const char *path, const char *needle)
{
    FILE *fp = fopen(path, "r");
    char buf[8192];
    size_t n;

    if (!fp) {
        return 0;
    }
    n = fread(buf, 1, sizeof(buf) - 1, fp);
    buf[n] = '\0';
    fclose(fp);
    return strstr(buf, needle) != NULL;
}

static void test_dbd_schema_indexes(void)
{
    CHECK(file_contains("os_dbd/mysql.schema", "location_server_name (server_id, name)"),
          "FEVHFLHS: mysql.schema indexes location(server_id, name)");
    CHECK(file_contains("os_dbd/postgresql.schema", "location_server_name ON location (server_id, name)"),
          "FEVHFLHS: postgresql.schema indexes location(server_id, name)");
    CHECK(file_contains("os_dbd/upgrade-location-index-mysql.sql", "location_server_name"),
          "FEVHFLHS: MySQL upgrade script present");
    CHECK(file_contains("os_dbd/upgrade-location-index-postgresql.sql", "location_server_name"),
          "FEVHFLHS: PostgreSQL upgrade script present");
}

/* -------------------------------------------------------------------------
 * 8. ANT-2026-SMTULW5O: OS_WriteKeyEntry() rolls back partial write on EFBIG
 * ------------------------------------------------------------------------- */
static void test_write_key_entry_rollback(void)
{
    char path[] = "/tmp/ossec-keys-XXXXXX";
    int fd = mkstemp(path);
    struct stat st;
    pid_t pid;
    int status = 0;

    CHECK(fd >= 0, "SMTULW5O: mkstemp");
    if (fd < 0) {
        return;
    }
    /* Seed 40 bytes */
    CHECK(write(fd, "001 web01 any 1234567890123456789012345\n", 40) == 40,
          "SMTULW5O: seed initial key");
    close(fd);

    /* Run write in a child with RLIMIT_FSIZE = 56 bytes (causes partial write) */
    pid = fork();
    if (pid == 0) {
        struct rlimit rl;
        signal(SIGXFSZ, SIG_IGN);
        rl.rlim_cur = 56;
        rl.rlim_max = 56;
        setrlimit(RLIMIT_FSIZE, &rl);
        if (OS_WriteKeyEntry(path, "002 web02 any aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") == 0) {
            _exit(2);
        }
        _exit(0);
    }
    waitpid(pid, &status, 0);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0,
          "SMTULW5O: OS_WriteKeyEntry returns error on RLIMIT_FSIZE");
    CHECK(stat(path, &st) == 0 && st.st_size == 40,
          "SMTULW5O: partial entry rolled back to exact original size (40 bytes)");
    unlink(path);
}

/* -------------------------------------------------------------------------
 * 9. ANT-2026-7H490OG8: execd filename-only dup check
 * ------------------------------------------------------------------------- */
static void test_execd_filename_dup(void)
{
    OSList *list = OSList_Create();
    timeout_data *entry;
    char *cmd_a[] = { "/bin/handle-file.sh", "delete", "-", "-", "1.1", "554", "syscheck", "/srv/decoy.txt", NULL };
    char *cmd_b[] = { "/bin/handle-file.sh", "add", "-", "-", "1.2", "554", "syscheck", "/srv/webshell.php", NULL };
    char *cmd_a2[] = { "/bin/handle-file.sh", "add", "-", "-", "1.3", "554", "syscheck", "/srv/decoy.txt", NULL };
    char *cmd_a_other_agent[] = { "/bin/handle-file.sh", "add", "-", "-", "1.4", "554", "(web2)", "any->syscheck", "/srv/decoy.txt", NULL };
    char **dup_cmd;
    char rkey1[256], rkey2[256];
    int i;

    os_calloc(9, sizeof(char *), dup_cmd);
    for (i = 0; i < 8; i++) {
        os_strdup(cmd_a[i], dup_cmd[i]);
    }
    os_calloc(1, sizeof(timeout_data), entry);
    entry->command = dup_cmd;
    entry->time_of_addition = time(NULL);
    entry->time_to_block = 60;
    OSList_AddData(list, entry);

    CHECK(ExecdTimeoutDupCheck(list, cmd_b, 60, time(NULL), NULL, NULL) == 0,
          "7H490OG8: different filename is NOT dropped as duplicate");
    CHECK(ExecdTimeoutDupCheck(list, cmd_a_other_agent, 60, time(NULL), NULL, NULL) == 0,
          "7H490OG8: same filename on different agent location is NOT dropped");
    CHECK(ExecdTimeoutDupCheck(list, cmd_a2, 60, time(NULL), NULL, NULL) == 1,
          "7H490OG8: same filename & location IS deduplicated");

    ExecdRepeatedKey(rkey1, sizeof(rkey1), cmd_a);
    ExecdRepeatedKey(rkey2, sizeof(rkey2), cmd_b);
    CHECK(strcmp(rkey1, rkey2) != 0,
          "7H490OG8: repeated-offender keys differ per filename");

    /* Cleanup */
    OSList_DeleteThisNode(list, OSList_GetFirstNode(list));
    FreeTimeoutEntry(entry);
    free(list);
}

/* -------------------------------------------------------------------------
 * 10. ANT-2026-JTORBUCS: OS_CompressLog() keeps original on failure
 * ------------------------------------------------------------------------- */
static void test_monitord_compress_failure(void)
{
    char tmpdir[] = "/tmp/ossec-comp-XXXXXX";
    char logpath[256];
    char gzpath[272];
    FILE *fp;
    struct stat st;
    pid_t pid;
    int status = 0;
    int i;

    if (!mkdtemp(tmpdir)) {
        CHECK(0, "JTORBUCS: mkdtemp");
        return;
    }

    mond.compress = 1;

    /* Small log (4KB): gzwrite buffers everything, only gzclose() fails */
    snprintf(logpath, sizeof(logpath), "%s/small.log", tmpdir);
    snprintf(gzpath, sizeof(gzpath), "%s.gz", logpath);
    fp = fopen(logpath, "w");
    for (i = 0; i < 400; i++) {
        fprintf(fp, "alert %04d\n", i);
    }
    fclose(fp);

    pid = fork();
    if (pid == 0) {
        struct rlimit rl;
        signal(SIGXFSZ, SIG_IGN);
        rl.rlim_cur = 10;
        rl.rlim_max = 10;
        setrlimit(RLIMIT_FSIZE, &rl);
        OS_CompressLog(logpath);
        _exit(0);
    }
    waitpid(pid, &status, 0);
    CHECK(stat(logpath, &st) == 0 && st.st_size > 0,
          "JTORBUCS: original small log preserved when gzclose fails");
    CHECK(stat(gzpath, &st) != 0,
          "JTORBUCS: incomplete .gz removed on failure");

    /* Normal compression succeeds and removes uncompressed original */
    OS_CompressLog(logpath);
    CHECK(stat(logpath, &st) != 0,
          "JTORBUCS: original removed on successful compression");
    CHECK(stat(gzpath, &st) == 0 && st.st_size > 0,
          "JTORBUCS: valid .gz produced on success");

    unlink(gzpath);
    unlink(logpath);
    rmdir(tmpdir);
}

/* -------------------------------------------------------------------------
 * 11. ANT-2026-80ZCP6U9: rootcheck dynamic alert_msg + per-owner cap
 * ------------------------------------------------------------------------- */
static void test_rootcheck_alert_cap(void)
{
    char tmpdir[] = "/tmp/ossec-rkcap-XXXXXX";
    char fpath[256];
    int i;
    int count = 0;
    int has_omitted = 0;

    if (!mkdtemp(tmpdir)) {
        CHECK(0, "80ZCP6U9: mkdtemp");
        return;
    }

    memset(&rootcheck, 0, sizeof(rootcheck));
    rk_alert_clear();

    /* Create 25 matching files (compiled with -DRK_MAX_ALERTS_PER_OWNER=16) */
    for (i = 0; i < 25; i++) {
        FILE *fp;
        snprintf(fpath, sizeof(fpath), "%s/decoy_%02d.php", tmpdir, i);
        fp = fopen(fpath, "w");
        if (fp) {
            fputs("<?php eval(base64_decode($_POST['x'])); ?>\n", fp);
            fclose(fp);
        }
        (void)rk_check_file(fpath, "r:eval\\(base64_decode");
    }

    CHECK(rootcheck.alert_msg != NULL, "80ZCP6U9: alert_msg allocated");
    if (rootcheck.alert_msg) {
        while (rootcheck.alert_msg[count]) {
            if (strstr(rootcheck.alert_msg[count], "omitted") != NULL) {
                has_omitted = 1;
            }
            count++;
        }
    }
    /* 16 findings + 1 omission notice = 17, and NULL-terminated */
    CHECK(count == 17, "80ZCP6U9: per-owner cap enforced at 16 + 1 notice");
    CHECK(has_omitted == 1, "80ZCP6U9: omission notice emitted when owner cap reached");

    rk_alert_clear();
    CHECK(rootcheck.alert_msg[0] == NULL, "80ZCP6U9: rk_alert_clear empties list");

    for (i = 0; i < 25; i++) {
        snprintf(fpath, sizeof(fpath), "%s/decoy_%02d.php", tmpdir, i);
        unlink(fpath);
    }
    rmdir(tmpdir);
}

int main(void)
{
    printf("Manager & Support Daemons Low hardening regression suite\n");

    test_maild_subject_crlf();
    test_mail_requeue_fifo();
    test_mail_subject_start();
    test_cleanevent_location_spoof();
    test_dbd_location_cap_and_bound();
    test_dbd_schema_indexes();
    test_write_key_entry_rollback();
    test_execd_filename_dup();
    test_monitord_compress_failure();
    test_rootcheck_alert_cap();

    if (failures) {
        printf("FAIL: %d check(s) failed\n", failures);
        return 1;
    }
    printf("ok\n");
    return 0;
}
