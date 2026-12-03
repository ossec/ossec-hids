/*
 * analysisd: what a rootcheck event costs must not depend on how many entries
 * the same agent stored before.
 *
 * Pre-fix, DecodeRootcheck() looked every event up by reading the agent's
 * database from its first line and appended each unknown event, with no limit
 * on the file. An agent that had stored 59 MB made each of its later events
 * cost a read of the whole file, with the rootcheck locks held, and the
 * findings of the other agents were dropped from the full decode queue.
 *
 * Now an entry is looked up in a per-agent index and the database stops
 * taking entries at RK_DB_MAX_SIZE (set to 256 kB for this test).
 *
 * Build (from src/ after make TARGET=server):
 *   make -f tests/regressions/Makefile issue_rootcheck_db_index
 */

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>

#include "shared.h"
#include "eventinfo.h"
#include "config.h"

#ifndef RK_DB_MAX_SIZE
#define RK_DB_MAX_SIZE (256 * 1024)
#endif

const char *__local_name = "issue-rootcheck-db-index";

_Config Config;

int getDecoderfromlist(const char *name)
{
    (void)name;
    return (1);
}

void RootcheckInit(void);
int DecodeRootcheck(Eventinfo *lf);

#define AGENT1 "(web01) 10.0.0.1->rootcheck"
#define AGENT2 "(web02) 10.0.0.2->rootcheck"
#define DB1 "queue/rootcheck/" AGENT1
#define DB2 "queue/rootcheck/" AGENT2
#define AGENT3 "(web03) 10.0.0.3->rootcheck"
#define DB3 "queue/rootcheck/" AGENT3
#define AGENT4 "(web04) 10.0.0.4->rootcheck"
#define DB4 "queue/rootcheck/" AGENT4
#define AGENT5 "(web05) 10.0.0.5->rootcheck"
#define DB5 "queue/rootcheck/" AGENT5
#define AGENT6 "(web06) 10.0.0.6->rootcheck"
#define DB6 "queue/rootcheck/" AGENT6
#define AGENT7 "(web07) 10.0.0.7->rootcheck"
#define DB7 "queue/rootcheck/" AGENT7

static int failures;

#define CHECK(cond, msg) do { \
        if (cond) { printf("  ok:   %s\n", msg); } \
        else { printf("  FAIL: %s\n", msg); failures++; } \
    } while (0)

enum { RK_ERROR, RK_KNOWN, RK_NEW };

/* One rootcheck event, as the decode thread hands it over */
static int decode(const char *location, const char *log, time_t when)
{
    Eventinfo lf;
    int result;

    memset(&lf, 0, sizeof(lf));
    lf.location = (char *)location;
    lf.log = (char *)log;
    lf.time = when;

    if (DecodeRootcheck(&lf) != 1 || !lf.decoder_info) {
        result = RK_ERROR;
    } else {
        result = (lf.decoder_info->fts & FTS_DONE) ? RK_NEW : RK_KNOWN;
    }

    free(lf.filename);
    free(lf.md5_after);
    free(lf.sha1_after);
    free(lf.sha256_after);
    return (result);
}

static long file_size(const char *path)
{
    struct stat st;

    return (stat(path, &st) == 0 ? (long)st.st_size : -1);
}

/* How often the database holds this exact line */
static int count_line(const char *path, const char *line)
{
    static char buf[OS_MAXSTR + OS_SIZE_128];
    FILE *fp = fopen(path, "r");
    int n = 0;

    if (!fp) {
        return (-1);
    }
    while (fgets(buf, sizeof(buf), fp)) {
        buf[strcspn(buf, "\n")] = '\0';
        if (strcmp(buf, line) == 0) {
            n++;
        }
    }
    fclose(fp);
    return (n);
}

/* Bytes this process has read so far (Linux), or -1 */
static long long bytes_read(void)
{
    char buf[256];
    long long rchar = -1;
    FILE *fp = fopen("/proc/self/io", "r");

    if (!fp) {
        return (-1);
    }
    while (fgets(buf, sizeof(buf), fp)) {
        if (sscanf(buf, "rchar: %lld", &rchar) == 1) {
            break;
        }
    }
    fclose(fp);
    return (rchar);
}

static void test_new_and_known(void)
{
    const char *finding = "Rootkit 'Adore' detected by the presence of "
                          "file '/dev/.shit/red.tgz'.";
    char line[OS_SIZE_1024];
    long size;

    CHECK(decode(AGENT1, finding, 1700000000) == RK_NEW,
          "first time: new entry");
    snprintf(line, sizeof(line), "!1700000000!1700000000 %s", finding);
    CHECK(count_line(DB1, line) == 1, "new entry is stored");
    size = file_size(DB1);

    CHECK(decode(AGENT1, finding, 1700000999) == RK_KNOWN,
          "second time: known entry");
    snprintf(line, sizeof(line), "!1700000999!1700000000 %s", finding);
    CHECK(count_line(DB1, line) == 1 && file_size(DB1) == size,
          "known entry: last seen updated in place, first seen kept");
}

static void test_lookup_reads_nothing(void)
{
    char log[OS_SIZE_1024];
    long long before, after;
    long size;
    int i;
    int wrong = 0;

    /* About 200 kB of entries, then the one that is looked up: it is the
     * last line, so a lookup that reads the file reads all of it.
     */
    for (i = 0; i < 900; i++) {
        snprintf(log, sizeof(log), "Starting rootcheck scan %04d %0180d", i, 0);
        wrong += (decode(AGENT1, log, 1700001000) != RK_NEW);
    }
    wrong += (decode(AGENT1, "Ending rootcheck scan.", 1700001000) != RK_NEW);
    CHECK(wrong == 0, "901 distinct entries are new");
    size = file_size(DB1);

    before = bytes_read();
    for (i = 0; i < 500; i++) {
        wrong += (decode(AGENT1, "Ending rootcheck scan.", 1700002000 + i)
                  != RK_KNOWN);
    }
    after = bytes_read();

    CHECK(wrong == 0, "500 repeats of the last entry are known");
    CHECK(file_size(DB1) == size, "repeats do not grow the database");
    CHECK(count_line(DB1, "!1700002499!1700001000 Ending rootcheck scan.") == 1,
          "last repeat is the time stamp on disk");
    if (before < 0 || after < 0) {
        printf("  skip: no /proc/self/io, bytes read not measured\n");
    } else {
        printf("  info: database %ld bytes, 500 lookups read %lld bytes\n",
               size, after - before);
        /* Pre-fix: size per lookup. Now at most what stdio reads to get
         * to the line whose time stamp is updated, one block.
         */
        CHECK((after - before) / 500 < size / 10,
              "a lookup does not read the database");
    }
}

static void test_size_limit(void)
{
    char log[OS_SIZE_1024];
    int i;
    int wrong = 0;
    int again = 0;

    /* Four times what the database may hold */
    for (i = 0; i < 4 * RK_DB_MAX_SIZE / 256; i++) {
        snprintf(log, sizeof(log), "Starting rootcheck scan, more %05d %0220d",
                 i, 0);
        wrong += (decode(AGENT1, log, 1700005000) != RK_NEW);
    }
    CHECK(wrong == 0, "entries beyond the limit are still reported as new");
    printf("  info: database is %ld bytes, limit %d\n", file_size(DB1),
           RK_DB_MAX_SIZE);
    CHECK(file_size(DB1) > RK_DB_MAX_SIZE - 512 &&
          file_size(DB1) <= RK_DB_MAX_SIZE,
          "database is filled up to RK_DB_MAX_SIZE and not beyond");

    /* The last one did not fit: it is new again, as often as it comes */
    again += (decode(AGENT1, log, 1700005001) == RK_NEW);
    again += (decode(AGENT1, log, 1700005002) == RK_NEW);
    CHECK(again == 2, "an entry that was not stored stays new");
    CHECK(decode(AGENT1, "Ending rootcheck scan.", 1700005003) == RK_KNOWN,
          "stored entries are still known in a full database");
}

/* rootcheck_control -u empties the file analysisd has open */
static void test_emptied_database(void)
{
    const char *log = "Ending rootcheck scan.";

    CHECK(truncate(DB1, 0) == 0, "database emptied behind analysisd");
    CHECK(decode(AGENT1, log, 1700006000) == RK_NEW,
          "entry is new again after the database was emptied");
    CHECK(file_size(DB1) == (long)strlen(log) + 24 &&
          count_line(DB1, "!1700006000!1700006000 Ending rootcheck scan.") == 1,
          "emptied database holds exactly the new entry");
    CHECK(decode(AGENT1, log, 1700006001) == RK_KNOWN,
          "and the entry is known afterwards");
    CHECK(count_line(DB1, "!1700006001!1700006000 Ending rootcheck scan.") == 1,
          "with its time stamp updated at the new place");
}

/* The same with a database of two lines, all of it in one stdio buffer:
 * what the buffer still holds must not be taken for the file.
 */
static void test_emptied_small_database(void)
{
    const char *first = "Starting rootcheck scan.";
    const char *last = "Ending rootcheck scan.";

    CHECK(decode(AGENT3, first, 1700006500) == RK_NEW &&
          decode(AGENT3, last, 1700006500) == RK_NEW &&
          decode(AGENT3, last, 1700006501) == RK_KNOWN,
          "small database: two entries, the second one seen twice");
    CHECK(truncate(DB3, 0) == 0, "small database emptied behind analysisd");
    CHECK(decode(AGENT3, first, 1700006502) == RK_NEW,
          "entry is new again after the small database was emptied");
    CHECK(file_size(DB3) == (long)strlen(first) + 24,
          "emptied small database holds exactly the new entry");
}

/* And when the last thing done was reading it: an old format entry is
 * found in the index that was just built, and nothing is written.
 */
static void test_emptied_after_read(void)
{
    const char *last = "Ending rootcheck scan.";
    FILE *fp = fopen(DB4, "w");

    if (!fp) {
        CHECK(0, "write database of fourth agent");
        return;
    }
    fprintf(fp, "System Audit: old format entry.\n");
    fprintf(fp, "!1600000000!1500000000 %s\n", last);
    fclose(fp);

    CHECK(decode(AGENT4, "System Audit: old format entry.", 1700006600)
          == RK_KNOWN, "database read, nothing written");
    CHECK(truncate(DB4, 0) == 0, "database emptied after it was read");
    CHECK(decode(AGENT4, last, 1700006601) == RK_NEW,
          "entry is new again after the read database was emptied");
    CHECK(file_size(DB4) == (long)strlen(last) + 24 &&
          count_line(DB4, "!1700006601!1700006601 Ending rootcheck scan.") == 1,
          "emptied read database holds exactly the new entry");
}

/* A database that an earlier analysisd let grow beyond the limit: what lies
 * beyond it is not read. Uses a fresh agent (AGENT5) to exercise cold-start
 * indexing on the agent's first event.
 */
static void test_oversized_database(void)
{
    FILE *fp = fopen(DB5, "w");
    long long before, after;
    long size;
    int i;

    if (!fp) {
        CHECK(0, "write oversized database");
        return;
    }
    fprintf(fp, "!1600000000!1500000000 Starting rootcheck scan.\n");
    for (i = 0; i < 8 * RK_DB_MAX_SIZE / 256; i++) {
        fprintf(fp, "!1600000000!1500000000 Starting rootcheck scan, old %05d %0221d\n",
                i, 0);
    }
    fprintf(fp, "!1600000000!1500000000 Ending rootcheck scan.\n");
    fclose(fp);
    size = file_size(DB5);

    before = bytes_read();
    CHECK(decode(AGENT5, "Starting rootcheck scan.", 1700006700) == RK_KNOWN,
          "oversized database: entry below the limit is known");
    after = bytes_read();
    CHECK(decode(AGENT5, "Ending rootcheck scan.", 1700006700) == RK_NEW &&
          decode(AGENT5, "Ending rootcheck scan.", 1700006701) == RK_NEW,
          "oversized database: entry beyond the limit is reported as new");
    CHECK(file_size(DB5) == size, "oversized database does not grow");
    if (before >= 0 && after >= 0) {
        printf("  info: database %ld bytes, indexing it read %lld bytes\n",
               size, after - before);
        CHECK(after - before < 2 * RK_DB_MAX_SIZE,
              "oversized database is indexed up to the limit only");
    }
}

/* A database ending with an unterminated partial record (e.g. crash mid-write)
 * must truncate the incomplete tail so subsequent appends stay well-formed
 * across index rebuilds.
 */
static void test_incomplete_tail_recovery(void)
{
    const char *kept = "Starting rootcheck scan.";
    const char *added = "Ending rootcheck scan.";
    FILE *fp = fopen(DB6, "w");

    if (!fp) {
        CHECK(0, "write incomplete-tail database");
        return;
    }
    fprintf(fp, "!1600000000!1500000000 %s\n", kept);
    fprintf(fp, "!1600000000!1500000000 partial-without-newline");
    fclose(fp);

    CHECK(decode(AGENT6, added, 1700006800) == RK_NEW,
          "incomplete tail: new entry appended cleanly");
    CHECK(count_line(DB6, "!1700006800!1700006800 Ending rootcheck scan.") == 1,
          "incomplete tail: appended entry starts on its own line");
    CHECK(decode(AGENT6, kept, 1700006801) == RK_KNOWN,
          "incomplete tail: earlier complete entry remains known");
    CHECK(decode(AGENT6, added, 1700006802) == RK_KNOWN,
          "incomplete tail: appended entry is known");
}

static int find_open_fd_for_path(const char *path)
{
    struct stat target;
    struct stat st;
    int fd;

    if (stat(path, &target) != 0) {
        return (-1);
    }
    for (fd = 3; fd < 256; fd++) {
        if (fstat(fd, &st) == 0 &&
                st.st_dev == target.st_dev &&
                st.st_ino == target.st_ino) {
            return (fd);
        }
    }
    return (-1);
}

/* A read error during RK_BuildIndex() must discard the incomplete index and
 * fail without caching st_size, so the next event retries the rebuild instead
 * of treating existing findings as new and appending duplicates.
 */
static void test_rebuild_read_error_retries(void)
{
    const char *first = "Starting rootcheck scan.";
    const char *second = "Ending rootcheck scan.";
    FILE *fp;
    int db_fd;
    int saved_fd;
    int wonly_fd;
    long size_after_append;

    CHECK(decode(AGENT7, first, 1700008000) == RK_NEW,
          "read-error test: seed first entry");

    /* Grow DB7 in place so st_size != rk_agent_size forces RK_BuildIndex(). */
    fp = fopen(DB7, "a");
    if (!fp) {
        CHECK(0, "read-error test: open DB7 for append");
        return;
    }
    fprintf(fp, "!1600000000!1500000000 %s\n", second);
    fclose(fp);
    size_after_append = file_size(DB7);

    db_fd = find_open_fd_for_path(DB7);
    if (db_fd < 0) {
        CHECK(0, "read-error test: locate open DB7 fd");
        return;
    }

    saved_fd = dup(db_fd);
    wonly_fd = open(DB7, O_WRONLY);
    if (saved_fd < 0 || wonly_fd < 0 || dup2(wonly_fd, db_fd) < 0) {
        if (saved_fd >= 0) {
            close(saved_fd);
        }
        if (wonly_fd >= 0) {
            close(wonly_fd);
        }
        CHECK(0, "read-error test: inject write-only fd");
        return;
    }
    close(wonly_fd);

    /* fgets() fails with EBADF -> ferror(fp) set; rebuild must fail cleanly. */
    CHECK(decode(AGENT7, second, 1700008001) == RK_ERROR,
          "read error during index rebuild fails instead of caching partial index");

    /* Restore readable fd; next event must retry rebuild and recognize 'second'. */
    CHECK(dup2(saved_fd, db_fd) == db_fd, "read-error test: restore readable fd");
    close(saved_fd);

    CHECK(decode(AGENT7, second, 1700008002) == RK_KNOWN,
          "after read error clears, rebuild retries and finds existing entry");
    CHECK(file_size(DB7) == size_after_append &&
          count_line(DB7, "!1700008002!1500000000 Ending rootcheck scan.") == 1,
          "existing entry updated in place without duplicate append");
}

/* A database written by an earlier analysisd, read at the agent's first event */
static void test_existing_database(void)
{
    static char longlog[5001];
    static char line[5100];
    FILE *fp = fopen(DB2, "w");
    long size;

    memset(longlog, 'x', sizeof(longlog) - 1);
    memcpy(longlog, "File '/", 7);

    if (!fp) {
        CHECK(0, "write database of second agent");
        return;
    }
    fprintf(fp, "System Audit: old format entry.\n");
    fprintf(fp, "\n# comment\n");
    fprintf(fp, "!1600000000!1500000000 Starting rootcheck scan.\n");
    fprintf(fp, "!1600000000!1500000000 %s\n", longlog);
    fprintf(fp, "!1600000000!1500000000 Ending rootcheck scan.\n");
    fclose(fp);
    size = file_size(DB2);

    CHECK(decode(AGENT2, "Ending rootcheck scan.", 1700007000) == RK_KNOWN,
          "entry of an existing database is known");
    CHECK(count_line(DB2, "!1700007000!1500000000 Ending rootcheck scan.") == 1,
          "existing entry: last seen updated, first seen kept");
    CHECK(decode(AGENT2, "System Audit: old format entry.", 1700007000)
          == RK_KNOWN, "old format entry is known");
    CHECK(count_line(DB2, "System Audit: old format entry.") == 1,
          "old format entry is left as it is");
    CHECK(decode(AGENT2, "# comment", 1700007000) == RK_NEW,
          "a comment line is not an entry");
    size += (long)strlen("# comment") + 24;

    /* Pre-fix, lines were read in pieces of 4 kB and a longer entry was
     * never found again.
     */
    CHECK(decode(AGENT2, longlog, 1700007001) == RK_KNOWN,
          "entry longer than 4 kB is known");
    snprintf(line, sizeof(line), "!1700007001!1500000000 %s", longlog);
    CHECK(count_line(DB2, line) == 1 && file_size(DB2) == size,
          "long entry updated in place, nothing else appended");
    CHECK(count_line(DB2, "!1600000000!1500000000 Starting rootcheck scan.") == 1,
          "untouched entry keeps its time stamps");
}

int main(void)
{
    char tmpl[] = "/tmp/ossec-rootcheck-db-XXXXXX";
    char cmd[128];
    char *tmpdir;

    printf("rootcheck database: indexed lookup and size limit\n");

    tmpdir = mkdtemp(tmpl);
    if (!tmpdir || chdir(tmpdir) != 0) {
        perror("mkdtemp/chdir");
        return (1);
    }
    if (mkdir("queue", 0700) != 0 || mkdir("queue/rootcheck", 0700) != 0) {
        perror("mkdir queue/rootcheck");
        return (1);
    }

    memset(&Config, 0, sizeof(Config));
    RootcheckInit();

    test_new_and_known();
    test_lookup_reads_nothing();
    test_size_limit();
    test_emptied_database();
    test_emptied_small_database();
    test_emptied_after_read();
    test_oversized_database();
    test_incomplete_tail_recovery();
    test_rebuild_read_error_retries();
    test_existing_database();

    if (chdir("/") == 0) {
        snprintf(cmd, sizeof(cmd), "rm -rf '%s'", tmpdir);
        if (system(cmd) != 0) {
            printf("  info: could not remove %s\n", tmpdir);
        }
    }

    if (failures) {
        printf("FAILED: %d check(s)\n", failures);
        return (1);
    }
    printf("PASSED\n");
    return (0);
}
