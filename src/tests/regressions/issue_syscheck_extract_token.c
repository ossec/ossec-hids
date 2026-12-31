/*
 * extract_token() must copy the MD5 field into caller-owned storage.
 * DecodeSyscheck() uses that field for the SQLite md5_allowlist lookup.
 *
 * Build (from src/):
 *   make -f tests/regressions/Makefile issue_syscheck_extract_token
 */

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "shared.h"
#include "config.h"
#include "eventinfo.h"
#include "fim_sum_op.h"

#ifdef SQLITE_ENABLED
#include <sqlite3.h>
sqlite3 *conn;
#endif

const char *__local_name __attribute__((weak)) = "issue-syscheck-extract-token";

_Config Config;

int getDecoderfromlist(const char *name)
{
    (void)name;
    return (1);
}

int Syscheck_TestExtractToken(const char *s, const char *delim, int position,
                              char *out, size_t out_size);
int DecodeSyscheck(Eventinfo *lf);
void SyscheckInit(void);

static int failures = 0;

#define CHECK(cond, msg) do { \
        if (cond) { printf("  ok:   %s\n", msg); } \
        else { printf("  FAIL: %s\n", msg); failures++; } \
    } while (0)

static void __attribute__((noinline)) clobber_stack(void)
{
    volatile char buf[OS_MAXSTR + 128];

    memset((void *)buf, 'Z', sizeof(buf));
    if (buf[0] != 'Z' || buf[sizeof(buf) - 1] != 'Z') {
        failures++;
    }
}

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

#ifdef SQLITE_ENABLED
static int decode_sum(const char *sum, const char *path)
{
    Eventinfo lf;
    char log[OS_MAXSTR + 1];
    int rc;

    memset(&lf, 0, sizeof(lf));
    snprintf(log, sizeof(log), "%s %s", sum, path);
    lf.log = log;
    lf.location = (char *)"(agent1) 10.0.0.5->syscheck";
    lf.time = 1;
    rc = DecodeSyscheck(&lf);
    free(lf.filename);
    free(lf.full_log);
    return (rc);
}

static int make_allowlist(char *path, size_t path_len, const char *md5)
{
    sqlite3 *db = NULL;
    char *err = NULL;
    char sql[256];
    int fd;

    snprintf(path, path_len, "/tmp/ossec-md5-allowlist-XXXXXX");
    fd = mkstemp(path);
    if (fd < 0) {
        return (-1);
    }
    close(fd);
    unlink(path);
    if (sqlite3_open(path, &db) != SQLITE_OK) {
        return (-1);
    }
    if (sqlite3_exec(db, "create table files (md5sum text);", NULL, NULL, &err) != SQLITE_OK) {
        sqlite3_free(err);
        sqlite3_close(db);
        return (-1);
    }
    snprintf(sql, sizeof(sql), "insert into files values ('%s');", md5);
    if (sqlite3_exec(db, sql, NULL, NULL, &err) != SQLITE_OK) {
        sqlite3_free(err);
        sqlite3_close(db);
        return (-1);
    }
    sqlite3_close(db);
    return (0);
}
#endif

int main(void)
{
    const char *short_sum =
        "0:0:0:0:78f5c869675b1d09ddad870adad073f9:bd6c8d7a58b462aac86475e59af0e22954039c50";
    const char *md5 = "78f5c869675b1d09ddad870adad073f9";
    char long_sum[OS_MAXSTR + 1];
    char token[OS_FLSIZE + 1];
    char small[8];
    size_t i;

    printf("syscheck extract_token lifetime regression\n");

    CHECK(Syscheck_TestExtractToken(short_sum, ":", 4, token, sizeof(token)) == 0 &&
          strcmp(token, md5) == 0,
          "extract_token copies the fifth field");
    clobber_stack();
    CHECK(strcmp(token, md5) == 0,
          "copied MD5 remains intact after a later stack frame");

    memset(long_sum, 'a', sizeof(long_sum));
    long_sum[OS_MAXSTR] = '\0';
    memcpy(long_sum, "0:0:0:0:", 8);
    memcpy(long_sum + 8, md5, 32);
    long_sum[40] = ':';
    for (i = 41; i < OS_MAXSTR; i++) {
        long_sum[i] = 'b';
    }

    CHECK(Syscheck_TestExtractToken(long_sum, ":", 4, token, sizeof(token)) == 0 &&
          strcmp(token, md5) == 0,
          "OS_MAXSTR checksum still yields the MD5 field");
    clobber_stack();
    CHECK(strcmp(token, md5) == 0,
          "long-prefix MD5 remains intact after a later stack frame");

    CHECK(Syscheck_TestExtractToken("0:0:0", ":", 4, token, sizeof(token)) != 0,
          "missing fifth field is rejected");
    CHECK(Syscheck_TestExtractToken(short_sum, ":", 4, NULL, sizeof(token)) != 0,
          "NULL output buffer is rejected");
    CHECK(Syscheck_TestExtractToken(short_sum, ":", 4, small, sizeof(small)) == 0 &&
          strcmp(small, "78f5c86") == 0,
          "copied token is truncated and NUL-terminated to fit the buffer");

#ifdef SQLITE_ENABLED
    {
        char orig[512];
        char work[] = "/tmp/ossec-extract-token-XXXXXX";
        char dbpath[64];
        char allow_sum[128];
        char bad_sum[128];
        char other_sum[128];
        const char *agent_db = "queue/syscheck/(agent1) 10.0.0.5->syscheck";

        CHECK(getcwd(orig, sizeof(orig)) != NULL, "getcwd");
        CHECK(mkdtemp(work) != NULL, "created isolated working directory");
        CHECK(chdir(work) == 0, "entered isolated working directory");
        CHECK(mkdir_p("queue/syscheck") == 0, "created queue/syscheck");

        CHECK(make_allowlist(dbpath, sizeof(dbpath), md5) == 0,
              "created temporary md5 allowlist database");
        CHECK(sqlite3_open(dbpath, &conn) == SQLITE_OK,
              "opened md5 allowlist database");
        memset(&Config, 0, sizeof(Config));
        Config.md5_allowlist = dbpath;
        Config.syscheck_alert_new = 1;
        SyscheckInit();

        snprintf(allow_sum, sizeof(allow_sum),
                 "0:0:0:0:%s:bd6c8d7a58b462aac86475e59af0e22954039c50", md5);
        snprintf(bad_sum, sizeof(bad_sum),
                 "0:0:0:0:not-an-md5-hash:bd6c8d7a58b462aac86475e59af0e22954039c50");
        snprintf(other_sum, sizeof(other_sum),
                 "0:0:0:0:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:bd6c8d7a58b462aac86475e59af0e22954039c50");

        CHECK(decode_sum(allow_sum, "/allowlisted.bin") == 0,
              "allowlisted MD5 is skipped after a bound lookup");
        CHECK(decode_sum(bad_sum, "/bad.bin") == 0,
              "invalid MD5 is rejected");
        CHECK(decode_sum(other_sum, "/other.bin") == 1,
              "non-allowlisted MD5 still reaches the integrity DB");
        CHECK(decode_sum("0:0:0:0:none:none", "/none.bin") == 1,
              "none hash skips allowlist matching");

        sqlite3_close(conn);
        conn = NULL;
        unlink(dbpath);

        CHECK(decode_sum(allow_sum, "/noconndb.bin") == 1,
              "allowlist lookup is skipped when the sqlite handle is missing");

        unlink(agent_db);
        rmdir("queue/syscheck");
        rmdir("queue");
        CHECK(chdir(orig) == 0, "restored original working directory");
        rmdir(work);
    }
#endif

    if (failures) {
        printf("FAIL: issue_syscheck_extract_token (%d failure(s))\n", failures);
        return (1);
    }
    printf("PASS: issue_syscheck_extract_token\n");
    return (0);
}
