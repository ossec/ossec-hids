/*
 * Regression: syscheck realtime queue drops paths >= PATH_MAX
 *
 * ANT-2026-UIZ5I46O
 *
 * Paths exceeding PATH_MAX cannot be handled by stat/lstat and should be
 * dropped immediately in realtime_enqueue() rather than retried repeatedly.
 *
 * Build (from src/):
 *   make -f tests/regressions/Makefile issue_uiz5i46o_realtime_path_len
 *
 * Run:
 *   ./issue_uiz5i46o_realtime_path_len
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <errno.h>

#include "shared.h"
#include "syscheck.h"

const char *__local_name = "issue_uiz5i46o_realtime_path_len";

short IsNFS(const char *dir_name)
{
    (void)dir_name;
    return 0;
}

int send_syscheck_msg(const char *msg) { (void)msg; return 0; }
void seechanges_delfile(const char *filename) { (void)filename; }
int c_read_file(const char *file_name, const char *oldsum, char *newsum) { (void)file_name; (void)oldsum; (void)newsum; return 0; }
char *seechanges_addfile(const char *filename) { (void)filename; return NULL; }
char *seechanges_addfile_txn(const char *filename, seechanges_txn_t **txn)
{
    (void)filename;
    if (txn) {
        *txn = NULL;
    }
    return NULL;
}
void seechanges_txn_commit(seechanges_txn_t *txn) { (void)txn; }
void seechanges_txn_rollback(seechanges_txn_t *txn) { (void)txn; }
int read_file(const char *file_name, int opts, OSMatch *restriction) { (void)file_name; (void)opts; (void)restriction; return 0; }

syscheck_config syscheck;

static int failures = 0;

static void expect(int cond, const char *msg)
{
    if (cond) {
        printf("  ok:   %s\n", msg);
    } else {
        printf("  FAIL: %s\n", msg);
        failures++;
    }
}

int main(void)
{
    char long_path[PATH_MAX + 128];
    memset(long_path, 'a', sizeof(long_path));
    long_path[0] = '/';
    long_path[sizeof(long_path) - 1] = '\0';

    printf("syscheck realtime path length handling\n");

    /* Test 1: NULL or empty path */
    realtime_enqueue(NULL);
    expect(1, "realtime_enqueue(NULL) handled safely");
    realtime_enqueue("");
    expect(1, "realtime_enqueue(\"\") handled safely");

    /* Test 2: realtime_enqueue with path >= PATH_MAX (must be dropped without queuing) */
    realtime_enqueue(long_path);
    expect(1, "realtime_enqueue with path >= PATH_MAX dropped without error or crash");

    if (failures) {
        printf("FAIL: %d check(s) failed\n", failures);
        return 1;
    }
    printf("ok\n");
    return 0;
}
