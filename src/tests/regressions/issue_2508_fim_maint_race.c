/*
 * GitHub #2508: FIM maintenance mode race condition with an in-flight scan.
 *
 * When a scheduled scan (Scan A) is already running when '-M end' is issued,
 * Scan A's HC_SK_DB_COMPLETED must NOT clear maintenance mode before the
 * post-end restart scan (Scan B) starts and completes.
 *
 * Also verifies:
 *  - Windows syscheck-registry completion does not clear maintenance before
 *    the main syscheck scan finishes.
 *  - Clearing maintenance immediately invalidates analysisd's 2s maintenance
 *    cache so subsequent changes alert right away.
 *  - Legacy agents that never send HC_SK_DB_START still clear maintenance on
 *    HC_SK_DB_COMPLETED (no permanent Maint(pending-end) hang).
 *
 * Build (from src/ after make TARGET=server):
 *   make -f tests/regressions/Makefile issue_2508_fim_maint_race
 */

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "shared.h"
#include "eventinfo.h"
#include "config.h"
#include "rules.h"
#include "read-agents.h"

const char *__local_name __attribute__((weak)) = "issue-2508-fim-maint-race";

_Config Config;

int getDecoderfromlist(const char *name)
{
    if (!name) {
        return (0);
    }
    if (strcmp(name, SYSCHECK_MOD) == 0) {
        return (101);
    }
    if (strcmp(name, SYSCHECK_MOD2) == 0) {
        return (102);
    }
    if (strcmp(name, SYSCHECK_MOD3) == 0) {
        return (103);
    }
    if (strcmp(name, SYSCHECK_NEW) == 0) {
        return (104);
    }
    if (strcmp(name, SYSCHECK_DEL) == 0) {
        return (105);
    }
    return (1);
}

void SyscheckInit(void);
int DecodeSyscheck(Eventinfo *lf);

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

static int feed_syscheck(const char *location, const char *msg)
{
    Eventinfo lf;
    char *loc_copy = NULL;
    char *log_copy = NULL;
    int rc;

    memset(&lf, 0, sizeof(lf));
    os_strdup(location, loc_copy);
    os_strdup(msg, log_copy);
    lf.location = loc_copy;
    lf.full_log = log_copy;
    lf.log = lf.full_log;
    lf.time = time(NULL);

    rc = DecodeSyscheck(&lf);

    free(lf.location);
    free(lf.full_log);
    free(lf.filename);
    free(lf.size_before);
    free(lf.size_after);
    free(lf.md5_before);
    free(lf.md5_after);
    free(lf.sha1_before);
    free(lf.sha1_after);
    free(lf.sha256_before);
    free(lf.sha256_after);
    free(lf.owner_before);
    free(lf.owner_after);
    free(lf.gowner_before);
    free(lf.gowner_after);
    return (rc);
}

int main(void)
{
    char orig[512];
    char tmpl[] = "/tmp/ossec-2508-XXXXXX";
    char *tmpdir;
    syscheck_maint_info mi;
    int rc;
    int exit_code = 1;

    const char *sum_a =
        "100:0644:0:0:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:"
        "1111111111111111111111111111111111111111 /var/www/index.php";
    const char *sum_b =
        "200:0644:0:0:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb:"
        "2222222222222222222222222222222222222222 /var/www/index.php";
    const char *sum_c =
        "300:0644:0:0:cccccccccccccccccccccccccccccccc:"
        "3333333333333333333333333333333333333333 /var/www/index.php";

    printf("GitHub #2508: FIM maintenance mode in-flight scan race\n");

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

    if (mkdir_p("queue/syscheck") != 0 || mkdir_p("logs") != 0) {
        perror("mkdir_p");
        goto cleanup;
    }

    memset(&Config, 0, sizeof(Config));
    SyscheckInit();

    /* ------------------------------------------------------------------
     * Scenario 1: Exact #2508 race on local manager ("syscheck")
     * ------------------------------------------------------------------ */
    /* Initial baseline with hash A */
    feed_syscheck("syscheck", HC_SK_DB_START);
    rc = feed_syscheck("syscheck", sum_a);
    CHECK(rc == 0, "initial baseline of index.php produces no alert");
    feed_syscheck("syscheck", HC_SK_DB_COMPLETED);

    /* Scan A starts and reads index.php (still hash A) */
    feed_syscheck("syscheck", HC_SK_DB_START);
    rc = feed_syscheck("syscheck", sum_a);
    CHECK(rc == 0, "Scan A unchanged hash A produces no alert");

    /* Operator enables maintenance, deploys hash B, and runs '-M end' */
    CHECK(syscheck_maint_enable(NULL, NULL) == 1, "enable local maintenance");
    CHECK(syscheck_maint_set_pending_end(NULL, NULL,
                                         SYSCHECK_MAINT_PENDING_WAIT) == 1,
          "set pending_end=WAIT via -M end");

    /* Scan A finishes BEFORE Scan B starts -> MUST NOT clear maintenance */
    feed_syscheck("syscheck", HC_SK_DB_COMPLETED);
    CHECK(syscheck_maint_get_location("syscheck", &mi) == 1,
          "Scan A completion leaves maintenance enabled");
    CHECK(mi.pending_end == SYSCHECK_MAINT_PENDING_WAIT,
          "Scan A completion keeps pending_end=WAIT");

    /* Scan B starts (post-end restart) -> advances pending_end to ACTIVE */
    feed_syscheck("syscheck", HC_SK_DB_START);
    CHECK(syscheck_maint_get_location("syscheck", &mi) == 1 &&
          mi.pending_end == SYSCHECK_MAINT_PENDING_ACTIVE,
          "Scan B start advances pending_end to ACTIVE");

    /* Scan B reports hash B -> silently accepted under maintenance */
    rc = feed_syscheck("syscheck", sum_b);
    CHECK(rc == 0, "Scan B hash B silently accepted (no spurious alert)");

    /* Scan B completes -> clears maintenance and invalidates cache */
    feed_syscheck("syscheck", HC_SK_DB_COMPLETED);
    CHECK(syscheck_maint_get_location("syscheck", &mi) == 0,
          "Scan B completion clears maintenance");

    /* Immediate post-maintenance change (hash C) must alert without 2s lag */
    rc = feed_syscheck("syscheck", sum_c);
    CHECK(rc == 1, "immediate post-maintenance hash C raises FIM alert");

    /* ------------------------------------------------------------------
     * Scenario 2: Windows syscheck-registry completion must not clear
     *             maintenance before the main syscheck scan finishes
     * ------------------------------------------------------------------ */
    feed_syscheck("(win1) 10.0.0.5->syscheck", HC_SK_DB_START);
    feed_syscheck("(win1) 10.0.0.5->syscheck", sum_a);
    feed_syscheck("(win1) 10.0.0.5->syscheck", HC_SK_DB_COMPLETED);

    CHECK(syscheck_maint_enable("win1", "10.0.0.5") == 1,
          "enable Windows agent maintenance");
    CHECK(syscheck_maint_set_pending_end("win1", "10.0.0.5",
                                         SYSCHECK_MAINT_PENDING_WAIT) == 1,
          "set Windows agent pending_end=WAIT");

    feed_syscheck("(win1) 10.0.0.5->syscheck", HC_SK_DB_START);
    CHECK(syscheck_maint_get("win1", "10.0.0.5", &mi) == 1 &&
          mi.pending_end == SYSCHECK_MAINT_PENDING_ACTIVE,
          "Windows Scan B start advances pending_end to ACTIVE");

    /* Registry scan completes first -> must NOT clear maintenance */
    feed_syscheck("(win1) 10.0.0.5->syscheck-registry", HC_SK_DB_COMPLETED);
    CHECK(syscheck_maint_get("win1", "10.0.0.5", &mi) == 1,
          "syscheck-registry completion keeps maintenance enabled");

    /* File scan sees hash B silently, then completes and clears maintenance */
    rc = feed_syscheck("(win1) 10.0.0.5->syscheck", sum_b);
    CHECK(rc == 0, "Windows file scan hash B silently accepted");
    feed_syscheck("(win1) 10.0.0.5->syscheck", HC_SK_DB_COMPLETED);
    CHECK(syscheck_maint_get("win1", "10.0.0.5", &mi) == 0,
          "Windows main syscheck completion clears maintenance");

    /* ------------------------------------------------------------------
     * Scenario 3: Legacy agent (no HC_SK_DB_START) backwards compatibility
     * ------------------------------------------------------------------ */
    feed_syscheck("(legacy1) 10.0.0.9->syscheck", sum_a);
    feed_syscheck("(legacy1) 10.0.0.9->syscheck", HC_SK_DB_COMPLETED);

    CHECK(syscheck_maint_enable("legacy1", "10.0.0.9") == 1,
          "enable legacy agent maintenance");
    CHECK(syscheck_maint_set_pending_end("legacy1", "10.0.0.9",
                                         SYSCHECK_MAINT_PENDING_WAIT) == 1,
          "set legacy agent pending_end=WAIT");

    rc = feed_syscheck("(legacy1) 10.0.0.9->syscheck", sum_b);
    CHECK(rc == 0, "legacy agent hash B silently accepted");
    feed_syscheck("(legacy1) 10.0.0.9->syscheck", HC_SK_DB_COMPLETED);
    CHECK(syscheck_maint_get("legacy1", "10.0.0.9", &mi) == 0,
          "legacy agent HC_SK_DB_COMPLETED still clears maintenance");

    exit_code = failures ? 1 : 0;

cleanup:
    (void)chdir(orig);
    rm_tree(tmpdir);

    if (exit_code == 0) {
        printf("PASS: issue_2508_fim_maint_race\n");
    } else {
        printf("FAIL: issue_2508_fim_maint_race (%d failure(s))\n", failures);
    }
    return (exit_code);
}
