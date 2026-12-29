/*
 * Regression test for 4.6.0 QA findings A1 and A2:
 *  - A1: Read_Localfile() must zero newly allocated logreader slots after
 *        os_realloc() so rotated_fp/older_fp/ptr/etc. never hold heap garbage
 *        and crash visit_hold()/ftell() in ossec-logcollector.
 *  - A2: DB_CheckReplaced() must detect in-place counter resets written by
 *        syscheck_control -z / -Z (same size & inode, updated mtime) and
 *        reload sk_agent_index without requiring an analysisd restart.
 *
 * Build (from src/ after TARGET=server):
 *   make -f tests/regressions/Makefile issue_460_qa_fixes
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "shared.h"
#include "config/config.h"
#include "config/localfile-config.h"
#include "analysisd/config.h"
#include "analysisd/eventinfo.h"
#include "read-agents.h"

/* Stubs required by syscheck.c when built with -DOSSEC_SYSCHECK_TEST */
_Config Config;
int getDecoderfromlist(const char *name) { (void)name; return 1; }
int Syscheck_TestDBSearch(Eventinfo *lf, const char *f_name, const char *c_sum);
void SyscheckInit(void);

static int failures;

#define CHECK(cond, msg) do { \
        if (cond) { printf("  ok:   %s\n", msg); } \
        else { printf("  FAIL: %s\n", msg); failures++; } \
    } while (0)

static void test_localfile_realloc_zeroed(void)
{
    char tmpl[] = "/tmp/ossec_lc_realloc_XXXXXX";
    int fd;
    FILE *fp;
    logreader_config lc;
    void *poison[32];
    int i;
    int count = 0;
    int all_clean = 1;

    /* Poison freed heap chunks so os_realloc() is likely to pick up non-zero
     * bytes if Read_Localfile() forgets to zero a new slot. */
    for (i = 0; i < 32; i++) {
        poison[i] = malloc(sizeof(logreader) * (size_t)(i + 2));
        if (poison[i]) {
            memset(poison[i], 0xAA, sizeof(logreader) * (size_t)(i + 2));
        }
    }
    for (i = 0; i < 32; i++) {
        free(poison[i]);
    }

    fd = mkstemp(tmpl);
    CHECK(fd >= 0, "A1: created temp ossec.conf");
    if (fd < 0) {
        return;
    }
    fp = fdopen(fd, "w");
    if (!fp) {
        CHECK(0, "A1: fdopen failed");
        close(fd);
        unlink(tmpl);
        return;
    }
    fprintf(fp, "<ossec_config>\n");
    for (i = 0; i < 14; i++) {
        fprintf(fp,
                "  <localfile><log_format>syslog</log_format>"
                "<location>/tmp/nonexistent_a1_%d.log</location></localfile>\n", i);
    }
    fprintf(fp,
            "  <localfile><log_format>command</log_format>"
            "<command>echo a1</command><frequency>10</frequency></localfile>\n"
            "  <localfile><log_format>full_command</log_format>"
            "<command>echo a1full</command><frequency>10</frequency></localfile>\n"
            "</ossec_config>\n");
    fclose(fp);

    memset(&lc, 0, sizeof(lc));
    lc.accept_remote = 1;
    CHECK(ReadConfig(CLOCALFILE, tmpl, &lc, NULL) >= 0,
          "A1: ReadConfig(CLOCALFILE) parsed 16 localfiles");
    CHECK(lc.config != NULL, "A1: logreader array allocated");
    if (lc.config) {
        while (lc.config[count].file != NULL) {
            logreader *lr = &lc.config[count];
            if (lr->rotated_fp != NULL || lr->older_fp != NULL ||
                    lr->rotated_name != NULL || lr->older_name != NULL ||
                    lr->ptr != NULL || lr->read != NULL ||
                    lr->skip_to_nl != 0 || lr->reopen_head != 0 ||
                    lr->ml_lines != 0 || lr->ml_since != 0) {
                all_clean = 0;
            }
            count++;
        }
        /* Check sentinel slot too */
        if (lc.config[count].rotated_fp != NULL ||
                lc.config[count].older_fp != NULL ||
                lc.config[count].ptr != NULL) {
            all_clean = 0;
        }
    }
    CHECK(count == 16, "A1: all 16 localfile slots present");
    CHECK(all_clean, "A1: every reallocated logreader slot has zeroed rotation/runtime fields");

    unlink(tmpl);
}

static void init_event(Eventinfo *lf)
{
    memset(lf, 0, sizeof(*lf));
    os_strdup("syscheck", lf->location);
    os_strdup("test", lf->full_log);
    lf->log = lf->full_log;
    lf->time = time(NULL);
}

static void cleanup_event(Eventinfo *lf)
{
    free(lf->location);
    free(lf->full_log);
    free(lf->filename);
    free(lf->size_before);
    free(lf->size_after);
    free(lf->md5_before);
    free(lf->md5_after);
    free(lf->sha1_before);
    free(lf->sha1_after);
    free(lf->sha256_before);
    free(lf->sha256_after);
}

static void test_syscheck_control_z_reloads_index(void)
{
    char tmpdir[] = "/tmp/ossec_sk_z_XXXXXX";
    char cwd[PATH_MAX];
    const char *fname = "/etc/e2e_a2_target";
    const char *sums[6] = {
        "10:33188:0:0:11111111111111111111111111111111:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:1111111111111111111111111111111111111111111111111111111111111111",
        "11:33188:0:0:22222222222222222222222222222222:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb:2222222222222222222222222222222222222222222222222222222222222222",
        "12:33188:0:0:33333333333333333333333333333333:cccccccccccccccccccccccccccccccccccccccc:3333333333333333333333333333333333333333333333333333333333333333",
        "13:33188:0:0:44444444444444444444444444444444:dddddddddddddddddddddddddddddddddddddddd:4444444444444444444444444444444444444444444444444444444444444444",
        "14:33188:0:0:55555555555555555555555555555555:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee:5555555555555555555555555555555555555555555555555555555555555555",
        "15:33188:0:0:66666666666666666666666666666666:ffffffffffffffffffffffffffffffffffffffff:6666666666666666666666666666666666666666666666666666666666666666"
    };
    Eventinfo lf;
    int rc;

    if (!getcwd(cwd, sizeof(cwd))) {
        CHECK(0, "A2: getcwd failed");
        return;
    }
    if (!mkdtemp(tmpdir)) {
        CHECK(0, "A2: mkdtemp failed");
        return;
    }
    if (chdir(tmpdir) != 0) {
        CHECK(0, "A2: chdir failed");
        return;
    }
    mkdir("queue", 0755);
    mkdir("queue/syscheck", 0755);

    memset(&Config, 0, sizeof(Config));
    Config.syscheck_auto_ignore = 1;
    SyscheckInit();

    /* Baseline + 3 changes -> alerts 1, 2, 3 */
    {
        char mut[256];

        snprintf(mut, sizeof(mut), "%s", sums[0]);
        init_event(&lf);
        rc = Syscheck_TestDBSearch(&lf, fname, mut);
        cleanup_event(&lf);
        CHECK(rc == 0, "A2: baseline stored silently");

        snprintf(mut, sizeof(mut), "%s", sums[1]);
        init_event(&lf);
        rc = Syscheck_TestDBSearch(&lf, fname, mut);
        cleanup_event(&lf);
        CHECK(rc == 1, "A2: 1st change alerts");

        snprintf(mut, sizeof(mut), "%s", sums[2]);
        init_event(&lf);
        rc = Syscheck_TestDBSearch(&lf, fname, mut);
        cleanup_event(&lf);
        CHECK(rc == 1, "A2: 2nd change alerts");

        snprintf(mut, sizeof(mut), "%s", sums[3]);
        init_event(&lf);
        rc = Syscheck_TestDBSearch(&lf, fname, mut);
        cleanup_event(&lf);
        CHECK(rc == 1, "A2: 3rd change alerts (now auto-ignored)");

        /* 4th change must be suppressed by auto-ignore */
        snprintf(mut, sizeof(mut), "%s", sums[4]);
        init_event(&lf);
        rc = Syscheck_TestDBSearch(&lf, fname, mut);
        cleanup_event(&lf);
        CHECK(rc == 0, "A2: 4th change suppressed by auto-ignore");

        /* Run syscheck_control -z in-place reset (same size, same inode) */
        print_syscheck(NULL, NULL, fname, 0, 0, 0, NULL, 1);

        /* 5th change MUST reload the index and alert without restarting analysisd */
        snprintf(mut, sizeof(mut), "%s", sums[5]);
        init_event(&lf);
        rc = Syscheck_TestDBSearch(&lf, fname, mut);
        cleanup_event(&lf);
        CHECK(rc == 1, "A2: change after syscheck_control -z alerts without restart");
    }

    chdir(cwd);
    {
        char cmd[PATH_MAX + 32];
        snprintf(cmd, sizeof(cmd), "rm -rf '%s'", tmpdir);
        (void)system(cmd);
    }
}

int main(void)
{
    printf("issue_460_qa_fixes:\n");
    test_localfile_realloc_zeroed();
    test_syscheck_control_z_reloads_index();

    if (failures) {
        printf("%d check(s) failed\n", failures);
        return 1;
    }
    printf("OK\n");
    return 0;
}
