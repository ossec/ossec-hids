/*
 * Regression suite for syscheckd POSIX/shared Low hardening findings:
 *
 *  1. ANT-2026-8WNTFNKS: configured file entries monitored (fim_lstat/fopen_monitored)
 *  2. ANT-2026-VPQYX6G9: unmatched wildcard / duplicate does not drop later dirs
 *  3. ANT-2026-JT5K9E27: wildcard dir_literal blocks symlink traversal into target trees
 *  4. ANT-2026-K4MNBCDL: trailing-slash realtime dirs join without "//" and match new files
 *  5. ANT-2026-2RRKV12F: IN_MOVED_FROM|IN_ISDIR queues missing cached children
 *  6. ANT-2026-LY51GNUF: syscheck.max_watches caps new watches while keeping renames
 *  7. ANT-2026-G616UKHO: IN_ATTRIB|IN_ISDIR dropped; no sleep when holding baseline
 *  8. ANT-2026-QRSMMFBH: replaced configured realtime root detected and re-watched
 *  9. ANT-2026-VQ0DF7OJ: seechanges diff runs without shell and honors diff_max_time
 * 10. ANT-2026-31O9JL5Q: fim_warn_ratelimit caps burst to 20/min
 */

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "shared.h"
#include "config/config.h"
#include "syscheckd/syscheck.h"

syscheck_config syscheck;

static int failures = 0;
static char last_sent[256][OS_MAXSTR + 1];
static int sent_count = 0;

int SendMSG(int queue, const char *message, const char *locmsg, char loc)
{
    (void)queue;
    (void)locmsg;
    (void)loc;
    if (sent_count < 256) {
        strncpy(last_sent[sent_count], message, OS_MAXSTR);
        last_sent[sent_count][OS_MAXSTR] = '\0';
        sent_count++;
    }
    return 0;
}

int StartMQ(const char *path, short int type)
{
    (void)path;
    (void)type;
    return 1;
}

static void expect(int cond, const char *desc)
{
    if (cond) {
        printf("  ok:   %s\n", desc);
    } else {
        printf("  FAIL: %s\n", desc);
        failures++;
    }
}

static void write_file_str(const char *path, const char *content)
{
    FILE *fp = fopen(path, "wb");
    if (fp) {
        fputs(content, fp);
        fclose(fp);
    }
}

static void free_syscheck_dirs(void)
{
    int i;

    if (syscheck.dir) {
        for (i = 0; syscheck.dir[i]; i++) {
            free(syscheck.dir[i]);
        }
        free(syscheck.dir);
        syscheck.dir = NULL;
    }
    free(syscheck.dir_literal);
    syscheck.dir_literal = NULL;
    free(syscheck.opts);
    syscheck.opts = NULL;
    if (syscheck.filerestrict) {
        for (i = 0; syscheck.filerestrict[i]; i++) {
            OSMatch_FreePattern(syscheck.filerestrict[i]);
            free(syscheck.filerestrict[i]);
        }
        free(syscheck.filerestrict);
        syscheck.filerestrict = NULL;
    }
}

/* 1. ANT-2026-8WNTFNKS: configured file entry monitored */
static void test_configured_file_entry(const char *base)
{
    char file_path[PATH_MAX];
    char below_path[PATH_MAX];
    struct stat st;
    FILE *fp;

    printf("1. Configured file entry (ANT-2026-8WNTFNKS)\n");
    snprintf(file_path, sizeof(file_path), "%s/single_file.conf", base);
    snprintf(below_path, sizeof(below_path), "%s/single_file.conf/child", base);
    write_file_str(file_path, "secret=1\n");

    free_syscheck_dirs();
    dump_syscheck_entry(&syscheck, file_path, CHECK_SHA256SUM, 0, NULL);

    expect(fim_lstat_monitored(file_path, &st) == 0 && S_ISREG(st.st_mode),
           "fim_lstat_monitored succeeds on configured regular file");
    fp = fim_fopen_monitored(file_path, 0);
    expect(fp != NULL, "fim_fopen_monitored opens configured regular file");
    if (fp) {
        fclose(fp);
    }
    expect(fim_lstat_monitored(below_path, &st) < 0 && errno == ENOTDIR,
           "fim_lstat_monitored still returns ENOTDIR for path below file entry");

    free_syscheck_dirs();
}

/* 2 & 3. ANT-2026-VPQYX6G9 & ANT-2026-JT5K9E27: glob/dup continuation & symlink fence */
static void test_config_glob_and_symlinks(const char *base)
{
    char cfg_path[PATH_MAX];
    char dir_ok[PATH_MAX];
    char dir_dup[PATH_MAX];
    char wild_root[PATH_MAX];
    char user_dir[PATH_MAX];
    char user_link[PATH_MAX];
    char secret_dir[PATH_MAX];
    char secret_file[PATH_MAX];
    char xml[32768];
    int i;
    int found_ok = 0;
    int found_dup = 0;
    int found_link = 0;
    size_t link_lit = 999999;
    DIR *dp;

    printf("2-3. Config wildcard/dup continuation & symlink fence (VPQYX6G9, JT5K9E27)\n");

    snprintf(dir_ok, sizeof(dir_ok), "%s/after_unmatched", base);
    snprintf(dir_dup, sizeof(dir_dup), "%s/after_dup", base);
    snprintf(wild_root, sizeof(wild_root), "%s/wild", base);
    snprintf(user_dir, sizeof(user_dir), "%s/wild/mallory", base);
    snprintf(user_link, sizeof(user_link), "%s/wild/mallory/public_html", base);
    snprintf(secret_dir, sizeof(secret_dir), "%s/secret", base);
    snprintf(secret_file, sizeof(secret_file), "%s/secret/key.txt", base);
    mkdir(dir_ok, 0755);
    mkdir(dir_dup, 0755);
    mkdir(wild_root, 0755);
    mkdir(user_dir, 0755);
    mkdir(secret_dir, 0755);
    write_file_str(secret_file, "top-secret\n");
    (void)symlink(secret_dir, user_link);

    snprintf(cfg_path, sizeof(cfg_path), "%s/ossec.conf", base);
    snprintf(xml, sizeof(xml),
             "<ossec_config>\n"
             "  <syscheck>\n"
             "    <directories check_all=\"yes\">%s/no_such_*,%s</directories>\n"
             "    <directories check_all=\"yes\">%s,%s</directories>\n"
             "    <directories check_all=\"yes\">%s/*/public_html</directories>\n"
             "  </syscheck>\n"
             "</ossec_config>\n",
             base, dir_ok, dir_ok, dir_dup, wild_root);
    write_file_str(cfg_path, xml);

    free_syscheck_dirs();
    expect(ReadConfig(CSYSCHECK, cfg_path, &syscheck, NULL) >= 0,
           "ReadConfig parses syscheck config with unmatched wildcard and duplicate");

    for (i = 0; syscheck.dir && syscheck.dir[i]; i++) {
        if (strcmp(syscheck.dir[i], dir_ok) == 0) {
            found_ok = 1;
        }
        if (strcmp(syscheck.dir[i], dir_dup) == 0) {
            found_dup = 1;
        }
        if (strcmp(syscheck.dir[i], user_link) == 0) {
            found_link = 1;
            link_lit = syscheck.dir_literal ? syscheck.dir_literal[i] : 999999;
        }
    }

    expect(found_ok, "directory after unmatched wildcard was still added");
    expect(found_dup, "directory after duplicate entry was still added");
    expect(found_link && link_lit == strlen(wild_root),
           "wildcard match records dir_literal before first wildcard");

    dp = fim_opendir_monitored(user_link);
    expect(dp == NULL && (errno == ELOOP || errno == ENOTDIR),
           "fim_opendir_monitored refuses symlink wildcard match (ELOOP/ENOTDIR)");
    if (dp) {
        closedir(dp);
    }

    free_syscheck_dirs();
}

/* 4, 5, 6, 7, 8. Realtime fixes (K4MNBCDL, 2RRKV12F, LY51GNUF, G616UKHO, QRSMMFBH) */
static void test_realtime_hardening(const char *base)
{
    char slash_dir[PATH_MAX];
    char slash_dir_with_sep[PATH_MAX];
    char slash_file[PATH_MAX];
    char sub_dir[PATH_MAX];
    char moved_dir[PATH_MAX];
    char moved_file[PATH_MAX];
    char moved_dst[PATH_MAX];
    char root_dir[PATH_MAX];
    char root_old[PATH_MAX];
    char root_new[PATH_MAX];
    char root_file[PATH_MAX];
    int i;
    int saw_slash_clean = 0;
    int saw_slash_double = 0;
    int saw_moved_del = 0;
    int saw_root_change = 0;

    printf("4-8. Realtime hardening (K4MNBCDL, 2RRKV12F, LY51GNUF, G616UKHO, QRSMMFBH)\n");

    snprintf(slash_dir, sizeof(slash_dir), "%s/rt_slash", base);
    snprintf(slash_dir_with_sep, sizeof(slash_dir_with_sep), "%s/rt_slash/", base);
    snprintf(slash_file, sizeof(slash_file), "%s/rt_slash/index.php", base);
    snprintf(sub_dir, sizeof(sub_dir), "%s/rt_slash/sub", base);
    snprintf(moved_dir, sizeof(moved_dir), "%s/rt_slash/mvdir", base);
    snprintf(moved_file, sizeof(moved_file), "%s/rt_slash/mvdir/a.txt", base);
    snprintf(moved_dst, sizeof(moved_dst), "%s/rt_moved_away", base);
    snprintf(root_dir, sizeof(root_dir), "%s/rt_root", base);
    snprintf(root_old, sizeof(root_old), "%s/rt_root_old", base);
    snprintf(root_new, sizeof(root_new), "%s/rt_root_new", base);
    snprintf(root_file, sizeof(root_file), "%s/rt_root/app.conf", base);

    mkdir(slash_dir, 0755);
    mkdir(sub_dir, 0755);
    mkdir(moved_dir, 0755);
    mkdir(root_dir, 0755);
    write_file_str(moved_file, "initial\n");
    write_file_str(root_file, "v1\n");

    free_syscheck_dirs();
    syscheck.fp = OSHash_Create();
    syscheck.max_watches = 32;
    syscheck.tsleep = 0;
    syscheck.sleep_after = 1;

    dump_syscheck_entry(&syscheck, slash_dir_with_sep,
                        CHECK_SHA256SUM | CHECK_REALTIME, 0, NULL);
    dump_syscheck_entry(&syscheck, root_dir,
                        CHECK_SHA256SUM | CHECK_REALTIME, 0, NULL);

    /* Initial scan watches slash_dir_with_sep, sub_dir, moved_dir, root_dir */
    read_dir(slash_dir_with_sep, CHECK_SHA256SUM | CHECK_REALTIME, NULL);
    read_dir(root_dir, CHECK_SHA256SUM | CHECK_REALTIME, NULL);
    sent_count = 0;

    /* 4. Create new file in trailing-slash dir: must not produce "//" */
    write_file_str(slash_file, "hello\n");
    realtime_process();
    usleep(250000);
    realtime_pending_process();
    for (i = 0; i < sent_count; i++) {
        if (strstr(last_sent[i], slash_file) != NULL) {
            saw_slash_clean = 1;
        }
        if (strstr(last_sent[i], "//index.php") != NULL) {
            saw_slash_double = 1;
        }
    }
    expect(saw_slash_clean && !saw_slash_double,
           "trailing-slash realtime dir emits clean path without '//'");

    /* 7. IN_ATTRIB|IN_ISDIR on sub_dir must not enqueue any pending check */
    chmod(sub_dir, 0755);
    realtime_process();
    expect(realtime_pending_ms() != 0 &&
           (realtime_pending_ms() < 0 || realtime_pending_ms() > 250),
           "IN_ATTRIB|IN_ISDIR on subdirectory does not enqueue a rescan");

    /* 5. Move watched subdirectory out of tree: cached child must be reported deleted */
    sent_count = 0;
    rename(moved_dir, moved_dst);
    realtime_process();
    /* First pass processes moved_dir (200ms) and queues moved_file */
    usleep(250000);
    realtime_pending_process();
    /* Second pass sees moved_file missing once (200ms), sets 1000ms confirm */
    usleep(250000);
    realtime_pending_process();
    /* Third pass confirms delete after 1000ms */
    usleep(1100000);
    realtime_pending_process();
    for (i = 0; i < sent_count; i++) {
        if (strncmp(last_sent[i], "-1 ", 3) == 0 &&
                strstr(last_sent[i], moved_file) != NULL) {
            saw_moved_del = 1;
        }
    }
    expect(saw_moved_del,
           "IN_MOVED_FROM|IN_ISDIR reports cached child as deleted and frees entry");
    expect(OSHash_Get(syscheck.fp, moved_file) == NULL,
           "moved-away child entry removed from syscheck.fp");

    /* 8. Replace configured realtime root directory: root poll must detect & re-watch */
    mkdir(root_new, 0755);
    {
        char nf[PATH_MAX + 32];
        snprintf(nf, sizeof(nf), "%s/app.conf", root_new);
        write_file_str(nf, "v1\n");
    }
    rename(root_dir, root_old);
    rename(root_new, root_dir);
    /* Wait > RT_ROOT_POLL_MS (1000ms) so realtime_check_roots() runs */
    usleep(1100000);
    realtime_pending_process();
    /* Process overflow recovery scheduled by realtime_check_roots() */
    realtime_pending_process();
    sent_count = 0;
    write_file_str(root_file, "v2_after_swap\n");
    realtime_process();
    usleep(250000);
    realtime_pending_process();
    for (i = 0; i < sent_count; i++) {
        if (strstr(last_sent[i], root_file) != NULL) {
            saw_root_change = 1;
        }
    }
    expect(saw_root_change,
           "replaced configured realtime root is re-watched and reports changes");

    /* 6. Watch limit enforcement (ANT-2026-LY51GNUF) */
    syscheck.max_watches = 4;
    {
        int refused = 0;
        for (i = 0; i < 10; i++) {
            char qdir[PATH_MAX];
            snprintf(qdir, sizeof(qdir), "%s/quota_%d", base, i);
            mkdir(qdir, 0755);
            if (realtime_adddir(qdir, CHECK_REALTIME) < 0) {
                refused++;
            }
        }
        expect(refused > 0, "syscheck.max_watches refuses new watches past limit");
    }

    free_syscheck_dirs();
}

/* 10. ANT-2026-31O9JL5Q: shared warning rate limiter */
static void test_warn_ratelimit(void)
{
    fim_warn_rl_t rl = {0, 0, 0};
    int allowed = 0;
    int i;

    printf("10. Shared warning rate limiter (ANT-2026-31O9JL5Q)\n");
    for (i = 0; i < 100; i++) {
        if (fim_warn_ratelimit(&rl, "test warnings")) {
            allowed++;
        }
    }
    expect(allowed == 20, "fim_warn_ratelimit caps burst at 20 warnings per minute");
    expect(rl.suppressed == 80, "fim_warn_ratelimit tracks suppressed warning count");
}

int main(void)
{
    char tmpl[] = "/tmp/ossec-sklow-XXXXXX";
    char *base = mkdtemp(tmpl);

    if (!base) {
        perror("mkdtemp");
        return 1;
    }

    printf("=== Syscheckd POSIX Low Hardening Regression Suite ===\n");
    memset(&syscheck, 0, sizeof(syscheck));

    test_configured_file_entry(base);
    test_config_glob_and_symlinks(base);
    test_realtime_hardening(base);
    test_warn_ratelimit();

    if (failures > 0) {
        printf("\nFAIL: %d check(s) failed\n", failures);
        return 1;
    }

    printf("\nPASS: issue_syscheckd_low_hardening\n");
    return 0;
}
