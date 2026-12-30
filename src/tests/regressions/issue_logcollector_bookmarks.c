/* Regression test for ossec-logcollector persistent file bookmarks
 * (<only-future-events>no</only-future-events>).
 */

#include "shared.h"
#include "config/config.h"
#include "config/localfile-config.h"
#include "logcollector/logcollector.h"
#include "os_crypto/sha256/sha256_op.h"

#include <assert.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int write_text(const char *path, const char *mode, const char *text)
{
    FILE *fp = fopen(path, mode);
    if (!fp) {
        return -1;
    }
    if (fputs(text, fp) == EOF) {
        fclose(fp);
        return -1;
    }
    return fclose(fp);
}

static void test_config_parsing(const char *tmpdir)
{
    char cfg_path[512];
    char log_a[512];
    char log_b[512];
    char log_c[512];
    char cfg_xml[4096];
    logreader_config lcfg;

    snprintf(log_a, sizeof(log_a), "%s/a.log", tmpdir);
    snprintf(log_b, sizeof(log_b), "%s/b.log", tmpdir);
    snprintf(log_c, sizeof(log_c), "%s/c.log", tmpdir);
    assert(write_text(log_a, "w", "a\n") == 0);
    assert(write_text(log_b, "w", "b\n") == 0);
    assert(write_text(log_c, "w", "c\n") == 0);

    snprintf(cfg_path, sizeof(cfg_path), "%s/good.conf", tmpdir);
    snprintf(cfg_xml, sizeof(cfg_xml),
             "<ossec_config>\n"
             "  <localfile>\n"
             "    <log_format>syslog</log_format>\n"
             "    <location>%s</location>\n"
             "    <only-future-events>no</only-future-events>\n"
             "  </localfile>\n"
             "  <localfile>\n"
             "    <log_format>syslog</log_format>\n"
             "    <location>%s</location>\n"
             "    <only-future-events>yes</only-future-events>\n"
             "  </localfile>\n"
             "  <localfile>\n"
             "    <log_format>syslog</log_format>\n"
             "    <location>%s</location>\n"
             "  </localfile>\n"
             "  <localfile>\n"
             "    <log_format>syslog-pipe</log_format>\n"
             "    <location>%s</location>\n"
             "    <only-future-events>no</only-future-events>\n"
             "  </localfile>\n"
             "</ossec_config>\n",
             log_a, log_b, log_c, log_a);
    assert(write_text(cfg_path, "w", cfg_xml) == 0);

    memset(&lcfg, 0, sizeof(lcfg));
    assert(ReadConfig(CLOCALFILE, cfg_path, &lcfg, NULL) == 0);
    assert(lcfg.config != NULL);

    /* Entry 0: regular file with only-future-events=no -> eligible */
    assert(lcfg.config[0].future == 0);
    assert(lcfg.config[0].future_set == 1);
    assert(logcollector_bookmark_is_eligible(&lcfg.config[0]) == 1);

    /* Entry 1: regular file with only-future-events=yes -> ineligible */
    assert(lcfg.config[1].future == 1);
    assert(lcfg.config[1].future_set == 1);
    assert(logcollector_bookmark_is_eligible(&lcfg.config[1]) == 0);

    /* Entry 2: regular file with unset only-future-events -> ineligible (default) */
    assert(lcfg.config[2].future_set == 0);
    assert(logcollector_bookmark_is_eligible(&lcfg.config[2]) == 0);

    /* Entry 3: syslog-pipe with only-future-events=no -> ineligible */
    assert(lcfg.config[3].future == 0);
    assert(lcfg.config[3].future_set == 1);
    assert(logcollector_bookmark_is_eligible(&lcfg.config[3]) == 0);

    /* Wildcard <location> with <only-future-events>no</only-future-events>
     * both after and before <location> must propagate to all expanded entries. */
    snprintf(cfg_path, sizeof(cfg_path), "%s/glob.conf", tmpdir);
    snprintf(cfg_xml, sizeof(cfg_xml),
             "<ossec_config>\n"
             "  <localfile>\n"
             "    <log_format>syslog</log_format>\n"
             "    <location>%s/*.log</location>\n"
             "    <only-future-events>no</only-future-events>\n"
             "  </localfile>\n"
             "</ossec_config>\n",
             tmpdir);
    assert(write_text(cfg_path, "w", cfg_xml) == 0);
    memset(&lcfg, 0, sizeof(lcfg));
    assert(ReadConfig(CLOCALFILE, cfg_path, &lcfg, NULL) == 0);
    assert(lcfg.config != NULL);
    for (int k = 0; lcfg.config[k].file != NULL; k++) {
        assert(lcfg.config[k].future == 0);
        assert(lcfg.config[k].future_set == 1);
        assert(logcollector_bookmark_is_eligible(&lcfg.config[k]) == 1);
    }

    snprintf(cfg_path, sizeof(cfg_path), "%s/glob_before.conf", tmpdir);
    snprintf(cfg_xml, sizeof(cfg_xml),
             "<ossec_config>\n"
             "  <localfile>\n"
             "    <only-future-events>no</only-future-events>\n"
             "    <log_format>syslog</log_format>\n"
             "    <location>%s/*.log</location>\n"
             "  </localfile>\n"
             "</ossec_config>\n",
             tmpdir);
    assert(write_text(cfg_path, "w", cfg_xml) == 0);
    memset(&lcfg, 0, sizeof(lcfg));
    assert(ReadConfig(CLOCALFILE, cfg_path, &lcfg, NULL) == 0);
    assert(lcfg.config != NULL);
    for (int k = 0; lcfg.config[k].file != NULL; k++) {
        assert(lcfg.config[k].future == 0);
        assert(lcfg.config[k].future_set == 1);
        assert(logcollector_bookmark_is_eligible(&lcfg.config[k]) == 1);
    }

    /* Invalid value must be rejected */
    snprintf(cfg_path, sizeof(cfg_path), "%s/bad.conf", tmpdir);
    snprintf(cfg_xml, sizeof(cfg_xml),
             "<ossec_config>\n"
             "  <localfile>\n"
             "    <log_format>syslog</log_format>\n"
             "    <location>%s</location>\n"
             "    <only-future-events>maybe</only-future-events>\n"
             "  </localfile>\n"
             "</ossec_config>\n",
             log_a);
    assert(write_text(cfg_path, "w", cfg_xml) == 0);

    memset(&lcfg, 0, sizeof(lcfg));
    assert(ReadConfig(CLOCALFILE, cfg_path, &lcfg, NULL) < 0);
}

static void test_save_load_and_safety(const char *tmpdir)
{
    char bmk_dir[512];
    char bmk_file[PATH_MAX];
    char target_file[512];
    os_sha256 digest;
    uint64_t ino = 0;
    int64_t off = 0;
    const char *fake_log = "/var/log/bookmark-unit-test.log";

    snprintf(bmk_dir, sizeof(bmk_dir), "%s/bmk", tmpdir);
    logcollector_bookmark_set_dir(bmk_dir);

    /* Round-trip with large 64-bit values */
    assert(logcollector_bookmark_save(fake_log, 9876543210123456ULL,
                                      12345678901234LL) == 0);
    assert(logcollector_bookmark_load(fake_log, &ino, &off) == 1);
    assert(ino == 9876543210123456ULL);
    assert(off == 12345678901234LL);

    /* Corrupt/wrong-version contents must be rejected */
    assert(OS_SHA256_Str(fake_log, digest) == 0);
    snprintf(bmk_file, sizeof(bmk_file), "%s/file-%s.bmk", bmk_dir, digest);

    assert(write_text(bmk_file, "w", "v2 10 20\n") == 0);
    assert(logcollector_bookmark_load(fake_log, &ino, &off) == 0);

    assert(write_text(bmk_file, "w", "v1 abc 20\n") == 0);
    assert(logcollector_bookmark_load(fake_log, &ino, &off) == 0);

    assert(write_text(bmk_file, "w", "v1 10 20 trailing\n") == 0);
    assert(logcollector_bookmark_load(fake_log, &ino, &off) == 0);

    /* Symlink in place of bookmark file must be refused */
    snprintf(target_file, sizeof(target_file), "%s/real_bmk", tmpdir);
    assert(write_text(target_file, "w", "v1 10 20\n") == 0);
    assert(unlink(bmk_file) == 0);
    assert(symlink(target_file, bmk_file) == 0);
    assert(logcollector_bookmark_load(fake_log, &ino, &off) == 0);
    assert(unlink(bmk_file) == 0);
}

static void test_handle_file_resume_and_rotate(const char *tmpdir)
{
    char bmk_dir[PATH_MAX];
    char log_path[PATH_MAX];
    char rotated_path[PATH_MAX];
    char line[128];
    logreader entries[2];
    uint64_t saved_ino = 0;
    int64_t saved_off = 0;
    struct stat st;

    snprintf(bmk_dir, sizeof(bmk_dir), "%s/bmk_e2e", tmpdir);
    snprintf(log_path, sizeof(log_path), "%s/app.log", tmpdir);
    snprintf(rotated_path, sizeof(rotated_path), "%s/app.log.1", tmpdir);
    logcollector_bookmark_set_dir(bmk_dir);

    assert(write_text(log_path, "w", "line1\nline2\n") == 0);
    assert(stat(log_path, &st) == 0);

    memset(entries, 0, sizeof(entries));
    entries[0].file = log_path;
    entries[0].logformat = (char *)"syslog";
    entries[0].future = 0;
    entries[0].future_set = 1;
    logff = entries;

    /* 1. First run (no bookmark yet): seeks to EOF and writes initial bookmark */
    assert(handle_file(0, 1, 0) == 0);
    assert(entries[0].fp != NULL);
    assert(entries[0].bookmark_enabled == 1);
    assert(entries[0].bookmark_resumed == 0);
    assert(ftell(entries[0].fp) == st.st_size);
    assert(logcollector_bookmark_load(log_path, &saved_ino, &saved_off) == 1);
    assert(saved_ino == (uint64_t)st.st_ino);
    assert(saved_off == (int64_t)st.st_size);

    /* Simulate daemon stop + new lines written while stopped */
    fclose(entries[0].fp);
    entries[0].fp = NULL;
    assert(write_text(log_path, "a", "line3\nline4\n") == 0);

    /* 2. Restart: resumes at saved offset and reads ONLY newly appended lines */
    assert(handle_file(0, 1, 0) == 0);
    assert(entries[0].fp != NULL);
    assert(entries[0].bookmark_resumed == 1);
    assert(fgets(line, sizeof(line), entries[0].fp) != NULL);
    assert(strcmp(line, "line3\n") == 0);
    assert(fgets(line, sizeof(line), entries[0].fp) != NULL);
    assert(strcmp(line, "line4\n") == 0);
    assert(fgets(line, sizeof(line), entries[0].fp) == NULL);

    /* Mark & flush persists the new offset */
    /* First verify unsafe mid-record states (skip_to_nl / ml_lines) do NOT
     * mark or persist a mid-line bookmark offset. */
    entries[0].skip_to_nl = 1;
    logcollector_bookmark_mark(0);
    assert(entries[0].bookmark_dirty == 0);
    entries[0].skip_to_nl = 0;

    entries[0].ml_lines = 1;
    logcollector_bookmark_mark(0);
    assert(entries[0].bookmark_dirty == 0);
    entries[0].ml_lines = 0;

    logcollector_bookmark_mark(0);
    assert(entries[0].bookmark_dirty == 1);
    logcollector_bookmark_flush_all(0);
    assert(entries[0].bookmark_dirty == 0);
    assert(stat(log_path, &st) == 0);
    assert(logcollector_bookmark_load(log_path, &saved_ino, &saved_off) == 1);
    assert(saved_off == (int64_t)st.st_size);

    /* 3. Simulate rotation while stopped (rename old, create new -> new inode) */
    fclose(entries[0].fp);
    entries[0].fp = NULL;
    assert(rename(log_path, rotated_path) == 0);
    assert(write_text(log_path, "w", "after-rotate-1\n") == 0);

    assert(handle_file(0, 1, 0) == 0);
    assert(entries[0].fp != NULL);
    assert(entries[0].bookmark_resumed == 1);
    assert(ftell(entries[0].fp) == 0);
    assert(fgets(line, sizeof(line), entries[0].fp) != NULL);
    assert(strcmp(line, "after-rotate-1\n") == 0);

    /* Flush bookmark at offset after-rotate-1 (15 bytes) */
    logcollector_bookmark_mark(0);
    logcollector_bookmark_flush_all(0);

    /* 4. Simulate truncation while stopped (same inode, smaller size) */
    fclose(entries[0].fp);
    entries[0].fp = NULL;
    assert(write_text(log_path, "w", "hi\n") == 0);

    assert(handle_file(0, 1, 0) == 0);
    assert(entries[0].fp != NULL);
    assert(entries[0].bookmark_resumed == 1);
    assert(ftell(entries[0].fp) == 0);
    assert(fgets(line, sizeof(line), entries[0].fp) != NULL);
    assert(strcmp(line, "hi\n") == 0);

    fclose(entries[0].fp);
    entries[0].fp = NULL;
    logff = NULL;
}

static void test_shutdown_flag(void)
{
    assert(logcollector_shutdown_requested() == 0);
    logcollector_request_shutdown(SIGTERM);
    assert(logcollector_shutdown_requested() == 1);
}

int main(void)
{
    char tmpl[] = "/tmp/ossec_bmk_test_XXXXXX";
    char *tmpdir = mkdtemp(tmpl);
    assert(tmpdir != NULL);

    test_config_parsing(tmpdir);
    test_save_load_and_safety(tmpdir);
    test_handle_file_resume_and_rotate(tmpdir);
    test_shutdown_flag();

    printf("PASS: issue_logcollector_bookmarks\n");
    return 0;
}
