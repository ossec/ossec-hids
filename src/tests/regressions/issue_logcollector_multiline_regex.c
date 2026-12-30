/* Regression test for logcollector variable-length multi-line logs
 * (<log_format>multi-line-regex</log_format> + <multiline_regex>).
 */

#include "shared.h"
#include "config/config.h"
#include "config/localfile-config.h"
#include "logcollector/logcollector.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

logreader *logff = NULL;
int logr_queue = 1;

/* Capture SendMSG calls */
#define MAX_CAPTURED 32
static char captured[MAX_CAPTURED][OS_MAXSTR + 1];
static int captured_count = 0;

int SendMSG(__attribute__((unused)) int queue, const char *message,
            __attribute__((unused)) const char *locmsg,
            __attribute__((unused)) char loc)
{
    if (captured_count < MAX_CAPTURED) {
        snprintf(captured[captured_count], sizeof(captured[captured_count]),
                 "%s", message);
        captured_count++;
    }
    return 0;
}

int StartMQ(__attribute__((unused)) const char *path,
            __attribute__((unused)) short int type)
{
    return 1;
}

static void reset_captured(void)
{
    captured_count = 0;
}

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
    char xml[4096];
    logreader_config lcfg;

    snprintf(log_a, sizeof(log_a), "%s/app1.log", tmpdir);
    snprintf(log_b, sizeof(log_b), "%s/app2.log", tmpdir);
    assert(write_text(log_a, "w", "x\n") == 0);
    assert(write_text(log_b, "w", "y\n") == 0);

    /* Valid config with attributes + wildcard propagation */
    snprintf(cfg_path, sizeof(cfg_path), "%s/good.conf", tmpdir);
    snprintf(xml, sizeof(xml),
             "<ossec_config>\n"
             "  <localfile>\n"
             "    <log_format>multi-line-regex</log_format>\n"
             "    <location>%s/*.log</location>\n"
             "    <multiline_regex match=\"end\" replace=\"no-replace\" timeout=\"12\">^END$</multiline_regex>\n"
             "  </localfile>\n"
             "</ossec_config>\n",
             tmpdir);
    assert(write_text(cfg_path, "w", xml) == 0);
    memset(&lcfg, 0, sizeof(lcfg));
    assert(ReadConfig(CLOCALFILE, cfg_path, &lcfg, NULL) == 0);
    assert(lcfg.config != NULL);
    for (int k = 0; lcfg.config[k].file != NULL; k++) {
        assert(strcmp(lcfg.config[k].logformat, "multi-line-regex") == 0);
        assert(lcfg.config[k].multiline_regex != NULL);
        assert(strcmp(lcfg.config[k].multiline_regex, "^END$") == 0);
        assert(lcfg.config[k].multiline_match == ML_MATCH_END);
        assert(lcfg.config[k].multiline_replace == ML_REPLACE_NO_REPLACE);
        assert(lcfg.config[k].multiline_timeout == 12);
    }

    /* Missing <multiline_regex> must fail */
    snprintf(cfg_path, sizeof(cfg_path), "%s/missing.conf", tmpdir);
    snprintf(xml, sizeof(xml),
             "<ossec_config><localfile>"
             "<log_format>multi-line-regex</log_format>"
             "<location>%s</location>"
             "</localfile></ossec_config>\n",
             log_a);
    assert(write_text(cfg_path, "w", xml) == 0);
    memset(&lcfg, 0, sizeof(lcfg));
    assert(ReadConfig(CLOCALFILE, cfg_path, &lcfg, NULL) < 0);

    /* Invalid regex must fail */
    snprintf(cfg_path, sizeof(cfg_path), "%s/badre.conf", tmpdir);
    snprintf(xml, sizeof(xml),
             "<ossec_config><localfile>"
             "<log_format>multi-line-regex</log_format>"
             "<location>%s</location>"
             "<multiline_regex>[unterminated</multiline_regex>"
             "</localfile></ossec_config>\n",
             log_a);
    assert(write_text(cfg_path, "w", xml) == 0);
    memset(&lcfg, 0, sizeof(lcfg));
    assert(ReadConfig(CLOCALFILE, cfg_path, &lcfg, NULL) < 0);

    /* Invalid match attribute must fail */
    snprintf(cfg_path, sizeof(cfg_path), "%s/badmatch.conf", tmpdir);
    snprintf(xml, sizeof(xml),
             "<ossec_config><localfile>"
             "<log_format>multi-line-regex</log_format>"
             "<location>%s</location>"
             "<multiline_regex match=\"bogus\">^\\d+</multiline_regex>"
             "</localfile></ossec_config>\n",
             log_a);
    assert(write_text(cfg_path, "w", xml) == 0);
    memset(&lcfg, 0, sizeof(lcfg));
    assert(ReadConfig(CLOCALFILE, cfg_path, &lcfg, NULL) < 0);
}

static void test_match_start_and_timeout(const char *tmpdir)
{
    char log_path[512];
    logreader entries[2];
    int rc = 0;

    snprintf(log_path, sizeof(log_path), "%s/start.log", tmpdir);
    assert(write_text(log_path, "w",
                      "2026-12-29 ERROR boom\n"
                      "  at Foo.bar(Foo.java:10)\n"
                      "  at Main.run(Main.java:20)\n"
                      "2026-12-29 INFO recovered\n") == 0);

    memset(entries, 0, sizeof(entries));
    entries[0].file = log_path;
    entries[0].logformat = (char *)"multi-line-regex";
    entries[0].multiline_regex = (char *)"^\\d{4}-\\d{2}-\\d{2} ";
    entries[0].multiline_match = ML_MATCH_START;
    entries[0].multiline_replace = ML_REPLACE_WSPACE;
    entries[0].multiline_timeout = 5;
    entries[0].fp = fopen(log_path, "r");
    assert(entries[0].fp != NULL);
    logff = entries;

    reset_captured();
    logr_begin_read();
    read_multiline_regex(0, &rc, 0);

    /* First event flushed when second timestamp arrived; second is still buffered */
    assert(captured_count == 1);
    assert(strcmp(captured[0],
                  "2026-12-29 ERROR boom   at Foo.bar(Foo.java:10)   at Main.run(Main.java:20)") == 0);

    /* Expire timeout -> second event flushes */
    logcollector_multiline_regex_flush_if_expired(0, time(NULL) + 10);
    assert(captured_count == 2);
    assert(strcmp(captured[1], "2026-12-29 INFO recovered") == 0);

    logcollector_multiline_regex_free(0);
    fclose(entries[0].fp);
    logff = NULL;
}

static void test_match_end_and_all(const char *tmpdir)
{
    char log_path[512];
    logreader entries[2];
    int rc = 0;

    /* match="end" with replace="no-replace" */
    snprintf(log_path, sizeof(log_path), "%s/end.log", tmpdir);
    assert(write_text(log_path, "w",
                      "BEGIN\n"
                      "body line\n"
                      "END\n") == 0);

    memset(entries, 0, sizeof(entries));
    entries[0].file = log_path;
    entries[0].logformat = (char *)"multi-line-regex";
    entries[0].multiline_regex = (char *)"^END$";
    entries[0].multiline_match = ML_MATCH_END;
    entries[0].multiline_replace = ML_REPLACE_NO_REPLACE;
    entries[0].multiline_timeout = 5;
    entries[0].fp = fopen(log_path, "r");
    assert(entries[0].fp != NULL);
    logff = entries;

    reset_captured();
    logr_begin_read();
    read_multiline_regex(0, &rc, 0);
    assert(captured_count == 1);
    assert(strcmp(captured[0], "BEGIN\nbody line\nEND") == 0);

    logcollector_multiline_regex_free(0);
    fclose(entries[0].fp);

    /* match="all" with replace="none" */
    snprintf(log_path, sizeof(log_path), "%s/all.log", tmpdir);
    assert(write_text(log_path, "w",
                      "PART:A\n"
                      "PART:B\n"
                      "SINGLE\n") == 0);

    memset(entries, 0, sizeof(entries));
    entries[0].file = log_path;
    entries[0].logformat = (char *)"multi-line-regex";
    entries[0].multiline_regex = (char *)"^PART:";
    entries[0].multiline_match = ML_MATCH_ALL;
    entries[0].multiline_replace = ML_REPLACE_NONE;
    entries[0].multiline_timeout = 5;
    entries[0].fp = fopen(log_path, "r");
    assert(entries[0].fp != NULL);
    logff = entries;

    reset_captured();
    logr_begin_read();
    read_multiline_regex(0, &rc, 0);
    assert(captured_count == 2);
    assert(strcmp(captured[0], "PART:APART:B") == 0);
    assert(strcmp(captured[1], "SINGLE") == 0);

    logcollector_multiline_regex_free(0);
    fclose(entries[0].fp);
    logff = NULL;
}

int main(void)
{
    char tmpl[] = "/tmp/ossec_mlre_test_XXXXXX";
    char *tmpdir = mkdtemp(tmpl);
    assert(tmpdir != NULL);

    test_config_parsing(tmpdir);
    test_match_start_and_timeout(tmpdir);
    test_match_end_and_all(tmpdir);

    printf("PASS: issue_logcollector_multiline_regex\n");
    return 0;
}
