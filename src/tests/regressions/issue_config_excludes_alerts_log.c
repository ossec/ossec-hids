/* Regression test for <rule_exclude>, <decoder_exclude>, and <alerts_log>. */

#include "shared.h"
#include "config/config.h"
#include "config/global-config.h"
#include "analysisd/alerts/getloglocation.h"
#include "analysisd/alerts/log.h"
#include "analysisd/analysisd.h"
#include "analysisd/config.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

OSDecoderInfo *NULL_Decoder = NULL;

static int write_text(const char *path, const char *text)
{
    FILE *fp = fopen(path, "w");
    if (!fp) {
        return -1;
    }
    if (fputs(text, fp) == EOF) {
        fclose(fp);
        return -1;
    }
    return fclose(fp);
}

static int list_contains(char *const *list, const char *needle)
{
    int i;
    if (!list) {
        return 0;
    }
    for (i = 0; list[i] != NULL; i++) {
        if (strcmp(list[i], needle) == 0) {
            return 1;
        }
    }
    return 0;
}

static void test_alerts_log_config(const char *tmpdir)
{
    char cfg_path[512];
    Eventinfo ev;

    /* Default is enabled (1) */
    snprintf(cfg_path, sizeof(cfg_path), "%s/default.conf", tmpdir);
    assert(write_text(cfg_path,
                      "<ossec_config><global>"
                      "<jsonout_output>yes</jsonout_output>"
                      "</global></ossec_config>\n") == 0);
    assert(GlobalConf(cfg_path) == 0);
    assert(Config.alerts_log == 1);
    assert(Config.jsonout_output == 1);

    /* Explicit no disables alerts.log while keeping jsonout_output */
    snprintf(cfg_path, sizeof(cfg_path), "%s/no.conf", tmpdir);
    assert(write_text(cfg_path,
                      "<ossec_config><global>"
                      "<alerts_log>no</alerts_log>"
                      "<jsonout_output>yes</jsonout_output>"
                      "</global></ossec_config>\n") == 0);
    assert(GlobalConf(cfg_path) == 0);
    assert(Config.alerts_log == 0);
    assert(Config.jsonout_output == 1);

    /* Explicit yes re-enables */
    snprintf(cfg_path, sizeof(cfg_path), "%s/yes.conf", tmpdir);
    assert(write_text(cfg_path,
                      "<ossec_config><global>"
                      "<alerts_log>yes</alerts_log>"
                      "</global></ossec_config>\n") == 0);
    assert(GlobalConf(cfg_path) == 0);
    assert(Config.alerts_log == 1);

    /* Invalid value rejected */
    snprintf(cfg_path, sizeof(cfg_path), "%s/bad.conf", tmpdir);
    assert(write_text(cfg_path,
                      "<ossec_config><global>"
                      "<alerts_log>maybe</alerts_log>"
                      "</global></ossec_config>\n") == 0);
    assert(GlobalConf(cfg_path) < 0);

    /* Defensive NULL _aflog check in OS_Log / OS_CustomLog */
    {
        RuleInfo ri;
        _aflog = NULL;
        memset(&ev, 0, sizeof(ev));
        memset(&ri, 0, sizeof(ri));
        ri.sigid = 100001;
        ri.level = 5;
        ev.generated_rule = &ri;
        OS_Log(&ev);
        OS_CustomLog(&ev, "$RULEID");
    }
}

static void test_rule_and_decoder_excludes(const char *tmpdir)
{
    char cfg_path[512];
    char rules_dir[512];
    char dec_dir[512];
    char fpath[1024];
    char xml[4096];
    char *excl[3] = { (char *)"skip_a.xml", (char *)"sub/skip_b.xml", NULL };

    /* Direct os_file_excluded checks */
    assert(os_file_excluded("skip_a.xml", excl) == 1);
    assert(os_file_excluded("rules/skip_a.xml", excl) == 1);
    assert(os_file_excluded("sub/skip_b.xml", excl) == 1);
    assert(os_file_excluded("other/skip_b.xml", excl) == 0);
    assert(os_file_excluded("keep.xml", excl) == 0);
    assert(os_file_excluded(NULL, excl) == 0);
    assert(os_file_excluded("skip_a.xml", NULL) == 0);

    /* Create temporary rules/ and decoders/ directories */
    snprintf(rules_dir, sizeof(rules_dir), "%s/rules", tmpdir);
    snprintf(dec_dir, sizeof(dec_dir), "%s/decoders", tmpdir);
    assert(mkdir(rules_dir, 0700) == 0);
    assert(mkdir(dec_dir, 0700) == 0);

    snprintf(fpath, sizeof(fpath), "%s/keep_rule.xml", rules_dir);
    assert(write_text(fpath, "<group name=\"test,\"></group>\n") == 0);
    snprintf(fpath, sizeof(fpath), "%s/drop_by_base.xml", rules_dir);
    assert(write_text(fpath, "<group name=\"test,\"></group>\n") == 0);
    snprintf(fpath, sizeof(fpath), "%s/drop_by_path.xml", rules_dir);
    assert(write_text(fpath, "<group name=\"test,\"></group>\n") == 0);

    snprintf(fpath, sizeof(fpath), "%s/keep_dec.xml", dec_dir);
    assert(write_text(fpath, "<decoder name=\"t\"></decoder>\n") == 0);
    snprintf(fpath, sizeof(fpath), "%s/drop_dec.xml", dec_dir);
    assert(write_text(fpath, "<decoder name=\"t\"></decoder>\n") == 0);

    /* Test excludes before, after, and in a second <rules> block */
    snprintf(cfg_path, sizeof(cfg_path), "%s/rules.conf", tmpdir);
    snprintf(xml, sizeof(xml),
             "<ossec_config>\n"
             "  <rules>\n"
             "    <rule_exclude>explicit_drop.xml</rule_exclude>\n"
             "    <include>explicit_keep.xml</include>\n"
             "    <include>explicit_drop.xml</include>\n"
             "    <rule_dir>%s</rule_dir>\n"
             "    <rule_exclude>drop_by_base.xml</rule_exclude>\n"
             "    <decoder>dec_keep.xml</decoder>\n"
             "    <decoder>dec_drop.xml</decoder>\n"
             "    <decoder_dir>%s</decoder_dir>\n"
             "    <decoder_exclude>dec_drop.xml</decoder_exclude>\n"
             "    <decoder_exclude>drop_dec.xml</decoder_exclude>\n"
             "  </rules>\n"
             "  <rules>\n"
             "    <rule_exclude>%s/drop_by_path.xml</rule_exclude>\n"
             "  </rules>\n"
             "</ossec_config>\n",
             rules_dir, dec_dir, rules_dir);
    assert(write_text(cfg_path, xml) == 0);

    assert(GlobalConf(cfg_path) == 0);
    assert(Config.includes != NULL);
    assert(Config.decoders != NULL);

    /* Kept rules */
    assert(list_contains(Config.includes, "explicit_keep.xml") == 1);
    snprintf(fpath, sizeof(fpath), "%s/keep_rule.xml", rules_dir);
    assert(list_contains(Config.includes, fpath) == 1);

    /* Excluded rules */
    assert(list_contains(Config.includes, "explicit_drop.xml") == 0);
    snprintf(fpath, sizeof(fpath), "%s/drop_by_base.xml", rules_dir);
    assert(list_contains(Config.includes, fpath) == 0);
    snprintf(fpath, sizeof(fpath), "%s/drop_by_path.xml", rules_dir);
    assert(list_contains(Config.includes, fpath) == 0);

    /* Kept decoders */
    assert(list_contains(Config.decoders, "dec_keep.xml") == 1);
    snprintf(fpath, sizeof(fpath), "%s/keep_dec.xml", dec_dir);
    assert(list_contains(Config.decoders, fpath) == 1);

    /* Excluded decoders */
    assert(list_contains(Config.decoders, "dec_drop.xml") == 0);
    snprintf(fpath, sizeof(fpath), "%s/drop_dec.xml", dec_dir);
    assert(list_contains(Config.decoders, fpath) == 0);
}

int main(void)
{
    char tmpl[] = "/tmp/ossec_cfg_ergo_XXXXXX";
    char *tmpdir = mkdtemp(tmpl);
    assert(tmpdir != NULL);

    test_alerts_log_config(tmpdir);
    test_rule_and_decoder_excludes(tmpdir);

    printf("PASS: issue_config_excludes_alerts_log\n");
    return 0;
}
