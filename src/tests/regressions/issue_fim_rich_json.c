/*
 * Regression test: Richer FIM JSON output (diff, size, mtime, inode,
 * uname/gname) + check_mtime / check_inode config & wire encoding.
 *
 * Build (from src/ after TARGET=server):
 *   make -f tests/regressions/Makefile issue_fim_rich_json
 *
 * Run:
 *   ./issue_fim_rich_json
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "shared.h"
#include "fim_sum_op.h"
#include "config/syscheck-config.h"
#include "config/config.h"
#include "analysisd/config.h"
#include "eventinfo.h"
#include "format/to_json.h"
#include "cJSON.h"

/* Symbols referenced by to_json.c / eventinfo.c */
long int __crt_ftell = 42;
_Config Config;
OSDecoderInfo *NULL_Decoder = NULL;

static int failures;

#define CHECK(cond, msg) do { \
        if (cond) { printf("  ok:   %s\n", msg); } \
        else { printf("  FAIL: %s\n", msg); failures++; } \
    } while (0)

static void test_token_encode_decode(void)
{
    char enc[256];
    char dec[256];

    fim_sum_encode_token("NT AUTHORITY\\SYSTEM", enc, sizeof(enc));
    CHECK(strchr(enc, ' ') == NULL && strchr(enc, ':') == NULL &&
          strchr(enc, '\n') == NULL,
          "encode_token strips spaces/colons/newlines");
    fim_sum_decode_token(enc, dec, sizeof(dec));
    CHECK(strcmp(dec, "NT AUTHORITY\\SYSTEM") == 0,
          "encode/decode round-trips Windows domain\\user with space");

    fim_sum_encode_token("user:100%\n\t", enc, sizeof(enc));
    CHECK(strchr(enc, ':') == NULL && strchr(enc, '\n') == NULL &&
          strchr(enc, '\t') == NULL,
          "encode_token escapes colon, percent, and control chars");
    fim_sum_decode_token(enc, dec, sizeof(dec));
    CHECK(strcmp(dec, "user:100%\n\t") == 0,
          "encode/decode round-trips special characters");

    /* %00 must not truncate decoded string */
    fim_sum_decode_token("ab%00cd", dec, sizeof(dec));
    CHECK(strcmp(dec, "ab%00cd") == 0,
          "decode_token ignores embedded %00 instead of truncating");
}

static void test_fim_sum_change_detection(void)
{
    const char *legacy =
        "100:33188:0:0:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:"
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb:"
        "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    const char *ext_base =
        "100:33188:0:0:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:"
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb:"
        "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc:"
        "0::1700000000:12345:root:wheel";
    const char *ext_mtime =
        "100:33188:0:0:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:"
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb:"
        "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc:"
        "0::1700000099:12345:root:wheel";
    const char *ext_inode =
        "100:33188:0:0:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:"
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb:"
        "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc:"
        "0::1700000000:99999:root:wheel";
    const char *ext_uname_only =
        "100:33188:0:0:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:"
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb:"
        "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc:"
        "0::1700000000:12345:toor:staff";
    const char *ext_no_mtime =
        "100:33188:0:0:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:"
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb:"
        "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc:"
        "0:::12345:root:wheel";

    CHECK(fim_sum_has_real_change(legacy, ext_base) == 0,
          "legacy 7-field -> extended 13-field upgrade is quiet");
    CHECK(fim_sum_has_real_change(ext_base, ext_mtime) == 1,
          "mtime change detected when both sides have mtime");
    CHECK(fim_sum_has_real_change(ext_base, ext_inode) == 1,
          "inode change detected when both sides have inode");
    CHECK(fim_sum_has_real_change(ext_base, ext_uname_only) == 0,
          "uname/gname-only change with same uid/gid does not false-alert");
    CHECK(fim_sum_has_real_change(ext_base, ext_no_mtime) == 0,
          "disabling check_mtime (empty slot) is quiet");
}

static void test_syscheck_config_mtime_inode(void)
{
    char tmpl[] = "/tmp/ossec_fim_cfg_XXXXXX";
    int fd;
    FILE *fp;
    syscheck_config sk;
    char opts_str[256];

    fd = mkstemp(tmpl);
    CHECK(fd >= 0, "created temp ossec.conf for syscheck config test");
    if (fd < 0) {
        return;
    }
    fp = fdopen(fd, "w");
    fprintf(fp,
            "<ossec_config>\n"
            "  <syscheck>\n"
            "    <directories check_all=\"yes\">/etc</directories>\n"
            "    <directories check_mtime=\"yes\" check_inode=\"yes\" check_size=\"yes\">/opt/app</directories>\n"
            "  </syscheck>\n"
            "</ossec_config>\n");
    fclose(fp);

    memset(&sk, 0, sizeof(sk));
    CHECK(ReadConfig(CSYSCHECK, tmpl, &sk, NULL) >= 0,
          "ReadConfig(CSYSCHECK) parses check_mtime and check_inode");
    CHECK(sk.dir && sk.dir[0] && sk.dir[1], "both <directories> entries parsed");
    if (sk.dir && sk.dir[0] && sk.dir[1]) {
        CHECK((sk.opts[0] & (CHECK_MTIME | CHECK_INODE)) == 0,
              "check_all=\"yes\" does not unexpectedly enable check_mtime/check_inode");
        CHECK((sk.opts[1] & CHECK_MTIME) != 0 && (sk.opts[1] & CHECK_INODE) != 0,
              "check_mtime=\"yes\" check_inode=\"yes\" sets CHECK_MTIME | CHECK_INODE");
        syscheck_opts2str(opts_str, sizeof(opts_str), sk.opts[1]);
        CHECK(strstr(opts_str, "mtime") != NULL && strstr(opts_str, "inode") != NULL,
              "syscheck_opts2str includes mtime and inode");
    }

    unlink(tmpl);
}

static void test_to_json_modified_and_new(void)
{
    Eventinfo *lf;
    RuleInfo rule;
    OSDecoderInfo dec;
    char *json_str;
    cJSON *root;
    cJSON *sf;
    cJSON *item;

    memset(&Config, 0, sizeof(Config));
    memset(&rule, 0, sizeof(rule));
    memset(&dec, 0, sizeof(dec));
    rule.level = 7;
    rule.sigid = 550;
    rule.comment = (char *)"Integrity checksum changed.";
    dec.name = (char *)"syscheck_integrity_changed";

    /* 1. Modified file with full metadata + diff */
    os_calloc(1, sizeof(Eventinfo), lf);
    Zero_Eventinfo(lf);
    lf->time = 1700000100;
    lf->generated_rule = &rule;
    lf->decoder_info = &dec;
    os_strdup("/etc/test.conf", lf->filename);
    os_strdup("120", lf->size_before);
    os_strdup("145", lf->size_after);
    os_strdup("0", lf->owner_before);
    os_strdup("1000", lf->owner_after);
    os_strdup("0", lf->gowner_before);
    os_strdup("1000", lf->gowner_after);
    os_strdup("root", lf->uname_before);
    os_strdup("NT AUTHORITY\\SYSTEM", lf->uname_after);
    os_strdup("root", lf->gname_before);
    os_strdup("wheel", lf->gname_after);
    lf->perm_before = 33188;
    lf->perm_after = 33261;
    os_strdup("1700000000", lf->mtime_before);
    os_strdup("1700000099", lf->mtime_after);
    os_strdup("10001", lf->inode_before);
    os_strdup("10002", lf->inode_after);
    os_strdup("1c1\n< old line\n---\n> new line\n", lf->changed_content);
    os_strdup("11111111111111111111111111111111", lf->md5_before);
    os_strdup("22222222222222222222222222222222", lf->md5_after);
    os_strdup("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", lf->sha1_before);
    os_strdup("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", lf->sha1_after);

    json_str = Eventinfo_to_jsonstr(lf);
    CHECK(json_str != NULL, "Eventinfo_to_jsonstr returned JSON for modified file");
    root = cJSON_Parse(json_str);
    CHECK(root != NULL, "Eventinfo_to_jsonstr output is valid JSON");
    sf = root ? cJSON_GetObjectItem(root, "SyscheckFile") : NULL;
    CHECK(sf != NULL, "SyscheckFile object present");
    if (sf) {
        item = cJSON_GetObjectItem(sf, "size_before");
        CHECK(item && strcmp(item->valuestring, "120") == 0, "SyscheckFile.size_before emitted");
        item = cJSON_GetObjectItem(sf, "size_after");
        CHECK(item && strcmp(item->valuestring, "145") == 0, "SyscheckFile.size_after emitted");
        item = cJSON_GetObjectItem(sf, "uname_before");
        CHECK(item && strcmp(item->valuestring, "root") == 0, "SyscheckFile.uname_before emitted");
        item = cJSON_GetObjectItem(sf, "uname_after");
        CHECK(item && strcmp(item->valuestring, "NT AUTHORITY\\SYSTEM") == 0,
              "SyscheckFile.uname_after preserves Windows DOMAIN\\User");
        item = cJSON_GetObjectItem(sf, "gname_before");
        CHECK(item && strcmp(item->valuestring, "root") == 0, "SyscheckFile.gname_before emitted");
        item = cJSON_GetObjectItem(sf, "gname_after");
        CHECK(item && strcmp(item->valuestring, "wheel") == 0, "SyscheckFile.gname_after emitted");
        item = cJSON_GetObjectItem(sf, "mtime_before");
        CHECK(item && strcmp(item->valuestring, "1700000000") == 0, "SyscheckFile.mtime_before emitted");
        item = cJSON_GetObjectItem(sf, "mtime_after");
        CHECK(item && strcmp(item->valuestring, "1700000099") == 0, "SyscheckFile.mtime_after emitted");
        item = cJSON_GetObjectItem(sf, "inode_before");
        CHECK(item && strcmp(item->valuestring, "10001") == 0, "SyscheckFile.inode_before emitted");
        item = cJSON_GetObjectItem(sf, "inode_after");
        CHECK(item && strcmp(item->valuestring, "10002") == 0, "SyscheckFile.inode_after emitted");
        item = cJSON_GetObjectItem(sf, "diff");
        CHECK(item && strstr(item->valuestring, "> new line") != NULL,
              "SyscheckFile.diff contains report_changes diff");
    }
    cJSON_Delete(root);
    free(json_str);

    /* Archive JSON should also emit changed sha1/owner/gowner + new fields */
    json_str = Archiveinfo_to_jsonstr(lf);
    root = json_str ? cJSON_Parse(json_str) : NULL;
    CHECK(root != NULL, "Archiveinfo_to_jsonstr output is valid JSON");
    if (root) {
        item = cJSON_GetObjectItem(root, "sha1_after");
        CHECK(item && strcmp(item->valuestring, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb") == 0,
              "Archiveinfo_to_jsonstr emits changed sha1 (inverted check fixed)");
        item = cJSON_GetObjectItem(root, "owner_after");
        CHECK(item && strcmp(item->valuestring, "1000") == 0,
              "Archiveinfo_to_jsonstr emits changed owner (inverted check fixed)");
        item = cJSON_GetObjectItem(root, "size_after");
        CHECK(item && strcmp(item->valuestring, "145") == 0,
              "Archiveinfo_to_jsonstr emits size_after");
        item = cJSON_GetObjectItem(root, "diff");
        CHECK(item && strstr(item->valuestring, "> new line") != NULL,
              "Archiveinfo_to_jsonstr emits diff");
    }
    cJSON_Delete(root);
    free(json_str);
    Free_Eventinfo(lf);

    /* 2. New file event (*_before == NULL, *_after != NULL) */
    os_calloc(1, sizeof(Eventinfo), lf);
    Zero_Eventinfo(lf);
    lf->time = 1700000200;
    lf->generated_rule = &rule;
    lf->decoder_info = &dec;
    os_strdup("/etc/new.conf", lf->filename);
    os_strdup("512", lf->size_after);
    os_strdup("0", lf->owner_after);
    os_strdup("0", lf->gowner_after);
    os_strdup("root", lf->uname_after);
    os_strdup("root", lf->gname_after);
    lf->perm_after = 33188;
    os_strdup("1700000200", lf->mtime_after);
    os_strdup("20001", lf->inode_after);

    json_str = Eventinfo_to_jsonstr(lf);
    root = json_str ? cJSON_Parse(json_str) : NULL;
    sf = root ? cJSON_GetObjectItem(root, "SyscheckFile") : NULL;
    CHECK(sf != NULL, "new file: SyscheckFile object present");
    if (sf) {
        CHECK(cJSON_GetObjectItem(sf, "size_before") == NULL &&
              cJSON_GetObjectItem(sf, "size_after") != NULL,
              "new file: emits size_after without size_before");
        CHECK(cJSON_GetObjectItem(sf, "uname_before") == NULL &&
              cJSON_GetObjectItem(sf, "uname_after") != NULL,
              "new file: emits uname_after without uname_before");
        CHECK(cJSON_GetObjectItem(sf, "mtime_after") != NULL &&
              cJSON_GetObjectItem(sf, "inode_after") != NULL,
              "new file: emits mtime_after and inode_after");
        CHECK(cJSON_GetObjectItem(sf, "perm_after") != NULL &&
              cJSON_GetObjectItem(sf, "perm_before") == NULL,
              "new file: emits perm_after without perm_before");
    }
    cJSON_Delete(root);
    free(json_str);
    Free_Eventinfo(lf);
}

int main(void)
{
    printf("issue_fim_rich_json:\n");
    test_token_encode_decode();
    test_fim_sum_change_detection();
    test_syscheck_config_mtime_inode();
    test_to_json_modified_and_new();

    if (failures) {
        printf("%d check(s) failed\n", failures);
        return 1;
    }
    printf("OK\n");
    return 0;
}
