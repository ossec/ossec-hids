/* Regression tests for 8 Windows agent & rootcheck ordinary bugs:
 * - ANT-2026-4T2PX1DK: read_bookmark() fread off-by-one past OS_MAXSTR
 * - ANT-2026-XX0ZUGGR: readel() stale el_sstring[] entries across records
 * - ANT-2026-B72J2DCL: truncated DACL snapshots (also tested in win_acl_test)
 * - ANT-2026-PXEJ8X7V: Unix agent rk_fopen_policy() refuses FIFOs without blocking
 * - ANT-2026-AOM61KMN: os_ads_stream_name_text() lossless UTF-16LE formatting
 * - ANT-2026-PLX947XP: __os_winreg_open_key() per-view loop (no || bug/leak)
 * - ANT-2026-GRMVOXYF: rk_check_file() checks 2nd & last comma items without mutating input
 * - ANT-2026-ZJDPDT2P: long paths (>1024 bytes) preserved in rootcheck alerts
 */

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "shared.h"
#include "rootcheck.h"

rkconfig rootcheck;
char **rk_sys_file;
char **rk_sys_name;
int rk_sys_count;
char total_ports_udp[65535 + 1];
char total_ports_tcp[65535 + 1];

int notify_rk(int rk_type, const char *msg)
{
    (void)rk_type;
    (void)msg;
    return (0);
}

static int failures = 0;

static void check(int cond, const char *desc)
{
    if (!cond) {
        fprintf(stderr, "FAIL: %s\n", desc);
        failures++;
    }
}

static char *read_source_file(const char *path)
{
    FILE *fp;
    long sz;
    char *buf;
    size_t n;

    fp = fopen(path, "r");
    if (!fp) {
        return (NULL);
    }
    if (fseek(fp, 0, SEEK_END) != 0 || (sz = ftell(fp)) < 0 ||
            fseek(fp, 0, SEEK_SET) != 0) {
        fclose(fp);
        return (NULL);
    }
    buf = (char *)malloc((size_t)sz + 1);
    if (!buf) {
        fclose(fp);
        return (NULL);
    }
    n = fread(buf, 1, (size_t)sz, fp);
    buf[n] = '\0';
    fclose(fp);
    return (buf);
}

/* ANT-2026-AOM61KMN: UTF-16LE ADS stream name formatting */
static void test_ads_stream_name_text(void)
{
    /* ":secret:$DATA" in UTF-16LE */
    const unsigned char ascii_u16[] = {
        ':', 0, 's', 0, 'e', 0, 'c', 0, 'r', 0, 'e', 0, 't', 0,
        ':', 0, '$', 0, 'D', 0, 'A', 0, 'T', 0, 'A', 0
    };
    /* U+7200 (0x00, 0x72) vs ASCII 'r' (0x72, 0x00) */
    const unsigned char shifted_u16[] = { 0x00, 0x72 };
    const unsigned char plain_r_u16[] = { 0x72, 0x00 };
    /* U+6162 (0x62, 0x61), backslash, newline */
    const unsigned char packed_u16[] = { 0x62, 0x61, 0x5c, 0x00, 0x0a, 0x00 };
    char out1[OS_ADS_STREAM_NAME_TEXT];
    char out2[OS_ADS_STREAM_NAME_TEXT];
    char small[5];

    check(os_ads_stream_name_text(ascii_u16, sizeof(ascii_u16), out1, sizeof(out1)) == 1,
          "AOM61KMN: ASCII stream name fits");
    check(strcmp(out1, ":secret:$DATA") == 0,
          "AOM61KMN: ASCII stream name decoded verbatim");

    check(os_ads_stream_name_text(shifted_u16, sizeof(shifted_u16), out1, sizeof(out1)) == 1,
          "AOM61KMN: U+7200 fits");
    check(os_ads_stream_name_text(plain_r_u16, sizeof(plain_r_u16), out2, sizeof(out2)) == 1,
          "AOM61KMN: ASCII 'r' fits");
    check(strcmp(out1, "\\u7200") == 0, "AOM61KMN: U+7200 escaped as \\u7200");
    check(strcmp(out2, "r") == 0, "AOM61KMN: ASCII 'r' stays 'r'");
    check(strcmp(out1, out2) != 0, "AOM61KMN: U+7200 does not collide with 'r'");

    check(os_ads_stream_name_text(packed_u16, sizeof(packed_u16), out1, sizeof(out1)) == 1,
          "AOM61KMN: packed/backslash/control fit");
    check(strcmp(out1, "\\u6162\\u005c\\u000a") == 0,
          "AOM61KMN: packed/backslash/control escaped");

    check(os_ads_stream_name_text(ascii_u16, sizeof(ascii_u16), small, sizeof(small)) == 0,
          "AOM61KMN: small buffer reports truncation");
    check(strcmp(small, ":sec") == 0,
          "AOM61KMN: small buffer NUL-terminated cleanly");
}

/* ANT-2026-PXEJ8X7V: Unix agent rk_fopen_policy refuses FIFO without blocking */
static void test_agent_policy_fifo(void)
{
    char dir[] = "/tmp/ossec_rk_fifo_XXXXXX";
    char reg_path[256];
    char fifo_path[256];
    FILE *fp;

    if (!mkdtemp(dir)) {
        fprintf(stderr, "FAIL: mkdtemp failed\n");
        failures++;
        return;
    }

    snprintf(reg_path, sizeof(reg_path), "%s/policy.txt", dir);
    snprintf(fifo_path, sizeof(fifo_path), "%s/policy.fifo", dir);

    fp = fopen(reg_path, "w");
    check(fp != NULL, "PXEJ8X7V: create regular policy file");
    if (fp) {
        fputs("# ok\n", fp);
        fclose(fp);
    }

    fp = rk_fopen_policy(reg_path);
    check(fp != NULL, "PXEJ8X7V: agent rk_fopen_policy opens regular file");
    check(rk_fopen_policy_refused == 0, "PXEJ8X7V: regular file not refused");
    if (fp) {
        fclose(fp);
    }

    check(mkfifo(fifo_path, 0600) == 0, "PXEJ8X7V: mkfifo");
    errno = 0;
    fp = rk_fopen_policy(fifo_path);
    check(fp == NULL, "PXEJ8X7V: agent rk_fopen_policy refuses FIFO without blocking");
    check(rk_fopen_policy_refused == 1, "PXEJ8X7V: rk_fopen_policy_refused set for FIFO");
    check(errno == EACCES, "PXEJ8X7V: errno set to EACCES for FIFO");

    unlink(fifo_path);
    unlink(reg_path);
    rmdir(dir);
}

/* ANT-2026-GRMVOXYF & ANT-2026-ZJDPDT2P: comma-separated list & long path alerts */
static void test_comma_list_and_long_path(void)
{
    char dir[] = "/tmp/ossec_rk_comma_XXXXXX";
    char f2[256];
    char f4[256];
    char list1[1024];
    char list1_orig[1024];
    char list2[1024];
    char list2_orig[1024];
    char deep_dir[1600];
    char deep_file[1700];
    FILE *fp;
    int i;

    if (!mkdtemp(dir)) {
        fprintf(stderr, "FAIL: mkdtemp failed\n");
        failures++;
        return;
    }

    memset(&rootcheck, 0, sizeof(rootcheck));
    rk_scan_reset();

    snprintf(f2, sizeof(f2), "%s/second.conf", dir);
    snprintf(f4, sizeof(f4), "%s/fourth.conf", dir);

    fp = fopen(f2, "w");
    if (fp) {
        fputs("expose_php = On\n", fp);
        fclose(fp);
    }
    fp = fopen(f4, "w");
    if (fp) {
        fputs("allow_url_fopen = On\n", fp);
        fclose(fp);
    }

    /* 2nd item in 4-item list matches; caller string must stay unmodified */
    snprintf(list1, sizeof(list1), "%s/missing1,%s,%s/missing3,%s", dir, f2, dir, f4);
    snprintf(list1_orig, sizeof(list1_orig), "%s", list1);
    check(rk_check_file(list1, "r:expose_php") == 1,
          "GRMVOXYF: 2nd element in comma-separated list matched");
    check(strcmp(list1, list1_orig) == 0,
          "GRMVOXYF: caller comma list string not mutated (2nd match)");
    rk_alert_clear();

    /* Last (4th) item in 4-item list matches when first 3 are absent */
    snprintf(list2, sizeof(list2), "%s/m1,%s/m2,%s/m3,%s", dir, dir, dir, f4);
    snprintf(list2_orig, sizeof(list2_orig), "%s", list2);
    check(rk_check_file(list2, "r:allow_url_fopen") == 1,
          "GRMVOXYF: last element in 4-item comma list matched");
    check(strcmp(list2, list2_orig) == 0,
          "GRMVOXYF: caller comma list string not mutated (last match)");
    rk_alert_clear();

    /* Existence check (pattern == NULL) on last element */
    check(rk_check_file(list2, NULL) == 1,
          "GRMVOXYF: last element existence check matched");
    check(strcmp(list2, list2_orig) == 0,
          "GRMVOXYF: caller comma list string not mutated (existence check)");
    rk_alert_clear();

    /* ANT-2026-ZJDPDT2P: >1100-byte path preserved in rootcheck.alert_msg */
    snprintf(deep_dir, sizeof(deep_dir), "%s", dir);
    for (i = 0; i < 12; i++) {
        size_t len = strlen(deep_dir);
        snprintf(deep_dir + len, sizeof(deep_dir) - len,
                 "/subdir_%02d_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                 i);
        if (mkdir(deep_dir, 0700) != 0) {
            break;
        }
    }
    snprintf(deep_file, sizeof(deep_file), "%s/unique_tail_marker.txt", deep_dir);
    fp = fopen(deep_file, "w");
    check(fp != NULL && strlen(deep_file) > 1100,
          "ZJDPDT2P: created >1100-byte file path");
    if (fp) {
        fputs("needle\n", fp);
        fclose(fp);
    }

    check(rk_check_file(deep_file, "needle") == 1,
          "ZJDPDT2P: matched file at >1100-byte path");
    check(rootcheck.alert_msg != NULL && rootcheck.alert_msg[0] != NULL &&
          strstr(rootcheck.alert_msg[0], "unique_tail_marker.txt") != NULL,
          "ZJDPDT2P: alert_msg preserves full >1100-byte path without truncation");
    rk_alert_clear();

    /* Clean up deep directory tree */
    unlink(deep_file);
    for (i = 11; i >= 0; i--) {
        char *slash = strrchr(deep_dir, '/');
        rmdir(deep_dir);
        if (slash) {
            *slash = '\0';
        }
    }
    unlink(f2);
    unlink(f4);
    rmdir(dir);
}

/* Source-level guards for Windows-only code paths */
static void test_windows_source_guards(void)
{
    char *src;

    src = read_source_file("logcollector/read_win_event_channel.c");
    check(src != NULL, "4T2PX1DK: read read_win_event_channel.c");
    if (src) {
        check(strstr(src, "fread(bookmark_xml, sizeof(wchar_t), OS_MAXSTR - 1, fp)") != NULL,
              "4T2PX1DK: read_bookmark caps fread at OS_MAXSTR - 1");
        free(src);
    }

    src = read_source_file("logcollector/read_win_el.c");
    check(src != NULL, "XX0ZUGGR: read read_win_el.c");
    if (src) {
        check(strstr(src, "memset(el_sstring, 0, sizeof(el_sstring));") != NULL,
              "XX0ZUGGR: readel clears el_sstring per record");
        free(src);
    }

    src = read_source_file("rootcheck/win-common.c");
    check(src != NULL, "PLX947XP: read win-common.c");
    if (src) {
        check(strstr(src, "KEY_READ | KEY_WOW64_64KEY") != NULL &&
              strstr(src, "KEY_READ | KEY_WOW64_32KEY") != NULL &&
              strstr(src, "REG64MASK, &oshkey) ||") == NULL,
              "PLX947XP: __os_winreg_open_key loops over 64/32-bit views without ||");
        free(src);
    }
}

int main(void)
{
    test_ads_stream_name_text();
    test_agent_policy_fifo();
    test_comma_list_and_long_path();
    test_windows_source_guards();

    if (failures > 0) {
        fprintf(stderr, "FAILED: %d check(s) failed\n", failures);
        return (1);
    }

    printf("PASS: issue_win_rootcheck_bugs\n");
    return (0);
}
