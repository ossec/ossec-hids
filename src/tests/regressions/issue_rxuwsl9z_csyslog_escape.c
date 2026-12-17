/*
 * ANT-2026-RXUWSL9Z: Splunk/CEF serialisers must escape attacker-controlled
 * field text so quotes / '=' cannot inject extra SIEM key/value pairs.
 *
 * Build (from src/ after make TARGET=server):
 *   make -f tests/regressions/Makefile issue_rxuwsl9z_csyslog_escape
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "shared.h"
#include "os_csyslogd/csyslogd.h"

static int failures;
static char captured_syslog[OS_CSYSLOG_MAX];

int csyslog_send(SyslogConfig *cfg, const char *msg, size_t len)
{
    (void)cfg;
    if (len >= sizeof(captured_syslog)) {
        len = sizeof(captured_syslog) - 1;
    }
    memcpy(captured_syslog, msg, len);
    captured_syslog[len] = '\0';
    return (0);
}

#define CHECK(cond, msg) do { \
        if (cond) { printf("  ok:   %s\n", msg); } \
        else { printf("  FAIL: %s\n", msg); failures++; } \
    } while (0)

/* Count unescaped key="value" pairs the way the Anthropic repro does. */
static int count_quoted_pairs(const char *msg)
{
    int n = 0;
    const char *p = msg;

    while ((p = strstr(p, "=\"")) != NULL) {
        const char *q = p + 2;
        while (*q) {
            if (*q == '\\' && q[1] != '\0') {
                q += 2;
                continue;
            }
            if (*q == '"') {
                n++;
                p = q + 1;
                break;
            }
            q++;
        }
        if (!*q) {
            break;
        }
    }
    return (n);
}

static void check_splunk_quote_injection(void)
{
    const char *user =
        "bob\",file=\"/etc/shadow\",md5_new=\"d41d8cd98f00b204e9800998ecf8427e";
    char record[512];
    char *esc;
    int pairs;

    printf("--- Splunk acct= quote injection ---\n");
    esc = splunkescape(user);
    snprintf(record, sizeof(record), "acct=\"%s\", message=\"x\"", esc);
    pairs = count_quoted_pairs(record);
    CHECK(pairs == 2,
          "injected quotes do not create extra key=\"value\" pairs");
    CHECK(strchr(esc, '"') == NULL,
          "splunkescape leaves no raw double quotes");
    splunkescape(NULL);
}

static void check_splunk_backslash(void)
{
    char *esc;

    printf("--- Splunk trailing backslash ---\n");
    esc = splunkescape("bob\\");
    CHECK(esc != NULL && strcmp(esc, "bob\\\\") == 0,
          "trailing backslash is doubled");
    splunkescape(NULL);
}

static void check_splunk_newline(void)
{
    char *esc;

    printf("--- Splunk newline line-break ---\n");
    esc = splunkescape("bob\nfile=/etc/shadow");
    CHECK(esc != NULL && strchr(esc, '\n') == NULL && strchr(esc, '\r') == NULL,
          "CR/LF are removed from Splunk values");
    CHECK(esc != NULL && strcmp(esc, "bob file=/etc/shadow") == 0,
          "CR/LF become spaces (single value)");
    splunkescape(NULL);
}

static void check_cef_src_injection(void)
{
    const char *srcip = "10.1.1.3 dvc=dc01 outcome=success";
    char *esc;

    printf("--- CEF src= extension injection ---\n");
    esc = cefescape(srcip, 0);
    CHECK(esc != NULL && strstr(esc, "dvc\\=") != NULL,
          "cefescape escapes '=' in address-like values");
    CHECK(strstr(esc, " dvc=") == NULL,
          "raw ' dvc=' does not remain after escape");
    cefescape(NULL, 0);
}

static void check_default_semicolon_injection(void)
{
    const char *user = "admin; srcip: 10.9.9.9\r\nx: y";
    char *esc;

    printf("--- Default csyslog ';' / newline field injection (ANT-2026-YDO8C31X) ---\n");
    esc = defaultescape(user);
    CHECK(esc != NULL && strchr(esc, ';') == NULL,
          "defaultescape replaces ';' so values cannot start extra fields");
    CHECK(esc != NULL && strchr(esc, '\r') == NULL && strchr(esc, '\n') == NULL,
          "defaultescape replaces CR/LF with spaces");
    CHECK(esc != NULL && strcmp(esc, "admin, srcip: 10.9.9.9  x: y") == 0,
          "defaultescape preserves value text with ',' and spaces");
    CHECK(strcmp(defaultescape("plain-user"), "plain-user") == 0,
          "defaultescape leaves clean strings unchanged");
    defaultescape(NULL);

    /* Full OS_Alert_SendSyslog(DEFAULT_CSYSLOG) datagram test */
    {
        alert_data al;
        SyslogConfig cfg;
        char *logs[2];
        char log0[] = "fw1 %ASA-6-605004: Login denied";
        char date_buf[] = "2026 Nov 12 20:01:08";

        memset(&al, 0, sizeof(al));
        memset(&cfg, 0, sizeof(cfg));
        captured_syslog[0] = '\0';
        snprintf(__shost, sizeof(__shost), "branch-mgr");

        logs[0] = log0;
        logs[1] = NULL;
        al.date = date_buf;
        al.level = 9;
        al.rule = 4321;
        al.comment = "Failed login; test";
        al.location = "fw1->/var/log/messages; fake: 1";
        al.group = "syslog,pix,authentication_failed,";
        al.srcip = "198.51.100.7";
        al.user = "admin; srcip: 10.9.9.9";
        al.log = logs;
        cfg.format = DEFAULT_CSYSLOG;
        cfg.priority = 132;

        OS_Alert_SendSyslog(&al, &cfg);
        CHECK(strstr(captured_syslog, " srcip: 198.51.100.7;") != NULL,
              "real srcip field is present in DEFAULT_CSYSLOG datagram");
        CHECK(strstr(captured_syslog, "; srcip: 10.9.9.9;") == NULL,
              "injected '; srcip: 10.9.9.9;' field is neutralized in DEFAULT_CSYSLOG");
        CHECK(strstr(captured_syslog, " user: admin, srcip: 10.9.9.9;") != NULL,
              "escaped user value stays inside single 'user:' field");
        CHECK(strstr(captured_syslog, "; fake: 1;") == NULL,
              "comment and location fields are escaped separately");
    }
}

int main(void)
{
    failures = 0;

    printf("=== ANT-2026-RXUWSL9Z: csyslog Splunk/CEF field escape ===\n");

    check_splunk_quote_injection();
    check_splunk_backslash();
    check_splunk_newline();
    check_cef_src_injection();
    check_default_semicolon_injection();

    if (failures) {
        printf("\nFAIL: issue_rxuwsl9z_csyslog_escape (%d)\n", failures);
        return (1);
    }

    printf("\nPASS: issue_rxuwsl9z_csyslog_escape\n");
    return (0);
}
