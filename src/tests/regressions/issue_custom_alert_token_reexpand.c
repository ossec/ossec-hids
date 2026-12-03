/*
 * custom_alert_output: OS_CustomLog must not expand token names found in
 * event values.
 *
 * Pre-fix, OS_CustomLog() replaced the tokens by one searchAndReplace() pass
 * per token over the string built so far, so "$FULLLOG" inside a user name
 * (or "$SRCIP" inside a location, ...) was expanded by the later passes. A
 * chain of such values multiplied: N names in each of hostname, location,
 * srcip and dstuser wrote more than N^4 copies of the log line, and one
 * agent message could ask analysisd for hundreds of GB.
 *
 * Build (from src/):
 *   make -f tests/regressions/Makefile issue_custom_alert_token_reexpand
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "shared.h"
#include "eventinfo.h"
#include "rules.h"
#include "alerts/log.h"

/* Normally owned by analysisd (config.c, alerts/getloglocation.c). */
FILE *_aflog;
FILE *_eflog;
FILE *_fflog;
long int __crt_ftell;

static int failures;

#define CHECK(cond, msg) do { \
        if (cond) { printf("  ok:   %s\n", msg); } \
        else { printf("  FAIL: %s\n", msg); failures++; } \
    } while (0)

void analysisd_log_io_lock(void)
{
}

void analysisd_log_io_unlock(void)
{
}

void OS_FreeRuleLastEvents(RuleInfo *rule)
{
    (void)rule;
}

void OS_MoveRuleLastEvents(RuleInfo *rule, Eventinfo *lf)
{
    (void)rule;
    (void)lf;
}

/* Run OS_CustomLog() and return the line it wrote (static buffer). */
static const char *custom_log(const Eventinfo *lf, const char *format, size_t *len)
{
    static char out[65536];
    size_t n;

    rewind(_aflog);
    if (ftruncate(fileno(_aflog), 0) != 0) {
        perror("ftruncate");
        exit(2);
    }

    OS_CustomLog(lf, format);

    rewind(_aflog);
    n = fread(out, 1, sizeof(out) - 1, _aflog);
    out[n] = '\0';
    if (len) {
        *len = n;
    }
    return (out);
}

int main(void)
{
    const char *format = "$TIMESTAMP $FTELL $RULEALERT$HOSTNAME $LOCATION $RULEID "
                         "$RULELEVEL $RULECOMMENT $RULEGROUP $SRCIP $DSTUSER $FULLLOG";
    char long_user[2001];
    char expected[4096];
    Eventinfo lf;
    RuleInfo rule;
    const char *out;
    size_t len;

    OS_SetName("issue_custom_alert_token_reexpand");

    _aflog = tmpfile();
    if (!_aflog) {
        perror("tmpfile");
        return (2);
    }

    memset(&rule, 0, sizeof(rule));
    rule.sigid = 5716;
    rule.level = 5;
    rule.alert_opts = DO_MAILALERT;
    rule.comment = "SSHD authentication failed.";
    rule.group = "syslog,sshd,";

    memset(&lf, 0, sizeof(lf));
    lf.generated_rule = &rule;
    lf.time = 1700000000;
    lf.alert_id = 42;
    lf.hostname = "web01";
    lf.location = "(web01) any->/var/log/auth.log";
    lf.srcip = "192.0.2.1";
    lf.dstuser = "root";
    lf.full_log = "Failed password for root\nfrom 192.0.2.1 port 22 ssh2";

    printf("Plain values:\n");
    out = custom_log(&lf, format, NULL);
    CHECK(strcmp(out, "1700000000 42 mail web01 (web01) any->/var/log/auth.log 5716 5 "
                 "SSHD authentication failed. syslog,sshd, 192.0.2.1 root "
                 "Failed password for root\\nfrom 192.0.2.1 port 22 ssh2\n") == 0,
          "every token is replaced by its value");

    lf.hostname = NULL;
    lf.srcip = NULL;
    lf.dstuser = NULL;
    rule.alert_opts = 0;
    out = custom_log(&lf, "$RULEALERT[$HOSTNAME] [$SRCIP] [$DSTUSER] $NOTATOKEN $ $HOSTNAME$", NULL);
    CHECK(strcmp(out, "[None] [None] [None] $NOTATOKEN $ None$\n") == 0,
          "missing values are None, unknown $ text is kept");

    printf("Token names inside event values:\n");
    lf.hostname = "$LOCATION$LOCATION";
    lf.location = "$SRCIP$SRCIP";
    lf.srcip = "$DSTUSER$DSTUSER";
    lf.dstuser = "$FULLLOG$FULLLOG";
    lf.full_log = "Failed password for $FULLLOG$FULLLOG from $DSTUSER$DSTUSER $TIMESTAMP $RULEGROUP";
    out = custom_log(&lf, "$HOSTNAME|$LOCATION|$SRCIP|$DSTUSER|$FULLLOG|$RULEGROUP", &len);
    snprintf(expected, sizeof(expected), "%s|%s|%s|%s|%s|%s\n",
             lf.hostname, lf.location, lf.srcip, lf.dstuser, lf.full_log, rule.group);
    CHECK(strcmp(out, expected) == 0, "values are written as they are");
    CHECK(len == strlen(expected), "the line is as long as format and values");

    printf("Value longer than the old 1024-byte scratch buffer:\n");
    memset(long_user, 'u', sizeof(long_user) - 1);
    long_user[sizeof(long_user) - 1] = '\0';
    lf.dstuser = long_user;
    out = custom_log(&lf, "$DSTUSER", &len);
    CHECK(len == sizeof(long_user) && strncmp(out, long_user, sizeof(long_user) - 1) == 0,
          "the value is not cut");

    fclose(_aflog);

    if (failures) {
        printf("\n%d check(s) failed\n", failures);
        return (1);
    }
    printf("\nAll checks passed\n");
    return (0);
}
