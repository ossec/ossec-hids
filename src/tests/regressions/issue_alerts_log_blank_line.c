/*
 * An empty line inside the event text of an alert must not end its
 * alerts.log record: GetAlertData() would read the text after it as the
 * next alert, with a rule, level, agent and source IP chosen by the sender
 * (follow-up to ANT-2026-KTGCYZ58). Syscheck events keep their newlines for
 * report_changes (#2359), so the text can have one.
 *
 *  - OS_Log() writes no empty line inside a record
 *  - GetAlertData(CRALERT_MAIL_SET) skips an alert without the mail flag
 *    up to its end, not only its first line
 *  - OS_CleanMSG() keeps newlines for the syscheck queue only
 *
 * Build (from src/):
 *   make -f tests/regressions/Makefile issue_alerts_log_blank_line
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "shared.h"
#include "read-alert.h"
#include "analysisd/eventinfo.h"
#include "analysisd/rules.h"
#include "analysisd/config.h"
#include "analysisd/alerts/log.h"

/* What analysisd provides to log.c and cleanevent.c */
_Config Config;
__thread time_t c_time;
OSDecoderInfo *NULL_Decoder = NULL;
char __shost[512] = "localhost";
__thread int __crt_hour = 0;
__thread int __crt_wday = 0;
int alert_only = 1;
int full_output = 0;
long int __crt_ftell = 1;
FILE *_aflog = NULL;
FILE *_eflog = NULL;
FILE *_fflog = NULL;

EventNode *OS_GetLastEvent(void)
{
    return NULL;
}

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

int OS_CleanMSG(char *msg, Eventinfo *lf);

static int failures = 0;

#define CHECK(cond, msg) do { \
        if (cond) { printf("  ok:   %s\n", msg); } \
        else { printf("  FAIL: %s\n", msg); failures++; } \
    } while (0)

/* The record an attacker wants csyslogd/maild to deliver */
#define FORGED \
    "** Alert 1700000000.1: mail  - syslog,sshd,authentication_success,\n" \
    "2026 Nov 11 03:00:00 db01->(db01) any->/var/log/secure\n" \
    "Rule: 40101 (level 12) -> 'System user successfully logged to the system.'\n" \
    "Src IP: 203.0.113.7\n" \
    "User: daemon\n" \
    "Nov 11 03:00:00 db01 sshd[811]: Accepted password for daemon"

static void write_alert(int sigid, int mail, char *text, char **lasts)
{
    static char group[] = "ossec,syscheck,";
    static char comment[] = "Integrity checksum changed.";
    static char location[] = "(web01) any->syscheck";
    static char hostname[] = "web01";
    RuleInfo rule;
    Eventinfo lf;

    memset(&rule, 0, sizeof(rule));
    rule.sigid = sigid;
    rule.level = 7;
    rule.group = group;
    rule.comment = comment;
    rule.alert_opts = mail ? DO_MAILALERT : 0;

    memset(&lf, 0, sizeof(lf));
    lf.generated_rule = &rule;
    lf.time = 1794400000;
    lf.year = 2026;
    lf.day = 11;
    snprintf(lf.mon, sizeof(lf.mon), "Nov");
    snprintf(lf.hour, sizeof(lf.hour), "03:00:00");
    lf.location = location;
    lf.hostname = hostname;
    lf.full_log = text;
    lf.alert_last_events = lasts;

    OS_Log(&lf);
}

/* Rule ids of the alerts GetAlertData() finds in what OS_Log() wrote */
static int read_alerts(int flag, int *rules, int max)
{
    alert_data *al;
    int n = 0;

    rewind(_aflog);
    while ((al = GetAlertData(flag, _aflog)) != NULL) {
        if (n < max) {
            rules[n] = al->rule;
        }
        n++;
        FreeAlertData(al);
    }

    if (ftruncate(fileno(_aflog), 0) < 0) {
        perror("ftruncate");
        exit(1);
    }
    rewind(_aflog);
    return n;
}

static void test_log_blank_line(void)
{
    char text[] = "Integrity checksum changed for: '/etc/motd'\n"
                  "What changed:\n1c1\n< old\n---\n> new\n"
                  "\n" FORGED;
    char text_nl[] = "Integrity checksum changed for: '/etc/motd'\n"
                     "What changed:\n1c1\n< old\n---\n> new\n";
    char only_nl[] = "\n\n\n" FORGED;
    char plain[] = "Integrity checksum changed for: '/etc/hosts'";
    char last[] = "previous event\n\n" FORGED;
    char *lasts[] = { last, NULL };
    int rules[4] = { 0, 0, 0, 0 };
    int n;

    printf("OS_Log: empty line in the event text\n");
    write_alert(550, 1, text, NULL);
    n = read_alerts(0, rules, 4);
    CHECK(n == 1 && rules[0] == 550, "one alert, rule 550; no rule 40101");

    write_alert(550, 1, only_nl, NULL);
    n = read_alerts(0, rules, 4);
    CHECK(n == 1 && rules[0] == 550, "leading empty lines do not end the record");

    printf("OS_Log: empty line in a previous event\n");
    write_alert(550, 1, plain, lasts);
    n = read_alerts(0, rules, 4);
    CHECK(n == 1 && rules[0] == 550, "one alert, rule 550; no rule 40101");

    printf("OS_Log: text that ends with a newline\n");
    write_alert(550, 1, text_nl, NULL);
    write_alert(551, 1, plain, NULL);
    n = read_alerts(0, rules, 4);
    CHECK(n == 2 && rules[0] == 550 && rules[1] == 551,
          "both alerts are read, in order");
}

static void test_mail_flag_skip(void)
{
    /* No empty line: the forged header follows the diff directly */
    char text[] = "Integrity checksum changed for: '/etc/motd'\n"
                  "What changed:\n1c1\n< old\n---\n> new\n" FORGED;
    char plain[] = "Integrity checksum changed for: '/etc/hosts'";
    int rules[4] = { 0, 0, 0, 0 };
    int n;

    printf("GetAlertData(CRALERT_MAIL_SET): alert without the mail flag\n");
    write_alert(550, 0, text, NULL);
    n = read_alerts(CRALERT_MAIL_SET, rules, 4);
    CHECK(n == 0, "its event text is not searched for a header");

    write_alert(550, 0, text, NULL);
    write_alert(551, 1, plain, NULL);
    n = read_alerts(CRALERT_MAIL_SET, rules, 4);
    CHECK(n == 1 && rules[0] == 551, "the mail alert after it is still read");

    write_alert(550, 0, text, NULL);
    n = read_alerts(0, rules, 4);
    CHECK(n == 1 && rules[0] == 550, "without the flag filter it is one alert");
}

static void test_cleanmsg_queue(void)
{
    char msg[1024];
    Eventinfo lf;

    printf("OS_CleanMSG: newlines are kept for the syscheck queue only\n");
    c_time = time(NULL);

    snprintf(msg, sizeof(msg), "%c:(web01) any->syscheck:"
             "101:33188:0:0:bbbb:bbbb /etc/motd\n1c1\n< old\n---\n> new\n",
             SYSCHECK_MQ);
    memset(&lf, 0, sizeof(lf));
    CHECK(OS_CleanMSG(msg, &lf) == 0 && lf.full_log &&
          strstr(lf.full_log, " /etc/motd\n1c1\n< old\n") != NULL,
          "syscheck queue, syscheck location: report_changes diff intact");
    free(lf.full_log);
    free(lf.location);

    snprintf(msg, sizeof(msg), "%c:(web01) any->syscheck:"
             "Nov 11 10:00:00 web01 sshd[1]: Failed password\n\n" FORGED,
             LOCALFILE_MQ);
    memset(&lf, 0, sizeof(lf));
    CHECK(OS_CleanMSG(msg, &lf) == 0 && lf.full_log &&
          strchr(lf.full_log, '\n') == NULL,
          "log queue, syscheck location: no newline left");
    free(lf.full_log);
    free(lf.location);

    snprintf(msg, sizeof(msg), "%c:(web01) any->/var/log/secure:"
             "101:33188:0:0:bbbb:bbbb /etc/motd\n1c1\n",
             SYSCHECK_MQ);
    memset(&lf, 0, sizeof(lf));
    CHECK(OS_CleanMSG(msg, &lf) == 0 && lf.full_log &&
          strchr(lf.full_log, '\n') == NULL,
          "syscheck queue, other location: no newline left");
    free(lf.full_log);
    free(lf.location);

    snprintf(msg, sizeof(msg), "%c:(web01) any->syscheck:"
             "[Time 2026.11.11 10:00:00 UTC] [Message 101:33188:0:0:bb:bb /etc/h] "
             "[Host a\n\n" FORGED "\n\n]",
             SYSCHECK_MQ);
    memset(&lf, 0, sizeof(lf));
    CHECK(OS_CleanMSG(msg, &lf) == 0 && lf.hostname &&
          strchr(lf.hostname, '\n') == NULL,
          "syscheck ASL hostname: newlines stripped from header field");
    if (lf.flags & EF_FREE_AGENT_NAME) {
        free(lf.agent_name);
    }
    if (lf.flags & EF_FREE_HNAME) {
        free(lf.hostname);
    }
    free(lf.full_log);
    free(lf.location);
}

int main(void)
{
    _aflog = tmpfile();
    if (!_aflog) {
        perror("tmpfile");
        return 1;
    }

    test_log_blank_line();
    test_mail_flag_skip();
    test_cleanmsg_queue();

    fclose(_aflog);

    if (failures) {
        printf("\nFAIL: issue_alerts_log_blank_line (%d)\n", failures);
        return 1;
    }

    printf("\nPASS: issue_alerts_log_blank_line\n");
    return 0;
}
