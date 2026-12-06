/*
 * ANT-2026-BLIRR4BJ: An alert that GetAlertData skips (missing "mail" flag
 * under CRALERT_MAIL_SET, malformed header, or dropped mid-record via l_error)
 * must stay in skip state up to its terminating blank line so "** Alert ...: mail"
 * lines inside its event text cannot start a forged mailed alert.
 *
 * Likewise, if EOF is reached mid-record before the terminating blank line is
 * written, GetAlertData must rewind to the start of that unfinished record so
 * the next poll does not resume with _r == 0 inside its event text.
 *
 * Build from src/ after a server build:
 *   make -f tests/regressions/Makefile getalert_skipped_record
 *   ./getalert_skipped_record
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "shared.h"
#include "read-alert.h"

const char *__local_name = "getalert-skipped-record";

#define FORGED \
    "** Alert 1791820000.1: mail  - syslog,sshd,authentication_failures,\n" \
    "2026 Nov 11 12:15:36 dc01->/var/log/secure\n" \
    "Rule: 40112 (level 12) -> 'Multiple authentication failures followed by a success.'\n" \
    "Src IP: 198.51.100.66\n" \
    "User: root\n" \
    "Nov 11 12:15:36 dc01 sshd[911]: Accepted password for root\n"

#define SKIPPED \
    "** Alert 1794399352.8: - syslog,postfix,multiple_spam,\n" \
    "2026 Nov 11 12:15:52 web01->/var/log/messages\n" \
    "Rule: 3352 (level 6) -> 'Multiple attempts to send e-mail.'\n" \
    "Src IP: 203.0.113.9\n" \
    "Nov 11 12:15:50 web01 postfix/smtpd[77]: NOQUEUE: reject\n"

#define MAILED \
    "** Alert 1794399360.900: mail  - syslog,linuxkernel,promisc,\n" \
    "2026 Nov 11 12:16:00 web01->/var/log/messages\n" \
    "Rule: 5104 (level 8) -> 'Interface entered in promiscuous(sniffing) mode.'\n" \
    "Nov 11 12:16:00 web01 kernel: device eth0 entered promiscuous mode\n" \
    "\n"

static int run_case(const char *label, int flag, const char *text, size_t cut,
                    const unsigned int *rules, size_t nrules)
{
    char path[] = "/tmp/ossec-getalert-XXXXXX";
    int fd;
    FILE *out;
    FILE *fp;
    alert_data *al;
    size_t i = 0;
    int part;
    int ok = 1;

    fd = mkstemp(path);
    if (fd < 0) {
        perror("mkstemp");
        return 0;
    }
    out = fdopen(fd, "w");
    fp = fopen(path, "r");
    unlink(path);
    if (!out || !fp) {
        perror(path);
        if (out) {
            fclose(out);
        }
        if (fp) {
            fclose(fp);
        }
        return 0;
    }

    for (part = 0; part < 2; part++) {
        if (part == 0) {
            if (cut > 0) {
                fwrite(text, 1, cut, out);
            } else {
                continue;
            }
        } else {
            fputs(text + cut, out);
        }
        fflush(out);

        while ((al = GetAlertData(flag, fp)) != NULL) {
            if (i >= nrules || al->rule != rules[i]) {
                fprintf(stderr, "FAIL %s: alert %lu is rule %u (%s)\n", label,
                        (unsigned long)i, al->rule, al->location);
                ok = 0;
            }
            FreeAlertData(al);
            i++;
        }
    }
    fclose(out);
    fclose(fp);

    if (i != nrules) {
        fprintf(stderr, "FAIL %s: read %lu alerts, expected %lu\n", label,
                (unsigned long)i, (unsigned long)nrules);
        ok = 0;
    }
    return ok;
}

int main(void)
{
    const unsigned int only_mailed[] = { 5104 };
    const unsigned int both[] = { 3352, 5104 };
    int ok = 1;

    /* 1. Unflagged record: skipped as a whole, including forged "** Alert" lines */
    ok &= run_case("mail flag", CRALERT_MAIL_SET,
                   SKIPPED FORGED "\n" MAILED, 0,
                   only_mailed, 1);

    /* 2. Flag 0 (csyslogd/dbd/reportd): both real alerts returned cleanly */
    ok &= run_case("no flag", 0,
                   SKIPPED FORGED "\n" MAILED, 0,
                   both, 2);

    /* 3. Malformed header missing flags field: skipped until blank line */
    ok &= run_case("bad header (no flags)", CRALERT_MAIL_SET,
                   "** Alert 1794399352.8:\n"
                   "2026 Nov 11 12:15:52 web01->/var/log/messages\n"
                   "Rule: 3352 (level 6) -> 'Multiple attempts to send e-mail.'\n"
                   FORGED "\n" MAILED, 0,
                   only_mailed, 1);

    /* 4. Malformed header missing colon: skipped until blank line */
    ok &= run_case("bad header (no colon)", CRALERT_MAIL_SET,
                   "** Alert 1794399352.8\n"
                   "2026 Nov 11 12:15:52 web01->/var/log/messages\n"
                   "Rule: 3352 (level 6) -> 'Multiple attempts to send e-mail.'\n"
                   FORGED "\n" MAILED, 0,
                   only_mailed, 1);

    /* 5. Alert dropped at an unparseable Rule: line (l_error): skipped to blank line */
    ok &= run_case("bad rule line (l_error)", CRALERT_MAIL_SET,
                   "** Alert 1794399352.8: mail  - syslog,postfix,\n"
                   "2026 Nov 11 12:15:52 web01->/var/log/messages\n"
                   "Rule: 3352\n"
                   FORGED "\n" MAILED, 0,
                   only_mailed, 1);

    /* 6. EOF mid-record inside skipped alert: rewound and skipped whole on next poll */
    ok &= run_case("skipped, cut in text", CRALERT_MAIL_SET,
                   SKIPPED FORGED "\n" MAILED, sizeof(SKIPPED) - 1,
                   only_mailed, 1);

    /* 7. EOF mid-line in header of skipped alert: rewound and skipped whole */
    ok &= run_case("skipped, cut in header", CRALERT_MAIL_SET,
                   SKIPPED FORGED "\n" MAILED, 12,
                   only_mailed, 1);

    /* 8. EOF mid-record inside returned alert: rewound and returned whole */
    ok &= run_case("returned, cut in text", 0,
                   SKIPPED FORGED "\n" MAILED, sizeof(SKIPPED) - 1,
                   both, 2);

    if (!ok) {
        return 1;
    }

    printf("PASS: GetAlertData skipped record\n");
    return 0;
}
