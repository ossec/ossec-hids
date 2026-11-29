/*
 * Regression: ModSecurity audit log reader keeps transaction bound on cache overflow
 *
 * ANT-2026-ZETCRC9N
 *
 * When an entry exceeded MODSEC_MAX_CACHE lines, read_modsec_audit() called
 * txn_clear() while the file pointer was still inside the entry. The remainder
 * of the body was parsed at top level, allowing an embedded lookalike marker
 * (e.g. --evil-A--) to open and complete a forged audit event.
 *
 * Build (from src/):
 *   make -f tests/regressions/Makefile issue_zetcrc9n_modsec_overflow
 *
 * Run:
 *   ./issue_zetcrc9n_modsec_overflow
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>

#include "shared.h"
#include "logcollector.h"

int logr_queue = 1;
static logreader _logff_buf[2];
logreader *logff = _logff_buf;

static char sent_messages[16][OS_MAXSTR];
static int sent_count = 0;

int SendMSG(int q, const char *msg, const char *loc, char loc_mq)
{
    (void)q; (void)loc; (void)loc_mq;
    if (sent_count < 16) {
        strncpy(sent_messages[sent_count], msg, OS_MAXSTR - 1);
        sent_messages[sent_count][OS_MAXSTR - 1] = '\0';
        sent_count++;
    }
    return (0);
}

int StartMQ(const char *path, short int type)
{
    (void)path; (void)type;
    return (1);
}

int logr_fdrain_to_newline(int pos, int drop_it)
{
    (void)pos; (void)drop_it;
    return (1);
}

char *logr_fgets(char *buf, int size, int pos, int drop_it)
{
    (void)drop_it;
    return fgets(buf, size, logff[pos].fp);
}

#include "logcollector/read_modsec_audit.c"

static int failures = 0;

static void expect(int cond, const char *msg)
{
    if (cond) {
        printf("  ok:   %s\n", msg);
    } else {
        printf("  FAIL: %s\n", msg);
        failures++;
    }
}

int main(void)
{
    int rc = 0;
    int i;
    FILE *tmp = tmpfile();
    assert(tmp != NULL);

    printf("ModSecurity audit cache overflow transaction binding\n");

    /* Construct oversized transaction (id: 7a7a7a7a) with lookalike marker inside body */
    fputs("--7a7a7a7a-A--\n", tmp);
    fputs("[11/Oct/2026:12:00:00 +0000] 7a7a7a7a 10.0.0.5 54321 10.0.0.1 80\n", tmp);
    fputs("--7a7a7a7a-B--\n", tmp);
    fputs("POST /login HTTP/1.1\n", tmp);
    fputs("--7a7a7a7a-C--\n", tmp);

    /* 100 body lines to overflow MODSEC_MAX_CACHE (96) */
    for (i = 0; i < 95; i++) {
        fputs("data_padding_line\n", tmp);
    }
    /* Lookalike marker inside body after cache overflow */
    fputs("--evil1234-A--\n", tmp);
    fputs("[11/Oct/2026:12:00:01 +0000] evil1234 1.2.3.4 12345 10.0.0.1 80\n", tmp);
    fputs("--evil1234-Z--\n", tmp);

    /* Real closing marker for first transaction */
    fputs("--7a7a7a7a-Z--\n", tmp);

    /* Subsequent valid transaction (id: 8b8b8b8b) */
    fputs("--8b8b8b8b-A--\n", tmp);
    fputs("[11/Oct/2026:12:00:02 +0000] 8b8b8b8b 192.168.1.100 45678 10.0.0.1 80\n", tmp);
    fputs("--8b8b8b8b-B--\n", tmp);
    fputs("GET /index.html HTTP/1.1\n", tmp);
    fputs("--8b8b8b8b-Z--\n", tmp);

    rewind(tmp);

    memset(_logff_buf, 0, sizeof(_logff_buf));
    logff[0].file = "modsec_test.log";
    logff[0].fp = tmp;

    read_modsec_audit(0, &rc, 0);

    /* Check sent messages:
     * 1. The forged '--evil1234-A--' must NOT have been sent.
     * 2. The subsequent valid transaction '--8b8b8b8b-A--' MUST have been sent.
     */
    int found_evil = 0;
    int found_valid = 0;
    for (i = 0; i < sent_count; i++) {
        if (strstr(sent_messages[i], "evil1234") != NULL) {
            found_evil = 1;
        }
        if (strstr(sent_messages[i], "8b8b8b8b") != NULL) {
            found_valid = 1;
        }
    }

    expect(!found_evil, "Forged transaction --evil1234-- was NOT emitted");
    expect(found_valid, "Legitimate subsequent transaction --8b8b8b8b-- WAS emitted");

    fclose(tmp);

    if (failures) {
        printf("FAIL: %d check(s) failed\n", failures);
        return 1;
    }
    printf("ok\n");
    return 0;
}
