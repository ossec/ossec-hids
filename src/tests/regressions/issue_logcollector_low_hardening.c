/*
 * Regression suite for logcollector POSIX Low hardening findings:
 *
 *  1. ANT-2026-2AZ70DGC: read_command / read_fullcommand non-blocking execution
 *  2. ANT-2026-K3UFLDDI: read_fullcommand SHA256 truncation marker >5632 bytes
 *  3. ANT-2026-KVHSG29T: read_fullcommand emits empty-output event
 *  4. ANT-2026-EATTWQ93: read_audit preserves/splits long records
 *  5. ANT-2026-S4RXDHP2: read_audit does not stall loop on overlong line
 *  6. ANT-2026-D4T0DD14: read_djbmultilog checks strlen(p) > 17 after spaces
 *  7. ANT-2026-WCJJGLPC: read_multiline counts overlong line as 1 and sets skip_to_nl
 *  8. ANT-2026-JDBPA5Q5: read_mssql_log / read_postgresql_log / read_multiline_indented
 *                        keep truncated long continuation lines instead of dropping
 *  9. ANT-2026-X14E6CNT: read_modsec_audit preserves section H under B/C padding
 * 10. ANT-2026-ASYL4NKI: read_mysql_log accepts space-padded hours before 10:00
 * 11. ANT-2026-TYFQMPNG: read_mysql_log accepts same-second lines with <6 spaces
 *
 * (Journald findings ANT-2026-7RQKIVJ9 and ANT-2026-3781RH59 are tested in
 *  issue_1yeqlyn9_journald_field_bounds.c.)
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/time.h>

#include "shared.h"
#include "logcollector/logcollector.h"

#define MAX_SENT 64

int logr_queue = 1;
int loop_timeout = 1;
static logreader _logff_buf[4];
logreader *logff = _logff_buf;

static char sent_messages[MAX_SENT][OS_MAXSTR + 1];
static int sent_count = 0;
static int failures = 0;

static void clear_sent(void)
{
    sent_count = 0;
    memset(sent_messages, 0, sizeof(sent_messages));
}

int SendMSG(int q, const char *msg, const char *loc, char loc_mq)
{
    (void)q;
    (void)loc;
    (void)loc_mq;
    if (sent_count < MAX_SENT) {
        strncpy(sent_messages[sent_count], msg, OS_MAXSTR);
        sent_messages[sent_count][OS_MAXSTR] = '\0';
        sent_count++;
    }
    return 0;
}

int StartMQ(const char *path, short int type)
{
    (void)path;
    (void)type;
    return 1;
}

static void expect(int cond, const char *desc)
{
    if (cond) {
        printf("  ok:   %s\n", desc);
    } else {
        printf("  FAIL: %s\n", desc);
        failures++;
    }
}

static double now_sec(void)
{
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (double)tv.tv_sec + (double)tv.tv_usec / 1000000.0;
}

/* 1. ANT-2026-2AZ70DGC: hung command does not stall read_command / read_fullcommand */
static void test_command_nonblocking(void)
{
    int rc = 0;
    double t0, dt;

    printf("1. Command non-blocking execution (ANT-2026-2AZ70DGC)\n");
    clear_sent();
    memset(_logff_buf, 0, sizeof(_logff_buf));
    loop_timeout = 1;

    logff[0].command = "printf 'line1\\n'; sleep 3; printf 'line2\\n'";
    logff[0].alias = "slowcmd";
    logff[0].ign = 10;

    logr_begin_read();
    t0 = now_sec();
    read_command(0, &rc, 0);
    dt = now_sec() - t0;

    expect(dt < 2.2, "read_command returns within loop_timeout on slow command");
    expect(logff[0].ptr != NULL, "read_command keeps running child state in logff[0].ptr");
    expect(sent_count >= 1 && strstr(sent_messages[0], "line1") != NULL,
           "read_command delivered first line before blocking");

    /* Follow-up poll should return immediately (0ms) while child still sleeps */
    logr_begin_read();
    t0 = now_sec();
    read_command(0, &rc, 0);
    dt = now_sec() - t0;
    expect(dt < 0.5, "follow-up read_command poll returns immediately");

    /* Clean up child by waiting until it finishes */
    while (logff[0].ptr != NULL) {
        usleep(100000);
        logr_begin_read();
        read_command(0, &rc, 0);
    }
    expect(sent_count >= 2 && strstr(sent_messages[1], "line2") != NULL,
           "read_command delivered second line and reaped child");
}

/* 2 & 3. ANT-2026-KVHSG29T & ANT-2026-K3UFLDDI: full_command empty + >5632 truncation */
static void test_fullcommand_empty_and_truncation(void)
{
    int rc = 0;

    printf("2-3. full_command empty output & SHA256 truncation (KVHSG29T, K3UFLDDI)\n");

    /* Empty output */
    clear_sent();
    memset(_logff_buf, 0, sizeof(_logff_buf));
    loop_timeout = 2;
    logff[0].command = "true";
    logff[0].alias = "netstat_empty";
    logff[0].ign = 10;

    logr_begin_read();
    read_fullcommand(0, &rc, 0);
    while (logff[0].ptr != NULL) {
        usleep(50000);
        logr_begin_read();
        read_fullcommand(0, &rc, 0);
    }
    expect(sent_count == 1 &&
           strcmp(sent_messages[0], "ossec: output: 'netstat_empty':") == 0,
           "read_fullcommand emits bare header on empty output");

    /* Large output (>7000 bytes) with differing tail */
    clear_sent();
    memset(_logff_buf, 0, sizeof(_logff_buf));
    logff[0].command = "awk 'BEGIN{for(i=0;i<700;i++) printf \"0123456789\\n\"; print \"TAIL_A\"}'";
    logff[0].alias = "bigcmd";
    logff[0].ign = 10;

    logr_begin_read();
    read_fullcommand(0, &rc, 0);
    while (logff[0].ptr != NULL) {
        usleep(50000);
        logr_begin_read();
        read_fullcommand(0, &rc, 0);
    }
    expect(sent_count == 1 &&
           strstr(sent_messages[0], "... output was truncated:") != NULL &&
           strstr(sent_messages[0], "SHA256 ") != NULL,
           "read_fullcommand appends SHA256 truncation note when output exceeds cap");

    /* Run again with different tail past 5632 bytes — hash must differ */
    {
        char first_msg[OS_MAXSTR + 1];
        strncpy(first_msg, sent_messages[0], OS_MAXSTR);
        first_msg[OS_MAXSTR] = '\0';

        clear_sent();
        memset(_logff_buf, 0, sizeof(_logff_buf));
        logff[0].command = "awk 'BEGIN{for(i=0;i<700;i++) printf \"0123456789\\n\"; print \"TAIL_B\"}'";
        logff[0].alias = "bigcmd";
        logff[0].ign = 10;

        logr_begin_read();
        read_fullcommand(0, &rc, 0);
        while (logff[0].ptr != NULL) {
            usleep(50000);
            logr_begin_read();
            read_fullcommand(0, &rc, 0);
        }
        expect(sent_count == 1 && strcmp(first_msg, sent_messages[0]) != 0,
               "read_fullcommand SHA256 changes when tail past 5632 bytes changes");
    }
}

/* 4 & 5. ANT-2026-EATTWQ93 & ANT-2026-S4RXDHP2: audit long records & no stall */
static void test_audit_long_and_no_stall(void)
{
    int rc = 0;
    FILE *tmp;
    int i;
    int saw_overlong = 0;
    int saw_followup = 0;

    printf("4-5. read_audit long records & no stall (EATTWQ93, S4RXDHP2)\n");
    clear_sent();
    memset(_logff_buf, 0, sizeof(_logff_buf));

    tmp = tmpfile();
    if (!tmp) {
        failures++;
        return;
    }

    /* Event 1: multiple lines whose combined length exceeds OS_MAXSTR - OS_LOG_HEADER */
    for (i = 0; i < 4; i++) {
        fprintf(tmp, "type=EXECVE msg=audit(1700000001.100:10): argc=1 a%d=\"", i);
        {
            int j;
            for (j = 0; j < 2000; j++) {
                fputc('A' + i, tmp);
            }
        }
        fprintf(tmp, "\"\n");
    }

    /* Event 2: single overlong line (> OS_MAXSTR), followed immediately by event 3 */
    fprintf(tmp, "type=SYSCALL msg=audit(1700000002.200:20): comm=\"overlong_cmd\" exe=\"/");
    for (i = 0; i < OS_MAXSTR + 500; i++) {
        fputc('x', tmp);
    }
    fprintf(tmp, "\"\n");
    fprintf(tmp, "type=SYSCALL msg=audit(1700000003.300:30): comm=\"after_overlong\"\n");
    rewind(tmp);

    logff[0].file = "audit.log";
    logff[0].fp = tmp;
    logr_begin_read();
    read_audit(0, &rc, 0);

    for (i = 0; i < sent_count; i++) {
        if (strstr(sent_messages[i], "overlong_cmd") != NULL) {
            saw_overlong = 1;
        }
        if (strstr(sent_messages[i], "after_overlong") != NULL) {
            saw_followup = 1;
        }
    }

    expect(sent_count >= 4, "read_audit split oversized multi-line event instead of dropping");
    expect(saw_overlong, "read_audit kept leading portion of overlong audit line");
    expect(saw_followup, "read_audit processed subsequent event in same pass without stalling");

    fclose(tmp);
}

/* 6. ANT-2026-D4T0DD14: djb_multilog leading spaces past 44 bytes */
static void test_djb_multilog_spaces(void)
{
    int rc = 0;
    FILE *tmp;
    int i;

    printf("6. read_djbmultilog header length check (D4T0DD14)\n");
    clear_sent();
    memset(_logff_buf, 0, sizeof(_logff_buf));

    tmp = tmpfile();
    if (!tmp) {
        failures++;
        return;
    }

    /* 26-char TAI64N + 25 spaces + short 3-char payload ("abc"):
     * str_len > 44, but strlen(p) == 3 (< 18). Must NOT treat as syslog header.
     */
    fputs("@40000000463246020c2ca16c ", tmp);
    for (i = 0; i < 25; i++) {
        fputc(' ', tmp);
    }
    fputs("abc\n", tmp);
    rewind(tmp);

    logff[0].file = "djb.log";
    logff[0].djb_program_name = "testdjb";
    logff[0].fp = tmp;
    logr_begin_read();
    read_djbmultilog(0, &rc, 0);

    expect(sent_count == 1 && strstr(sent_messages[0], "testdjb: abc") != NULL,
           "read_djbmultilog adds syslog header instead of reading past NUL");

    fclose(tmp);
}

/* 7. ANT-2026-WCJJGLPC: read_multiline overlong line count and EOF skip_to_nl */
static void test_multiline_overlong(void)
{
    int rc = 0;
    FILE *tmp;
    int i;

    printf("7. read_multiline overlong line framing (WCJJGLPC)\n");
    clear_sent();
    memset(_logff_buf, 0, sizeof(_logff_buf));

    tmp = tmpfile();
    if (!tmp) {
        failures++;
        return;
    }

    /* 2-line format: line 1 is 3x OS_MAXSTR, line 2 is "LINE2_REAL",
     * then next record is "REC2_A\nREC2_B\n".
     */
    fputs("REC1_START_", tmp);
    for (i = 0; i < OS_MAXSTR * 2; i++) {
        fputc('Z', tmp);
    }
    fputs("\nLINE2_REAL\nREC2_A\nREC2_B\n", tmp);
    rewind(tmp);

    logff[0].file = "multi.log";
    logff[0].logformat = "2";
    logff[0].fp = tmp;
    logr_begin_read();
    read_multiline(0, &rc, 0);

    expect(sent_count == 2, "read_multiline emitted exactly 2 records (not 3+)");
    expect(sent_count >= 2 && strcmp(sent_messages[1], "REC2_A REC2_B") == 0,
           "read_multiline kept record alignment after overlong line 1");
    fclose(tmp);

    /* EOF mid-overlong-line must set skip_to_nl so tail is discarded next poll */
    clear_sent();
    memset(_logff_buf, 0, sizeof(_logff_buf));
    tmp = tmpfile();
    if (!tmp) {
        failures++;
        return;
    }
    fputs("L1\n", tmp);
    for (i = 0; i < OS_MAXSTR; i++) {
        fputc('Q', tmp);
    }
    /* No newline yet! */
    rewind(tmp);
    logff[0].file = "multi2.log";
    logff[0].logformat = "2";
    logff[0].fp = tmp;
    logr_begin_read();
    read_multiline(0, &rc, 0);

    expect(logff[0].skip_to_nl == 1,
           "read_multiline sets skip_to_nl when overlong line hits EOF without newline");
    fclose(tmp);
}

/* 8. ANT-2026-JDBPA5Q5: long continuation lines in mssql, pgsql, multiline_indented */
static void test_long_continuations(void)
{
    int rc = 0;
    FILE *tmp;
    int i;

    printf("8. Long continuation lines kept (JDBPA5Q5)\n");

    /* MSSQL */
    clear_sent();
    memset(_logff_buf, 0, sizeof(_logff_buf));
    tmp = tmpfile();
    fputs("2026-10-01 12:00:00.00 Logon       Login failed for user 'sa'.\n", tmp);
    fputs("   CONT_MSSQL_", tmp);
    for (i = 0; i < OS_MAXSTR - OS_LOG_HEADER - 40; i++) {
        fputc('M', tmp);
    }
    fputs("\n", tmp);
    rewind(tmp);
    logff[0].file = "mssql.log";
    logff[0].fp = tmp;
    logr_begin_read();
    read_mssql_log(0, &rc, 0);
    expect(sent_count == 1 && strstr(sent_messages[0], "CONT_MSSQL_") != NULL,
           "read_mssql_log preserves long continuation line");
    fclose(tmp);

    /* PostgreSQL */
    clear_sent();
    memset(_logff_buf, 0, sizeof(_logff_buf));
    tmp = tmpfile();
    fputs("[2026-10-01 12:00:00 UTC] 10.0.0.1 [1234] ERROR: syntax error\n", tmp);
    fputs("\tCONT_PGSQL_", tmp);
    for (i = 0; i < OS_MAXSTR - OS_LOG_HEADER - 40; i++) {
        fputc('P', tmp);
    }
    fputs("\n", tmp);
    rewind(tmp);
    logff[0].file = "pgsql.log";
    logff[0].fp = tmp;
    logr_begin_read();
    read_postgresql_log(0, &rc, 0);
    expect(sent_count == 1 && strstr(sent_messages[0], "CONT_PGSQL_") != NULL,
           "read_postgresql_log preserves long continuation line");
    fclose(tmp);

    /* Multiline indented */
    clear_sent();
    memset(_logff_buf, 0, sizeof(_logff_buf));
    tmp = tmpfile();
    fputs("HEADER_LINE\n", tmp);
    fputs("  CONT_INDENT_", tmp);
    for (i = 0; i < OS_MAXSTR - OS_LOG_HEADER - 40; i++) {
        fputc('I', tmp);
    }
    fputs("\n", tmp);
    rewind(tmp);
    logff[0].file = "indent.log";
    logff[0].fp = tmp;
    logr_begin_read();
    read_multiline_indented(0, &rc, 0);
    expect(sent_count == 1 && strstr(sent_messages[0], "CONT_INDENT_") != NULL,
           "read_multiline_indented preserves long continuation line");
    fclose(tmp);
}

/* 9. ANT-2026-X14E6CNT: modsec_audit preserves section H under B/C padding */
static void test_modsec_section_h_preserved(void)
{
    int rc = 0;
    FILE *tmp;
    int i;

    printf("9. read_modsec_audit preserves section H under padding (X14E6CNT)\n");
    clear_sent();
    memset(_logff_buf, 0, sizeof(_logff_buf));

    tmp = tmpfile();
    if (!tmp) {
        failures++;
        return;
    }

    /* Transaction with 110 padding headers (>96 lines AND >12KB total) */
    fputs("--abcd1234-A--\n", tmp);
    fputs("[11/Oct/2026:12:00:00 +0000] abcd1234 10.0.0.5 54321 10.0.0.1 80\n", tmp);
    fputs("--abcd1234-B--\n", tmp);
    fputs("GET /attack HTTP/1.1\n", tmp);
    for (i = 0; i < 110; i++) {
        fprintf(tmp, "X-Pad-%03d: %0120d\n", i, i);
    }
    fputs("--abcd1234-H--\n", tmp);
    fputs("Message: Access denied with code 403 (phase 2). SQL Injection Detected.\n", tmp);
    fputs("Action: Intercepted (phase 2)\n", tmp);
    fputs("--abcd1234-Z--\n", tmp);
    rewind(tmp);

    logff[0].file = "modsec.log";
    logff[0].fp = tmp;
    logr_begin_read();
    read_modsec_audit(0, &rc, 0);

    expect(sent_count == 1, "read_modsec_audit emitted event despite >96 B-section lines");
    expect(sent_count == 1 &&
           strstr(sent_messages[0], "Message: Access denied with code 403") != NULL &&
           strstr(sent_messages[0], "Action: Intercepted") != NULL,
           "read_modsec_audit preserved section H verdict in emitted message");

    fclose(tmp);
}

/* 10 & 11. ANT-2026-ASYL4NKI & ANT-2026-TYFQMPNG: MySQL pre-10:00 & same-second */
static void test_mysql_log_parsing(void)
{
    int rc = 0;
    FILE *tmp;

    printf("10-11. read_mysql_log pre-10:00 & same-second lines (ASYL4NKI, TYFQMPNG)\n");
    clear_sent();
    memset(_logff_buf, 0, sizeof(_logff_buf));

    tmp = tmpfile();
    if (!tmp) {
        failures++;
        return;
    }

    /* Pre-10:00 space-padded hour */
    fputs("261001  9:05:01\t    5 Connect\troot@localhost on\n", tmp);
    /* Same-second with 4 spaces (3-digit conn id) */
    fputs("\t\t    123 Query\tSELECT 1\n", tmp);
    /* Same-second with 0 spaces (7-digit conn id) */
    fputs("\t\t1234567 Query\tDROP TABLE users\n", tmp);
    rewind(tmp);

    logff[0].file = "mysql.log";
    logff[0].fp = tmp;
    logr_begin_read();
    read_mysql_log(0, &rc, 0);

    expect(sent_count == 3, "read_mysql_log emitted all 3 events");
    expect(sent_count >= 1 &&
           strstr(sent_messages[0], "MySQL log: 261001 09:05:01") != NULL,
           "read_mysql_log normalized space-padded hour to 09:05:01");
    expect(sent_count >= 2 &&
           strstr(sent_messages[1], "123 Query") != NULL,
           "read_mysql_log accepted same-second line with 4 spaces");
    expect(sent_count >= 3 &&
           strstr(sent_messages[2], "1234567 Query") != NULL,
           "read_mysql_log accepted same-second line with 0 spaces");

    fclose(tmp);
}

int main(void)
{
    printf("=== Logcollector POSIX Low Hardening Regression Suite ===\n");

    test_command_nonblocking();
    test_fullcommand_empty_and_truncation();
    test_audit_long_and_no_stall();
    test_djb_multilog_spaces();
    test_multiline_overlong();
    test_long_continuations();
    test_modsec_section_h_preserved();
    test_mysql_log_parsing();

    if (failures > 0) {
        printf("\nFAIL: %d check(s) failed\n", failures);
        return 1;
    }

    printf("\nPASS: issue_logcollector_low_hardening\n");
    return 0;
}
