/*
 * Seeking back to a modsec entry's -A-- line must clear skip_to_nl.
 * Otherwise the next poll discards that marker and a marker in the body
 * becomes an event (ANT-2026-QC8GKSJF).
 *
 * Build (from src/ after make TARGET=server):
 *   make -f tests/regressions/Makefile issue_qc8gksjf_modsec_skip
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "shared.h"
#include "logcollector.h"

int logr_queue = 0;
logreader *logff;

static logreader readers[1];
static int saw_evil = 0;

int SendMSG(int queue, const char *message, const char *locmsg, char loc)
{
    (void)queue;
    (void)locmsg;
    (void)loc;
    if (strstr(message, "evil1234") || strstr(message, "192.0.2.77")) {
        saw_evil = 1;
    }
    return (0);
}

int StartMQ(const char *path, short int type)
{
    (void)path;
    (void)type;
    return (0);
}

int main(void)
{
    int rc = 0;
    int i;
    FILE *fp;
    char *chunk;

    printf("modsec rewind does not keep skip_to_nl\n");

    memset(readers, 0, sizeof(readers));
    logff = readers;
    max_lines = 5;
    fp = tmpfile();
    if (fp == NULL) {
        perror("tmpfile");
        return (1);
    }

    fputs("--abcd1234-A--\n", fp);
    fputs("[11/Oct/2026:12:00:00 +0000] abcd1234 10.0.0.5 54321 10.0.0.1 80\n", fp);
    fputs("--abcd1234-C--\n", fp);
    chunk = malloc((size_t)OS_MAXSTR);
    if (chunk == NULL) {
        fclose(fp);
        return (1);
    }
    memset(chunk, 'A', (size_t)OS_MAXSTR - 1);
    chunk[OS_MAXSTR - 1] = '\0';
    /* Two full buffers with no newline, then the rest of the line. The
     * visit budget stops the discard before the newline.
     */
    fputs(chunk, fp);
    fputs(chunk, fp);
    fputs("tail\n", fp);
    fputs("--evil1234-A--\n", fp);
    fputs("[11/Oct/2026:12:00:01 +0000] evil1234 192.0.2.77 1 10.0.0.1 80\n", fp);
    fputs("--evil1234-Z--\n", fp);
    fputs("--abcd1234-Z--\n", fp);
    free(chunk);
    rewind(fp);

    logff[0].fp = fp;
    logff[0].file = "modsec.log";

    logr_begin_read();
    read_modsec_audit(0, &rc, 0);
    if (logff[0].skip_to_nl) {
        printf("  FAIL: skip_to_nl still set after rewind\n");
        fclose(fp);
        return (1);
    }
    printf("  ok:   skip_to_nl cleared when the entry is rewound\n");

    for (i = 0; i < 4; i++) {
        logr_begin_read();
        read_modsec_audit(0, &rc, 0);
    }
    if (saw_evil) {
        printf("  FAIL: forged modsec id was forwarded\n");
        fclose(fp);
        return (1);
    }
    printf("  ok:   body marker was not forwarded\n");
    printf("PASS\n");
    fclose(fp);
    return (0);
}
