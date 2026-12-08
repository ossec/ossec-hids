/*
 * A postgresql_log record of max_lines lines or more must be sent, not
 * re-read forever (ANT-2026-C0RC0VNH).
 *
 * Build (from src/ after make TARGET=server):
 *   make -f tests/regressions/Makefile issue_c0rc0vnh_budget_rewind
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "shared.h"
#include "logcollector.h"

int logr_queue = 0;
logreader *logff;

static logreader readers[1];
static char *events[16];
static int n_events;

int SendMSG(int queue, const char *message, const char *locmsg, char loc)
{
    (void)queue;
    (void)locmsg;
    (void)loc;
    if (n_events < 16) {
        os_strdup(message, events[n_events]);
    }
    n_events++;
    return (0);
}

int StartMQ(const char *path, short int type)
{
    (void)path;
    (void)type;
    return (0);
}

static int saw(const char *needle)
{
    int i;

    for (i = 0; i < n_events && i < 16; i++) {
        if (strstr(events[i], needle)) {
            return (1);
        }
    }
    return (0);
}

int main(void)
{
    int rc = 0;
    FILE *fp;
    const char *text =
        "[2026-01-01 00:00:00 UTC] 10.0.0.1:db FIRST-RECORD\n"
        "\tcontinuation one\n"
        "\tcontinuation two\n"
        "[2026-01-01 00:00:01 UTC] 10.0.0.1:db SECOND-RECORD\n";

    printf("postgresql_log does not stick on a record that fills max_lines\n");

    memset(readers, 0, sizeof(readers));
    logff = readers;
    max_lines = 3;
    fp = tmpfile();
    if (fp == NULL) {
        perror("tmpfile");
        return (1);
    }
    fputs(text, fp);
    rewind(fp);
    logff[0].fp = fp;
    logff[0].file = "postgresql.log";

    logr_begin_read();
    read_postgresql_log(0, &rc, 0);
    logr_begin_read();
    read_postgresql_log(0, &rc, 0);

    if (saw("FIRST-RECORD") && saw("SECOND-RECORD")) {
        printf("  ok:   both records were forwarded\n");
    } else {
        printf("  FAIL: first=%d second=%d events=%d\n",
               saw("FIRST-RECORD"), saw("SECOND-RECORD"), n_events);
        fclose(fp);
        return (1);
    }
    fclose(fp);

    /* max_lines cuts the record after the header and one continuation.
     * The next continuation must still be forwarded.
     */
    n_events = 0;
    max_lines = 2;
    fp = tmpfile();
    if (fp == NULL) {
        perror("tmpfile");
        return (1);
    }
    fputs("[2026-01-01 00:00:02 UTC] 10.0.0.1:db THIRD-RECORD\n"
          "\tkeep one\n"
          "\tkeep two\n", fp);
    rewind(fp);
    logff[0].fp = fp;
    logr_begin_read();
    read_postgresql_log(0, &rc, 0);
    logr_begin_read();
    read_postgresql_log(0, &rc, 0);
    if (saw("THIRD-RECORD") && saw("keep two")) {
        printf("  ok:   continuation after the budget flush is forwarded\n");
    } else {
        printf("  FAIL: third=%d tail=%d events=%d\n",
               saw("THIRD-RECORD"), saw("keep two"), n_events);
        fclose(fp);
        return (1);
    }
    fclose(fp);
    printf("PASS\n");
    return (0);
}
