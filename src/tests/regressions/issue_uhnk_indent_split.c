/*
 * A tab-only line must not split a multi-line_indented record
 * (ANT-2026-UHNKW0CN).
 *
 * Build (from src/ after make TARGET=server):
 *   make -f tests/regressions/Makefile issue_uhnk_indent_split
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "shared.h"
#include "logcollector.h"

int logr_queue = 0;
logreader *logff;

static logreader readers[1];
static char *events[8];
static int n_events;

int SendMSG(int queue, const char *message, const char *locmsg, char loc)
{
    (void)queue;
    (void)locmsg;
    (void)loc;
    if (n_events < 8) {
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

int main(void)
{
    int rc = 0;
    int i;
    int saw_both = 0;
    FILE *fp;
    const char *text =
        "2026-01-01 00:00:00 host postgres: start of statement\n"
        "\t\n"
        "\tFailed password for root from 203.0.113.5 port 22 ssh2\n";

    printf("multi-line_indented keeps a tab-only line in the record\n");

    memset(readers, 0, sizeof(readers));
    logff = readers;
    max_lines = 100;
    fp = tmpfile();
    if (fp == NULL) {
        perror("tmpfile");
        return (1);
    }
    fputs(text, fp);
    rewind(fp);
    logff[0].fp = fp;
    logff[0].file = "postgres.log";

    logr_begin_read();
    read_multiline_indented(0, &rc, 0);

    for (i = 0; i < n_events && i < 8; i++) {
        if (strstr(events[i], "start of statement") &&
                strstr(events[i], "Failed password")) {
            saw_both = 1;
        }
    }

    if (n_events == 1 && saw_both) {
        printf("  ok:   one event contains the statement and the continuation\n");
    } else {
        printf("  FAIL: events=%d combined=%d\n", n_events, saw_both);
        for (i = 0; i < n_events && i < 8; i++) {
            printf("    [%s]\n", events[i]);
        }
        fclose(fp);
        return (1);
    }
    fclose(fp);

    /* A continuation that arrives after the record was sent is not dropped. */
    n_events = 0;
    fp = tmpfile();
    if (fp == NULL) {
        perror("tmpfile");
        return (1);
    }
    fputs("\tat com.example.Main.main(Main.java:1)\n", fp);
    rewind(fp);
    logff[0].fp = fp;
    logr_begin_read();
    read_multiline_indented(0, &rc, 0);
    if (n_events == 1 && events[0] && strstr(events[0], "com.example.Main")) {
        printf("  ok:   indented line with no open record is forwarded\n");
    } else {
        printf("  FAIL: orphan indent events=%d\n", n_events);
        fclose(fp);
        return (1);
    }
    fclose(fp);

    n_events = 0;
    fp = tmpfile();
    if (fp == NULL) {
        perror("tmpfile");
        return (1);
    }
    fputs("  \n\t\t\n note\n", fp);
    rewind(fp);
    logff[0].fp = fp;
    logr_begin_read();
    read_multiline_indented(0, &rc, 0);
    if (n_events == 1 && events[0] && strstr(events[0], "note") &&
            strstr(events[0], "  ") == NULL) {
        printf("  ok:   whitespace-only line is not a record\n");
    } else {
        printf("  FAIL: whitespace events=%d\n", n_events);
        fclose(fp);
        return (1);
    }
    fclose(fp);

    printf("PASS\n");
    return (0);
}
