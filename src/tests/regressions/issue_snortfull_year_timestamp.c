/*
 * Regression: snort-full reader must accept Snort -y / show_year dates
 * (MM/DD/YY-…) as well as the default MM/DD-… form (Mario R. De Tore / mari0d).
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
static char last_sent[OS_MAXSTR + 1];
static int send_count;

int SendMSG(int q, const char *msg, const char *loc, char loc_mq)
{
    (void)q;
    (void)loc;
    (void)loc_mq;
    strncpy(last_sent, msg, sizeof(last_sent) - 1);
    last_sent[sizeof(last_sent) - 1] = '\0';
    send_count++;
    return (0);
}

int StartMQ(const char *path, short int type)
{
    (void)path;
    (void)type;
    return (1);
}

int logr_budget_exhausted(void)
{
    return (0);
}

int logr_fdrain_to_newline(int pos, int drop_it)
{
    (void)pos;
    (void)drop_it;
    return (1);
}

char *logr_fgets(char *buf, int size, int pos, int drop_it)
{
    (void)drop_it;
    return fgets(buf, size, logff[pos].fp);
}

#include "logcollector/read_snortfull.c"

static void run_alert(const char *body, const char *expect_substr)
{
    int rc = 0;
    FILE *tmp = tmpfile();

    assert(tmp != NULL);
    fputs(body, tmp);
    rewind(tmp);

    memset(_logff_buf, 0, sizeof(_logff_buf));
    logff[0].file = "snort_alert";
    logff[0].fp = tmp;
    last_sent[0] = '\0';
    send_count = 0;

    (void)read_snortfull(0, &rc, 0);
    assert(rc == 0);
    assert(send_count == 1);
    assert(strstr(last_sent, expect_substr) != NULL);

    fclose(tmp);
}

int main(void)
{
    /* Default Snort alert_full date (no year). */
    run_alert(
        "[**] [1:1000:1] TEST no-year [**]\n"
        "[Classification: Attempted Administrator Privilege Gain] [Priority: 1]\n"
        "01/13-15:00:00.123456 192.0.2.1:1234 -> 198.51.100.7:80\n",
        "192.0.2.1:1234 -> 198.51.100.7:80");

    /* Snort -y / config show_year: MM/DD/YY-… */
    run_alert(
        "[**] [1:1000:1] TEST with-year [**]\n"
        "[Classification: Attempted Administrator Privilege Gain] [Priority: 1]\n"
        "01/13/26-15:00:00.123456 203.0.113.9:443 -> 198.51.100.7:80\n",
        "203.0.113.9:443 -> 198.51.100.7:80");

    /* Preprocessor path: date on the second line, with year. */
    run_alert(
        "[**] [1:1:0] sp_stream [**]\n"
        "01/13/26-16:00:00.000000 {TCP} 192.0.2.55:9 -> 198.51.100.7:9\n",
        "192.0.2.55:9 -> 198.51.100.7:9");

    printf("PASS: issue_snortfull_year_timestamp\n");
    return (0);
}
