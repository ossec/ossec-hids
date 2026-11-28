/*
 * Regression test for ANT-2026-19CUFHNS:
 * nmapg reader drops open ports when a service version banner contains a comma.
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

int SendMSG(int q, const char *msg, const char *loc, char loc_mq)
{
    (void)q; (void)loc; (void)loc_mq;
    strncpy(last_sent, msg, sizeof(last_sent) - 1);
    last_sent[sizeof(last_sent) - 1] = '\0';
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

#include "logcollector/read_nmapg.c"

int main(void)
{
    int rc = 0;
    FILE *tmp = tmpfile();
    assert(tmp != NULL);

    /* Write nmapg line with comma in version */
    const char *line =
        "Host: 10.0.0.6 (attacker.example.net)\tPorts: 22/open/tcp//ssh//OpenSSH 7.4 (protocol 2.0)/, "
        "80/open/tcp//http//Apache httpd 2.4.6 ((CentOS), x)/, "
        "31337/open/tcp//Elite?///\tIgnored State: closed (997)\n";

    fputs(line, tmp);
    rewind(tmp);

    memset(_logff_buf, 0, sizeof(_logff_buf));
    logff[0].file = "nmap_test.log";
    logff[0].fp = tmp;

    void *ret = read_nmapg(0, &rc, 0);
    (void)ret;

    printf("Result sent: '%s'\n", last_sent);

    /* Verify all three open ports are present */
    assert(strstr(last_sent, "22(tcp)") != NULL);
    assert(strstr(last_sent, "80(tcp)") != NULL);
    assert(strstr(last_sent, "31337(tcp)") != NULL);

    fclose(tmp);
    printf("PASS: issue_nmapg_version_comma\n");
    return (0);
}
