/* Regression tests for the final 5 ordinary bugs:
 * - ANT-2026-V1DBTBR2: __gethour() OOB read on time strings ending in ':'
 * - ANT-2026-XMPYSK17: csyslog_send() detects peer-closed TCP socket before write
 * - ANT-2026-3GVJO3BL: monitord reconnects to analysisd queue via monitor_send_msg()
 * - ANT-2026-CED2LGMA: seechanges_quota_prune() reclaims orphaned snapshots when quota is tight
 * - ANT-2026-I7EVR6SK: monitord and reportd call srandom_init() before Privsep_Chroot()
 */

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include "shared.h"
#include "csyslogd.h"
#include "monitord.h"
#include "syscheck.h"

/* Globals required by linked units */
monitor_config mond;
syscheck_config syscheck;

static int failures = 0;

static void check(int cond, const char *desc)
{
    if (!cond) {
        fprintf(stderr, "FAIL: %s\n", desc);
        failures++;
    }
}

/* --- Mock queue and agent list for ANT-2026-3GVJO3BL --- */
static int mock_send_fail_once = 0;
static int mock_startmq_fail = 0;
static int mock_next_fd = 100;
static int mock_startmq_calls = 0;
static int mock_sent_count = 0;
static char mock_last_msg[OS_SIZE_1024];
static char **mock_active_agents = NULL;

int SendMSG(int queue, const char *message, const char *locmsg, char loc)
{
    (void)locmsg;
    (void)loc;
    if (queue < 0) {
        return (-1);
    }
    if (mock_send_fail_once) {
        mock_send_fail_once = 0;
        return (-1);
    }
    mock_sent_count++;
    snprintf(mock_last_msg, sizeof(mock_last_msg), "%s", message);
    return (0);
}

int StartMQ(const char *path, short int type)
{
    (void)path;
    (void)type;
    mock_startmq_calls++;
    if (mock_startmq_fail) {
        return (-1);
    }
    return (++mock_next_fd);
}

char **get_agents_with_timeout(int flag, int timeout)
{
    (void)flag;
    (void)timeout;
    return (mock_active_agents);
}

void free_agents(char **agent_list)
{
    int i;
    if (!agent_list) {
        return;
    }
    for (i = 0; agent_list[i]; i++) {
        free(agent_list[i]);
    }
    free(agent_list);
}

static char **make_agent_list(const char *a, const char *b)
{
    char **list = (char **)calloc(3, sizeof(char *));
    int idx = 0;
    if (a) {
        list[idx++] = strdup(a);
    }
    if (b) {
        list[idx++] = strdup(b);
    }
    list[idx] = NULL;
    return (list);
}

/* --- Test 1: ANT-2026-V1DBTBR2 --- */
static void test_time_minute_oob(void)
{
    long pagesz = sysconf(_SC_PAGESIZE);
    char *pages;
    char *s;
    char *res;
    char long_time[128];

    check(pagesz > 0, "V1DBTBR2: sysconf(_SC_PAGESIZE)");
    pages = (char *)mmap(NULL, (size_t)pagesz * 2, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    check(pages != MAP_FAILED, "V1DBTBR2: mmap 2 pages");
    if (pages != MAP_FAILED) {
        check(mprotect(pages + pagesz, (size_t)pagesz, PROT_NONE) == 0,
              "V1DBTBR2: guard page mprotect");

        /* Place "0-0:" so NUL is the last readable byte before PROT_NONE */
        s = pages + pagesz - 5;
        memcpy(s, "0-0:", 5);
        res = OS_IsValidTime(s);
        check(res == NULL, "V1DBTBR2: '0-0:' at page edge rejected without crash");
        free(res);

        /* Place "10:" at page edge */
        s = pages + pagesz - 4;
        memcpy(s, "10:", 4);
        res = OS_IsValidUniqueTime(s);
        check(res == NULL, "V1DBTBR2: '10:' at page edge rejected without crash");
        free(res);

        munmap(pages, (size_t)pagesz * 2);
    }

    /* 127-char <scan_time> value: "0-" + 123 spaces + "0:" */
    memset(long_time, ' ', sizeof(long_time));
    long_time[0] = '0';
    long_time[1] = '-';
    long_time[125] = '0';
    long_time[126] = ':';
    long_time[127] = '\0';
    res = OS_IsValidUniqueTime(long_time);
    check(res == NULL, "V1DBTBR2: 127-char '0-...0:' rejected");
    free(res);

    /* Valid time formats continue to work */
    {
        const char *valid_unique[] = { "10pm", "10:30pm", "10:30 pm", "10:5 pm", "22:00", NULL };
        const char *valid_range[] = { "6 pm - 8:30 am", "18:00-08:30", "!9:00 - 17:00", "9 - 17", NULL };
        int i;

        for (i = 0; valid_unique[i]; i++) {
            res = OS_IsValidUniqueTime(valid_unique[i]);
            check(res != NULL, "V1DBTBR2: valid unique time accepted");
            free(res);
        }
        for (i = 0; valid_range[i]; i++) {
            res = OS_IsValidTime(valid_range[i]);
            check(res != NULL, "V1DBTBR2: valid time range accepted");
            free(res);
        }
    }
}

/* --- Test 2: ANT-2026-XMPYSK17 --- */
static void test_csyslog_tcp_peer_close(void)
{
    int listen_fd;
    struct sockaddr_in sin;
    socklen_t slen = sizeof(sin);
    char port_str[16];
    SyslogConfig cfg;
    int srv_fd1 = -1;
    int srv_fd2 = -1;
    char rbuf[256];
    ssize_t n;

    listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    check(listen_fd >= 0, "XMPYSK17: create TCP listener");
    if (listen_fd < 0) {
        return;
    }

    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = 0;
    check(bind(listen_fd, (struct sockaddr *)&sin, sizeof(sin)) == 0,
          "XMPYSK17: bind loopback");
    check(listen(listen_fd, 4) == 0, "XMPYSK17: listen");
    check(getsockname(listen_fd, (struct sockaddr *)&sin, &slen) == 0,
          "XMPYSK17: getsockname");
    snprintf(port_str, sizeof(port_str), "%u", (unsigned)ntohs(sin.sin_port));

    memset(&cfg, 0, sizeof(cfg));
    cfg.server = "127.0.0.1";
    cfg.port = port_str;
    cfg.protocol = CSYSLOG_TCP;
    cfg.socket = -1;
    cfg.no_backoff = 1;

    /* Alert #1 establishes connection */
    check(csyslog_send(&cfg, "alert-one", 9) == 0, "XMPYSK17: send alert #1");
    srv_fd1 = accept(listen_fd, NULL, NULL);
    check(srv_fd1 >= 0, "XMPYSK17: accept connection #1");
    if (srv_fd1 >= 0) {
        n = recv(srv_fd1, rbuf, sizeof(rbuf) - 1, 0);
        if (n > 0) {
            rbuf[n] = '\0';
        } else {
            rbuf[0] = '\0';
        }
        check(strstr(rbuf, "alert-one") != NULL, "XMPYSK17: received alert #1");
        /* Receiver closes connection (sends FIN -> client enters CLOSE_WAIT) */
        close(srv_fd1);
    }

    /* Give loopback stack a moment to deliver FIN to client socket */
    usleep(50000);

    /* Alert #2 must detect peer close, reconnect, and deliver on connection #2 */
    check(csyslog_send(&cfg, "alert-two", 9) == 0, "XMPYSK17: send alert #2 after peer close");
    srv_fd2 = accept(listen_fd, NULL, NULL);
    check(srv_fd2 >= 0, "XMPYSK17: accept reconnected connection #2");
    if (srv_fd2 >= 0) {
        n = recv(srv_fd2, rbuf, sizeof(rbuf) - 1, 0);
        if (n > 0) {
            rbuf[n] = '\0';
        } else {
            rbuf[0] = '\0';
        }
        check(strstr(rbuf, "alert-two") != NULL,
              "XMPYSK17: alert #2 delivered on new connection (not silently lost)");
        close(srv_fd2);
    }

    csyslog_close(&cfg);
    close(listen_fd);
}

/* --- Test 3: ANT-2026-3GVJO3BL --- */
static void test_monitord_queue_reconnect(void)
{
    memset(&mond, 0, sizeof(mond));
    mond.a_queue = 42;
    mond.notify_time = 60;
    mond.agents = make_agent_list("web01-10.0.0.1", "db01-10.0.0.2");

    mock_sent_count = 0;
    mock_startmq_calls = 0;
    mock_send_fail_once = 1;
    mock_startmq_fail = 0;
    mock_last_msg[0] = '\0';

    /* db01 disconnects while old queue fd is stale -> reconnects and delivers */
    mock_active_agents = make_agent_list("web01-10.0.0.1", NULL);
    monitor_agents();
    check(mock_startmq_calls == 1, "3GVJO3BL: StartMQ called on SendMSG failure");
    check(mock_sent_count == 1, "3GVJO3BL: disconnect alert delivered after reconnect");
    check(strstr(mock_last_msg, "db01-10.0.0.2") != NULL,
          "3GVJO3BL: delivered alert names db01");
    check(mond.a_queue > 100, "3GVJO3BL: mond.a_queue updated to new fd");

    /* web01 disconnects while analysisd is down -> mond.agents kept, retried next check */
    mock_send_fail_once = 1;
    mock_startmq_fail = 1;
    mock_active_agents = make_agent_list(NULL, NULL);
    monitor_agents();
    check(mond.a_queue == -1, "3GVJO3BL: mond.a_queue set to -1 while analysisd is down");
    check(mock_sent_count == 1, "3GVJO3BL: no false send while down");
    check(mond.agents != NULL && mond.agents[0] != NULL &&
          strcmp(mond.agents[0], "web01-10.0.0.1") == 0,
          "3GVJO3BL: previous agent list preserved while analysisd is down");

    /* analysisd comes back -> next check reconnects and delivers web01 alert */
    mock_startmq_fail = 0;
    mock_active_agents = make_agent_list(NULL, NULL);
    monitor_agents();
    check(mock_sent_count == 2, "3GVJO3BL: web01 disconnect alert delivered once analysisd is back");
    check(strstr(mock_last_msg, "web01-10.0.0.1") != NULL,
          "3GVJO3BL: delivered alert names web01");

    free_agents(mond.agents);
    mond.agents = NULL;
}

/* --- Test 4: ANT-2026-CED2LGMA --- */
static void test_seechanges_orphan_prune(void)
{
    char workdir[] = "/tmp/ossec_ced2_XXXXXX";
    char orig_cwd[PATH_MAX];
    char dir1[256];
    char file_a[300];
    char file_b[300];
    char last_a[512];
    char last_b[512];
    char *diff;
    FILE *fp;
    struct stat st;

    if (!getcwd(orig_cwd, sizeof(orig_cwd)) || !mkdtemp(workdir)) {
        check(0, "CED2LGMA: setup temp workspace");
        return;
    }

    check(chdir(workdir) == 0, "CED2LGMA: chdir temp workspace");
    mkdir("queue", 0700);
    mkdir("queue/diff", 0700);
    mkdir("queue/diff/local", 0700);
    mkdir("tmp", 0700);

    snprintf(dir1, sizeof(dir1), "%s/ephemeral", workdir);
    mkdir(dir1, 0700);
    snprintf(file_a, sizeof(file_a), "%s/a.txt", dir1);
    snprintf(file_b, sizeof(file_b), "%s/b.txt", workdir);
    snprintf(last_a, sizeof(last_a), "queue/diff/local%s/last-entry", file_a);
    snprintf(last_b, sizeof(last_b), "queue/diff/local%s/last-entry", file_b);

    fp = fopen(file_a, "w");
    if (fp) {
        fputs("hello orphan\n", fp);
        fclose(fp);
    }
    fp = fopen(file_b, "w");
    if (fp) {
        fputs("hello survivor\n", fp);
        fclose(fp);
    }

    memset(&syscheck, 0, sizeof(syscheck));
    syscheck.diff_max_size = 4096;
    /* Large enough for file_a's dirs+snapshot (~20.5 KiB), too tight for both (~28.7 KiB) */
    syscheck.diff_quota_size = 24576;

    diff = seechanges_addfile(file_a);
    free(diff);
    check(stat(last_a, &st) == 0, "CED2LGMA: initial snapshot for file_a created");

    /* Remove dir1/a.txt without calling seechanges_delfile() (simulates renamed dir / scheduled scan) */
    unlink(file_a);
    rmdir(dir1);

    /* Adding file_b would exceed quota unless orphaned file_a snapshot is pruned */
    diff = seechanges_addfile(file_b);
    free(diff);
    check(stat(last_a, &st) != 0, "CED2LGMA: orphaned snapshot pruned when quota was tight");
    check(stat(last_b, &st) == 0, "CED2LGMA: new file_b snapshot created after pruning orphan");

    seechanges_delfile(file_b);
    unlink(file_b);
    (void)chdir(orig_cwd);
}

/* --- Test 5: ANT-2026-I7EVR6SK --- */
static char *read_source_file(const char *path)
{
    FILE *fp = fopen(path, "r");
    long sz;
    char *buf;
    size_t n;

    if (!fp) {
        return (NULL);
    }
    if (fseek(fp, 0, SEEK_END) != 0 || (sz = ftell(fp)) < 0 ||
            fseek(fp, 0, SEEK_SET) != 0) {
        fclose(fp);
        return (NULL);
    }
    buf = (char *)malloc((size_t)sz + 1);
    if (!buf) {
        fclose(fp);
        return (NULL);
    }
    n = fread(buf, 1, (size_t)sz, fp);
    buf[n] = '\0';
    fclose(fp);
    return (buf);
}

static void test_srandom_before_chroot(void)
{
    const char *files[] = { "monitord/main.c", "reportd/report.c", NULL };
    int i;

    for (i = 0; files[i]; i++) {
        char *src = read_source_file(files[i]);
        check(src != NULL, "I7EVR6SK: read source file");
        if (src) {
            const char *sr = strstr(src, "srandom_init();");
            const char *ch = strstr(src, "Privsep_Chroot(");
            check(sr != NULL && ch != NULL && sr < ch,
                  "I7EVR6SK: srandom_init() called before Privsep_Chroot()");
            free(src);
        }
    }
}

int main(void)
{
    test_time_minute_oob();
    test_csyslog_tcp_peer_close();
    test_monitord_queue_reconnect();
    test_seechanges_orphan_prune();
    test_srandom_before_chroot();

    if (failures > 0) {
        fprintf(stderr, "FAILED: %d check(s) failed\n", failures);
        return (1);
    }

    printf("PASS: issue_remaining_ordinary_bugs\n");
    return (0);
}
