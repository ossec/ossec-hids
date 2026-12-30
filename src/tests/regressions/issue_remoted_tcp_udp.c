/* Regression test for simultaneous TCP + UDP support in ossec-remoted and
 * TCP transport support in ossec-agentd.
 */

#include "shared.h"
#include "config/config.h"
#include "config/remote-config.h"
#include "config/client-config.h"
#include "os_net/os_net.h"
#include "remoted/remoted.h"

#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

remoted logr;

static int write_text(const char *path, const char *text)
{
    FILE *fp = fopen(path, "w");
    if (!fp) {
        return -1;
    }
    if (fputs(text, fp) == EOF) {
        fclose(fp);
        return -1;
    }
    return fclose(fp);
}

static void test_remote_config(const char *tmpdir)
{
    char cfg_path[512];
    remoted rcfg;

    /* 1. Secure default -> UDP */
    snprintf(cfg_path, sizeof(cfg_path), "%s/rem_default.conf", tmpdir);
    assert(write_text(cfg_path,
                      "<ossec_config><remote>"
                      "<connection>secure</connection>"
                      "</remote></ossec_config>\n") == 0);
    memset(&rcfg, 0, sizeof(rcfg));
    assert(ReadConfig(CREMOTE, cfg_path, &rcfg, NULL) == 0);
    assert(rcfg.conn[0] == SECURE_CONN);
    assert(rcfg.proto[0] == IPPROTO_UDP);
    assert(rcfg.conn[1] == 0);

    /* 2. Secure TCP-only stays TCP */
    snprintf(cfg_path, sizeof(cfg_path), "%s/rem_sec_tcp.conf", tmpdir);
    assert(write_text(cfg_path,
                      "<ossec_config><remote>"
                      "<connection>secure</connection>"
                      "<protocol>tcp</protocol>"
                      "</remote></ossec_config>\n") == 0);
    memset(&rcfg, 0, sizeof(rcfg));
    assert(ReadConfig(CREMOTE, cfg_path, &rcfg, NULL) == 0);
    assert(rcfg.conn[0] == SECURE_CONN);
    assert(rcfg.proto[0] == IPPROTO_TCP);
    assert(rcfg.conn[1] == 0);

    /* 3. Secure tcp,udp stays single slot with REMOTED_PROTO_BOTH */
    snprintf(cfg_path, sizeof(cfg_path), "%s/rem_sec_both.conf", tmpdir);
    assert(write_text(cfg_path,
                      "<ossec_config><remote>"
                      "<connection>secure</connection>"
                      "<protocol>udp, tcp</protocol>"
                      "<port>1514</port>"
                      "</remote></ossec_config>\n") == 0);
    memset(&rcfg, 0, sizeof(rcfg));
    assert(ReadConfig(CREMOTE, cfg_path, &rcfg, NULL) == 0);
    assert(rcfg.conn[0] == SECURE_CONN);
    assert(rcfg.proto[0] == REMOTED_PROTO_BOTH);
    assert(rcfg.conn[1] == 0);

    /* 4. Syslog tcp,udp expands into two listener slots (UDP + TCP) */
    snprintf(cfg_path, sizeof(cfg_path), "%s/rem_sys_both.conf", tmpdir);
    assert(write_text(cfg_path,
                      "<ossec_config><remote>"
                      "<connection>syslog</connection>"
                      "<protocol>tcp,udp</protocol>"
                      "<port>1515</port>"
                      "<allowed-ips>127.0.0.1</allowed-ips>"
                      "</remote></ossec_config>\n") == 0);
    memset(&rcfg, 0, sizeof(rcfg));
    assert(ReadConfig(CREMOTE, cfg_path, &rcfg, NULL) == 0);
    assert(rcfg.conn[0] == SYSLOG_CONN);
    assert(rcfg.proto[0] == IPPROTO_UDP);
    assert(strcmp(rcfg.port[0], "1515") == 0);
    assert(rcfg.conn[1] == SYSLOG_CONN);
    assert(rcfg.proto[1] == IPPROTO_TCP);
    assert(strcmp(rcfg.port[1], "1515") == 0);
    assert(rcfg.conn[2] == 0);

    /* 5. Invalid protocol strings rejected */
    snprintf(cfg_path, sizeof(cfg_path), "%s/rem_bad1.conf", tmpdir);
    assert(write_text(cfg_path,
                      "<ossec_config><remote>"
                      "<connection>secure</connection>"
                      "<protocol>tcp,</protocol>"
                      "</remote></ossec_config>\n") == 0);
    memset(&rcfg, 0, sizeof(rcfg));
    assert(ReadConfig(CREMOTE, cfg_path, &rcfg, NULL) < 0);

    snprintf(cfg_path, sizeof(cfg_path), "%s/rem_bad2.conf", tmpdir);
    assert(write_text(cfg_path,
                      "<ossec_config><remote>"
                      "<connection>secure</connection>"
                      "<protocol>sctp</protocol>"
                      "</remote></ossec_config>\n") == 0);
    memset(&rcfg, 0, sizeof(rcfg));
    assert(ReadConfig(CREMOTE, cfg_path, &rcfg, NULL) < 0);
}

static void test_client_config(const char *tmpdir)
{
    char cfg_path[512];
    agent acfg;

    /* Default -> UDP */
    snprintf(cfg_path, sizeof(cfg_path), "%s/cli_default.conf", tmpdir);
    assert(write_text(cfg_path,
                      "<ossec_config><client>"
                      "<server-ip>127.0.0.1</server-ip>"
                      "</client></ossec_config>\n") == 0);
    memset(&acfg, 0, sizeof(acfg));
    assert(ReadConfig(CCLIENT, cfg_path, &acfg, NULL) == 0);
    assert(acfg.protocol == IPPROTO_UDP);

    /* Explicit TCP */
    snprintf(cfg_path, sizeof(cfg_path), "%s/cli_tcp.conf", tmpdir);
    assert(write_text(cfg_path,
                      "<ossec_config><client>"
                      "<server-ip>127.0.0.1</server-ip>"
                      "<protocol>tcp</protocol>"
                      "</client></ossec_config>\n") == 0);
    memset(&acfg, 0, sizeof(acfg));
    assert(ReadConfig(CCLIENT, cfg_path, &acfg, NULL) == 0);
    assert(acfg.protocol == IPPROTO_TCP);

    /* Invalid protocol rejected */
    snprintf(cfg_path, sizeof(cfg_path), "%s/cli_bad.conf", tmpdir);
    assert(write_text(cfg_path,
                      "<ossec_config><client>"
                      "<server-ip>127.0.0.1</server-ip>"
                      "<protocol>icmp</protocol>"
                      "</client></ossec_config>\n") == 0);
    memset(&acfg, 0, sizeof(acfg));
    assert(ReadConfig(CCLIENT, cfg_path, &acfg, NULL) < 0);
}

static void test_secure_tcp_framing(void)
{
    int sp[2];
    char buf[OS_MAXSTR + 1];
    ssize_t n;
    const char *m1 = "!001!#AES:first-encrypted-frame";
    const char *m2 = "!001!#AES:second-encrypted-frame-longer";
    unsigned char bad_hdr[4];

    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0);

    /* No data yet -> -2 (EAGAIN) */
    assert(OS_RecvSecureTCP(sp[1], buf, OS_MAXSTR) == -2);

    /* Back-to-back messages preserve exact boundaries */
    assert(OS_SendSecureTCP(sp[0], (uint32_t)strlen(m1), m1) == 0);
    assert(OS_SendSecureTCP(sp[0], (uint32_t)strlen(m2), m2) == 0);

    n = OS_RecvSecureTCP(sp[1], buf, OS_MAXSTR);
    assert(n == (ssize_t)strlen(m1));
    buf[n] = '\0';
    assert(strcmp(buf, m1) == 0);

    n = OS_RecvSecureTCP(sp[1], buf, OS_MAXSTR);
    assert(n == (ssize_t)strlen(m2));
    buf[n] = '\0';
    assert(strcmp(buf, m2) == 0);

    /* Empty again -> -2 */
    assert(OS_RecvSecureTCP(sp[1], buf, OS_MAXSTR) == -2);

    /* Fragmented header + payload */
    {
        const char *m3 = "hello-fragmented";
        uint32_t len = (uint32_t)strlen(m3);
        unsigned char hdr[4];
        hdr[0] = (unsigned char)(len & 0xFFU);
        hdr[1] = (unsigned char)((len >> 8) & 0xFFU);
        hdr[2] = (unsigned char)((len >> 16) & 0xFFU);
        hdr[3] = (unsigned char)((len >> 24) & 0xFFU);
        assert(send(sp[0], hdr, 2, 0) == 2);
        assert(send(sp[0], hdr + 2, 2, 0) == 2);
        assert(send(sp[0], m3, 5, 0) == 5);
        assert(send(sp[0], m3 + 5, len - 5, 0) == (ssize_t)(len - 5));

        n = OS_RecvSecureTCP(sp[1], buf, OS_MAXSTR);
        assert(n == (ssize_t)len);
        buf[n] = '\0';
        assert(strcmp(buf, m3) == 0);
    }

    /* Zero-length frame rejected */
    memset(bad_hdr, 0, sizeof(bad_hdr));
    assert(send(sp[0], bad_hdr, 4, 0) == 4);
    assert(OS_RecvSecureTCP(sp[1], buf, OS_MAXSTR) == -1);

    /* Oversized frame rejected */
    bad_hdr[0] = 0xFF;
    bad_hdr[1] = 0xFF;
    bad_hdr[2] = 0x00;
    bad_hdr[3] = 0x00;
    assert(send(sp[0], bad_hdr, 4, 0) == 4);
    assert(OS_RecvSecureTCP(sp[1], buf, 64) == -1);

    /* Clean EOF returns 0 */
    close(sp[0]);
    assert(OS_RecvSecureTCP(sp[1], buf, OS_MAXSTR) == 0);
    close(sp[1]);
}

static void test_nofile_budget(void)
{
    int conns[2] = { SECURE_CONN, 0 };
    int protos[2] = { IPPROTO_UDP, 0 };
    rlim_t udp_need, tcp_need;

    memset(&logr, 0, sizeof(logr));
    logr.conn = conns;
    logr.proto = protos;
    udp_need = remoted_nofile_needed();

    protos[0] = REMOTED_PROTO_BOTH;
    tcp_need = remoted_nofile_needed();
    assert(tcp_need == udp_need + (rlim_t)MAX_AGENTS);
}

int main(void)
{
    char tmpl[] = "/tmp/ossec_tcpudp_test_XXXXXX";
    char *tmpdir = mkdtemp(tmpl);
    assert(tmpdir != NULL);

    test_remote_config(tmpdir);
    test_client_config(tmpdir);
    test_secure_tcp_framing();
    test_nofile_budget();

    printf("PASS: issue_remoted_tcp_udp\n");
    return 0;
}
