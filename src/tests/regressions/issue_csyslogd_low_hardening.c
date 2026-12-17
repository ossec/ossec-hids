/* Regression suite for ossec-csyslogd Low hardening batch:
 * - ANT-2026-9BZTQIGS: splunkescape() encodes '"' as \x22 instead of stripping
 * - ANT-2026-ESVUMIBL: field_add_truncated() off-by-one dropping closing quote
 * - ANT-2026-3L4VCBLB: field_add_string() capping and escape-safe truncation
 * - ANT-2026-ZADMWJJC: csyslog_tls_connect() overall monotonic handshake deadline
 * - ANT-2026-Y0L7KZGS: csyslog_send() single connect attempt + timeout backoff
 * - ANT-2026-YPP5ORYD: csyslog_connect() cached addrinfo fallback post-chroot
 */

#include "shared.h"
#include "csyslogd.h"
#include "csyslog_tls.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static int failures = 0;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL: %s\n", (msg)); \
        failures++; \
    } \
} while (0)

static long long now_ms(void)
{
#ifdef CLOCK_MONOTONIC
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        return (long long)ts.tv_sec * 1000LL + (long long)(ts.tv_nsec / 1000000L);
    }
#endif
    return (long long)time(NULL) * 1000LL;
}

/* -------------------------------------------------------------------------
 * 1. ANT-2026-9BZTQIGS: splunkescape() encodes '"' as \x22
 * ------------------------------------------------------------------------- */
static void test_splunk_quote_encoding(void)
{
    char *esc_quoted;
    char *esc_plain;
    char *esc_lit;
    char quoted_copy[128];
    char all_quotes[65];

    esc_quoted = splunkescape("/srv/share/\"app/deploy.sh");
    CHECK(esc_quoted != NULL, "9BZTQIGS: splunkescape non-NULL");
    CHECK(strchr(esc_quoted, '"') == NULL, "9BZTQIGS: no raw '\"' in output");
    CHECK(strcmp(esc_quoted, "/srv/share/\\x22app/deploy.sh") == 0,
          "9BZTQIGS: '\"' encoded as \\x22");
    snprintf(quoted_copy, sizeof(quoted_copy), "%s", esc_quoted);

    esc_plain = splunkescape("/srv/share/app/deploy.sh");
    CHECK(strcmp(quoted_copy, esc_plain) != 0,
          "9BZTQIGS: quoted path stays distinct from unquoted path");

    esc_lit = splunkescape("/srv/share/\\x22app/deploy.sh");
    CHECK(strcmp(esc_lit, "/srv/share/\\\\x22app/deploy.sh") == 0,
          "9BZTQIGS: literal \\x22 stays distinct from '\"'");

    memset(all_quotes, '"', 64);
    all_quotes[64] = '\0';
    esc_quoted = splunkescape(all_quotes);
    CHECK(esc_quoted != NULL && strlen(esc_quoted) == 256,
          "9BZTQIGS: all-quotes buffer sized to 4*len");
    splunkescape(NULL);
}

/* -------------------------------------------------------------------------
 * 2. ANT-2026-ESVUMIBL: field_add_truncated() off-by-one & escape-safe cut
 * ------------------------------------------------------------------------- */
static void test_field_add_truncated_bounds(void)
{
    char dest[64];
    char val[128];
    size_t len;
    int r;

    /* Exact fit: " message=\"" (10) + "abc" (3) + "\"" (1) = 14 chars.
     * In a 15-byte buffer (14 chars + NUL), it must fit without truncation. */
    dest[0] = '\0';
    r = field_add_truncated(dest, 15, " message=\"%s\"", "abc", 2);
    CHECK(r > 0 && strcmp(dest, " message=\"abc\"") == 0,
          "ESVUMIBL: exact fit keeps closing quote");

    /* 1 byte too long: "abcd" in 15-byte buffer -> must truncate to "..." and keep closing quote. */
    dest[0] = '\0';
    r = field_add_truncated(dest, 16, " message=\"%s\"", "abcde", 2);
    CHECK(r > 0 && strcmp(dest, " message=\"a...\"") == 0,
          "ESVUMIBL: 1-byte overflow truncates with full '...' and closing quote");

    /* Empty value that exactly fits format overhead (11 chars in 12-byte buf). */
    dest[0] = '\0';
    r = field_add_truncated(dest, 12, " message=\"%s\"", "", 2);
    CHECK(r > 0 && strcmp(dest, " message=\"\"") == 0,
          "ESVUMIBL: empty value fitting exact overhead succeeds");

    /* Large value in 64-byte buffer: must end in ...\" */
    memset(val, 'A', 100);
    val[100] = '\0';
    dest[0] = '\0';
    r = field_add_truncated(dest, sizeof(dest), " message=\"%s\"", val, 2);
    len = strlen(dest);
    CHECK(r > 0 && len == sizeof(dest) - 1,
          "ESVUMIBL: truncated Splunk message fills buffer cleanly");
    CHECK(len >= 4 && strcmp(dest + len - 4, "...\"") == 0,
          "ESVUMIBL: truncated Splunk message ends with ...\"");

    /* Escape-safe cut: backslashes must not leave a lone '\' before "..." */
    memset(val, '\\', 100);
    val[100] = '\0';
    dest[0] = '\0';
    r = field_add_truncated(dest, 20, " message=\"%s\"", val, 2);
    CHECK(r > 0, "3L4VCBLB: backslash truncation succeeds");
    {
        /* Count backslashes immediately before "..." */
        const char *dots = strstr(dest, "...\"");
        size_t bs = 0;
        CHECK(dots != NULL, "3L4VCBLB: backslash truncation ends with ...\"");
        if (dots) {
            const char *p = dots;
            while (p > dest && *(p - 1) == '\\') {
                bs++;
                p--;
            }
            CHECK((bs % 2) == 0, "3L4VCBLB: even number of backslashes before ...\"");
        }
    }

    /* Escape-safe cut: \x22 must not be split into \x... or \x2... */
    dest[0] = '\0';
    r = field_add_truncated(dest, 20, " message=\"%s\"", "a\\x22\\x22\\x22\\x22", 2);
    CHECK(r > 0 && strstr(dest, "...\"") != NULL,
          "3L4VCBLB: \\x22 truncation keeps closing quote");
    CHECK(strstr(dest, "\\x...") == NULL && strstr(dest, "\\x2...") == NULL,
          "3L4VCBLB: \\x22 escape sequence is not split");
}

/* -------------------------------------------------------------------------
 * 3. ANT-2026-3L4VCBLB: field_add_string() caps over-long fields
 * ------------------------------------------------------------------------- */
static void test_field_add_string_cap(void)
{
    char dest[OS_CSYSLOG_MAX];
    char huge[4000];
    const char *esc;
    size_t len;

    memset(huge, '\\', 3000);
    huge[3000] = '\0';

    /* Splunk format: huge acct must be capped and closed, leaving room for message */
    snprintf(dest, sizeof(dest), "<132>Dec 17 09:00:00 host ossec: crit=5 id=9306 description=\"test\"");
    esc = splunkescape(huge);
    CHECK(field_add_string(dest, sizeof(dest), " acct=\"%s\",", esc) > 0,
          "3L4VCBLB: huge Splunk acct added with truncation");
    CHECK(strstr(dest, "...\",") != NULL,
          "3L4VCBLB: huge Splunk acct closes its quote cleanly");

    CHECK(field_add_truncated(dest, sizeof(dest), " message=\"%s\"",
                              "FAILED LOGIN 203.0.113.7", 2) > 0,
          "3L4VCBLB: message still fits after huge acct");
    CHECK(strstr(dest, "message=\"FAILED LOGIN 203.0.113.7\"") != NULL,
          "3L4VCBLB: log text preserved in Splunk output");
    len = strlen(dest);
    CHECK(len > 0 && dest[len - 1] == '"',
          "3L4VCBLB: Splunk record ends with closing quote");
    splunkescape(NULL);

    /* CEF format: huge suser must leave room for msg */
    snprintf(dest, sizeof(dest), "<132>Dec 17 09:00:00 CEF:0|OSSEC|OSSEC|4.5|9306|test|5|");
    esc = cefescape(huge, 0);
    CHECK(field_add_string(dest, sizeof(dest), " suser=%s", esc) > 0,
          "3L4VCBLB: huge CEF suser added with truncation");
    CHECK(field_add_truncated(dest, sizeof(dest), " msg=%s",
                              "FAILED LOGIN 203.0.113.7", 2) > 0,
          "3L4VCBLB: CEF msg still fits after huge suser");
    CHECK(strstr(dest, " msg=FAILED LOGIN 203.0.113.7") != NULL,
          "3L4VCBLB: CEF log text preserved");
    cefescape(NULL, 0);
}

/* -------------------------------------------------------------------------
 * 4 & 5. ANT-2026-ZADMWJJC (TLS deadline) & ANT-2026-Y0L7KZGS (backoff)
 * ------------------------------------------------------------------------- */
struct drip_ctx {
    int listen_fd;
    volatile int stop;
};

static void *drip_server_thread(void *arg)
{
    struct drip_ctx *ctx = (struct drip_ctx *)arg;
    /* Start of a 16KB TLS handshake record: 16 03 03 40 00 02 ... */
    static const unsigned char rec[] = {
        0x16, 0x03, 0x03, 0x40, 0x00, 0x02, 0x00, 0x4e,
        0x00, 0x03, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00
    };
    int cfd;
    char buf[512];
    size_t i;

    while (!ctx->stop) {
        cfd = accept(ctx->listen_fd, NULL, NULL);
        if (cfd < 0) {
            break;
        }
        /* Read ClientHello (best effort) */
        (void)recv(cfd, buf, sizeof(buf), 0);
        /* Drip 1 byte every 200ms for up to 3.2s */
        for (i = 0; i < sizeof(rec) && !ctx->stop; i++) {
            if (send(cfd, (const char *)&rec[i], 1, MSG_NOSIGNAL) <= 0) {
                break;
            }
            usleep(200000);
        }
        close(cfd);
    }
    return NULL;
}

static int bind_loopback_tcp(unsigned short *port_out)
{
    struct sockaddr_in sin;
    socklen_t slen = sizeof(sin);
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    int on = 1;

    if (fd < 0) {
        return -1;
    }
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = 0;
    if (bind(fd, (struct sockaddr *)&sin, sizeof(sin)) < 0 ||
            listen(fd, 4) < 0 ||
            getsockname(fd, (struct sockaddr *)&sin, &slen) < 0) {
        close(fd);
        return -1;
    }
    *port_out = ntohs(sin.sin_port);
    return fd;
}

static void test_tls_deadline_and_backoff(void)
{
    unsigned short port = 0;
    int lfd;
    struct drip_ctx dctx;
    pthread_t thr;
    char port_str[16];
    SyslogConfig cfg;
    long long t0, dt;

    lfd = bind_loopback_tcp(&port);
    CHECK(lfd >= 0, "ZADMWJJC: bind loopback TLS listener");
    if (lfd < 0) {
        return;
    }

    dctx.listen_fd = lfd;
    dctx.stop = 0;
    pthread_create(&thr, NULL, drip_server_thread, &dctx);

    snprintf(port_str, sizeof(port_str), "%u", (unsigned)port);
    memset(&cfg, 0, sizeof(cfg));
    cfg.server = "127.0.0.1";
    cfg.port = port_str;
    cfg.protocol = CSYSLOG_TCP;
    cfg.tls = 1;
    cfg.tls_verify = 0;
    cfg.socket = -1;

    /* 1) First csyslog_send(): dripping TLS peer must time out in ~1s
     *    (CSYSLOG_TLS_HANDSHAKE_SEC=1), NOT 3.2s, and NOT retry twice (2s). */
    t0 = now_ms();
    CHECK(csyslog_send(&cfg, "<132>test alert 1", 17) < 0,
          "ZADMWJJC/Y0L7KZGS: send to dripping TLS peer fails");
    dt = now_ms() - t0;
    CHECK(dt >= 800 && dt < 2200,
          "ZADMWJJC/Y0L7KZGS: single handshake timed out near 1s deadline (no drip stall, no double retry)");
    CHECK(cfg.retry_at_ms > 0,
          "Y0L7KZGS: backoff deadline set after timed-out connect");

    /* 2) Second csyslog_send() during backoff: must return immediately (<200ms). */
    t0 = now_ms();
    CHECK(csyslog_send(&cfg, "<132>test alert 2", 17) < 0,
          "Y0L7KZGS: send during backoff returns -1");
    dt = now_ms() - t0;
    CHECK(dt < 200,
          "Y0L7KZGS: send during backoff returns immediately without stalling");

    dctx.stop = 1;
    shutdown(lfd, SHUT_RDWR);
    close(lfd);
    pthread_join(thr, NULL);

    /* 3) ECONNREFUSED (closed port) fails fast and must NOT set backoff. */
    cfg.retry_at_ms = 0;
    CHECK(csyslog_send(&cfg, "<132>test alert 3", 17) < 0,
          "Y0L7KZGS: closed port returns -1");
    CHECK(cfg.retry_at_ms == 0,
          "Y0L7KZGS: fast ECONNREFUSED does not trigger backoff");

    /* Cleanup cached addrinfo and SSL_CTX */
    csyslog_close(&cfg);
    if (cfg.addrs) {
        freeaddrinfo((struct addrinfo *)cfg.addrs);
        cfg.addrs = NULL;
    }
#ifdef LIBOPENSSL_ENABLED
    if (cfg.ssl_ctx) {
        SSL_CTX *ctx = (SSL_CTX *)cfg.ssl_ctx;
        csyslog_tls_ctx_free(&ctx);
        cfg.ssl_ctx = NULL;
    }
#endif
}

/* -------------------------------------------------------------------------
 * 6. ANT-2026-YPP5ORYD: cached addrinfo survives post-chroot lookup failure
 * ------------------------------------------------------------------------- */
static void test_cached_addrinfo_reconnect(void)
{
    int ufd;
    struct sockaddr_in sin;
    socklen_t slen = sizeof(sin);
    char port_str[16];
    SyslogConfig cfg;
    char rx[128];
    ssize_t n;

    ufd = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(ufd >= 0, "YPP5ORYD: create UDP receiver");
    if (ufd < 0) {
        return;
    }
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = 0;
    CHECK(bind(ufd, (struct sockaddr *)&sin, sizeof(sin)) == 0 &&
          getsockname(ufd, (struct sockaddr *)&sin, &slen) == 0,
          "YPP5ORYD: bind UDP receiver");

    snprintf(port_str, sizeof(port_str), "%u", (unsigned)ntohs(sin.sin_port));
    memset(&cfg, 0, sizeof(cfg));
    cfg.server = "127.0.0.1";
    cfg.port = port_str;
    cfg.protocol = CSYSLOG_UDP;
    cfg.socket = -1;

    /* Initial pre-chroot connect resolves and caches addrinfo */
    CHECK(csyslog_connect(&cfg) == 0 && cfg.addrs != NULL,
          "YPP5ORYD: initial UDP connect caches addrinfo");

    /* Simulate post-chroot unresolvable hostname + socket close */
    csyslog_close(&cfg);
    cfg.server = "nonexistent.invalid.ossec.test";
    CHECK(csyslog_connect(&cfg) == 0,
          "YPP5ORYD: reconnect succeeds via cached addrinfo when DNS fails");
    CHECK(csyslog_send(&cfg, "<132>cached-addr-ok", 19) == 0,
          "YPP5ORYD: send succeeds after cached-addrinfo reconnect");

    n = recv(ufd, rx, sizeof(rx) - 1, MSG_DONTWAIT);
    if (n > 0) {
        rx[n] = '\0';
    }
    CHECK(n == 19 && strcmp(rx, "<132>cached-addr-ok") == 0,
          "YPP5ORYD: UDP receiver got forwarded alert after reconnect");

    csyslog_close(&cfg);
    if (cfg.addrs) {
        freeaddrinfo((struct addrinfo *)cfg.addrs);
        cfg.addrs = NULL;
    }
    close(ufd);
}

int main(void)
{
    printf("csyslogd Low hardening regression suite\n");

    test_splunk_quote_encoding();
    test_field_add_truncated_bounds();
    test_field_add_string_cap();
    test_tls_deadline_and_backoff();
    test_cached_addrinfo_reconnect();

    if (failures) {
        printf("FAIL: %d check(s) failed\n", failures);
        return 1;
    }
    printf("ok\n");
    return 0;
}
