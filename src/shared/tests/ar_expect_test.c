/* Unit tests for ar_parse_expect / ar_pick_username (#2104). */

#include <stdio.h>
#include <string.h>
#include "ar.h"

static int failures;

static void expect_eq(const char *label, int got, int want)
{
    if (got != want) {
        fprintf(stderr, "FAIL: %s: got 0%o want 0%o\n", label, got, want);
        failures++;
    }
}

static void expect_str(const char *label, const char *got, const char *want)
{
    if (got == want) {
        return;
    }
    if (got && want && strcmp(got, want) == 0) {
        return;
    }
    fprintf(stderr, "FAIL: %s: got '%s' want '%s'\n",
            label, got ? got : "(null)", want ? want : "(null)");
    failures++;
}

int main(void)
{
    failures = 0;

    expect_eq("null", ar_parse_expect(NULL), 0);
    expect_eq("empty", ar_parse_expect(""), 0);
    expect_eq("spaces", ar_parse_expect("   "), 0);

    expect_eq("user", ar_parse_expect("user"), USERNAME);
    expect_eq("username", ar_parse_expect("username"), USERNAME);
    expect_eq("USER", ar_parse_expect("USER"), USERNAME);
    expect_eq("srcip", ar_parse_expect("srcip"), SRCIP);
    expect_eq("filename", ar_parse_expect("filename"), FILENAME);

    expect_eq("srcip, username",
              ar_parse_expect("srcip, username"),
              SRCIP | USERNAME);
    expect_eq("username,srcip",
              ar_parse_expect("username,srcip"),
              SRCIP | USERNAME);
    expect_eq(" user , srcip , filename ",
              ar_parse_expect(" user , srcip , filename "),
              USERNAME | SRCIP | FILENAME);

    /* Whitespace-separated (no commas) — compatible with older substring match */
    expect_eq("srcip username",
              ar_parse_expect("srcip username"),
              SRCIP | USERNAME);
    expect_eq("srcip\tusername filename",
              ar_parse_expect("srcip\tusername filename"),
              SRCIP | USERNAME | FILENAME);

    /* Unknown tokens ignored; known ones still applied */
    expect_eq("srcip, hostname",
              ar_parse_expect("srcip, hostname"),
              SRCIP);

    /* "user" must not be a substring match of unrelated tokens */
    expect_eq("userextra alone unknown",
              ar_parse_expect("userextra"),
              0);

    /* ar_pick_username */
    expect_str("prefer dstuser",
               ar_pick_username("alice", "bob"), "alice");
    expect_str("fallback srcuser",
               ar_pick_username(NULL, "bob"), "bob");
    expect_str("skip empty dstuser",
               ar_pick_username("", "bob"), "bob");
    expect_str("skip dash dstuser",
               ar_pick_username("-", "bob"), "bob");
    expect_str("skip dash srcuser",
               ar_pick_username(NULL, "-"), NULL);
    expect_str("both absent",
               ar_pick_username(NULL, NULL), NULL);
    expect_str("both dash",
               ar_pick_username("-", "-"), NULL);

    /* ar_safe_argument: IPs and names pass; shell metacharacters do not. */
    expect_eq("safe null", ar_safe_argument(NULL), 0);
    expect_eq("safe empty", ar_safe_argument(""), 0);
    expect_eq("safe dash", ar_safe_argument("-"), 0);
    expect_eq("safe dot", ar_safe_argument("."), 0);
    expect_eq("safe dotdot", ar_safe_argument(".."), 0);
    expect_eq("safe leading hyphen", ar_safe_argument("-alice"), 0);
    expect_eq("safe ipv4", ar_safe_argument("192.0.2.1"), 1);
    expect_eq("safe ipv6", ar_safe_argument("2001:db8::1"), 1);
    expect_eq("safe mapped", ar_safe_argument("::ffff:192.0.2.1"), 1);
    expect_eq("safe host", ar_safe_argument("host.example.com"), 1);
    expect_eq("safe user", ar_safe_argument("alice"), 1);
    expect_eq("safe user chars", ar_safe_argument("user.name_1-2@host"), 1);
    expect_eq("safe dollar", ar_safe_argument("192.0.2.1$(x)"), 0);
    expect_eq("safe tick", ar_safe_argument("192.0.2.1`x`"), 0);
    expect_eq("safe semi", ar_safe_argument("192.0.2.1;x"), 0);
    expect_eq("safe pipe", ar_safe_argument("192.0.2.1|x"), 0);
    expect_eq("safe space", ar_safe_argument("192.0.2.1 x"), 0);
    expect_eq("safe quote", ar_safe_argument("192.0.2.1'x"), 0);
    expect_eq("safe slash", ar_safe_argument("DOMAIN\\alice"), 0);

    /* ar_safe_hostname: one host, never a hosts_access(5) network or domain. */
    expect_eq("host null", ar_safe_hostname(NULL), 0);
    expect_eq("host empty", ar_safe_hostname(""), 0);
    expect_eq("host fqdn", ar_safe_hostname("host.example.com"), 1);
    expect_eq("host single label", ar_safe_hostname("gateway"), 1);
    expect_eq("host digits first", ar_safe_hostname("3rd-floor.example.com"), 1);
    expect_eq("host net prefix", ar_safe_hostname("192.168."), 0);
    expect_eq("host domain suffix", ar_safe_hostname(".example.com"), 0);
    expect_eq("host trailing dot", ar_safe_hostname("host.example.com."), 0);
    expect_eq("host empty label", ar_safe_hostname("host..example.com"), 0);
    expect_eq("host short ipv4", ar_safe_hostname("192.168"), 0);
    expect_eq("host octal ipv4", ar_safe_hostname("192.168.2.012"), 0);
    expect_eq("host ipv4", ar_safe_hostname("192.0.2.1"), 0);
    expect_eq("host ipv6", ar_safe_hostname("2001:db8::1"), 0);
    expect_eq("host port", ar_safe_hostname("host.example.com:22"), 0);
    expect_eq("host netgroup", ar_safe_hostname("@admins"), 0);
    expect_eq("host semi", ar_safe_hostname("host.example.com;x"), 0);

    /* ar_clean_srcip: ::ffff: and IPv6 %zone stripping (ANT-2026-N1BSOUYK). */
    {
        char buf[64];

        expect_str("clean ipv4", ar_clean_srcip("192.0.2.1", buf, sizeof(buf)),
                   "192.0.2.1");
        expect_str("clean mapped", ar_clean_srcip("::ffff:192.0.2.1", buf, sizeof(buf)),
                   "192.0.2.1");
        expect_str("clean ipv6 plain", ar_clean_srcip("2001:db8::1", buf, sizeof(buf)),
                   "2001:db8::1");
        expect_str("clean ipv6 zone eth0",
                   ar_clean_srcip("fe80::5054:ff:fe12:3456%eth0", buf, sizeof(buf)),
                   "fe80::5054:ff:fe12:3456");
        expect_str("clean ipv6 zone vlan",
                   ar_clean_srcip("fe80::1%eth0.100", buf, sizeof(buf)),
                   "fe80::1");
        expect_str("clean ipv6 zone index",
                   ar_clean_srcip("fe80::1%12", buf, sizeof(buf)),
                   "fe80::1");
        /* Invalid/unsafe zoned values must be returned unchanged so callers reject them. */
        expect_str("reject empty zone",
                   ar_clean_srcip("fe80::1%", buf, sizeof(buf)),
                   "fe80::1%");
        expect_str("reject semi zone",
                   ar_clean_srcip("fe80::1%eth0;x", buf, sizeof(buf)),
                   "fe80::1%eth0;x");
        expect_str("reject dash zone",
                   ar_clean_srcip("fe80::1%-x", buf, sizeof(buf)),
                   "fe80::1%-x");
        expect_str("reject ipv4 zone",
                   ar_clean_srcip("192.0.2.1%eth0", buf, sizeof(buf)),
                   "192.0.2.1%eth0");
        expect_str("reject host zone",
                   ar_clean_srcip("host.example.com%eth0", buf, sizeof(buf)),
                   "host.example.com%eth0");
        expect_str("reject small buf",
                   ar_clean_srcip("fe80::1%eth0", buf, 4),
                   "fe80::1%eth0");
    }

    if (failures) {
        fprintf(stderr, "FAIL: ar_expect_test (%d)\n", failures);
        return 1;
    }

    printf("PASS: ar_expect_test\n");
    return 0;
}
