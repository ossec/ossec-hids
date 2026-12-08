/*
 * GHSA-p82h-q6hf-cmc9: the execq address field is an argument to
 * active-response scripts. ip-customblock.sh uses it as a file name under
 * /ipblock, and execd stores it for a later delete. A path must not pass.
 *
 * Build (from src/):
 *   make -f tests/regressions/Makefile issue_ghsa_p82h_execd_srcip
 */

#include <stdio.h>

#include "shared.h"
#include "os_execd/execd.h"

static int failures;

static void expect_eq(const char *label, int got, int want)
{
    if (got != want) {
        fprintf(stderr, "FAIL: %s: got %d want %d\n", label, got, want);
        failures++;
    }
}

int main(void)
{
    failures = 0;

    expect_eq("null", ExecdSafeSrcip(NULL), 0);
    expect_eq("empty", ExecdSafeSrcip(""), 0);
    expect_eq("placeholder", ExecdSafeSrcip("-"), 1);
    expect_eq("ipv4", ExecdSafeSrcip("203.0.113.7"), 1);
    expect_eq("ipv6", ExecdSafeSrcip("2001:DB8::7"), 1);
    expect_eq("ipv6 lower", ExecdSafeSrcip("2001:db8::7"), 1);
    expect_eq("loopback6", ExecdSafeSrcip("::1"), 1);
    expect_eq("hostname", ExecdSafeSrcip("host.example.com"), 1);
    expect_eq("single label", ExecdSafeSrcip("gateway"), 1);

    expect_eq("relative path", ExecdSafeSrcip("../../tmp/ant2026-implant"), 0);
    expect_eq("dotdot", ExecdSafeSrcip(".."), 0);
    expect_eq("dot", ExecdSafeSrcip("."), 0);
    expect_eq("absolute", ExecdSafeSrcip("/tmp/x"), 0);
    expect_eq("cidr", ExecdSafeSrcip("10.0.0.0/8"), 0);
    expect_eq("option", ExecdSafeSrcip("-rf"), 0);
    expect_eq("negation", ExecdSafeSrcip("!127.0.0.1"), 0);
    expect_eq("embedded dotdot", ExecdSafeSrcip("host..example.com"), 0);
    expect_eq("leading dot", ExecdSafeSrcip(".example.com"), 0);
    expect_eq("trailing dot", ExecdSafeSrcip("192.168."), 0);
    expect_eq("slash component", ExecdSafeSrcip("foo/bar"), 0);

    if (failures) {
        fprintf(stderr, "FAIL: issue_ghsa_p82h_execd_srcip (%d)\n", failures);
        return 1;
    }
    printf("PASS: issue_ghsa_p82h_execd_srcip\n");
    return 0;
}
