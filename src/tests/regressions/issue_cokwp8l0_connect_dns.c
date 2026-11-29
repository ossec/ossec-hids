/*
 * Regression: OS_Connect frees uninitialized pointer on DNS failure
 *
 * ANT-2026-COKWP8L0 / CWE-824
 *
 * OS_Connect() declared `result` without initialization and called
 * freeaddrinfo(result) if getaddrinfo() failed, freeing garbage on the
 * stack and crashing callers like ossec-agentd.
 *
 * Build (from src/):
 *   make -f tests/regressions/Makefile issue_cokwp8l0_connect_dns
 *
 * Run:
 *   ./issue_cokwp8l0_connect_dns
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include "os_net/os_net.h"
#include "headers/os_err.h"

static int failures = 0;

static void expect(int cond, const char *msg)
{
    if (cond) {
        printf("  ok:   %s\n", msg);
    } else {
        printf("  FAIL: %s\n", msg);
        failures++;
    }
}

int main(void)
{
    int sock;

    printf("OS_Connect DNS failure handling\n");

    /* Test with an unresolvable hostname.
     * Before the fix, freeaddrinfo() was invoked on whatever garbage
     * was in the stack slot, crashing with SIGSEGV or aborting glibc.
     * With the fix, it cleanly returns OS_INVALID (-1).
     */
    sock = OS_ConnectUDP("1514", "this-domain-does-not-exist-at-all.invalid");
    expect(sock == OS_INVALID, "OS_ConnectUDP returns OS_INVALID on resolver failure without crashing");

    sock = OS_ConnectTCP("1514", "this-domain-does-not-exist-at-all.invalid");
    expect(sock == OS_INVALID, "OS_ConnectTCP returns OS_INVALID on resolver failure without crashing");

    if (failures) {
        printf("FAIL: %d check(s) failed\n", failures);
        return 1;
    }
    printf("ok\n");
    return 0;
}
