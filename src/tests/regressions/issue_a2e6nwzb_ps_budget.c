/*
 * ANT-2026-A2E6NWZB: ps -p with no timeout. A few hundred processes that
 * each take half a second used to hold the rootcheck thread for minutes,
 * because only a full silent second was going to be charged and a call
 * that returned was not. rk_run_ps() charges the wall time of a slow
 * call against a budget and stops starting ps once that budget is spent.
 *
 * Build (from src/ after `make TARGET=server`):
 *   make -f tests/regressions/Makefile issue_a2e6nwzb_ps_budget
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "shared.h"
#include "rootcheck.h"

rkconfig rootcheck;
char **rk_sys_file;
char **rk_sys_name;
int rk_sys_count;

int notify_rk(int rk_type, const char *msg)
{
    (void)rk_type;
    (void)msg;
    return (0);
}

static int failed;

#define CHECK(cond, msg) do { \
        if (cond) { printf("  ok:   %s\n", msg); } \
        else { printf("  FAIL: %s\n", msg); failed = 1; } \
    } while (0)

static long long now_ms(void)
{
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) < 0) {
        return (0);
    }
    return ((long long)ts.tv_sec * 1000) + (ts.tv_nsec / 1000000);
}

int main(void)
{
    char dir[] = "/tmp/ossec-a2e6nwzb-XXXXXX";
    char ps[PATH_MAX];
    FILE *fp;
    int budget = 2000;
    int i;
    int finished = 0;
    int stopped = 0;
    long long t0;
    long long dt;

    if (mkdtemp(dir) == NULL) {
        perror("mkdtemp");
        return (1);
    }
    snprintf(ps, sizeof(ps), "%s/ps", dir);
    fp = fopen(ps, "w");
    if (fp == NULL) {
        perror("fopen");
        return (1);
    }
    fputs("#!/bin/sh\nsleep 0.5\nexit 0\n", fp);
    fclose(fp);
    if (chmod(ps, 0755) < 0) {
        perror("chmod");
        return (1);
    }

    {
        int miss_budget = 2000;
        int saw = rk_run_ps("/no/such/ossec-ps", 1, NULL, 0, &miss_budget);

        CHECK(saw < 0, "a ps that cannot be executed is not 'pid absent'");
    }

    t0 = now_ms();
    for (i = 0; i < 20; i++) {
        int saw = rk_run_ps(ps, 1, NULL, 0, &budget);

        if (saw > 0) {
            finished++;
        } else if (saw < 0) {
            stopped++;
        }
    }
    dt = now_ms() - t0;

    CHECK(finished > 0, "a ps that exits 0 is reported");
    CHECK(stopped > 0, "the budget stops later ps calls");
    CHECK(dt < 5000, "twenty half-second stalls stay under 5s");

    snprintf(ps, sizeof(ps), "rm -rf '%s'", dir);
    if (system(ps) != 0) {
        printf("  FAIL: cleanup\n");
        failed = 1;
    }

    if (failed) {
        printf("FAILED\n");
        return (1);
    }
    printf("PASS\n");
    return (0);
}
