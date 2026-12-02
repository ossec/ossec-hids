/*
 * Regression: ossec-remoted cannot open a counter file for every agent
 *
 * CWE-770
 *
 * OS_StartCounter() keeps one queue/rids file open per agent and exits when
 * an open fails. client.keys may hold up to MAX_AGENTS entries and
 * ossec-authd adds them while remoted runs, but remoted kept the soft
 * RLIMIT_NOFILE it inherited (usually 1024), so the key reload after enough
 * enrollments ended it and every restart failed the same way.
 * remoted_raise_nofile() must leave room for MAX_AGENTS counter files.
 *
 * Build (from src/ after make TARGET=server):
 *   make -f tests/regressions/Makefile issue_remoted_nofile_agents
 *
 * Run:
 *   ./issue_remoted_nofile_agents
 */

#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/resource.h>

#include "shared.h"
#include "remoted/remoted.h"

const char *__local_name = "issue-remoted-nofile-agents";

/* Unused remoted globals the header declares — satisfy the linker. */
__thread remoted_listener *remoted_self = NULL;
keystore keys;
remoted logr;
remoted_listener remoted_listeners[REMOTE_LISTENERS_MAX];
remoted_listener *remoted_secure_listener = NULL;
volatile sig_atomic_t remoted_shutting_down = 0;
volatile sig_atomic_t remoted_force_exit = 0;

static int failures;

#define CHECK(cond, msg) do { \
        if (cond) { printf("  ok:   %s\n", msg); } \
        else { printf("  FAIL: %s\n", msg); failures++; } \
    } while (0)

int main(void)
{
    static FILE *fps[MAX_AGENTS];
    struct rlimit rl;
    rlim_t need = (rlim_t)MAX_AGENTS + REMOTED_NOFILE_RESERVE;
    rlim_t hard;
    int can_raise_hard;
    int i;
    int opened = 0;

    printf("remoted open-file limit covers MAX_AGENTS counter files\n");

    if (getrlimit(RLIMIT_NOFILE, &rl) < 0) {
        perror("getrlimit");
        return 1;
    }
    hard = rl.rlim_max;

    /* Probe whether raising rlim_max is actually permitted (UID 0 without
     * CAP_SYS_RESOURCE cannot raise the hard limit either).
     */
    can_raise_hard = (hard >= need);
    if (!can_raise_hard) {
        struct rlimit probe;
        probe.rlim_cur = hard;
        probe.rlim_max = need;
        if (setrlimit(RLIMIT_NOFILE, &probe) == 0) {
            can_raise_hard = 1;
            probe.rlim_cur = 64;
            probe.rlim_max = hard;
            (void)setrlimit(RLIMIT_NOFILE, &probe);
        }
    }

    /* The soft limit a daemon usually inherits is far below MAX_AGENTS. */
    rl.rlim_cur = 64;
    if (setrlimit(RLIMIT_NOFILE, &rl) < 0) {
        perror("setrlimit");
        return 1;
    }

    remoted_raise_nofile();

    if (getrlimit(RLIMIT_NOFILE, &rl) < 0) {
        perror("getrlimit");
        return 1;
    }

    if (!can_raise_hard) {
        /* Not allowed to lift the hard limit: all of it must be in use. */
        CHECK(rl.rlim_cur == hard, "soft limit is raised to the hard limit");
    } else {
        CHECK(rl.rlim_cur >= need,
              "soft limit covers MAX_AGENTS plus the reserve");

        for (i = 0; i < MAX_AGENTS; i++) {
            fps[i] = fopen("/dev/null", "r");
            if (fps[i]) {
                opened++;
            }
        }
        CHECK(opened == MAX_AGENTS, "one file per agent can be kept open");
        for (i = 0; i < MAX_AGENTS; i++) {
            if (fps[i]) {
                fclose(fps[i]);
            }
        }

        hard = rl.rlim_cur;
        remoted_raise_nofile();
        if (getrlimit(RLIMIT_NOFILE, &rl) < 0) {
            perror("getrlimit");
            return 1;
        }
        CHECK(rl.rlim_cur == hard, "a limit that is high enough is left alone");
    }

    if (failures) {
        printf("FAIL: %d open-file limit check(s)\n", failures);
        return 1;
    }
    printf("ok\n");
    return 0;
}
