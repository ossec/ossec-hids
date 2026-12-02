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
static int stub_worker_pool = REMOTED_SYSLOG_TCP_WORKERS_MAX;
static int stub_max_tasks = REMOTED_SYSLOG_TCP_TASKS_MAX;

/* Provide internal_options values without requiring /var/ossec on disk. */
int getDefine_Int(const char *high_name, const char *low_name, int min, int max)
{
    int val = min;

    if (strcmp(high_name, "remoted") == 0) {
        if (strcmp(low_name, "syslog_tcp_worker_pool") == 0) {
            val = stub_worker_pool;
        } else if (strcmp(low_name, "syslog_tcp_max_tasks") == 0) {
            val = stub_max_tasks;
        }
    }
    if (val < min) {
        val = min;
    }
    if (val > max) {
        val = max;
    }
    return val;
}

#define CHECK(cond, msg) do { \
        if (cond) { printf("  ok:   %s\n", msg); } \
        else { printf("  FAIL: %s\n", msg); failures++; } \
    } while (0)

static int probe_can_raise_hard(rlim_t hard, rlim_t target)
{
    struct rlimit probe;

    if (hard >= target) {
        return 1;
    }
    probe.rlim_cur = hard;
    probe.rlim_max = target;
    if (setrlimit(RLIMIT_NOFILE, &probe) == 0) {
        probe.rlim_cur = 64;
        probe.rlim_max = hard;
        (void)setrlimit(RLIMIT_NOFILE, &probe);
        return 1;
    }
    return 0;
}

int main(void)
{
    static FILE *fps[MAX_AGENTS];
    struct rlimit rl;
    rlim_t base_need = (rlim_t)MAX_AGENTS + REMOTED_NOFILE_RESERVE;
    rlim_t tcp_need;
    rlim_t hard;
    int can_raise_hard;
    int i;
    int opened = 0;
    int conns[5] = {
        SECURE_CONN,
        SYSLOG_CONN,
        SYSLOG_CONN,
        SYSLOG_CONN,
        0
    };
    int protos[5] = {
        IPPROTO_UDP,
        IPPROTO_UDP,
        IPPROTO_TCP,
        IPPROTO_TCP,
        0
    };

    printf("remoted open-file limit covers MAX_AGENTS counter files and TCP pools\n");

    if (getrlimit(RLIMIT_NOFILE, &rl) < 0) {
        perror("getrlimit");
        return 1;
    }
    hard = rl.rlim_max;

    CHECK(remoted_nofile_needed() == base_need,
          "baseline need equals MAX_AGENTS plus reserve");

    /* Probe whether raising rlim_max is actually permitted (UID 0 without
     * CAP_SYS_RESOURCE cannot raise the hard limit either).
     */
    can_raise_hard = probe_can_raise_hard(hard, base_need);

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
        CHECK(rl.rlim_cur >= base_need,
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

    /* Configure 1 secure UDP + 1 syslog UDP + 2 syslog TCP listeners and
     * verify both TCP client pools are budgeted on top of base_need.
     */
    logr.conn = conns;
    logr.proto = protos;
    tcp_need = base_need + 2 * (rlim_t)(stub_worker_pool + stub_max_tasks);
    CHECK(remoted_nofile_needed() == tcp_need,
          "multiple syslog TCP listener pools are added to open-file budget");

    if (getrlimit(RLIMIT_NOFILE, &rl) < 0) {
        perror("getrlimit");
        return 1;
    }
    hard = rl.rlim_max;
    can_raise_hard = probe_can_raise_hard(hard, tcp_need);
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
        CHECK(rl.rlim_cur == hard,
              "TCP-pool raise falls back to hard limit when unprivileged");
    } else {
        CHECK(rl.rlim_cur >= tcp_need,
              "soft limit covers MAX_AGENTS, reserve, and all TCP pools");
    }

    logr.conn = NULL;
    logr.proto = NULL;

    if (failures) {
        printf("FAIL: %d open-file limit check(s)\n", failures);
        return 1;
    }
    printf("ok\n");
    return 0;
}
