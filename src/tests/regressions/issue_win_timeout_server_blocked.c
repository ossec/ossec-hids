/*
 * Regression: Windows agent never lifts a timed active response while the
 * server is silent
 *
 * CWE-459
 *
 * receiver_thread() called WinTimeoutRun() in one place: after a valid
 * message from the server. A response that null routes the server's own
 * address (route-null.cmd on a srcip taken from a log) ends those
 * messages, so its "delete" never ran and a block meant for <timeout>
 * seconds had no end: the agent stayed cut off from its manager.
 *
 * The expired entries have to run on every pass of the receiver loop, as
 * ossec-execd runs them on every pass of its own: when select() times out
 * and while the agent has no socket at all.
 *
 * The Makefile compiles the unmodified client-agent/receiver-win.c with
 * -DWIN32 against the Linux stand-in headers; what it calls is below.
 *
 * Build (from src/):
 *   make -f tests/regressions/Makefile issue_win_timeout_server_blocked
 *
 * Run:
 *   ./issue_win_timeout_server_blocked
 */

#include <setjmp.h>
#include <stdio.h>

#include "shared.h"
#include "os_execd/execd.h"
#include "os_crypto/md5/md5_op.h"
#include "client-agent/agentd.h"

#define PASSES 3

time_t available_server;
keystore keys;
agent *agt;

static agent test_agent;
static jmp_buf out_of_receiver;
static int failures;

static int passes;
static int timeout_runs;
static time_t last_timeout_run;

static void expect(int cond, const char *msg)
{
    if (cond) {
        printf("  ok:   %s\n", msg);
    } else {
        printf("  FAIL: %s\n", msg);
        failures++;
    }
}

/* One pass of the receiver loop went by without a message */
static void quiet_pass(void)
{
    if (++passes >= PASSES) {
        longjmp(out_of_receiver, 1);
    }
}

/*** What receiver-win.c calls ***/

void WinTimeoutRun(int curr_time)
{
    timeout_runs++;
    last_timeout_run = curr_time;
}

void WinExecdRun(__attribute__((unused)) char *exec_msg)
{
}

void w_clean_filename_ex(__attribute__((unused)) char *name,
                         __attribute__((unused)) int win_seps)
{
}

/* The server is blocked: nothing arrives before the timeout */
int select(__attribute__((unused)) int nfds,
           __attribute__((unused)) fd_set *readfds,
           __attribute__((unused)) fd_set *writefds,
           __attribute__((unused)) fd_set *exceptfds,
           __attribute__((unused)) struct timeval *timeout)
{
    quiet_pass();
    return (0);
}

ssize_t recv(__attribute__((unused)) int fd,
             __attribute__((unused)) void *buf,
             __attribute__((unused)) size_t n,
             __attribute__((unused)) int flags)
{
    return (-1);
}

/* sleep() of the WIN32 build: the agent has no socket */
void Sleep(__attribute__((unused)) DWORD milliseconds)
{
    quiet_pass();
}

char *ReadSecMSG(__attribute__((unused)) keystore *store,
                 __attribute__((unused)) char *buffer,
                 __attribute__((unused)) size_t buffer_max,
                 __attribute__((unused)) char *cleartext,
                 __attribute__((unused)) int id,
                 __attribute__((unused)) unsigned int buffer_size,
                 __attribute__((unused)) size_t *final_size,
                 __attribute__((unused)) const char *srcip)
{
    return (NULL);
}

int agent_log_reject(void)
{
    return (0);
}

int os_set_restart_syscheck(void)
{
    return (0);
}

int OS_MD5_File(__attribute__((unused)) const char *fname,
                __attribute__((unused)) os_md5 output,
                __attribute__((unused)) int mode)
{
    return (-1);
}

int UnmergeFiles(__attribute__((unused)) const char *finalpath,
                 __attribute__((unused)) const char *optdir)
{
    return (0);
}

void merror(__attribute__((unused)) const char *msg, ...)
{
}

void debug1(__attribute__((unused)) const char *msg, ...)
{
}

/*** Test ***/

/* Let the receiver make PASSES passes without a message from the server */
static void run_receiver(int sock, int execdq)
{
    test_agent.sock = sock;
    test_agent.execdq = execdq;
    agt = &test_agent;

    passes = 0;
    timeout_runs = 0;
    last_timeout_run = 0;

    if (setjmp(out_of_receiver) == 0) {
        receiver_thread(NULL);
    }
}

int main(void)
{
    time_t now;

    printf("Windows agent timed active response, server silent\n");

    printf("select() times out, no message from the server:\n");
    now = time(NULL);
    run_receiver(3, 0);
    expect(timeout_runs >= PASSES,
           "timeout list checked on every pass of the receiver loop");
    expect(last_timeout_run >= now && last_timeout_run <= now + 5,
           "checked against the current time");

    printf("no socket (agent reconnecting):\n");
    run_receiver(-1, 0);
    expect(timeout_runs >= PASSES,
           "timeout list checked on every pass of the receiver loop");

    printf("active response disabled:\n");
    run_receiver(3, -1);
    expect(timeout_runs == 0, "timeout list (never created) left alone");

    if (failures) {
        printf("FAILED: %d check(s)\n", failures);
        return (1);
    }

    printf("all checks passed\n");
    return (0);
}
