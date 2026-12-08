/*
 * A command monitor must not inherit logcollector's queue socket or the
 * logs it holds open (ANT-2026-V1ET38CA).
 *
 * Build (from src/ after make TARGET=server):
 *   make -f tests/regressions/Makefile issue_v1et38ca_queue_cloexec
 */

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "shared.h"
#include "os_net/os_net.h"

static int failures = 0;

#define CHECK(cond, msg) do { \
        if (cond) { printf("  ok:   %s\n", msg); } \
        else { printf("  FAIL: %s\n", msg); failures++; } \
    } while (0)

static int cloexec(int fd)
{
    int flags = fcntl(fd, F_GETFD);

    return (flags >= 0 && (flags & FD_CLOEXEC));
}

int main(void)
{
    char dir[] = "/tmp/ossec-cloexec-XXXXXX";
    char path[128];
    char cmd[160];
    char line[32];
    int bound;
    int connected;
    int logfd;
    FILE *fp;
    FILE *child;

    printf("queue socket and log fds are close-on-exec\n");

    if (mkdtemp(dir) == NULL) {
        perror("mkdtemp");
        return (1);
    }
    snprintf(path, sizeof(path), "%s/q", dir);

    bound = OS_BindUnixDomain(path, 0660, 2048);
    CHECK(bound >= 0, "bind queue socket");
    if (bound >= 0) {
        CHECK(cloexec(bound), "bound socket is close-on-exec");
    }

    connected = OS_ConnectUnixDomain(path, 2048);
    CHECK(connected >= 0, "connect queue socket");
    if (connected >= 0) {
        CHECK(cloexec(connected), "connected socket is close-on-exec");
        snprintf(cmd, sizeof(cmd),
                 "test -e /proc/self/fd/%d && echo OPEN || echo CLOSED",
                 connected);
        child = popen(cmd, "r");
        CHECK(child != NULL, "popen command monitor");
        if (child) {
            if (fgets(line, sizeof(line), child) == NULL) {
                line[0] = '\0';
            }
            pclose(child);
            CHECK(strcmp(line, "CLOSED\n") == 0,
                  "command does not inherit the queue socket");
        }
        close(connected);
    }
    if (bound >= 0) {
        close(bound);
    }

    snprintf(path, sizeof(path), "%s/log", dir);
    fp = fopen(path, "w");
    if (fp) {
        fputs("line\n", fp);
        fclose(fp);
    }
    fp = fopen_regular(path);
    CHECK(fp != NULL, "fopen_regular opens a regular file");
    if (fp) {
        logfd = fileno(fp);
        CHECK(cloexec(logfd), "fopen_regular file is close-on-exec");
        fclose(fp);
    }

    unlink(path);
    snprintf(path, sizeof(path), "%s/q", dir);
    unlink(path);
    rmdir(dir);

    if (failures) {
        printf("FAILED %d\n", failures);
        return (1);
    }
    printf("PASS\n");
    return (0);
}
