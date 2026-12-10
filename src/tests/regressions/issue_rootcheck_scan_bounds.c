/*
 * Rootcheck scan bounds that share common.c / rk_limits.c:
 *   ANT-2026-4MHCCRPX  a symlink is present and is not opened
 *   ANT-2026-01ZBFGGU  a directory inode is entered once per walk
 *   ANT-2026-QC3W35O8  an r: pattern matches after it is cached
 *   ANT-2026-UIRCCEZ0  one netstat line marks the ports it shows
 *   ANT-2026-R2QFLFC3  one inode is hashed once per scan
 *
 * Build (from src/ after `make TARGET=server`):
 *   make -f tests/regressions/Makefile issue_rootcheck_scan_bounds
 */

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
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

static void on_alarm(int sig)
{
    (void)sig;
    fprintf(stderr, "  FAIL: timed out following a symlink\n");
    _exit(2);
}

static void rm_tree(const char *path)
{
    char cmd[PATH_MAX + 64];

    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", path);
    if (system(cmd) != 0) {
        printf("  FAIL: cleanup %s\n", path);
        failed = 1;
    }
}

int main(void)
{
    char dir[] = "/tmp/ossec-rk-bounds-XXXXXX";
    char path[PATH_MAX];
    char fifo[PATH_MAX];
    char dest[256];
    char dest2[256];
    char pat[] = "r:hello";
    char ports[65536];
    int fd;
    int kind = RK_PATH_NONE;

    if (mkdtemp(dir) == NULL) {
        perror("mkdtemp");
        return (1);
    }

    snprintf(fifo, sizeof(fifo), "%s/fifo", dir);
    if (mkfifo(fifo, 0644) < 0) {
        perror("mkfifo");
        rm_tree(dir);
        return (1);
    }
    snprintf(path, sizeof(path), "%s/link", dir);
    if (symlink(fifo, path) < 0) {
        perror("symlink");
        rm_tree(dir);
        return (1);
    }

    signal(SIGALRM, on_alarm);
    alarm(2);
    CHECK(is_file(path) == 1, "symlink to a fifo counts as present");
    kind = RK_PATH_NONE;
    fd = rk_open_nofollow(path, &kind);
    CHECK(fd < 0 && kind == RK_PATH_LINK, "symlink is not opened");
    if (fd >= 0) {
        close(fd);
    }
    alarm(0);

    snprintf(path, sizeof(path), "%s/plain", dir);
    fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (fd < 0) {
        perror("open");
        rm_tree(dir);
        return (1);
    }
    if (write(fd, "hello\n", 6) != 6) {
        perror("write");
        close(fd);
        rm_tree(dir);
        return (1);
    }
    close(fd);
    CHECK(is_file(path) == 1, "regular file is present");

    CHECK(pt_matches("hello", pat) == 1, "r:hello matches hello");
    CHECK(pt_matches("x", pat) == 0, "r:hello does not match x");
    CHECK(pt_matches("hello", pat) == 1, "cached r:hello still matches");

    rk_dir_seen_reset();
    CHECK(rk_dir_seen(1, 2) == 0, "first visit of an inode is new");
    CHECK(rk_dir_seen(1, 2) == 1, "second visit of that inode is seen");
    CHECK(rk_dir_seen(1, 3) == 0, "a different inode is new");
    rk_dir_seen_reset();
    CHECK(rk_dir_seen(1, 2) == 0, "a new walk sees the inode again");

    memset(ports, 0, sizeof(ports));
    rk_netstat_note("tcp        0      0 0.0.0.0:22          1.2.3.4:443"
                    "             ESTABLISHED",
                    "tcp", ports);
    CHECK(ports[22] == 1, "a tcp line marks the local port");
    CHECK(ports[443] == 0, "a foreign port is not a local bind");
    CHECK(ports[0] == 0, "queue counts are not ports");
    memset(ports, 0, sizeof(ports));
    rk_netstat_note("udp        0      0 0.0.0.0:22          0.0.0.0:*",
                    "tcp", ports);
    CHECK(ports[22] == 0, "a udp line is not a tcp port");
    memset(ports, 0, sizeof(ports));
    rk_netstat_note_local("      *.59730              *.*", ports);
    CHECK(ports[59730] == 1, "a Solaris endpoint marks its local port");
    rk_netstat_note_local("UDP: IPv4", ports);
    CHECK(ports[4] == 0, "a Solaris section header is not a port");

    memset(&rootcheck, 0, sizeof(rootcheck));
    rootcheck.file_max_size = 1024 * 1024;
    rk_scan_reset();
    snprintf(dest, sizeof(dest), "msg");
    rk_append_file_hash(path, dest, sizeof(dest));
    CHECK(strstr(dest, "MD5=") != NULL && strstr(dest, "MD5=n/a") == NULL,
          "first hash of a file is a real digest");
    snprintf(dest2, sizeof(dest2), "msg");
    rk_append_file_hash(path, dest2, sizeof(dest2));
    CHECK(strstr(dest2, "MD5=n/a") != NULL,
          "the same inode is not hashed again");

    rm_tree(dir);
    if (failed) {
        printf("FAILED\n");
        return (1);
    }
    printf("PASS\n");
    return (0);
}
