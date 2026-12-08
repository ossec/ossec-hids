/*
 * logcollector must not read a root-owned file through a link a local
 * account can replace, and must not read /proc through such a link
 * (ANT-2026-7GFAZ6G7, ANT-2026-3NCANKLN).
 *
 * Build (from src/ after make TARGET=server):
 *   make -f tests/regressions/Makefile issue_7gfaz6g7_link_owner
 */

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "shared.h"

static int failures = 0;

#define CHECK(cond, msg) do { \
        if (cond) { printf("  ok:   %s\n", msg); } \
        else { printf("  FAIL: %s (errno %d)\n", msg, errno); failures++; } \
    } while (0)

int main(void)
{
    char dir[] = "/tmp/ossec-linkown-XXXXXX";
    char own[160];
    char linkpath[160];
    char open_dir[160];
    FILE *fp;
    int fd;

    printf("log open follows only a link the caller could not abuse\n");

    if (mkdtemp(dir) == NULL) {
        perror("mkdtemp");
        return (1);
    }
    if (chmod(dir, 0755) < 0) {
        perror("chmod");
        return (1);
    }

    snprintf(own, sizeof(own), "%s/own", dir);
    fp = fopen(own, "w");
    CHECK(fp != NULL, "create own file");
    if (fp) {
        fputs("mine\n", fp);
        fclose(fp);
    }

    fp = fopen_regular_safelinks(own);
    CHECK(fp != NULL, "regular file opens");
    if (fp) {
        CHECK((fcntl(fileno(fp), F_GETFD) & FD_CLOEXEC) != 0,
              "safelinks file is close-on-exec");
        fclose(fp);
    }

    snprintf(linkpath, sizeof(linkpath), "%s/to-own", dir);
    unlink(linkpath);
    CHECK(symlink(own, linkpath) == 0, "symlink to own file");
    fp = fopen_regular_safelinks(linkpath);
    CHECK(fp != NULL, "link to the same owner's file opens");
    if (fp) {
        fclose(fp);
    }

    snprintf(linkpath, sizeof(linkpath), "%s/to-passwd", dir);
    unlink(linkpath);
    CHECK(symlink("/etc/passwd", linkpath) == 0, "symlink to /etc/passwd");
    /* As root, /etc/passwd is the same owner as the process. The directory
     * and the link have to belong to someone else before this is the
     * different-owner case the check is for.
     */
    if (geteuid() == 0) {
        CHECK(chown(dir, 65534, 65534) == 0, "directory owner is not root");
        CHECK(lchown(linkpath, 65534, 65534) == 0, "link owner is not root");
    }
    errno = 0;
    fp = fopen_regular_safelinks(linkpath);
    CHECK(fp == NULL && errno == ELOOP,
          "link to another owner's file is refused");
    if (fp) {
        fclose(fp);
    }

    snprintf(linkpath, sizeof(linkpath), "%s/to-proc", dir);
    unlink(linkpath);
    if (symlink("/proc/self/maps", linkpath) == 0) {
        errno = 0;
        fp = fopen_regular_safelinks(linkpath);
        CHECK(fp == NULL, "link into /proc is not read");
        if (fp) {
            fclose(fp);
        }
    }

    /* A directory anyone can write is not a place a root daemon follows links. */
    snprintf(open_dir, sizeof(open_dir), "%s/open", dir);
    if (mkdir(open_dir, 0755) == 0 && chmod(open_dir, 0777) == 0) {
        char nested[192];

        snprintf(nested, sizeof(nested), "%s/to-own", open_dir);
        if (symlink(own, nested) == 0) {
            errno = 0;
            fd = open_safelinks(nested, O_RDONLY);
            CHECK(fd < 0 && errno == ELOOP,
                  "link in a world-writable directory is refused");
            if (fd >= 0) {
                close(fd);
            }
        }
    }

    snprintf(linkpath, sizeof(linkpath), "%s/to-own", dir);
    unlink(linkpath);
    snprintf(linkpath, sizeof(linkpath), "%s/to-passwd", dir);
    unlink(linkpath);
    snprintf(linkpath, sizeof(linkpath), "%s/to-proc", dir);
    unlink(linkpath);
    unlink(own);
    snprintf(linkpath, sizeof(linkpath), "%s/open/to-own", dir);
    unlink(linkpath);
    rmdir(open_dir);
    rmdir(dir);

    if (failures) {
        printf("FAILED %d\n", failures);
        return (1);
    }
    printf("PASS\n");
    return (0);
}
