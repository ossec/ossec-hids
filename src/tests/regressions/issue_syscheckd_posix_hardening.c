/*
 * POSIX syscheckd hardening regressions:
 *   - ANT-2026-KJUYCRS8: fim_open_entry_follow() / c_hash_entry_follow() must
 *     not open FIFOs or devices via user symlinks (uses O_PATH + fstat).
 *   - ANT-2026-3NCANKLN: symlink targets on procfs/sysfs/pseudo-fs are
 *     rejected without reading them; regular symlink targets still hash.
 *   - ANT-2026-R2NH6SUZ: c_read_file() reports metadata changes (return 1)
 *     even when checksum hashing fails (e.g. write lease / EACCES), and
 *     returns -2 only when metadata is unchanged.
 *   - ANT-2026-37849G6U: realtime_adddir_fd() watches the opened directory
 *     inode (including symlinked configured roots) and refuses to overwrite
 *     an existing valid watch's stored path when a swapped path races.
 *   - ANT-2026-01ZBFGGU: read_dir() completes cleanly and resets its seen
 *     table across top-level walks.
 *
 * Build (from src/ after make TARGET=server):
 *   make -f tests/regressions/Makefile issue_syscheckd_posix_hardening
 */

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "shared.h"
#include "syscheck.h"
#include "fim_sum_op.h"
#include "rootcheck/rootcheck.h"

const char *__local_name __attribute__((weak)) =
    "issue-syscheckd-posix-hardening";

syscheck_config syscheck;
rkconfig rootcheck;

static int failures = 0;
static int sent_syscheck = 0;
static int sent_rootcheck = 0;
static char last_rootcheck[OS_MAXSTR + 1];

#define CHECK(cond, msg) do { \
        if (cond) { printf("  ok:   %s\n", msg); } \
        else { printf("  FAIL: %s\n", msg); failures++; } \
    } while (0)

int __wrap_SendMSG(int queue, const char *message, const char *locmsg, char loc)
{
    (void)queue;
    (void)locmsg;
    if (loc == ROOTCHECK_MQ) {
        sent_rootcheck++;
        snprintf(last_rootcheck, sizeof(last_rootcheck), "%s",
                 message ? message : "");
    } else {
        sent_syscheck++;
    }
    return (0);
}

char *seechanges_addfile(const char *filename)
{
    (void)filename;
    return (NULL);
}

char *seechanges_addfile_txn(const char *filename, seechanges_txn_t **txn)
{
    (void)filename;
    if (txn) {
        *txn = NULL;
    }
    return (NULL);
}

void seechanges_txn_commit(seechanges_txn_t *txn)
{
    (void)txn;
}

void seechanges_txn_rollback(seechanges_txn_t *txn)
{
    (void)txn;
}

void seechanges_delfile(const char *filename)
{
    (void)filename;
}

void run_rk_check(void)
{
}

static void rm_tree(const char *path)
{
    char cmd[700];

    snprintf(cmd, sizeof(cmd), "rm -rf -- '%s'", path);
    (void)system(cmd);
}

int main(void)
{
    char tmpl[] = "/tmp/ossec-sk-posix-XXXXXX";
    char *tmpdir;
    char *dirs[4];
    int opts[4];
    char dir_a[512];
    char dir_b[512];
    char dir_link[512];
    char reg_file[PATH_MAX];
    char reg_link[PATH_MAX];
    char fifo_path[PATH_MAX];
    char fifo_link[PATH_MAX];
    char proc_link[PATH_MAX];
    os_md5 mf;
    os_sha1 sf;
    os_sha256 sha256;
    struct stat st;
    DIR *dp;
    int fd;
    int exit_code = 1;

    printf("POSIX syscheckd hardening regressions\n");

    tmpdir = mkdtemp(tmpl);
    if (!tmpdir) {
        perror("mkdtemp");
        return (1);
    }

    snprintf(dir_a, sizeof(dir_a), "%s/a", tmpdir);
    snprintf(dir_b, sizeof(dir_b), "%s/b", tmpdir);
    snprintf(dir_link, sizeof(dir_link), "%s/link_to_a", tmpdir);
    if (mkdir(dir_a, 0755) != 0 || mkdir(dir_b, 0755) != 0 ||
            symlink(dir_a, dir_link) != 0) {
        perror("setup dirs");
        goto cleanup;
    }

    memset(&syscheck, 0, sizeof(syscheck));
    dirs[0] = dir_a;
    dirs[1] = dir_b;
    dirs[2] = dir_link;
    dirs[3] = NULL;
    opts[0] = CHECK_MD5SUM | CHECK_SHA1SUM | CHECK_SHA256SUM |
              CHECK_SIZE | CHECK_PERM | CHECK_OWNER | CHECK_GROUP;
    opts[1] = opts[0];
    opts[2] = opts[0];
    opts[3] = 0;
    syscheck.dir = dirs;
    syscheck.opts = opts;
    syscheck.fp = OSHash_Create();

    /* ------------------------------------------------------------------
     * 1. ANT-2026-KJUYCRS8: Symlink to FIFO must never wake a FIFO writer
     * ------------------------------------------------------------------ */
    snprintf(fifo_path, sizeof(fifo_path), "%s/victim.fifo", tmpdir);
    snprintf(fifo_link, sizeof(fifo_link), "%s/link.fifo", dir_a);
    if (mkfifo(fifo_path, 0600) != 0 || symlink(fifo_path, fifo_link) != 0) {
        perror("mkfifo/symlink");
        goto cleanup;
    }

    {
        pid_t writer = fork();

        if (writer < 0) {
            perror("fork");
            goto cleanup;
        }
        if (writer == 0) {
            int wfd = open(fifo_path, O_WRONLY);
            if (wfd >= 0) {
                close(wfd);
            }
            _exit(0);
        }
        /* Give the child a moment to block in open(O_WRONLY). */
        usleep(50000);

        dp = opendir(dir_a);
        CHECK(dp != NULL, "opendir(dir_a) succeeded");
        if (dp) {
            int ffd = fim_open_entry_follow(dp, "link.fifo", fifo_link);
            CHECK(ffd < 0 && errno == EINVAL,
                  "fim_open_entry_follow rejects FIFO symlink with EINVAL");
            if (ffd >= 0) {
                close(ffd);
            }

            snprintf(mf, sizeof(mf), "%s", "seeded-fifo-md5");
            snprintf(sf, sizeof(sf), "%s", "seeded-fifo-sha1");
            snprintf(sha256, sizeof(sha256), "%s", "seeded-fifo-sha256");
            CHECK(c_hash_entry_follow(dp, "link.fifo", fifo_link, NULL,
                                      mf, sf, sha256) == 0 &&
                  strcmp(mf, "seeded-fifo-md5") == 0 &&
                  strcmp(sf, "seeded-fifo-sha1") == 0 &&
                  strcmp(sha256, "seeded-fifo-sha256") == 0,
                  "c_hash_entry_follow keeps existing sums for FIFO symlink");
            closedir(dp);
        }

        usleep(50000);
        {
            int status = 0;
            pid_t wrc = waitpid(writer, &status, WNOHANG);
            CHECK(wrc == 0,
                  "FIFO writer still blocked (syscheckd did not open FIFO)");
            kill(writer, SIGKILL);
            waitpid(writer, &status, 0);
        }
    }

    /* ------------------------------------------------------------------
     * 2. ANT-2026-3NCANKLN: Symlink to /proc/self/stat rejected; regular OK
     * ------------------------------------------------------------------ */
    snprintf(proc_link, sizeof(proc_link), "%s/proc_stat", dir_a);
    snprintf(reg_file, sizeof(reg_file), "%s/real.txt", dir_b);
    snprintf(reg_link, sizeof(reg_link), "%s/link_real.txt", dir_a);

    fd = open(reg_file, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0) {
        (void)write(fd, "hello world\n", 12);
        close(fd);
    }
    if (symlink("/proc/self/stat", proc_link) != 0 ||
            symlink(reg_file, reg_link) != 0) {
        perror("symlink proc/reg");
        goto cleanup;
    }

    dp = opendir(dir_a);
    if (dp) {
        int pfd = fim_open_entry_follow(dp, "proc_stat", proc_link);
        CHECK(pfd < 0 && errno == EINVAL,
              "fim_open_entry_follow rejects /proc/self/stat symlink");
        if (pfd >= 0) {
            close(pfd);
        }

        snprintf(mf, sizeof(mf), "%s", "seeded-proc-md5");
        snprintf(sf, sizeof(sf), "%s", "seeded-proc-sha1");
        snprintf(sha256, sizeof(sha256), "%s", "seeded-proc-sha256");
        CHECK(c_hash_entry_follow(dp, "proc_stat", proc_link, NULL,
                                  mf, sf, sha256) == 0 &&
              strcmp(mf, "seeded-proc-md5") == 0 &&
              strcmp(sf, "seeded-proc-sha1") == 0 &&
              strcmp(sha256, "seeded-proc-sha256") == 0,
              "c_hash_entry_follow keeps existing sums for /proc symlink");

        CHECK(c_hash_entry_follow(dp, "link_real.txt", reg_link, NULL,
                                  mf, sf, sha256) == 0 &&
              strcmp(mf, "xxx") != 0 &&
              strcmp(mf, "seeded-proc-md5") != 0,
              "c_hash_entry_follow still hashes regular symlink target");
        closedir(dp);
    }

    {
        FILE *pfp = fim_fopen_monitored(proc_link, 1);
        CHECK(pfp == NULL && errno == EINVAL,
              "fim_fopen_monitored(follow=1) rejects /proc symlink");
        if (pfp) {
            fclose(pfp);
        }
    }

    /* ------------------------------------------------------------------
     * 3. ANT-2026-R2NH6SUZ: c_read_file reports metadata change on unreadable
     *    file (e.g. write lease / EACCES) instead of returning -2
     * ------------------------------------------------------------------ */
    {
        char target[PATH_MAX];
        char oldsum[OS_MAXSTR + 1];
        char newsum[OS_MAXSTR + 1];
        int lfd;
        int rc;

        snprintf(target, sizeof(target), "%s/leased.txt", dir_b);
        lfd = open(target, O_RDWR | O_CREAT | O_TRUNC, 0644);
        if (lfd >= 0) {
            (void)write(lfd, "original content\n", 17);
            if (fstat(lfd, &st) == 0) {
                snprintf(oldsum, sizeof(oldsum),
                         "+++++++%ld:%d:%d:%d:"
                         "11111111111111111111111111111111:"
                         "2222222222222222222222222222222222222222:"
                         "3333333333333333333333333333333333333333333333333333333333333333",
                         (long)st.st_size, (int)st.st_mode,
                         (int)st.st_uid, (int)st.st_gid);
            }
            /* Test write lease if kernel/fs supports F_SETLEASE; else chmod 0 */
#ifdef F_SETLEASE
            /* Ignore SIGIO so a conflicting open() does not terminate the test. */
            signal(SIGIO, SIG_IGN);
            if (fcntl(lfd, F_SETLEASE, F_WRLCK) == 0) {
                /* Same metadata, leased -> -2 AND rootcheck lease notice */
                sent_rootcheck = 0;
                rc = c_read_file(target, oldsum, newsum);
                CHECK(rc == -2,
                      "c_read_file returns -2 when leased file metadata unchanged");
                CHECK(sent_rootcheck > 0 &&
                      strstr(last_rootcheck, "held under a lease") != NULL,
                      "c_read_file sends rootcheck alert on write lease");

                /* Change size while leased -> must return 1 (metadata change!) */
                (void)write(lfd, "extra bytes", 11);
                rc = c_read_file(target, oldsum, newsum);
                CHECK(rc == 1,
                      "c_read_file returns 1 on metadata change under lease");
                CHECK(strstr(newsum, "11111111111111111111111111111111") != NULL,
                      "c_read_file preserves prior hashes when reporting metadata");
                (void)fcntl(lfd, F_SETLEASE, F_UNLCK);
                close(lfd);
            } else
#endif
            {
                close(lfd);
                if (geteuid() != 0) {
                    /* Fallback when F_SETLEASE is unavailable: unreadable mode */
                    (void)chmod(target, 0000);
                    rc = c_read_file(target, oldsum, newsum);
                    CHECK(rc == 1,
                          "c_read_file returns 1 on mode change when unreadable");
                    CHECK(strstr(newsum, "11111111111111111111111111111111") != NULL,
                          "c_read_file preserves prior hashes when unreadable");
                    (void)chmod(target, 0644);
                } else {
                    printf("  skip: F_SETLEASE unavailable and running as root\n");
                }
            }
        }
    }

    /* ------------------------------------------------------------------
     * 4. ANT-2026-37849G6U: realtime_adddir_fd watches opened dir inode
     *    and keeps valid stored path on alias/swap
     * ------------------------------------------------------------------ */
#ifdef INOTIFY_ENABLED
    {
        int dfd;
        char wdchar[33];
        char *stored;
        unsigned int i;
        int found_dir_a = 0;

        dfd = open(dir_a, O_RDONLY | O_DIRECTORY);
        CHECK(dfd >= 0, "open(dir_a) for realtime_adddir_fd");
        if (dfd >= 0) {
            CHECK(realtime_adddir_fd(dfd, dir_a, CHECK_REALTIME) == 1,
                  "realtime_adddir_fd(dir_a) succeeds");
            /* Watching same inode through symlink alias dir_link must NOT
             * overwrite the valid stored name dir_a. */
            CHECK(realtime_adddir_fd(dfd, dir_link, CHECK_REALTIME) == 1,
                  "realtime_adddir_fd(dir_link) on same fd succeeds");
            close(dfd);

            for (i = 0; i <= syscheck.realtime->dirtb->rows; i++) {
                OSHashNode *node = syscheck.realtime->dirtb->table[i];
                while (node != NULL) {
                    stored = (char *)node->data;
                    if (stored && strcmp(stored, dir_a) == 0) {
                        found_dir_a = 1;
                    }
                    snprintf(wdchar, sizeof(wdchar), "%s", node->key);
                    node = node->next;
                }
            }
            CHECK(found_dir_a == 1,
                  "valid stored name dir_a preserved against symlink alias");
        }
    }
#endif

    /* ------------------------------------------------------------------
     * 5. ANT-2026-01ZBFGGU: read_dir() completes and resets seen table
     * ------------------------------------------------------------------ */
    CHECK(read_dir(dir_b, opts[1], NULL) == 0,
          "first read_dir(dir_b) succeeds");
    CHECK(read_dir(dir_b, opts[1], NULL) == 0,
          "second read_dir(dir_b) succeeds after seen table reset");

    exit_code = failures ? 1 : 0;

cleanup:
    rm_tree(tmpdir);

    if (exit_code == 0) {
        printf("PASS: issue_syscheckd_posix_hardening\n");
    } else {
        printf("FAIL: issue_syscheckd_posix_hardening (%d failure(s))\n",
               failures);
    }
    return (exit_code);
}
