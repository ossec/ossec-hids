/*
 * Final 4 Medium POSIX syscheckd regressions (related-to-previously-sent):
 *   - ANT-2026-CLIYE9XN: seechanges_delfile() / seechanges_addfile() must
 *     refuse relative paths and ".." components so diff store operations
 *     cannot escape queue/diff/local.
 *   - ANT-2026-QNP4ZHR3: unhashable symlink targets (FIFO or over
 *     file_max_size) report FIM_HASH_NONE ("none") instead of preserving the
 *     prior hash via "xxx".
 *   - ANT-2026-0OLUX565: realtime_checksumfile() / read_file() sends
 *     xxx -> real hash transitions to the manager (and keeps xxx cached if
 *     delivery fails).
 *   - ANT-2026-9W43HKFK: fim_msg_name() escapes C0 control bytes, DEL, and
 *     colliding \xHH sequences injectively without altering normal paths or
 *     systemd \x2d units.
 *
 * Build (from src/ after make TARGET=server):
 *   make -f tests/regressions/Makefile issue_syscheckd_medium_related
 */

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "shared.h"
#include "syscheck.h"
#include "fim_sum_op.h"
#include "rootcheck/rootcheck.h"

const char *__local_name __attribute__((weak)) =
    "issue-syscheckd-medium-related";

syscheck_config syscheck;
rkconfig rootcheck;

int realtime_checksumfile(const char *file_name);

static int failures = 0;
static int fail_send = 0;
static int sent_count = 0;
static char last_msg[OS_MAXSTR + 1];

#define CHECK(cond, msg) do { \
        if (cond) { printf("  ok:   %s\n", msg); } \
        else { printf("  FAIL: %s\n", msg); failures++; } \
    } while (0)

int __wrap_StartMQ(const char *path, short int type)
{
    (void)path;
    (void)type;
    return (0);
}

int __wrap_SendMSG(int queue, const char *message, const char *locmsg, char loc)
{
    (void)queue;
    (void)locmsg;
    (void)loc;
    if (fail_send) {
        return (-1);
    }
    sent_count++;
    snprintf(last_msg, sizeof(last_msg), "%s", message ? message : "");
    return (0);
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
    char tmpl[] = "/tmp/ossec-sk-med-XXXXXX";
    char *tmpdir;
    char *dirs[3];
    int opts[3];
    char mon_dir[512];
    char ext_dir[512];
    char victim[1024];
    char trav[PATH_MAX];
    struct stat st;
    int fd;
    int exit_code = 1;

    printf("POSIX syscheckd medium-related regressions\n");

    tmpdir = mkdtemp(tmpl);
    if (!tmpdir) {
        perror("mkdtemp");
        return (1);
    }

    snprintf(mon_dir, sizeof(mon_dir), "%s/mon", tmpdir);
    snprintf(ext_dir, sizeof(ext_dir), "%s/ext", tmpdir);
    if (mkdir(mon_dir, 0755) != 0 || mkdir(ext_dir, 0755) != 0) {
        perror("mkdir");
        goto cleanup;
    }

    memset(&syscheck, 0, sizeof(syscheck));
    dirs[0] = mon_dir;
    dirs[1] = ext_dir;
    dirs[2] = NULL;
    opts[0] = CHECK_MD5SUM | CHECK_SHA1SUM | CHECK_SHA256SUM |
              CHECK_SIZE | CHECK_PERM | CHECK_OWNER | CHECK_GROUP;
    opts[1] = opts[0];
    opts[2] = 0;
    syscheck.dir = dirs;
    syscheck.opts = opts;
    syscheck.file_max_size = 64;
    syscheck.fp = OSHash_Create();

    /* ------------------------------------------------------------------
     * 1. ANT-2026-CLIYE9XN: seechanges_delfile / seechanges_addfile refuse
     *    relative paths and ".." components
     * ------------------------------------------------------------------ */
    snprintf(victim, sizeof(victim), "%s/victim.txt", ext_dir);
    fd = open(victim, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd >= 0) {
        (void)write(fd, "keep me\n", 8);
        close(fd);
    }

    snprintf(trav, sizeof(trav), "/../../../../../..%s", victim);
    seechanges_delfile(trav);
    CHECK(stat(victim, &st) == 0,
          "seechanges_delfile with .. leaves live victim intact");

    CHECK(seechanges_addfile(trav) == NULL,
          "seechanges_addfile rejects path with ..");
    CHECK(seechanges_addfile("a../etc/passwd") == NULL,
          "seechanges_addfile rejects relative path");

    /* ------------------------------------------------------------------
     * 2. ANT-2026-QNP4ZHR3: unhashable symlink targets report "none"
     * ------------------------------------------------------------------ */
    {
        char target[PATH_MAX];
        char linkp[PATH_MAX];
        char oldsum[OS_MAXSTR + 1];
        char newsum[OS_MAXSTR + 1];
        int rc;

        snprintf(target, sizeof(target), "%s/script.sh", ext_dir);
        snprintf(linkp, sizeof(linkp), "%s/app-link", mon_dir);
        fd = open(target, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd >= 0) {
            (void)write(fd, "echo ok\n", 8);
            close(fd);
        }
        if (symlink(target, linkp) != 0) {
            perror("symlink");
            goto cleanup;
        }
        if (lstat(linkp, &st) == 0) {
            snprintf(oldsum, sizeof(oldsum),
                     "+++++++%ld:%d:%d:%d:"
                     "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:"
                     "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb:"
                     "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
                     (long)st.st_size, (int)st.st_mode,
                     (int)st.st_uid, (int)st.st_gid);
        }

        /* Case A: target padded past file_max_size (64 bytes) */
        if (truncate(target, 128) == 0) {
            rc = c_read_file(linkp, oldsum, newsum);
            CHECK(rc == 0 && strstr(newsum, ":none:none:none") != NULL,
                  "symlink target over file_max_size reports none (not old hash)");
            CHECK(!fim_sum_equal(newsum, oldsum + 7),
                  "padded symlink target compares different from cached hash");
        }

        /* Case B: target replaced by a FIFO -> must NOT keep old file hash */
        unlink(target);
        if (mkfifo(target, 0644) == 0) {
            rc = c_read_file(linkp, oldsum, newsum);
            CHECK(rc == 0 &&
                  !fim_sum_equal(newsum, oldsum + 7) &&
                  strstr(newsum, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") == NULL,
                  "symlink target replaced by FIFO does not keep old file hash");
        }
    }

    /* ------------------------------------------------------------------
     * 3. ANT-2026-0OLUX565: xxx -> real hash is sent to manager
     * ------------------------------------------------------------------ */
    {
        char fpath[PATH_MAX];
        char cached[OS_MAXSTR + 1];
        char *dup_entry;
        char *after;

        snprintf(fpath, sizeof(fpath), "%s/restarted.txt", mon_dir);
        fd = open(fpath, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd >= 0) {
            (void)write(fd, "new content\n", 12);
            close(fd);
        }
        if (lstat(fpath, &st) == 0) {
            snprintf(cached, sizeof(cached), "+++++++%ld:%d:%d:%d:xxx:xxx:xxx",
                     (long)st.st_size, (int)st.st_mode,
                     (int)st.st_uid, (int)st.st_gid);
            dup_entry = strdup(cached);
            OSHash_Add(syscheck.fp, fpath, dup_entry);

            /* Failed send keeps xxx cached */
            fail_send = 1;
            sent_count = 0;
            (void)realtime_checksumfile(fpath);
            after = (char *)OSHash_Get(syscheck.fp, fpath);
            CHECK(after != NULL && strstr(after, ":xxx:xxx:xxx") != NULL,
                  "failed send preserves xxx in local cache");

            /* Successful send transmits real hash and updates cache */
            fail_send = 0;
            sent_count = 0;
            (void)realtime_checksumfile(fpath);
            after = (char *)OSHash_Get(syscheck.fp, fpath);
            CHECK(sent_count == 1 && strstr(last_msg, ":xxx:") == NULL,
                  "xxx -> real hash is sent to manager");
            CHECK(after != NULL && strstr(after, ":xxx:") == NULL,
                  "local cache updated to real hash after send");

            /* Subsequent check with no change sends nothing */
            sent_count = 0;
            (void)realtime_checksumfile(fpath);
            CHECK(sent_count == 0,
                  "subsequent unchanged check sends nothing");
        }
    }

    /* ------------------------------------------------------------------
     * 4. ANT-2026-9W43HKFK: fim_msg_name() escapes control bytes injectively
     * ------------------------------------------------------------------ */
    {
        const char *plain = "/etc/systemd/system/dev-disk-by\\x2duuid.device";
        const char *res;
        char copy_a[256];
        char copy_b[256];

        CHECK(fim_msg_name(plain) == plain,
              "fim_msg_name leaves normal path and \\x2d systemd unit untouched");

        res = fim_msg_name("/srv/shared/policy.conf\n1");
        snprintf(copy_a, sizeof(copy_a), "%s", res);
        CHECK(strcmp(copy_a, "/srv/shared/policy.conf\\x0a1") == 0,
              "fim_msg_name escapes newline as \\x0a");

        res = fim_msg_name("/srv/shared/policy.conf\\x0a1");
        snprintf(copy_b, sizeof(copy_b), "%s", res);
        CHECK(strcmp(copy_b, "/srv/shared/policy.conf\\x5cx0a1") == 0,
              "fim_msg_name escapes literal \\x0a as \\x5cx0a (no collision)");
        CHECK(strcmp(copy_a, copy_b) != 0,
              "escaped newline and literal \\x0a remain distinct");

        res = fim_msg_name("/srv/shared/app\x01/secret.conf\x7f");
        CHECK(strcmp(res, "/srv/shared/app\\x01/secret.conf\\x7f") == 0,
              "fim_msg_name escapes 0x01 and DEL (0x7f)");
    }

    exit_code = failures ? 1 : 0;

cleanup:
    rm_tree(tmpdir);

    if (exit_code == 0) {
        printf("PASS: issue_syscheckd_medium_related\n");
    } else {
        printf("FAIL: issue_syscheckd_medium_related (%d failure(s))\n",
               failures);
    }
    return (exit_code);
}
