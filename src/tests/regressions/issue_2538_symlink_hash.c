/*
 * Issue 2538: a watched symlink that does not lead to a regular file must
 * keep the same checksum on the scan after start and on later scans.
 *
 * The start-scan directory walk hashes the target path with c_read_link(),
 * then c_hash_entry_follow() used to wipe those sums to xxx when the target
 * was dangling, a directory, FIFO, or device. Later scans kept the path hash.
 *
 * Build (from src/ after make TARGET=server):
 *   make -f tests/regressions/Makefile issue_2538_symlink_hash
 */

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "shared.h"
#include "syscheck.h"
#include "fim_sum_op.h"
#include "rootcheck/rootcheck.h"
#include "os_crypto/md5/md5_op.h"
#include "os_crypto/sha1/sha1_op.h"
#include "os_crypto/sha256/sha256_op.h"

const char *__local_name __attribute__((weak)) =
    "issue-2538-symlink-hash";

syscheck_config syscheck;
rkconfig rootcheck;

static int failures = 0;

#define CHECK(cond, msg) do { \
        if (cond) { printf("  ok:   %s\n", msg); } \
        else { printf("  FAIL: %s\n", msg); failures++; } \
    } while (0)

int __wrap_SendMSG(int queue, const char *message, const char *locmsg, char loc)
{
    (void)queue;
    (void)message;
    (void)locmsg;
    (void)loc;
    return (0);
}

int __wrap_StartMQ(const char *path, short int type)
{
    (void)path;
    (void)type;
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

static void expected_link_hashes(const char *target, os_md5 mf, os_sha1 sf,
                                 os_sha256 sha256)
{
    OS_MD5_Str(target, mf);
    OS_SHA1_Str(target, sf);
    OS_SHA256_Str(target, sha256);
}

static int hashes_match(const os_md5 mf, const os_sha1 sf, const os_sha256 sha256,
                        const os_md5 emf, const os_sha1 esf, const os_sha256 esha)
{
    return (strcmp(mf, emf) == 0 && strcmp(sf, esf) == 0 &&
            strcmp(sha256, esha) == 0);
}

static const char *cache_sum(const char *path)
{
    return ((const char *)OSHash_Get(syscheck.fp, path));
}

static int cache_has_hashes(const char *path, const os_md5 mf, const os_sha1 sf,
                            const os_sha256 sha256)
{
    const char *cached = cache_sum(path);
    int off;
    char needle[160];

    if (!cached) {
        return (0);
    }
    off = fim_sum_data_offset(cached);
    snprintf(needle, sizeof(needle), ":%s:%s:%s", mf, sf, sha256);
    return (strstr(cached + off, needle) != NULL);
}

static int later_scan_matches(const char *path, const os_md5 mf, const os_sha1 sf,
                              const os_sha256 sha256)
{
    const char *cached = cache_sum(path);
    char newsum[OS_MAXSTR + 1];
    char needle[160];
    int rc;

    if (!cached) {
        return (0);
    }
    rc = c_read_file(path, cached, newsum);
    if (rc < 0) {
        return (0);
    }
    snprintf(needle, sizeof(needle), ":%s:%s:%s", mf, sf, sha256);
    return (strstr(newsum, needle) != NULL);
}

static void check_follow_keeps_link_hash(DIR *dp, const char *name,
                                         const char *path, const char *target,
                                         const char *label)
{
    os_md5 mf, emf;
    os_sha1 sf, esf;
    os_sha256 sha256, esha;
    char msg[160];

    CHECK(c_read_link(path, mf, sf, sha256) == 0, label);
    expected_link_hashes(target, emf, esf, esha);
    snprintf(msg, sizeof(msg), "%s: c_read_link hashes the target path", label);
    CHECK(hashes_match(mf, sf, sha256, emf, esf, esha), msg);

    CHECK(c_hash_entry_follow(dp, name, path, NULL, mf, sf, sha256) == 0, label);
    snprintf(msg, sizeof(msg),
             "%s: c_hash_entry_follow keeps the target-path hash", label);
    CHECK(hashes_match(mf, sf, sha256, emf, esf, esha), msg);
}

int main(void)
{
    char tmpl[] = "/tmp/ossec-2538-XXXXXX";
    char *tmpdir;
    char *dirs[2];
    int opts[2];
    char watch[512];
    char dangling[PATH_MAX];
    char dir_target[PATH_MAX];
    char dir_link[PATH_MAX];
    char fifo_target[PATH_MAX];
    char fifo_link[PATH_MAX];
    char reg_file[PATH_MAX];
    char reg_link[PATH_MAX];
    const char *dangling_target = "/nowhere/gone-2538";
    os_md5 mf, emf, file_mf;
    os_sha1 sf, esf, file_sf;
    os_sha256 sha256, esha, file_sha;
    DIR *dp;
    int fd;
    int exit_code = 1;
    int check_opts;

    printf("Issue 2538 non-regular symlink hash regressions\n");

    tmpdir = mkdtemp(tmpl);
    if (!tmpdir) {
        perror("mkdtemp");
        return (1);
    }

    snprintf(watch, sizeof(watch), "%s/watch", tmpdir);
    snprintf(dangling, sizeof(dangling), "%s/dangling.link", watch);
    snprintf(dir_target, sizeof(dir_target), "%s/subdir", tmpdir);
    snprintf(dir_link, sizeof(dir_link), "%s/dir.link", watch);
    snprintf(fifo_target, sizeof(fifo_target), "%s/victim.fifo", tmpdir);
    snprintf(fifo_link, sizeof(fifo_link), "%s/fifo.link", watch);
    snprintf(reg_file, sizeof(reg_file), "%s/real.txt", tmpdir);
    snprintf(reg_link, sizeof(reg_link), "%s/real.link", watch);

    if (mkdir(watch, 0755) != 0 || mkdir(dir_target, 0755) != 0 ||
            mkfifo(fifo_target, 0600) != 0) {
        perror("setup dirs/fifo");
        goto cleanup;
    }
    fd = open(reg_file, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0 || write(fd, "hello 2538\n", 11) != 11) {
        perror("setup regular file");
        if (fd >= 0) {
            close(fd);
        }
        goto cleanup;
    }
    close(fd);

    if (symlink(dangling_target, dangling) != 0 ||
            symlink(dir_target, dir_link) != 0 ||
            symlink(fifo_target, fifo_link) != 0 ||
            symlink(reg_file, reg_link) != 0) {
        perror("symlink");
        goto cleanup;
    }

    check_opts = CHECK_MD5SUM | CHECK_SHA1SUM | CHECK_SHA256SUM |
                 CHECK_SIZE | CHECK_PERM | CHECK_OWNER | CHECK_GROUP;
    memset(&syscheck, 0, sizeof(syscheck));
    dirs[0] = watch;
    dirs[1] = NULL;
    opts[0] = check_opts;
    opts[1] = 0;
    syscheck.dir = dirs;
    syscheck.opts = opts;
    syscheck.fp = OSHash_Create();

    dp = opendir(watch);
    CHECK(dp != NULL, "opendir(watch) succeeded");
    if (dp) {
        check_follow_keeps_link_hash(dp, "dangling.link", dangling,
                                     dangling_target, "dangling");
        check_follow_keeps_link_hash(dp, "dir.link", dir_link,
                                     dir_target, "directory");
        check_follow_keeps_link_hash(dp, "fifo.link", fifo_link,
                                     fifo_target, "fifo");

        CHECK(c_read_link(reg_link, mf, sf, sha256) == 0,
              "regular: c_read_link hashes the target path");
        expected_link_hashes(reg_file, emf, esf, esha);
        CHECK(hashes_match(mf, sf, sha256, emf, esf, esha),
              "regular: path hash matches the regular-file target string");
        CHECK(c_hash_entry_follow(dp, "real.link", reg_link, NULL,
                                  mf, sf, sha256) == 0,
              "regular: c_hash_entry_follow succeeds");
        CHECK(!hashes_match(mf, sf, sha256, emf, esf, esha) &&
              strcmp(mf, "xxx") != 0 && strcmp(mf, FIM_HASH_NONE) != 0,
              "regular: c_hash_entry_follow replaces the path hash with file hashes");
        memcpy(file_mf, mf, sizeof(file_mf));
        memcpy(file_sf, sf, sizeof(file_sf));
        memcpy(file_sha, sha256, sizeof(file_sha));
        closedir(dp);
    }

    /* Start-scan directory walk vs later-scan c_read_file(). */
    CHECK(read_dir(watch, check_opts, NULL) == 0, "start-scan read_dir succeeds");

    expected_link_hashes(dangling_target, emf, esf, esha);
    CHECK(cache_has_hashes(dangling, emf, esf, esha),
          "start scan stores the dangling-link target-path hash");
    CHECK(later_scan_matches(dangling, emf, esf, esha),
          "later scan keeps the dangling-link target-path hash");

    expected_link_hashes(dir_target, emf, esf, esha);
    CHECK(cache_has_hashes(dir_link, emf, esf, esha),
          "start scan stores the directory-link target-path hash");
    CHECK(later_scan_matches(dir_link, emf, esf, esha),
          "later scan keeps the directory-link target-path hash");

    expected_link_hashes(fifo_target, emf, esf, esha);
    CHECK(cache_has_hashes(fifo_link, emf, esf, esha),
          "start scan stores the FIFO-link target-path hash");
    CHECK(later_scan_matches(fifo_link, emf, esf, esha),
          "later scan keeps the FIFO-link target-path hash");

    CHECK(cache_has_hashes(reg_link, file_mf, file_sf, file_sha),
          "start scan stores regular-file content hashes");
    CHECK(later_scan_matches(reg_link, file_mf, file_sf, file_sha),
          "later scan keeps regular-file content hashes");

    /* Simulated restart: wipe the in-memory DB and scan again. */
    OSHash_Free(syscheck.fp);
    syscheck.fp = OSHash_Create();
    CHECK(read_dir(watch, check_opts, NULL) == 0,
          "restart start-scan read_dir succeeds");

    expected_link_hashes(dangling_target, emf, esf, esha);
    CHECK(cache_has_hashes(dangling, emf, esf, esha),
          "restart start scan stores the dangling-link target-path hash");
    CHECK(later_scan_matches(dangling, emf, esf, esha),
          "scan after restart keeps the dangling-link target-path hash");

    exit_code = failures ? 1 : 0;

cleanup:
    if (syscheck.fp) {
        OSHash_Free(syscheck.fp);
        syscheck.fp = NULL;
    }
    rm_tree(tmpdir);

    if (exit_code == 0) {
        printf("PASS: issue_2538_symlink_hash\n");
    } else {
        printf("FAIL: issue_2538_symlink_hash (%d failure(s))\n", failures);
    }
    return (exit_code);
}
