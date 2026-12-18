/*
 * Regression suite for the remaining related-to-previously-sent findings:
 *
 *  - ANT-2026-Q1K5GLPP: Per-scan inode hash cache deduplicates hardlinks and
 *                       symlinks to large sparse files.
 *  - ANT-2026-N9GI9MJA: multi-line:N rewinds incomplete records at EOF so
 *                       paused writes complete, and drops stalled ones after
 *                       MULTILINE_WAIT so subsequent records stay aligned.
 *  - ANT-2026-8X0N59D2: readel() honors logcollector.max_lines.
 *  - ANT-2026-7NQ4T4K0: read_dir() uses fim_opendir_monitored().
 *  - ANT-2026-GZMIAUE9: Windows SendMSG() bounds at OS_MAXSTR - OS_HEADER_SIZE + 1.
 */

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "shared.h"
#include "syscheckd/syscheck.h"
#include "logcollector/logcollector.h"

syscheck_config syscheck;
int logr_queue = 1;
logreader *logff = NULL;

static int failures = 0;

#define CHECK(cond, msg) do { \
        if (cond) { printf("  ok:   %s\n", msg); } \
        else { printf("  FAIL: %s\n", msg); failures++; } \
    } while (0)

/* Required stub for fim_hash.c */
int c_read_is_quiet(void)
{
    return (1);
}

/* Capture SendMSG calls from read_multiline() */
#define MAX_SENT 16
static char sent_msgs[MAX_SENT][OS_MAXSTR + 1];
static int sent_count = 0;

int SendMSG(__attribute__((unused)) int queue, const char *message,
            __attribute__((unused)) const char *locmsg,
            __attribute__((unused)) char loc)
{
    if (sent_count < MAX_SENT) {
        snprintf(sent_msgs[sent_count], sizeof(sent_msgs[sent_count]),
                 "%s", message);
        sent_count++;
    }
    return (0);
}

int StartMQ(__attribute__((unused)) const char *path,
            __attribute__((unused)) short int type)
{
    return (1);
}

static long long read_proc_rchar(void)
{
    FILE *fp = fopen("/proc/self/io", "r");
    char line[256];
    long long val = -1;

    if (!fp) {
        return (-1);
    }
    while (fgets(line, sizeof(line), fp) != NULL) {
        if (strncmp(line, "rchar:", 6) == 0) {
            val = strtoll(line + 6, NULL, 10);
            break;
        }
    }
    fclose(fp);
    return (val);
}

static void test_inode_hash_cache_dedup(void)
{
    char tmpdir[] = "/tmp/ossec-q1k5-XXXXXX";
    char base[256];
    char lnk[256];
    char sym[256];
    int fd;
    int i;
    struct stat st;
    os_md5 md5_0, md5_i;
    os_sha1 sha1_0, sha1_i;
    os_sha256 sha256_0, sha256_i;
    long long r0, r1;
    const size_t sparse_sz = 2 * 1024 * 1024; /* 2 MiB sparse file */

    if (mkdtemp(tmpdir) == NULL) {
        CHECK(0, "mkdtemp for sparse file test");
        return;
    }

    snprintf(base, sizeof(base), "%s/sparse-0", tmpdir);
    fd = open(base, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    CHECK(fd >= 0 && ftruncate(fd, (off_t)sparse_sz) == 0,
          "create 2 MiB sparse file");
    if (fd >= 0) {
        close(fd);
    }

    for (i = 1; i <= 7; i++) {
        snprintf(lnk, sizeof(lnk), "%s/sparse-%d", tmpdir, i);
        (void)link(base, lnk);
    }
    snprintf(sym, sizeof(sym), "%s/sparse-sym", tmpdir);
    (void)symlink(base, sym);

    memset(&syscheck, 0, sizeof(syscheck));
    syscheck.file_max_size = 16 * 1024 * 1024;

    fim_hash_cache_begin();
    r0 = read_proc_rchar();

    CHECK(stat(base, &st) == 0 &&
          c_hash_file(base, &st, md5_0, sha1_0, sha256_0) == 0,
          "hash base 2 MiB sparse file");

    for (i = 1; i <= 7; i++) {
        snprintf(lnk, sizeof(lnk), "%s/sparse-%d", tmpdir, i);
        CHECK(stat(lnk, &st) == 0 &&
              c_hash_file(lnk, &st, md5_i, sha1_i, sha256_i) == 0 &&
              strcmp(md5_0, md5_i) == 0 &&
              strcmp(sha1_0, sha1_i) == 0 &&
              strcmp(sha256_0, sha256_i) == 0,
              "hardlink returns identical cached digests");
    }

    CHECK(stat(sym, &st) == 0 &&
          c_hash_file_follow(sym, &st, md5_i, sha1_i, sha256_i) == 0 &&
          strcmp(md5_0, md5_i) == 0 &&
          strcmp(sha256_0, sha256_i) == 0,
          "symlink to sparse file returns identical cached digests");

    r1 = read_proc_rchar();
    fim_hash_cache_end();

    if (r0 >= 0 && r1 >= 0) {
        long long delta = r1 - r0;
        CHECK(delta < (long long)(sparse_sz * 2),
              "ANT-2026-Q1K5GLPP: 9 names read < 4 MiB total (hashed once, not 9x)");
    }

    unlink(sym);
    for (i = 0; i <= 7; i++) {
        snprintf(lnk, sizeof(lnk), "%s/sparse-%d", tmpdir, i);
        unlink(lnk);
    }
    rmdir(tmpdir);
}

static void test_multiline_eof_rewind_and_stall_recovery(void)
{
    char path[] = "/tmp/ossec-n9gi-XXXXXX";
    int fd;
    FILE *fp_r;
    FILE *fp_w;
    logreader readers[2];
    int rc = 0;

    fd = mkstemp(path);
    if (fd < 0) {
        CHECK(0, "mkstemp for multiline test");
        return;
    }
    close(fd);

    fp_w = fopen(path, "w");
    fp_r = fopen(path, "r");
    if (!fp_w || !fp_r) {
        CHECK(0, "open multiline test file");
        if (fp_w) fclose(fp_w);
        if (fp_r) fclose(fp_r);
        unlink(path);
        return;
    }

    memset(readers, 0, sizeof(readers));
    readers[0].file = path;
    readers[0].logformat = "3";
    readers[0].fp = fp_r;
    logff = readers;
    max_lines = 0;
    sent_count = 0;

    /* Poll 1: writer has emitted 2 of 3 lines and paused. */
    fputs("connection from 127.0.0.1\nuser: paused\n", fp_w);
    fflush(fp_w);
    logr_begin_read();
    read_multiline(0, &rc, 0);
    CHECK(sent_count == 0, "poll 1 with 2/3 lines sends nothing and rewinds");

    /* Poll 2: writer finishes line 3 before MULTILINE_WAIT expires. */
    fputs("login failed\n", fp_w);
    fflush(fp_w);
    clearerr(fp_r);
    logr_begin_read();
    read_multiline(0, &rc, 0);
    CHECK(sent_count == 1 &&
          strcmp(sent_msgs[0], "connection from 127.0.0.1 user: paused login failed") == 0,
          "ANT-2026-N9GI9MJA: paused 3-line record completes cleanly on next poll");

    /* Poll 3: client hangs up after 1 line; simulate stall past MULTILINE_WAIT. */
    fputs("abandoned line 1\n", fp_w);
    fflush(fp_w);
    clearerr(fp_r);
    logr_begin_read();
    read_multiline(0, &rc, 0);
    CHECK(readers[0].ml_lines == 1, "incomplete 1-line record tracked");
    readers[0].ml_since = time(NULL) - 30;
    clearerr(fp_r);
    logr_begin_read();
    read_multiline(0, &rc, 0);
    CHECK(readers[0].ml_lines == 0, "stalled incomplete record dropped after timeout");

    /* Poll 4: subsequent 3-line record stays properly aligned. */
    fputs("connection from 127.0.0.1\nuser: next\nlogin failed\n", fp_w);
    fflush(fp_w);
    clearerr(fp_r);
    logr_begin_read();
    read_multiline(0, &rc, 0);
    CHECK(sent_count == 2 &&
          strcmp(sent_msgs[1], "connection from 127.0.0.1 user: next login failed") == 0,
          "ANT-2026-N9GI9MJA: subsequent record stays aligned after stalled record dropped");

    fclose(fp_w);
    fclose(fp_r);
    unlink(path);
}

static int source_has(const char *rel, const char *needle)
{
    FILE *fp = fopen(rel, "rb");
    long len;
    char *buf;
    int found;

    if (!fp) {
        return (0);
    }
    fseek(fp, 0, SEEK_END);
    len = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    buf = (char *)calloc((size_t)len + 1, 1);
    if (len > 0) {
        (void)fread(buf, 1, (size_t)len, fp);
    }
    fclose(fp);
    found = (strstr(buf, needle) != NULL);
    free(buf);
    return (found);
}

static void test_source_checks(void)
{
    CHECK(source_has("logcollector/read_win_el.c", "if (printit && max_lines && events >= max_lines)"),
          "ANT-2026-8X0N59D2: readel() honors logcollector.max_lines");
    CHECK(source_has("syscheckd/create_db.c", "dp = fim_opendir_monitored(dir_name);"),
          "ANT-2026-7NQ4T4K0: read_dir() opens via fim_opendir_monitored()");
    CHECK(source_has("win32/win_agent.c", "OS_MAXSTR - OS_HEADER_SIZE + 1"),
          "ANT-2026-GZMIAUE9: Windows SendMSG() bounds at OS_MAXSTR - OS_HEADER_SIZE + 1");
}

int main(void)
{
    printf("Related-to-previously-sent Low hardening regression\n");
    test_inode_hash_cache_dedup();
    test_multiline_eof_rewind_and_stall_recovery();
    test_source_checks();

    if (failures) {
        printf("%d failure(s)\n", failures);
        return (1);
    }
    printf("all checks passed\n");
    return (0);
}
