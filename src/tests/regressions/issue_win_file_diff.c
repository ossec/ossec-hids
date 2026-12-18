/*
 * Regression test for Windows agent file diff (report_changes / seechanges)
 * helper functions: path key normalization/validation and fc.exe /n output
 * adaptation to Unix diff(1) format.
 *
 * Build (from src/ after make TARGET=agent USE_MAGIC=no ossec-syscheckd):
 *   make -f tests/regressions/Makefile issue_win_file_diff
 */

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "shared.h"
#include "syscheckd/syscheck.h"

syscheck_config syscheck;

static int failures = 0;

#define CHECK(cond, msg) do { \
        if (cond) { printf("  ok:   %s\n", msg); } \
        else { printf("  FAIL: %s\n", msg); failures++; } \
    } while (0)

static void test_win_path_key(void)
{
    char k1[65];
    char k2[65];
    char k3[65];
    char k4[65];

    printf("win_path_key:\n");
    CHECK(seechanges_win_path_key("C:/Windows/System32/drivers/etc/hosts", k1) == 1,
          "accepts forward-slash drive path");
    CHECK(strlen(k1) == 64, "key is 64-hex SHA-256");
    CHECK(seechanges_win_path_key("c:\\windows\\system32\\drivers\\etc\\hosts", k2) == 1,
          "accepts lowercase backslash drive path");
    CHECK(strcmp(k1, k2) == 0, "case and slash variants map to identical key");

    CHECK(seechanges_win_path_key("C:/Windows/System32/drivers/etc/hosts/", k3) == 1,
          "accepts trailing slash");
    CHECK(strcmp(k1, k3) == 0, "trailing slash normalizes to same key");

    CHECK(seechanges_win_path_key("C://Windows//System32///drivers/etc/hosts", k3) == 1,
          "accepts repeated slashes");
    CHECK(strcmp(k1, k3) == 0, "repeated slashes collapse to same key");
    CHECK(seechanges_win_path_key("C:///", k3) == 0,
          "rejects degenerate repeated-slash drive root");

    CHECK(seechanges_win_path_key("C:/Windows/System32/drivers/etc/networks", k4) == 1,
          "accepts second distinct path");
    CHECK(strcmp(k1, k4) != 0, "distinct paths produce distinct keys");

    CHECK(seechanges_win_path_key("relative/path.txt", k1) == 0,
          "rejects relative path");
    CHECK(seechanges_win_path_key("C:relative.txt", k1) == 0,
          "rejects drive-relative path");
    CHECK(seechanges_win_path_key("C:/", k1) == 0,
          "rejects bare drive root /");
    CHECK(seechanges_win_path_key("C:\\", k1) == 0,
          "rejects bare drive root \\");
    CHECK(seechanges_win_path_key("C:/foo/../bar.txt", k1) == 0,
          "rejects .. traversal with /");
    CHECK(seechanges_win_path_key("C:\\foo\\..\\bar.txt", k1) == 0,
          "rejects .. traversal with \\");
    CHECK(seechanges_win_path_key("\\\\server\\share\\file.txt", k1) == 0,
          "rejects UNC backslash path");
    CHECK(seechanges_win_path_key("//server/share/file.txt", k1) == 0,
          "rejects UNC forward-slash path");
    CHECK(seechanges_win_path_key("C:/temp/file.txt:ads", k1) == 0,
          "rejects NTFS alternate data stream");
}

static void test_adapt_fc_output(void)
{
    char *out;

    printf("adapt_win_fc_output:\n");

    /* Single hunk with CRLF */
    {
        const char *fc_single =
            "Comparing files queue\\diff\\local\\abc\\state.1 and queue\\diff\\local\\abc\\last-entry\r\n"
            "***** queue\\diff\\local\\abc\\state.1\r\n"
            "    1:  old line one\r\n"
            "    2:  old line two\r\n"
            "***** queue\\diff\\local\\abc\\last-entry\r\n"
            "    1:  new line one\r\n"
            "    2:  new line two\r\n"
            "*****\r\n";
        const char *expected =
            "< old line one\n"
            "< old line two\n"
            "---\n"
            "> new line one\n"
            "> new line two\n";

        out = seechanges_adapt_win_fc_output(fc_single);
        CHECK(out != NULL, "single-hunk CRLF produces output");
        CHECK(out != NULL && strcmp(out, expected) == 0,
              "single-hunk CRLF matches diff(1) format");
        free(out);
    }

    /* Multi-hunk with CRLF and empty line */
    {
        const char *fc_multi =
            "Comparing files a and b\r\n"
            "***** a\r\n"
            "    1:  alpha\r\n"
            "***** b\r\n"
            "    1:  ALPHA\r\n"
            "*****\r\n"
            "\r\n"
            "***** a\r\n"
            "   10:  \r\n"
            "   11:  omega\r\n"
            "***** b\r\n"
            "   10:  OMEGA\r\n"
            "*****\r\n";
        const char *expected =
            "< alpha\n"
            "---\n"
            "> ALPHA\n"
            "---\n"
            "< \n"
            "< omega\n"
            "---\n"
            "> OMEGA\n";

        out = seechanges_adapt_win_fc_output(fc_multi);
        CHECK(out != NULL, "multi-hunk CRLF produces output");
        CHECK(out != NULL && strcmp(out, expected) == 0,
              "multi-hunk CRLF separates hunks with ---");
        free(out);
    }

    /* LF-only output */
    {
        const char *fc_lf =
            "Comparing files a and b\n"
            "***** a\n"
            "    1:  before\n"
            "***** b\n"
            "    1:  after\n"
            "*****\n";
        const char *expected =
            "< before\n"
            "---\n"
            "> after\n";

        out = seechanges_adapt_win_fc_output(fc_lf);
        CHECK(out != NULL && strcmp(out, expected) == 0,
              "LF-only fc output adapts cleanly");
        free(out);
    }

    /* Single-space fc /n variant, leading file indentation, and tab preservation */
    {
        const char *fc_variants =
            "Comparing files a and b\r\n"
            "***** a\r\n"
            "    1: single space old\r\n"
            "    2:    two leading spaces\r\n"
            "    3:  \trecipe\r\n"
            "Status:  non-numbered line ignored\r\n"
            "***** b\r\n"
            "    1: single space new\r\n"
            "    2:    two leading spaces modified\r\n"
            "    3:          recipe\r\n"
            "*****\r\n";
        const char *expected =
            "< single space old\n"
            "<   two leading spaces\n"
            "< \trecipe\n"
            "---\n"
            "> single space new\n"
            ">   two leading spaces modified\n"
            ">         recipe\n";

        out = seechanges_adapt_win_fc_output(fc_variants);
        CHECK(out != NULL, "single-space and indented fc output produces output");
        CHECK(out != NULL && strcmp(out, expected) == 0,
              "single-space, indentation, tab, and non-numbered lines parsed accurately");
        free(out);
    }

    /* Resync Failed */
    {
        const char *fc_resync =
            "Comparing files a and b\r\n"
            "Resync Failed.  Files are too different.\r\n";
        out = seechanges_adapt_win_fc_output(fc_resync);
        CHECK(out != NULL && strcmp(out, "Files are too different.") == 0,
              "Resync Failed maps to clean message");
        free(out);
    }

    /* No differences / single line */
    {
        out = seechanges_adapt_win_fc_output("Comparing files a and b\r\nFC: no differences encountered\r\n");
        CHECK(out == NULL, "no differences returns NULL");

        out = seechanges_adapt_win_fc_output("no-newline");
        CHECK(out == NULL, "missing newline returns NULL");
    }

    /* Oversized output must not overflow or crash */
    {
        size_t big_sz = (size_t)OS_MAXSTR * 2 + 1024;
        char *big = calloc(1, big_sz);
        size_t pos = 0;

        pos += (size_t)snprintf(big + pos, big_sz - pos,
                                "Comparing files a and b\r\n***** a\r\n");
        while (pos + 128 < big_sz) {
            pos += (size_t)snprintf(big + pos, big_sz - pos,
                                    "    1:  0123456789abcdef0123456789abcdef0123456789abcdef\r\n");
        }
        out = seechanges_adapt_win_fc_output(big);
        CHECK(out != NULL, "oversized fc output succeeds without crash");
        CHECK(out != NULL && strlen(out) <= (size_t)OS_MAXSTR,
              "oversized fc output is bounded to OS_MAXSTR");
        free(out);
        free(big);
    }
}

static void test_txn_rollback_and_commit(void)
{
    char tmpdir[] = "/tmp/ossec-windiff-txn-XXXXXX";
    char cwd[PATH_MAX];
    char target[PATH_MAX];
    char *alert;
    seechanges_txn_t *txn = NULL;
    FILE *fp;

    printf("txn_rollback_and_commit:\n");
    if (!getcwd(cwd, sizeof(cwd)) || !mkdtemp(tmpdir)) {
        CHECK(0, "setup temp directory");
        return;
    }
    if (chdir(tmpdir) != 0) {
        CHECK(0, "chdir temp directory");
        return;
    }
    (void)mkdir("queue", 0750);
    (void)mkdir("queue/diff", 0750);
    (void)mkdir("queue/diff/local", 0750);
    (void)mkdir("tmp", 0750);

    snprintf(target, sizeof(target), "%s/sample.txt", tmpdir);
    fp = fopen(target, "w");
    if (fp) {
        fputs("line one\n", fp);
        fclose(fp);
    }

    /* Baseline snapshot */
    alert = seechanges_addfile_txn(target, &txn);
    CHECK(alert == NULL && txn == NULL, "baseline returns no diff and no txn");

    /* Modify file */
    fp = fopen(target, "w");
    if (fp) {
        fputs("line two\n", fp);
        fclose(fp);
    }

    /* First attempt: simulate send failure -> rollback */
    alert = seechanges_addfile_txn(target, &txn);
    CHECK(alert != NULL && strstr(alert, "line one") && strstr(alert, "line two"),
          "first attempt produces diff");
    CHECK(txn != NULL, "first attempt returns pending txn");
    free(alert);
    seechanges_txn_rollback(txn);
    txn = NULL;

    /* Retry: must still produce the same diff! */
    alert = seechanges_addfile_txn(target, &txn);
    CHECK(alert != NULL && strstr(alert, "line one") && strstr(alert, "line two"),
          "retry after rollback still produces the diff");
    CHECK(txn != NULL, "retry returns pending txn");
    free(alert);
    seechanges_txn_commit(txn);
    txn = NULL;

    /* Subsequent scan with no further changes: must produce no diff */
    alert = seechanges_addfile_txn(target, &txn);
    CHECK(alert == NULL && txn == NULL,
          "after commit unchanged file produces no diff");

    seechanges_delfile(target);
    (void)unlink(target);
    (void)chdir(cwd);
}

int main(void)
{
    test_win_path_key();
    test_adapt_fc_output();
    test_txn_rollback_and_commit();

    if (failures != 0) {
        printf("%d failure(s)\n", failures);
        return 1;
    }
    printf("all checks passed\n");
    return 0;
}
