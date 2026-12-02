/*
 * The name in the manager's "#!-up file <md5> <name>" message becomes
 * shared/<name> on the agent. On Windows '\' separates directories like '/'
 * does, so "x\..\..\ossec.conf" left shared\ and let the manager overwrite
 * the agent's own ossec.conf (same impact as CVE-2018-19666). The name must
 * come out of w_clean_filename_ex() as a single path component.
 *
 * Build (from src/):
 *   make -f tests/regressions/Makefile issue_win_push_name_traversal
 */

#include <stdio.h>
#include <string.h>

#include "file_op.h"

static int expect(const char *name, int win_seps, const char *want)
{
    char got[256];

    strncpy(got, name, sizeof(got) - 1);
    got[sizeof(got) - 1] = '\0';
    w_clean_filename_ex(got, win_seps);

    if (strcmp(got, want) != 0) {
        printf("  FAIL: '%s' win=%d got '%s' want '%s'\n", name, win_seps, got, want);
        return 1;
    }
    printf("  ok: '%s' win=%d -> '%s'\n", name, win_seps, got);
    return 0;
}

int main(void)
{
    int failed = 0;

    printf("=== pushed file name stays inside shared/ ===\n");

    /* Names a manager really pushes are untouched */
    failed |= expect("merged.mg", 1, "merged.mg");
    failed |= expect("merged.mg", 0, "merged.mg");
    failed |= expect("agent.conf", 1, "agent.conf");

    /* '/' traversal and hidden names: both platforms, as before */
    failed |= expect("../ossec.conf", 1, "-.-ossec.conf");
    failed |= expect("../ossec.conf", 0, "-.-ossec.conf");
    failed |= expect(".hidden", 0, "-hidden");
    failed |= expect("/etc/passwd", 0, "-etc-passwd");

    /* Windows: '\' traversal, mixed separators, drive and stream names */
    failed |= expect("x\\..\\..\\ossec.conf", 1, "x-..-..-ossec.conf");
    failed |= expect("x\\../..\\ossec.conf", 1, "x-..-..-ossec.conf");
    failed |= expect("..\\ossec.conf", 1, "-.-ossec.conf");
    failed |= expect("\\Windows\\win.ini", 1, "-Windows-win.ini");
    failed |= expect("C:\\Windows\\win.ini", 1, "C--Windows-win.ini");
    failed |= expect("merged.mg:stream", 1, "merged.mg-stream");

    /* Unix: '\' and ':' are ordinary file name bytes and are kept */
    failed |= expect("a\\b:c", 0, "a\\b:c");

    /* Empty name is left alone */
    failed |= expect("", 1, "");

    if (failed) {
        printf("\nFAIL: issue_win_push_name_traversal\n");
        return 1;
    }

    printf("\nPASS: issue_win_push_name_traversal\n");
    return 0;
}
