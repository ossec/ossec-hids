/* Unit tests for FIM sum placeholder helpers (#1590/#1704). */

#include <stdio.h>
#include <string.h>

#include "fim_sum_op.h"

static int failures = 0;

static void expect_int(const char *name, int got, int want)
{
    if (got != want) {
        printf("FAIL %s: got %d want %d\n", name, got, want);
        failures++;
    }
}

int main(void)
{
    expect_int("placeholder xxx", fim_hash_is_placeholder("xxx"), 1);
    expect_int("placeholder xxx:", fim_hash_is_placeholder("xxx:rest"), 1);
    expect_int("short x not placeholder", fim_hash_is_placeholder("x"), 0);
    expect_int("short xx not placeholder", fim_hash_is_placeholder("xx"), 0);
    expect_int("not placeholder", fim_hash_is_placeholder("abc"), 0);
    expect_int("null is placeholder", fim_hash_is_placeholder(NULL), 1);

    expect_int("offset new format",
               fim_sum_data_offset("++++++-0:0:0:0:aaa:bbb:ccc"), 7);
    expect_int("offset legacy format",
               fim_sum_data_offset("++++++0:0:0:0:aaa:bbb"), 6);
    expect_int("offset attrs format",
               fim_sum_data_offset("++++++++0:0:0:0:aaa:bbb:ccc:32"), 8);

    expect_int("equal sums",
               fim_sum_has_real_change("0:0:0:0:aaa:bbb:xxx",
                                       "0:0:0:0:aaa:bbb:xxx"), 0);
    expect_int("xxx to real sha1",
               fim_sum_has_real_change("0:0:0:0:aaa:xxx:xxx",
                                       "0:0:0:0:aaa:bbb:xxx"), 0);
    expect_int("real to xxx sha1",
               fim_sum_has_real_change("0:0:0:0:aaa:bbb:xxx",
                                       "0:0:0:0:aaa:xxx:xxx"), 0);
    expect_int("malformed short hash field",
               fim_sum_has_real_change("0:0:0:0:x:xx:xxx",
                                       "0:0:0:0:x:yy:xxx"), 1);
    expect_int("real sha1 change",
               fim_sum_has_real_change("0:0:0:0:aaa:bbb:xxx",
                                       "0:0:0:0:aaa:ccc:xxx"), 1);
    expect_int("size change",
               fim_sum_has_real_change("10:0:0:0:aaa:bbb:xxx",
                                       "11:0:0:0:aaa:bbb:xxx"), 1);
    expect_int("attrs change",
               fim_sum_has_real_change("0:0:0:0:aaa:bbb:xxx:32",
                                       "0:0:0:0:aaa:bbb:xxx:34"), 1);
    expect_int("attrs equal",
               fim_sum_has_real_change("0:0:0:0:aaa:bbb:xxx:32",
                                       "0:0:0:0:aaa:bbb:xxx:32"), 0);
    expect_int("attrs added format-only",
               fim_sum_has_real_change("0:0:0:0:aaa:bbb:xxx",
                                       "0:0:0:0:aaa:bbb:xxx:32"), 0);
    expect_int("acl added format-only",
               fim_sum_has_real_change("0:0:0:0:aaa:bbb:xxx:0",
                                       "0:0:0:0:aaa:bbb:xxx:0:deadbeef"), 0);

    expect_int("offset acl format",
               fim_sum_data_offset("++++++++-0:0:0:0:aaa:bbb:ccc:0:deadbeef"), 9);
    expect_int("acl digest change",
               fim_sum_has_real_change("0:0:0:0:aaa:bbb:xxx:0:aaa",
                                       "0:0:0:0:aaa:bbb:xxx:0:bbb"), 1);
    expect_int("acl equal ignores snapshot",
               fim_sum_has_real_change("0:0:0:0:aaa:bbb:xxx:0:aaa\nold",
                                       "0:0:0:0:aaa:bbb:xxx:0:aaa\nnew"), 0);
    expect_int("fim_sum_equal true",
               fim_sum_equal("0:0:0:0:a:b:c\nsnap", "0:0:0:0:a:b:c\nother"), 1);
    expect_int("fim_sum_equal false",
               fim_sum_equal("0:0:0:0:a:b:c", "0:0:0:0:a:b:d"), 0);

    /* A placeholder never replaces a known hash (real A -> xxx -> real B).
     * ANT-2026-YO3OMSC0. */
    {
        char buf[64];
        const char *placeholders = "0:0:0:0:xxx:xxx:xxx";
        const char *real = "0:0:0:0:aaa:bbb:ccc";
        const char *kept;

        kept = fim_sum_keep_hashes(real, placeholders, buf, sizeof(buf));
        expect_int("real to xxx keeps old hashes", strcmp(kept, real), 0);
        expect_int("next real hash is a change",
                   fim_sum_has_real_change(kept, "0:0:0:0:ddd:eee:fff"), 1);

        kept = fim_sum_keep_hashes("0:0:0:0:aaa:bbb:xxx",
                                   "9:0:0:0:xxx:xxx:fff:32:acl\nsnap",
                                   buf, sizeof(buf));
        expect_int("hashes kept per field, rest untouched",
                   strcmp(kept, "9:0:0:0:aaa:bbb:fff:32:acl\nsnap"), 0);

        expect_int("xxx to real untouched",
                   fim_sum_keep_hashes(placeholders, real,
                                       buf, sizeof(buf)) == real, 1);
        expect_int("re-added after delete untouched",
                   fim_sum_keep_hashes("-1", placeholders,
                                       buf, sizeof(buf)) == placeholders, 1);
        expect_int("no room untouched",
                   fim_sum_keep_hashes(real, placeholders,
                                       buf, 19) == placeholders, 1);

        /* ANT-2026-QNP4ZHR3: "none" is not a placeholder. */
        {
            char h[16];
            const char *none_sum = "0:0:0:0:none:none:none";

            snprintf(h, sizeof(h), "xxx");
            fim_hash_set_none(h, sizeof(h));
            expect_int("fim_hash_set_none converts xxx", strcmp(h, FIM_HASH_NONE), 0);

            snprintf(h, sizeof(h), "abc123");
            fim_hash_set_none(h, sizeof(h));
            expect_int("fim_hash_set_none preserves real hash", strcmp(h, "abc123"), 0);

            expect_int("none is not placeholder", fim_hash_is_placeholder(FIM_HASH_NONE), 0);
            expect_int("real -> none is real change",
                       fim_sum_has_real_change(real, none_sum), 1);
            expect_int("none -> real is real change",
                       fim_sum_has_real_change(none_sum, real), 1);
            expect_int("xxx -> none is quiet",
                       fim_sum_has_real_change(placeholders, none_sum), 0);
            expect_int("keep_hashes does not overwrite none",
                       fim_sum_keep_hashes(real, none_sum, buf, sizeof(buf)) == none_sum, 1);
        }
    }

    {
        char abuf[128];
        fim_win_attrs_str(0x22, abuf, sizeof(abuf)); /* HIDDEN|ARCHIVE */
        if (strcmp(abuf, "HIDDEN, ARCHIVE") != 0) {
            printf("FAIL attrs str: got '%s'\n", abuf);
            failures++;
        }
        fim_win_attrs_str(0, abuf, sizeof(abuf));
        if (strcmp(abuf, "NONE") != 0) {
            printf("FAIL attrs none: got '%s'\n", abuf);
            failures++;
        }
    }

    if (failures) {
        printf("FAILED: %d assertion(s)\n", failures);
        return (1);
    }

    printf("PASS: fim_sum_test\n");
    return (0);
}
