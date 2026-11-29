/*
 * Regression: csyslogd field_add_int() off-by-one NUL write past buffer
 *
 * ANT-2026-ID0HQX1V / CWE-193
 *
 * field_add_int() passed the full remaining buffer space to strncat(), which
 * copies up to n bytes and then writes a terminating NUL. When the formatted
 * string was at least dest_sz bytes, the NUL was written at dest[size], one byte
 * past the buffer boundary.
 *
 * Build (from src/):
 *   make -f tests/regressions/Makefile issue_id0hqx1v_field_add_int
 *
 * Run:
 *   ./issue_id0hqx1v_field_add_int
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include "csyslogd.h"

static int failures = 0;

static void expect(int cond, const char *msg)
{
    if (cond) {
        printf("  ok:   %s\n", msg);
    } else {
        printf("  FAIL: %s\n", msg);
        failures++;
    }
}

int main(void)
{
    printf("field_add_int bounds and off-by-one test\n");

    /* Test 1: NULL destination or zero size */
    {
        expect(field_add_int(NULL, 10, " spt=%d", 80) == -1, "NULL dest rejected");
        char buf[16] = {0};
        expect(field_add_int(buf, 0, " spt=%d", 80) == -1, "zero size rejected");
    }

    /* Test 2: dest already full (dest_len >= size) */
    {
        char buf[10];
        memset(buf, 'A', sizeof(buf));
        buf[sizeof(buf) - 1] = '\0';
        expect(field_add_int(buf, sizeof(buf) - 1, " spt=%d", 80) == -1,
               "dest_len >= size rejected");
    }

    /* Test 3: dest_sz <= 1 (only room for NUL or nothing) */
    {
        char buf[10];
        memset(buf, 'A', 8);
        buf[8] = '\0';
        /* size is 9, dest_len is 8, dest_sz is 1 */
        expect(field_add_int(buf, 9, " spt=%d", 80) == -1,
               "dest_sz == 1 rejected");
    }

    /* Test 4: canary check when string exceeds remaining space */
    {
        /* Buffer layout: 10 bytes available for field, followed by canary */
        struct {
            char data[10];
            char canary[4];
        } test_buf;

        memset(&test_buf, 0, sizeof(test_buf));
        memcpy(test_buf.canary, "SAFE", 4);

        /* Format " spt=12345" has length 10.
         * Buffer size given is 10.
         * Correct behavior: copies at most 9 chars, writes NUL at index 9.
         * Buggy behavior: strncat copies 10 chars and writes NUL at index 10 (overwriting canary[0]).
         */
        int ret = field_add_int(test_buf.data, 10, " spt=%d", 12345);
        expect(ret > 0, "field_add_int formatted string");
        expect(test_buf.data[9] == '\0', "terminator placed within bounds at data[9]");
        expect(memcmp(test_buf.canary, "SAFE", 4) == 0,
               "canary byte untouched (no off-by-one NUL write)");
    }

    /* Test 5: normal fit */
    {
        char buf[32] = "src=1.2.3.4";
        int ret = field_add_int(buf, sizeof(buf), " spt=%d", 443);
        expect(ret > 0, "normal int formatted");
        expect(strcmp(buf, "src=1.2.3.4 spt=443") == 0, "expected result matches");
    }

    if (failures) {
        printf("FAIL: %d check(s) failed\n", failures);
        return 1;
    }
    printf("ok\n");
    return 0;
}
