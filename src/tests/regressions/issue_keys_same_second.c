/*
 * A key that is added to client.keys in the second in which the file was
 * last read must be noticed by OS_CheckUpdateKeys(). The file's date has a
 * resolution of one second, so it is the same before and after: remoted
 * kept refusing the new agent until the file changed once more.
 *
 * The file is read again when that second is over, and only once: a
 * datagram with an unknown id must not cause a reload each time.
 *
 * Build (from src/ after make TARGET=server):
 *   make -f tests/regressions/Makefile issue_keys_same_second
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <time.h>
#include <sys/stat.h>

#include "shared.h"
#include "headers/sec.h"

#define FAKE_KEY "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

static int failures;

static void expect(int ok, const char *what)
{
    if (ok) {
        printf("OK: %s\n", what);
    } else {
        fprintf(stderr, "FAIL: %s\n", what);
        failures++;
    }
}

static void add_key(const char *mode, const char *id)
{
    FILE *fp = fopen(KEYS_FILE, mode);

    if (!fp) {
        fprintf(stderr, "FAIL: fopen %s: %s\n", KEYS_FILE, strerror(errno));
        exit(1);
    }
    fprintf(fp, "%s host%s any %s\n", id, id, FAKE_KEY);
    fclose(fp);
}

static time_t keys_date(void)
{
    struct stat st;

    if (stat(KEYS_FILE, &st) < 0) {
        fprintf(stderr, "FAIL: stat %s: %s\n", KEYS_FILE, strerror(errno));
        exit(1);
    }
    return (st.st_mtime);
}

static void wait_next_second(void)
{
    time_t now = time(NULL);

    while (time(NULL) == now) {
        usleep(1000);
    }
}

int main(void)
{
    char dir[] = "/tmp/ossec-keys-same-second-XXXXXX";
    keystore keys;
    time_t date = 0;
    int same_second = 0;
    int changed;
    int tries;

    OS_SetName("issue_keys_same_second");

    if (!mkdtemp(dir) || chdir(dir) < 0) {
        fprintf(stderr, "FAIL: %s: %s\n", dir, strerror(errno));
        return 1;
    }

    /* Two keys are written within one second, the file is read in between. */
    for (tries = 0; tries < 5 && !same_second; tries++) {
        wait_next_second();
        add_key("w", "001");
        date = keys_date();

        memset(&keys, 0, sizeof(keys));
        OS_ReadKeys(&keys);

        add_key("a", "002");
        same_second = (keys_date() == date);
        if (!same_second) {
            OS_FreeKeys(&keys);
        }
    }
    if (!same_second) {
        fprintf(stderr, "FAIL: could not write two keys within one second\n");
        return 1;
    }
    expect(keys.keysize == 1, "first read has one key");

    changed = OS_CheckUpdateKeys(&keys);
    if (time(NULL) == date) {
        expect(changed == 0, "file is not read again while that second lasts");
    }

    wait_next_second();
    expect(OS_CheckUpdateKeys(&keys) == 1,
           "key added in the second of the last read is noticed");
    OS_FreeKeys(&keys);

    /* That second is over, so this read is final: no reload without a change. */
    memset(&keys, 0, sizeof(keys));
    OS_ReadKeys(&keys);
    expect(keys.keysize == 2, "second read has both keys");
    expect(OS_CheckUpdateKeys(&keys) == 0, "unchanged file is not read again");

    add_key("a", "003");
    expect(OS_CheckUpdateKeys(&keys) == 1, "key added in a later second is noticed");
    OS_FreeKeys(&keys);

    unlink(KEYS_FILE);
    if (chdir("/") < 0 || rmdir(dir) < 0) {
        fprintf(stderr, "WARN: rmdir %s: %s\n", dir, strerror(errno));
    }

    if (failures) {
        fprintf(stderr, "FAIL: client.keys change detection\n");
        return 1;
    }

    printf("PASS: a key added in the second of the last read is loaded\n");
    return 0;
}
