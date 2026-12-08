/*
 * A replaced log stays open so a late line is still read, the name is
 * noticed when its inode changes, and a file regrown past the recorded
 * size is still truncated when the read offset is past the end
 * (ANT-2026-TVEOTHXH, ANT-2026-2VJFZW9W, ANT-2026-WMYZM11A).
 *
 * Build (from src/ after make TARGET=server):
 *   make -f tests/regressions/Makefile issue_logcollector_rotation
 */

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>

#include "shared.h"
#include "logcollector.h"

int logr_queue = 0;
logreader *logff;

static logreader readers[1];
static char *events[8];
static char *locs[8];
static int n_events;

int SendMSG(int queue, const char *message, const char *locmsg, char loc)
{
    (void)queue;
    (void)loc;
    if (n_events < 8) {
        os_strdup(message, events[n_events]);
        os_strdup(locmsg, locs[n_events]);
    }
    n_events++;
    return (0);
}

int StartMQ(const char *path, short int type)
{
    (void)path;
    (void)type;
    return (0);
}

static void *read_line(int pos, int *rc, int drop_it)
{
    char buf[128];

    *rc = 0;
    if (logr_fgets(buf, (int)sizeof(buf), pos, drop_it) != NULL) {
        SendMSG(0, buf, logff[pos].file, 0);
    }
    return (NULL);
}

static int saw(const char *needle)
{
    int i;

    for (i = 0; i < n_events && i < 8; i++) {
        if (strstr(events[i], needle)) {
            return (1);
        }
    }
    return (0);
}

int main(void)
{
    char dir[] = "/tmp/ossec-rotate-XXXXXX";
    char path[128];
    char moved[128];
    struct stat st;
    FILE *fp;
    FILE *neu;
    int failures = 0;

    printf("rotated log is kept and a regrown file is truncated\n");

    if (mkdtemp(dir) == NULL) {
        perror("mkdtemp");
        return (1);
    }
    snprintf(path, sizeof(path), "%s/access.log", dir);
    snprintf(moved, sizeof(moved), "%s/access.log.1", dir);

    memset(readers, 0, sizeof(readers));
    logff = readers;
    max_lines = 20;
    logff[0].file = path;
    logff[0].read = read_line;

    fp = fopen(path, "w+");
    if (fp == NULL) {
        perror("fopen");
        return (1);
    }
    fputs("early\n", fp);
    fflush(fp);
    if (fstat(fileno(fp), &st) < 0) {
        perror("fstat");
        return (1);
    }
    logff[0].fp = fp;
    logff[0].fd = st.st_ino;
    logff[0].size = st.st_size;
    fseek(fp, 0, SEEK_END);

    if (rename(path, moved) != 0 || (neu = fopen(path, "w")) == NULL) {
        perror("rotate");
        return (1);
    }
    fclose(neu);
    /* The new file is a different inode. The open stream is the old one. */
    if (!logcollector_name_replaced(0)) {
        printf("  FAIL: inode change was not noticed\n");
        failures++;
    } else {
        printf("  ok:   inode change is noticed without waiting for vcheck\n");
    }

    logcollector_park_stream(0);
    if (logff[0].rotated_fp == NULL) {
        printf("  FAIL: replaced stream was closed\n");
        failures++;
    } else {
        int afd = open(moved, O_WRONLY | O_APPEND);

        /* Another writer appends. The reader's offset stays where it was. */
        if (afd >= 0) {
            if (write(afd, "late-line\n", 10) != 10) {
                printf("  FAIL: could not append late line\n");
                failures++;
            }
            close(afd);
        }
        logff[0].file = "new.log";
        logcollector_read_parked(0);
        if (saw("late-line") && n_events > 0 && locs[n_events - 1] &&
                strstr(locs[n_events - 1], "access.log")) {
            printf("  ok:   line written after rotation is read under the old name\n");
        } else {
            printf("  FAIL: late line was not read under the old name\n");
            failures++;
        }

        /* A second rotation must keep the first parked stream. */
        {
            FILE *mid;
            char moved2[160];
            int bfd;

            snprintf(moved2, sizeof(moved2), "%s/access.log.2", dir);
            mid = fopen(path, "w+");
            if (mid == NULL) {
                perror("fopen middle");
                return (1);
            }
            fputs("middle\n", mid);
            fflush(mid);
            fseek(mid, 0, SEEK_END);
            logff[0].fp = mid;
            logff[0].file = path;
            if (rename(path, moved2) != 0) {
                perror("rename middle");
                return (1);
            }
            neu = fopen(path, "w");
            if (neu) {
                fclose(neu);
            }
            logcollector_park_stream(0);
            bfd = open(moved, O_WRONLY | O_APPEND);
            if (bfd < 0 || write(bfd, "from-first\n", 11) != 11) {
                printf("  FAIL: could not append to the first parked file\n");
                failures++;
            }
            if (bfd >= 0) {
                close(bfd);
            }
            logff[0].file = "newest.log";
            logcollector_read_parked(0);
            if (saw("from-first")) {
                printf("  ok:   first parked file survives a second rotation\n");
            } else {
                printf("  FAIL: first parked file was closed on the second rotation\n");
                failures++;
            }
            if (logff[0].rotated_fp) {
                fclose(logff[0].rotated_fp);
                logff[0].rotated_fp = NULL;
            }
            if (logff[0].older_fp) {
                fclose(logff[0].older_fp);
                logff[0].older_fp = NULL;
            }
            unlink(moved2);
        }
    }

    /* Recorded size is behind the offset. Cut and regrow past that size. */
    fp = fopen(moved, "w+");
    if (fp == NULL) {
        perror("fopen shrink");
        return (1);
    }
    fputs("0123456789abcdef", fp);
    fflush(fp);
    fseek(fp, 0, SEEK_END);
    logff[0].fp = fp;
    logff[0].size = 4;
    if (ftruncate(fileno(fp), 8) != 0) {
        perror("ftruncate");
        return (1);
    }
    if (!logcollector_file_shrunk(0)) {
        printf("  FAIL: regrown file was not treated as truncated\n");
        failures++;
    } else {
        printf("  ok:   offset past the end is a truncation\n");
    }
    fclose(fp);
    unlink(path);
    unlink(moved);
    rmdir(dir);

    if (failures) {
        printf("FAILED %d\n", failures);
        return (1);
    }
    printf("PASS\n");
    return (0);
}
