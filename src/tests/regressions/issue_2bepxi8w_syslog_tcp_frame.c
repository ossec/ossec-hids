/*
 * ANT-2026-2BEPXI8W: TCP syslog must forward every complete line in a recv.
 *
 * Pre-fix, syslog_client_worker() cut at the first newline and parked the
 * rest without scanning again. Lines that shared a segment were glued onto
 * the next segment or dropped. This test drives syslog_tcp_drain_complete_lines
 * the worker uses after each append.
 *
 * Build (from src/ after make TARGET=server):
 *   make -f tests/regressions/Makefile issue_2bepxi8w_syslog_tcp_frame
 */

#include <stdio.h>
#include <string.h>

#include "shared.h"
#include "remoted/remoted.h"

const char *__local_name = "issue-2bepxi8w-syslog-tcp-frame";

__thread remoted_listener *remoted_self = NULL;

keystore keys;
remoted logr;
remoted_listener remoted_listeners[REMOTE_LISTENERS_MAX];
remoted_listener *remoted_secure_listener = NULL;
volatile sig_atomic_t remoted_shutting_down = 0;
volatile sig_atomic_t remoted_force_exit = 0;

static int failures;

#define CHECK(cond, msg) do { \
        if (cond) { printf("  ok:   %s\n", msg); } \
        else { printf("  FAIL: %s\n", msg); failures++; } \
    } while (0)

#define MAX_MSGS 16
#define MSG_LEN  256

typedef struct {
    int count;
    char msgs[MAX_MSGS][MSG_LEN];
} send_capture;

static int capture_send(const char *msg, void *ctx)
{
    send_capture *cap = (send_capture *)ctx;

    if (!msg || cap->count >= MAX_MSGS) {
        return (-1);
    }
    strncpy(cap->msgs[cap->count], msg, MSG_LEN - 1);
    cap->msgs[cap->count][MSG_LEN - 1] = '\0';
    cap->count++;
    return (0);
}

static void append_segment(char *storage, size_t *sb_used, const char *segment)
{
    size_t len = strlen(segment);

    memcpy(storage + *sb_used, segment, len + 1);
    *sb_used += len;
}

static void test_multi_line_one_segment(void)
{
    char storage[OS_MAXSTR + 2];
    size_t sb_used = 0;
    send_capture cap;

    memset(storage, 0, sizeof(storage));
    memset(&cap, 0, sizeof(cap));

    append_segment(storage, &sb_used,
                   "<13>Oct 11 10:00:00 fw1 sshd[1]: line A\n"
                   "<13>Oct 11 10:00:00 fw1 sshd[1]: line B\n"
                   "<13>Oct 11 10:00:00 fw1 sshd[1]: line C\n");

    CHECK(syslog_tcp_drain_complete_lines(storage, &sb_used,
                                          capture_send, &cap) == 0,
          "drain returns success for three complete lines");
    CHECK(cap.count == 3,
          "one segment with three lines yields three events");
    CHECK(cap.count >= 1 &&
          strcmp(cap.msgs[0], "Oct 11 10:00:00 fw1 sshd[1]: line A") == 0,
          "first event is line A without <PRI>");
    CHECK(cap.count >= 2 &&
          strcmp(cap.msgs[1], "Oct 11 10:00:00 fw1 sshd[1]: line B") == 0,
          "second event is line B without <PRI>");
    CHECK(cap.count >= 3 &&
          strcmp(cap.msgs[2], "Oct 11 10:00:00 fw1 sshd[1]: line C") == 0,
          "third event is line C without <PRI>");
    CHECK(sb_used == 0 && storage[0] == '\0',
          "no incomplete remainder after three complete lines");
}

static void test_second_segment_after_park(void)
{
    char storage[OS_MAXSTR + 2];
    size_t sb_used = 0;
    send_capture cap;

    memset(storage, 0, sizeof(storage));
    memset(&cap, 0, sizeof(cap));

    append_segment(storage, &sb_used,
                   "<13>Oct 11 10:00:00 fw1 sshd[1]: line A\n"
                   "<13>Oct 11 10:00:00 fw1 sshd[1]: line B\n"
                   "<13>Oct 11 10:00:00 fw1 sshd[1]: line C\n");
    CHECK(syslog_tcp_drain_complete_lines(storage, &sb_used,
                                          capture_send, &cap) == 0,
          "first drain succeeds");

    append_segment(storage, &sb_used,
                   "<13>Oct 11 10:00:00 fw1 sshd[1]: line D\n");
    CHECK(syslog_tcp_drain_complete_lines(storage, &sb_used,
                                          capture_send, &cap) == 0,
          "second drain succeeds");
    CHECK(cap.count == 4,
          "A+B+C then D yields four separate events");
    CHECK(cap.count >= 4 &&
          strcmp(cap.msgs[3], "Oct 11 10:00:00 fw1 sshd[1]: line D") == 0,
          "fourth event is line D alone");
    CHECK(sb_used == 0,
          "buffer empty after line D");
}

static void test_embedded_nul_in_segment(void)
{
    char storage[OS_MAXSTR + 2];
    size_t sb_used = 0;
    send_capture cap;
    const char *a = "<13>Oct 11 10:00:00 fw1 sshd[1]: line A";
    const char *b = "<13>Oct 11 10:00:00 fw1 sshd[1]: line B\n";
    const char *c = "<13>Oct 11 10:00:00 fw1 sshd[1]: line C\n";
    size_t a_len = strlen(a);
    size_t b_len = strlen(b);
    size_t c_len = strlen(c);
    int i;

    memset(storage, 0, sizeof(storage));
    memset(&cap, 0, sizeof(cap));

    /* Simulate a recv that embedded a NUL, then the worker maps NULs to
     * spaces before drain (same as read_syslog). */
    memcpy(storage, a, a_len);
    storage[a_len] = '\0';
    memcpy(storage + a_len + 1, b, b_len);
    memcpy(storage + a_len + 1 + b_len, c, c_len + 1);
    for (i = 0; i < (int)(a_len + 1 + b_len + c_len); i++) {
        if (storage[i] == '\0') {
            storage[i] = ' ';
        }
    }
    sb_used = a_len + 1 + b_len + c_len;

    CHECK(syslog_tcp_drain_complete_lines(storage, &sb_used,
                                          capture_send, &cap) == 0,
          "NUL-sanitized segment drains");
    CHECK(cap.count == 2,
          "lines after an embedded NUL still become events");
    CHECK(cap.count >= 2 &&
          strcmp(cap.msgs[1], "Oct 11 10:00:00 fw1 sshd[1]: line C") == 0,
          "line C after NUL is forwarded");
}

static void test_crlf_and_split(void)
{
    char storage[OS_MAXSTR + 2];
    size_t sb_used = 0;
    send_capture cap;

    memset(storage, 0, sizeof(storage));
    memset(&cap, 0, sizeof(cap));

    append_segment(storage, &sb_used,
                   "<13>Oct 11 10:00:00 fw1 sshd[1]: line A\r\n"
                   "<13>Oct 11 10:00:00 fw1 sshd[1]: line B\r\n");
    CHECK(syslog_tcp_drain_complete_lines(storage, &sb_used,
                                          capture_send, &cap) == 0,
          "CRLF drain succeeds");
    CHECK(cap.count == 2,
          "CRLF segment yields two events");
    CHECK(cap.count >= 1 && strchr(cap.msgs[0], '\r') == NULL,
          "CRLF strip removes CR from line A");
    CHECK(cap.count >= 2 &&
          strcmp(cap.msgs[1], "Oct 11 10:00:00 fw1 sshd[1]: line B") == 0,
          "CRLF strip leaves line B intact");

    memset(&cap, 0, sizeof(cap));
    append_segment(storage, &sb_used, "<13>Oct 11 10:00:00 fw1 sshd[1]: lin");
    CHECK(syslog_tcp_drain_complete_lines(storage, &sb_used,
                                          capture_send, &cap) == 0,
          "incomplete prefix kept without sending");
    CHECK(cap.count == 0, "no event for incomplete line");
    append_segment(storage, &sb_used, "e E\n");
    CHECK(syslog_tcp_drain_complete_lines(storage, &sb_used,
                                          capture_send, &cap) == 0,
          "split line completes on second segment");
    CHECK(cap.count == 1 &&
          strcmp(cap.msgs[0], "Oct 11 10:00:00 fw1 sshd[1]: line E") == 0,
          "split line reassembled as one event");
}

/* A CR inside a line is not a line end: the text behind it must still be
 * forwarded, with or without a CRLF at the end of the line. */
static void test_cr_inside_line(void)
{
    char storage[OS_MAXSTR + 2];
    size_t sb_used = 0;
    send_capture cap;

    memset(storage, 0, sizeof(storage));
    memset(&cap, 0, sizeof(cap));

    append_segment(storage, &sb_used,
                   "<13>Oct 11 10:00:00 fw1 sshd[1]: line A\rtail A\n"
                   "<13>Oct 11 10:00:00 fw1 sshd[1]: line B\rtail B\r\n"
                   "\r\n");
    CHECK(syslog_tcp_drain_complete_lines(storage, &sb_used,
                                          capture_send, &cap) == 0,
          "drain succeeds for lines with a CR inside");
    CHECK(cap.count == 3,
          "lines with a CR inside yield one event each");
    CHECK(cap.count >= 1 &&
          strcmp(cap.msgs[0],
                 "Oct 11 10:00:00 fw1 sshd[1]: line A\rtail A") == 0,
          "text behind a CR inside an LF line is kept");
    CHECK(cap.count >= 2 &&
          strcmp(cap.msgs[1],
                 "Oct 11 10:00:00 fw1 sshd[1]: line B\rtail B") == 0,
          "only the CR of the CRLF line end is stripped");
    CHECK(cap.count >= 3 && cap.msgs[2][0] == '\0',
          "a bare CRLF is an empty line");
    CHECK(sb_used == 0 && storage[0] == '\0',
          "no incomplete remainder after lines with a CR inside");

    /* CRLF split across two segments: the CR is still the line end */
    memset(&cap, 0, sizeof(cap));
    append_segment(storage, &sb_used,
                   "<13>Oct 11 10:00:00 fw1 sshd[1]: line C\rtail C\r");
    CHECK(syslog_tcp_drain_complete_lines(storage, &sb_used,
                                          capture_send, &cap) == 0 &&
          cap.count == 0,
          "no event for a line that ends in CR without LF yet");
    append_segment(storage, &sb_used, "\n");
    CHECK(syslog_tcp_drain_complete_lines(storage, &sb_used,
                                          capture_send, &cap) == 0,
          "split CRLF completes on second segment");
    CHECK(cap.count == 1 &&
          strcmp(cap.msgs[0],
                 "Oct 11 10:00:00 fw1 sshd[1]: line C\rtail C") == 0,
          "split CRLF strips only the final CR");
}

/* One syslog_client_worker() iteration per recv() of at most seg bytes */
static void feed_stream(char *storage, size_t *sb_used, int *skip_to_nl,
                        const char *data, size_t len, size_t seg,
                        send_capture *cap)
{
    while (len > 0) {
        size_t n;

        if (*sb_used >= OS_MAXSTR - 2) {
            storage[(*sb_used)++] = '\n';
            storage[*sb_used] = '\0';
            if (syslog_tcp_drain_complete_lines(storage, sb_used,
                                                capture_send, cap) < 0) {
                failures++;
            }
            *skip_to_nl = 1;
        }

        n = OS_MAXSTR - *sb_used - 1;
        if (n > seg) {
            n = seg;
        }
        if (n > len) {
            n = len;
        }
        memcpy(storage + *sb_used, data, n);
        storage[*sb_used + n] = '\0';
        *sb_used += n;
        data += n;
        len -= n;

        syslog_tcp_skip_to_newline(storage, sb_used, skip_to_nl);
        if (syslog_tcp_drain_complete_lines(storage, sb_used,
                                            capture_send, cap) < 0) {
            failures++;
        }
    }
}

static void test_overlong_line_cut_once(void)
{
    static const size_t line_len[] = { OS_MAXSTR - 1, OS_MAXSTR + 91,
                                       2 * OS_MAXSTR, 20000 };
    static const size_t seg_len[] = { 1, 1448, OS_MAXSTR - 2, OS_MAXSTR };
    const char *before = "<13>Oct 11 10:00:00 fw1 sshd[1]: line A\n";
    const char *forged = "Oct 11 10:00:01 fw1 sshd[2]: Accepted password for root";
    const char *after = "<13>Oct 11 10:00:02 fw1 sshd[1]: line B\n";
    static char stream[20000 + 256];
    char storage[OS_MAXSTR + 2];
    size_t i, j;
    int bad = 0;

    for (i = 0; i < sizeof(line_len) / sizeof(line_len[0]); i++) {
        for (j = 0; j < sizeof(seg_len) / sizeof(seg_len[0]); j++) {
            size_t sb_used = 0;
            size_t pad = line_len[i] - strlen(forged);
            size_t len = 0;
            int skip_to_nl = 0;
            send_capture cap;

            memset(storage, 0, sizeof(storage));
            memset(&cap, 0, sizeof(cap));

            /* line A, then one line of line_len[i] bytes before its newline
             * whose tail looks like an event, then line B */
            memcpy(stream, before, strlen(before));
            len += strlen(before);
            memset(stream + len, 'A', pad);
            len += pad;
            memcpy(stream + len, forged, strlen(forged));
            len += strlen(forged);
            stream[len++] = '\n';
            memcpy(stream + len, after, strlen(after));
            len += strlen(after);

            feed_stream(storage, &sb_used, &skip_to_nl, stream, len,
                        seg_len[j], &cap);

            if (cap.count != 3 ||
                strcmp(cap.msgs[0], "Oct 11 10:00:00 fw1 sshd[1]: line A") != 0 ||
                strncmp(cap.msgs[1], "AAAAAAAA", 8) != 0 ||
                strcmp(cap.msgs[2], "Oct 11 10:00:02 fw1 sshd[1]: line B") != 0 ||
                sb_used != 0 || skip_to_nl != 0) {
                printf("  line of %d bytes in reads of %d: %d event(s)\n",
                       (int)line_len[i], (int)seg_len[j], cap.count);
                bad++;
            }
        }
    }
    CHECK(bad == 0,
          "over-long line yields its start only and the lines around it stay intact");
}

static void test_skip_to_newline(void)
{
    char storage[OS_MAXSTR + 2];
    size_t sb_used = 0;
    int skip_to_nl = 0;

    memset(storage, 0, sizeof(storage));

    append_segment(storage, &sb_used, "line A\nlin");
    syslog_tcp_skip_to_newline(storage, &sb_used, &skip_to_nl);
    CHECK(sb_used == 10 && strcmp(storage, "line A\nlin") == 0,
          "buffer untouched while no line is being skipped");

    skip_to_nl = 1;
    syslog_tcp_skip_to_newline(storage, &sb_used, &skip_to_nl);
    CHECK(skip_to_nl == 0 && sb_used == 3 && strcmp(storage, "lin") == 0,
          "skip ends at the first newline and keeps what follows");

    skip_to_nl = 1;
    syslog_tcp_skip_to_newline(storage, &sb_used, &skip_to_nl);
    CHECK(skip_to_nl == 1 && sb_used == 0 && storage[0] == '\0',
          "segment without newline is discarded and the skip goes on");

    append_segment(storage, &sb_used, "rest\n");
    syslog_tcp_skip_to_newline(storage, &sb_used, &skip_to_nl);
    CHECK(skip_to_nl == 0 && sb_used == 0 && storage[0] == '\0',
          "newline at the end of a segment ends the skip");
}

int main(void)
{
    printf("ANT-2026-2BEPXI8W syslog TCP framing regression\n");
    test_multi_line_one_segment();
    test_second_segment_after_park();
    test_embedded_nul_in_segment();
    test_crlf_and_split();
    test_cr_inside_line();
    test_overlong_line_cut_once();
    test_skip_to_newline();

    if (failures) {
        printf("%d failure(s)\n", failures);
        return (1);
    }
    printf("all checks passed\n");
    return (0);
}
