/*
 * Regression Test for Issue 1814: Control Characters in OS_CleanMSG
 *
 * Compilation Check:
 * This test requires linking against ossec-analysisd object files.
 *
 * Build Command (Server-side):
 * cd src
 * make TARGET=server
 * cc -I./ -I./headers -o issue_1814_repro tests/regressions/issue_1814_repro.c \
 *   analysisd/cleanevent-live.o analysisd/analysisd-live.o \
 *   analysisd/eventinfo-live.o \
 *   analysisd/decoders/decoders_list-live.o analysisd/decoders/decoder-live.o \
 *   analysisd/decoders/decode-xml-live.o analysisd/decoders/plugin_decoders-live.o \
 *   analysisd/decoders/plugins/*-live.o config.a shared.a os_net.a os_regex.a \
 *   os_xml.a os_zlib.a libcJSON.a -lm -lpthread -lpcre2-8
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <time.h>
#include "shared.h"
#include "analysisd/eventinfo.h"
#include "analysisd/config.h"

/* Mocks */
_Config Config;
__thread time_t c_time;
OSDecoderInfo *NULL_Decoder = NULL;
char __shost[512] = "localhost";
__thread int __crt_hour = 0;
__thread int __crt_wday = 0;
int alert_only = 0;
int full_output = 0;

EventNode *OS_GetLastEvent(void) {
    return NULL;
}

/* Declarations */
int OS_CleanMSG(char *msg, Eventinfo *lf);

int main(void) {
    char msg[2048];
    // Format: id:location:message
    // We inject:
    // - \n (newline, 10): Should be removed
    // - \x07 (bell, 7): Should be removed
    // - \x1B (ESC, 27): Should be removed (start of ANSI codes)
    // - \xC3\xA4 (ä, UTF-8): Should be PRESERVED
    // - \t (tab, 9): Should be PRESERVED in the log (it cannot split a line,
    //   and tab-separated formats such as windows-snare decode on it), but
    //   removed from the location
    // The location is chosen by the sender as well (ANT-2026-J9QHSFRD), so
    // the same control-character rules apply to lf->location.
    snprintf(msg, sizeof(msg),
             "1:agent1\n\t\x07\x1B\xC3\xA4:Test message with \n, \x07 (bell), "
             "\x1B (ESC), UTF-8 \xC3\xA4 and a\ttab");

    Eventinfo lf;
    memset(&lf, 0, sizeof(Eventinfo));
    c_time = time(NULL);

    printf("Original message: %s\n", msg);

    /* OS_CleanMSG modifies msg in place (via pieces) */
    if (OS_CleanMSG(msg, &lf) < 0) {
        printf("OS_CleanMSG returned error\n");
        return 1;
    }

    printf("Processed log: %s\n", lf.full_log);
    printf("Processed location: %s\n", lf.location ? lf.location : "(null)");

    /* Check for newline */
    if (strchr(lf.full_log, '\n')) {
        printf("VULNERABLE: Newline found in processed log!\n");
        return 1;
    }

    /* Check for control char (bell) */
    if (strchr(lf.full_log, '\x07')) {
        printf("VULNERABLE: Control char \\x07 found in processed log!\n");
        return 1;
    }

    /* Check for ESC */
    if (strchr(lf.full_log, '\x1B')) {
        printf("VULNERABLE: ESC char \\x1B found in processed log!\n");
        return 1;
    }

    /* Check for UTF-8 preservation (ä should remain) */
    if (!strstr(lf.full_log, "\xC3\xA4")) {
        printf("BROKEN: Valid UTF-8 characters were incorrectly removed!\n");
        return 1;
    }

    /* Tab must survive in the log body (windows-snare, MySQL, TSV) */
    if (!strstr(lf.full_log, "a\ttab")) {
        printf("BROKEN: Tab was removed from the processed log!\n");
        return 1;
    }

    /* Same checks for the location (ANT-2026-J9QHSFRD / FTS line injection) */
    if (!lf.location || strcmp(lf.location, "agent1\xC3\xA4") != 0) {
        printf("VULNERABLE: Control characters found in location!\n");
        return 1;
    }

    printf("SAFE: Control characters removed, UTF-8 preserved.\n");
    return 0;
}
