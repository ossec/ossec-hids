/* Copyright (C) 2009 Trend Micro Inc.
 * All right reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#include "shared.h"
#include "monitord.h"

#ifdef ZLIB_SYSTEM
#include <zlib.h>
#else
#include "../external/zlib-1.2.11/zlib.h"
#endif

/* gzip a log file */
void OS_CompressLog(const char *logfile)
{
    FILE *log;
    gzFile zlog;

    char logfileGZ[OS_FLSIZE + 1];
    int len, err;

    char buf[OS_MAXSTR + 1];

    /* Do not compress */
    if (mond.compress == 0) {
        return;
    }

    /* Clear memory */
    memset(logfileGZ, '\0', OS_FLSIZE + 1);
    memset(buf, '\0', OS_MAXSTR + 1);

    /* Set umask */
    umask(0027);

    /* Create the gzip file name */
    snprintf(logfileGZ, OS_FLSIZE, "%s.gz", logfile);

    /* Read log file */
    log = fopen(logfile, "r");
    if (!log) {
        /* Do not warn in here, since the alert file may not exist */
        return;
    }

    /* Open compressed file */
    zlog = gzopen(logfileGZ, "w");
    if (!zlog) {
        fclose(log);
        merror(FOPEN_ERROR, ARGV0, logfileGZ, errno, strerror(errno));
        return;
    }

    {
        int failed = 0;

        for (;;) {
            len = (int) fread(buf, 1, OS_MAXSTR, log);
            if (len <= 0) {
                break;
            }
            if (gzwrite(zlog, buf, (unsigned)len) != len) {
                merror("%s: Compression error: %s", ARGV0, gzerror(zlog, &err));
                failed = 1;
                break;
            }
        }

        if (ferror(log)) {
            merror(FREAD_ERROR, ARGV0, logfile, errno, strerror(errno));
            failed = 1;
        }
        fclose(log);

        if (gzclose(zlog) != Z_OK) {
            failed = 1;
        }

        /* Keep the original log whenever compression did not complete cleanly
         * (e.g. ENOSPC on gzwrite or final gzclose flush, ANT-2026-JTORBUCS). */
        if (failed) {
            merror("%s: ERROR: Could not compress '%s'. Keeping it uncompressed.",
                   ARGV0, logfile);
            unlink(logfileGZ);
            return;
        }
    }

    /* Remove uncompressed file */
    if ((unlink(logfile)) < 0) {
        merror("%s: ERROR: Cannot unlink file %s: %s", ARGV0, logfile, strerror(errno));
    }

    return;
}

