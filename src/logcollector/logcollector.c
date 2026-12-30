/* Copyright (C) 2009 Trend Micro Inc.
 * All right reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#include "shared.h"
#include "logcollector.h"

#ifndef WIN32
#include <sys/resource.h>
#endif

/* Prototypes */
int update_fname(int i);
static void clear_logreader_entry(int idx);
static void logcollector_queue_send(const char *msg, const char *locmsg);

#ifdef WIN32
/* GetFileInformationByHandle() returns the 64-bit file size and file
 * index (the Windows "inode") as two 32-bit halves each: combine them,
 * do not add them (the sum wraps once a log grows past 4 GiB).
 */
#define WIN_FILE_SIZE(info)  ((off_t)(((uint64_t)(info).nFileSizeHigh << 32) | (info).nFileSizeLow))
#define WIN_FILE_INDEX(info) (((uint64_t)(info).nFileIndexHigh << 32) | (info).nFileIndexLow)
#endif

/* Global variables */
int loop_timeout;
int logr_queue;
int open_file_attempts;
int vcheck_files = VCHECK_FILES;
logreader *logff;


static char *rand_keepalive_str(char *dst, int size)
{
    static const char text[] = "abcdefghijklmnopqrstuvwxyz"
                               "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                               "0123456789"
                               "!@#$%^&*()_+-=;'[],./?";
    int i, len = rand() % (size - 10);

    strncpy(dst, "--MARK--: ", 12);
    for ( i = 10; i < len; ++i ) {
        dst[i] = text[(unsigned int)rand() % (sizeof text - 1)];
    }
    dst[i] = '\0';
    return dst;
}

/* SendMSG closes the fd on hard socket errors; reconnect before reuse. */
static void logcollector_queue_send(const char *msg, const char *locmsg)
{
    if (SendMSG(logr_queue, msg, locmsg, LOCALFILE_MQ) < 0) {
        merror(QUEUE_SEND, ARGV0);
        if ((logr_queue = StartMQ(DEFAULTQPATH, WRITE)) < 0) {
            ErrorExit(QUEUE_FATAL, ARGV0, DEFAULTQPATH);
        }
        if (SendMSG(logr_queue, msg, locmsg, LOCALFILE_MQ) < 0) {
            merror(QUEUE_SEND, ARGV0);
        }
    }
}

/* Free heap allocations for a logreader entry that will not be monitored. */
static void clear_logreader_entry(int idx)
{
    char *file;
    char *command;

    if (logff[idx].fp) {
        fclose(logff[idx].fp);
#ifdef WIN32
        CloseHandle(logff[idx].h);
#endif
        logff[idx].fp = NULL;
    }

    file = logff[idx].file;
    command = logff[idx].command;

    if (file) {
        free(file);
        if (command == file) {
            command = NULL;
        }
    }

    if (command) {
        free(command);
    }

    if (logff[idx].ffile) {
        free(logff[idx].ffile);
    }

    if (logff[idx].logformat) {
        free(logff[idx].logformat);
    }

    if (logff[idx].alias) {
        free(logff[idx].alias);
    }

    if (logff[idx].query) {
        free(logff[idx].query);
    }

    if (logff[idx].djb_program_name) {
        free(logff[idx].djb_program_name);
    }

    memset(&logff[idx], 0, sizeof(logreader));
}

/* Handle file management */
void LogCollectorStart()
{
    int i = 0, r = 0;
    int max_file = 0;
    int f_check = 0;
    time_t curr_time = 0;
    time_t last_bmk_flush = time(NULL);
    char keepalive[1024];


#ifndef WIN32
    int int_error = 0;
    struct timeval fp_timeout;
    /* To check for inode changes */
    struct stat tmp_stat;
#else
    BY_HANDLE_FILE_INFORMATION lpFileInformation;

    /* Check if we are on Windows Vista */
    checkVista();

    /* Read vista descriptions */
    if (isVista) {
        win_read_vista_sec();
    }
#endif

    debug1("%s: DEBUG: Entering LogCollectorStart().", ARGV0);

    /* Initialize each file and structure */
    for (i = 0;; i++) {
#ifndef WIN32
        if (logcollector_shutdown_requested()) {
            logcollector_bookmark_flush_all(i > 0 ? i - 1 : 0);
            DeletePID(ARGV0);
            exit(0);
        }
#endif
        if (logff[i].file == NULL) {
            break;
        }

        /* Remove duplicate entries */
        for (r = 0; r < i; r++) {
            if (logff[r].file && strcmp(logff[i].file, logff[r].file) == 0) {
                merror("%s: WARN: Duplicated log file given: '%s'.",
                       ARGV0, logff[i].file);
                clear_logreader_entry(i);
                break;
            }
        }

        if (logff[i].file == NULL) {
            /* Do nothing, duplicated entry */
        }

        else if (strcmp(logff[i].logformat, "eventlog") == 0) {
#ifdef WIN32

            verbose(READING_EVTLOG, ARGV0, logff[i].file);
            win_startel(logff[i].file);

#endif
            logff[i].file = NULL;
            logff[i].command = NULL;
            logff[i].fp = NULL;
            logff[i].ptr = NULL;
        }

        else if (strcmp(logff[i].logformat, "eventchannel") == 0) {
#ifdef WIN32

#ifdef EVENTCHANNEL_SUPPORT
            verbose(READING_EVTLOG, ARGV0, logff[i].file);
            win_start_event_channel(logff[i].file, logff[i].future, logff[i].query);
#else
            merror("%s: WARN: eventchannel not available on this version of OSSEC", ARGV0);
#endif

#endif

            logff[i].file = NULL;
            logff[i].command = NULL;
            logff[i].fp = NULL;
            logff[i].ptr = NULL;
        }

        else if (strcmp(logff[i].logformat, "command") == 0) {
            logff[i].file = NULL;
            logff[i].fp = NULL;
            logff[i].ptr = NULL;
            logff[i].size = (off_t)time(0);

            if (logff[i].command) {
                logff[i].read = read_command;

                verbose("%s: INFO: Monitoring output of command(%d): %s", ARGV0, logff[i].ign, logff[i].command);

                if (!logff[i].alias) {
                    os_strdup(logff[i].command, logff[i].alias);
                }
            } else {
                merror("%s: ERROR: Missing command argument. Ignoring it.",
                       ARGV0);
            }
        } else if (strcmp(logff[i].logformat, "full_command") == 0) {
            logff[i].file = NULL;
            logff[i].fp = NULL;
            logff[i].ptr = NULL;
            logff[i].size = (off_t)time(0);
            if (logff[i].command) {
                logff[i].read = read_fullcommand;

                verbose("%s: INFO: Monitoring full output of command(%d): %s", ARGV0, logff[i].ign, logff[i].command);

                if (!logff[i].alias) {
                    os_strdup(logff[i].command, logff[i].alias);
                }
            } else {
                merror("%s: ERROR: Missing command argument. Ignoring it.",
                       ARGV0);
            }
        }
        else if (strcmp(logff[i].logformat, "journald") == 0) {
#ifdef HAVE_SYSTEMD
            verbose(READING_JOURNAL, ARGV0, logff[i].file);
            logff[i].read = sd_read_journal;
#else
            merror("%s: WARN: journald not available on this version of OSSEC", ARGV0);
#endif
            logff[i].command = NULL;
            logff[i].fp = NULL;
            logff[i].ptr = NULL;
        }

        else {
            logff[i].command = NULL;

            /* Initialize the files */
            if (logff[i].ffile) {
                if (update_fname(i)) {
                    handle_file(i, 1, 1);
                } else {
                    ErrorExit(PARSE_ERROR, ARGV0, logff[i].ffile);
                }

            } else {
                handle_file(i, 1, 1);
            }

            verbose(READING_FILE, ARGV0, logff[i].file);

            /* Get the log type */
            if (strcmp("snort-full", logff[i].logformat) == 0) {
                logff[i].read = read_snortfull;
            }
#ifndef WIN32
            else if (strcmp("ossecalert", logff[i].logformat) == 0) {
                logff[i].read = read_ossecalert;
            }
#endif
            else if (strcmp("nmapg", logff[i].logformat) == 0) {
                logff[i].read = read_nmapg;
            } else if (strcmp("mysql_log", logff[i].logformat) == 0) {
                logff[i].read = read_mysql_log;
            } else if (strcmp("mssql_log", logff[i].logformat) == 0) {
                logff[i].read = read_mssql_log;
            } else if (strcmp("postgresql_log", logff[i].logformat) == 0) {
                logff[i].read = read_postgresql_log;
            } else if (strcmp("djb-multilog", logff[i].logformat) == 0) {
                if (!init_djbmultilog(i)) {
                    merror(INV_MULTILOG, ARGV0, logff[i].file);
                    if (logff[i].fp) {
                        fclose(logff[i].fp);
                        logff[i].fp = NULL;
                        logff[i].ptr = NULL;
                    }
                    logff[i].file = NULL;
                }
                logff[i].read = read_djbmultilog;
            } else if (logff[i].logformat[0] >= '0' && logff[i].logformat[0] <= '9') {
                logff[i].read = read_multiline;
            } else if (strcmp("audit", logff[i].logformat) == 0) {
                logff[i].read = read_audit;
            } else if (strcmp("modsec-audit", logff[i].logformat) == 0) {
                logff[i].read = read_modsec_audit;
            } else if (strcmp("multi-line_indented", logff[i].logformat) == 0) {
                logff[i].read = read_multiline_indented;
            } else {
                logff[i].read = read_syslog;
            }

            /* More tweaks for Windows. For some reason IIS places
             * some weird characters at the end of the files and getc
             * always returns 0 (even after clearerr).
             */
#ifdef WIN32
            if (logff[i].fp && !logff[i].bookmark_resumed) {
                logr_begin_read();
                logff[i].read(i, &r, 1);
            }
            logff[i].bookmark_resumed = 0;
#endif
        }

        if (logff[i].alias) {
            int ii = 0;
            while (logff[i].alias[ii] != '\0') {
                if (logff[i].alias[ii] == ':') {
                    logff[i].alias[ii] = '\\';
                }
                ii++;
            }
        }
    }

    /* Start up message */
    verbose(STARTUP_MSG, ARGV0, (int)getpid());

    max_file = i - 1;

    /* Cannot be zero */
    if (max_file < 0) {
        max_file = 0;
    }

    /* Daemon loop */
    while (1) {
#ifndef WIN32
        if (logcollector_shutdown_requested()) {
            logcollector_bookmark_flush_all(max_file);
            DeletePID(ARGV0);
            exit(0);
        }

        fp_timeout.tv_sec = loop_timeout;
        fp_timeout.tv_usec = 0;

        /* Wait for the select timeout */
        if ((r = select(0, NULL, NULL, NULL, &fp_timeout)) < 0) {
            if (logcollector_shutdown_requested()) {
                logcollector_bookmark_flush_all(max_file);
                DeletePID(ARGV0);
                exit(0);
            }
            merror(SELECT_ERROR, ARGV0, errno, strerror(errno));
            int_error++;

            if (int_error >= 5) {
                ErrorExit(SYSTEM_ERROR, ARGV0);
            }
            continue;
        }
#else

        /* Windows doesn't like select that way */
        sleep(loop_timeout + 2);

        /* Check for messages in the event viewer */
        win_readel();
#endif

        f_check++;

        /* Check which file is available */
        for (i = 0; i <= max_file; i++) {
#ifndef WIN32
            /* The inode behind the name is compared on every poll, not only
             * every VCHECK_FILES passes. A file rotated twice inside that
             * slower window was never opened (ANT-2026-TVEOTHXH).
             */
            logcollector_read_parked(i);
#endif
            /* Date-based names must rotate every poll (e.g. %M), not only
             * on the slower VCHECK_FILES pass.
             */
            if (logff[i].file && logff[i].ffile) {
                if (update_fname(i)) {
#ifndef WIN32
                    /* update_fname parked the old stream under the name
                     * it had before the date change. Read it once now;
                     * later polls read it at the top of the loop.
                     */
                    logcollector_read_parked(i);
#endif

                    /* A new name is a new file: the errors of the
                     * previous one do not count against it.
                     */
                    logff[i].ign = 0;
                    if (handle_file(i, 0, 1) < 0) {
                        logff[i].reopen_head = 1;
                    }
                } else if (!logff[i].fp && logff[i].ign < 999) {
                    /* The file is not open yet. Read from the start so the
                     * first lines of a newly created date file are kept.
                     * ign starts at 360 and climbs on failed opens, so it is
                     * not a sign the file was already read. ign == 999 is the
                     * open-attempt limit; do not open again after that.
                     * A read error that already has the file open reopens at
                     * the end in the ferror path.
                     */
                    handle_file(i, 0, 0);
                }
            }

#ifndef WIN32
            /* The new file could not be opened on the rotation poll.
             * Retry from the start. The generic retry further down seeks
             * to the end and would drop lines already written there.
             */
            if (!logff[i].fp && logff[i].reopen_head && logff[i].ign < 999) {
                if (handle_file(i, 0, 0) == 0) {
                    logff[i].reopen_head = 0;
                } else {
                    logff[i].ign++;
                }
            }
#endif
            if (!logff[i].fp) {
                /* Run periodic commands on the configured frequency, and poll
                 * any still-running command on every loop without double-spawning
                 * (ANT-2026-2AZ70DGC). */
                if (logff[i].read && logff[i].command) {
                    if (logff[i].ptr != NULL) {
                        logr_begin_read();
                        logff[i].read(i, &r, 0);
                    } else if (f_check % 2) {
                        curr_time = time(0);
                        if ((curr_time - logff[i].size) >= logff[i].ign) {
                            logff[i].size = curr_time;
                            logr_begin_read();
                            logff[i].read(i, &r, 0);
                        }
                    }
                }
#ifdef HAVE_SYSTEMD
                /* Journald is polled every loop; it is not a file or command. */
                else if (logff[i].read && logff[i].logformat &&
                         strcmp(logff[i].logformat, "journald") == 0) {
                    logr_begin_read();
                    logff[i].read(i, &r, 0);
                }
#endif
                continue;
            }

#ifndef WIN32
            if (logff[i].file && logff[i].fp &&
                    (!logff[i].logformat ||
                     strcmp(logff[i].logformat, "syslog-pipe") != 0)) {
                if (logcollector_name_replaced(i)) {
                    char msg_alert[512 + 1];

                    if (logcollector_park_stream(i)) {
                        snprintf(msg_alert, sizeof(msg_alert),
                                 "ossec: File rotated (inode changed): '%s'.",
                                 logff[i].file);
                        logcollector_queue_send(msg_alert, "ossec-logcollector");
                        logcollector_read_parked(i);
                        if (handle_file(i, 0, 1) < 0) {
                            logff[i].reopen_head = 1;
                        }
                    }
                } else if (logcollector_file_shrunk(i)) {
                    char msg_alert[512 + 1];

                    snprintf(msg_alert, sizeof(msg_alert),
                             "ossec: File size reduced (inode remained): '%s'.",
                             logff[i].file);
                    logcollector_queue_send(msg_alert, "ossec-logcollector");
                    fclose(logff[i].fp);
                    logff[i].fp = NULL;
                    if (handle_file(i, 0, 1) < 0) {
                        logff[i].reopen_head = 1;
                    }
                }
            }
            if (!logff[i].fp) {
                continue;
            }
#endif

            /* Windows with IIS logs is very strange.
             * For some reason it always returns 0 (not EOF)
             * the fgetc. To solve this problem, we always
             * pass it to the function pointer directly.
             */
#ifndef WIN32
            /* We check for the end of file. If is returns EOF,
             * we don't attempt to read it.
             */
            if ((r = fgetc(logff[i].fp)) == EOF) {
                clearerr(logff[i].fp);
                if (logff[i].file && stat(logff[i].file, &tmp_stat) == 0 &&
                    (tmp_stat.st_ino != logff[i].fd ||
                     tmp_stat.st_size < logff[i].size)) {
                    f_check = vcheck_files + 1;
                }
                continue;
            }

            /* If it is not EOF, we need to return the read character */
            ungetc(r, logff[i].fp);
#endif

            /* Finally, send to the function pointer to read it */
            logr_begin_read();
            logff[i].read(i, &r, 0);

            /* Check for error */
            if (!ferror(logff[i].fp)) {
                long pos;

                /* Clear EOF */
                clearerr(logff[i].fp);

                pos = ftell(logff[i].fp);
                if (pos >= 0 && (off_t)pos > logff[i].size) {
                    logff[i].size = (off_t)pos;
                }
                logcollector_bookmark_mark(i);

                /* Parsing error */
                if (r != 0) {
                    logff[i].ign++;
                }
            }
            /* If ferror is set */
            else {
                merror(FREAD_ERROR, ARGV0, logff[i].file, errno, strerror(errno));
#ifndef WIN32
                if (fseek(logff[i].fp, 0, SEEK_END) < 0)
#else
                if (1)
#endif
                {

#ifndef WIN32
                    merror(FSEEK_ERROR, ARGV0, logff[i].file, errno, strerror(errno));
#endif

                    /* Close the file */
                    if (logff[i].fp) {
                        fclose(logff[i].fp);
#ifdef WIN32
                        CloseHandle(logff[i].h);
#endif
                    }
                    logff[i].fp = NULL;


                    /* Try to open it again */
                    if (handle_file(i, 1, 1) != 0) {
                        logff[i].ign++;
                        continue;
                    }
#ifdef WIN32
                    if (!logff[i].bookmark_resumed) {
                        logr_begin_read();
                        logff[i].read(i, &r, 1);
                    }
                    logff[i].bookmark_resumed = 0;
#endif
                }
                /* Increase the error count  */
                logff[i].ign++;
                clearerr(logff[i].fp);
            }
        }

        /* Periodically persist dirty file bookmarks */
        curr_time = time(NULL);
        if (curr_time - last_bmk_flush >= 10) {
            logcollector_bookmark_flush_all(max_file);
            last_bmk_flush = curr_time;
        }

        /* Only check below if check > vcheck_files */
        if (f_check <= vcheck_files) {
            continue;
        }

        /* Send keep alive message */
        rand_keepalive_str(keepalive, 700);
        logcollector_queue_send(keepalive, "ossec-keepalive");

        /* Zero f_check */
        f_check = 0;

        /* Check if any file has been renamed/removed */
        for (i = 0; i <= max_file; i++) {
            /* These are the windows logs or ignored files */
            if (!logff[i].file) {
                continue;
            }

#ifdef HAVE_SYSTEMD
            /* Journald locations are unit names, not filesystem paths. */
            if (logff[i].logformat &&
                strcmp(logff[i].logformat, "journald") == 0) {
                continue;
            }
#endif

            /* Check for file change -- if the file is open already */
            if (logff[i].fp) {
#ifndef WIN32

                /* To help detect a file rollover, stat the name rather than
                 * the open descriptor: the latter would only report the old
                 * file when hardlinks are used (like alerts.log). The name
                 * must not be opened for this: a FIFO put in place of the
                 * log would block the whole daemon until it gets a writer.
                 */
                if (stat(logff[i].file, &tmp_stat) == -1) {
                    merror(FSTAT_ERROR, ARGV0, logff[i].file, errno, strerror(errno));
                    /* tmp_stat is shared across entries; do not run inode/size
                     * checks or the size update below with a stale result.
                     */
                    continue;
                }
#else
                HANDLE h1;

                if (os_win_network_path(logff[i].file)) {
                    /* fclose of the _fdopen'd FILE* closes this handle. */
                    fclose(logff[i].fp);
                    logff[i].fp = NULL;
                    logff[i].h = NULL;
                    merror(WIN_NETPATH, ARGV0, logff[i].file);
                    logff[i].ign = 999;
                    continue;
                }

                h1 = CreateFile(logff[i].file, GENERIC_READ,
                                FILE_SHARE_DELETE | FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
                if (h1 == INVALID_HANDLE_VALUE) {
                    fclose(logff[i].fp);
                    CloseHandle(logff[i].h);
                    logff[i].fp = NULL;
                    merror(FILE_ERROR, ARGV0, logff[i].file);
                } else if (GetFileInformationByHandle(h1, &lpFileInformation) == 0) {
                    fclose(logff[i].fp);
                    CloseHandle(logff[i].h);
                    CloseHandle(h1);
                    logff[i].fp = NULL;
                    merror(FILE_ERROR, ARGV0, logff[i].file);;
                }
#endif

#ifdef WIN32
                else if (logff[i].fd != WIN_FILE_INDEX(lpFileInformation))
#else
                else if (logff[i].fd != tmp_stat.st_ino)
#endif
                {
                    char msg_alert[512 + 1];

                    snprintf(msg_alert, 512, "ossec: File rotated (inode "
                             "changed): '%s'.",
                             logff[i].file);

                    /* Send message about log rotated */
                    logcollector_queue_send(msg_alert, "ossec-logcollector");

                    debug1("%s: DEBUG: File inode changed. %s",
                           ARGV0, logff[i].file);

#ifndef WIN32
                    if (!logcollector_park_stream(i)) {
                        continue;
                    }
                    logcollector_read_parked(i);
#else
                    fclose(logff[i].fp);
                    CloseHandle(logff[i].h);
                    CloseHandle(h1);
                    logff[i].fp = NULL;
#endif

                    /* File rotated: read from start */
                    if (handle_file(i, 0, 1) < 0) {
                        logff[i].reopen_head = 1;
                    }
                    continue;
                }
#ifdef WIN32
                else if (logff[i].size > WIN_FILE_SIZE(lpFileInformation))
#else
                else if (logff[i].size > tmp_stat.st_size)
#endif
                {
                    char msg_alert[512 + 1];

                    snprintf(msg_alert, 512, "ossec: File size reduced "
                             "(inode remained): '%s'.",
                             logff[i].file);

                    /* Send message about log rotated */
                    logcollector_queue_send(msg_alert, "ossec-logcollector");

                    debug1("%s: DEBUG: File size reduced. %s",
                           ARGV0, logff[i].file);

                    /* Get new file */
                    fclose(logff[i].fp);

#ifdef WIN32
                    CloseHandle(logff[i].h);
                    CloseHandle(h1);
#endif

                    logff[i].fp = NULL;

                    /* The file was truncated in place (logrotate
                     * copytruncate). Everything in it now was written
                     * after the truncation and is unread, so read it from
                     * the start like a rotated file above: seeking to the
                     * end would drop those lines.
                     */
                    handle_file(i, 0, 1);
                    continue;
                }
#ifdef WIN32
                else {
                    CloseHandle(h1);
                }
#endif
            }

            /* A date-based file that does not exist yet is not an error:
             * its first event creates it, and every poll (above) tries
             * to open it.
             */
            if (logff[i].ffile && !logff[i].fp) {
                continue;
            }

            /* Too many errors for the file */
            if (logff[i].ign > open_file_attempts) {
                /* 999 Maximum ignore */
                if (logff[i].ign == 999) {
                    continue;
                }

                merror(LOGC_FILE_ERROR, ARGV0, logff[i].file);
                if (logff[i].fp) {
                    fclose(logff[i].fp);
#ifdef WIN32
                    CloseHandle(logff[i].h);
#endif
                }

                logff[i].fp = NULL;

                /* If the file has a variable date, ignore it for today only */
                if (!logff[i].ffile) {
                    /* Variable log files should always be attempted
                     * to be open...
                     */
                    //logff[i].file = NULL;
                }
                logff[i].ign = 999;
                continue;
            }

            /* File not open */
            if (!logff[i].fp) {
                if (logff[i].ign >= 999) {
                    continue;
                } else {
                    /* Try for a few times to open the file */
                    if (handle_file(i, 1, 1) < 0) {
                        logff[i].ign++;
                    }
                    continue;
                }
            }

            /* Update file size */
#ifdef WIN32
            logff[i].size = WIN_FILE_SIZE(lpFileInformation);
#else
            logff[i].size = tmp_stat.st_size;
#endif
        }
    }
}

int update_fname(int i)
{
    struct tm *p;
    time_t __ctime = time(0);
    char lfile[OS_FLSIZE + 1];
    size_t ret;

    p = localtime(&__ctime);

    /* Recompute from the strftime template so %H/%M (and similar) rotate
     * when the expanded name changes — not only on day-of-month (#1954).
     */
    lfile[OS_FLSIZE] = '\0';
    ret = strftime(lfile, OS_FLSIZE, logff[i].ffile, p);
    if (ret == 0) {
        ErrorExit(PARSE_ERROR, ARGV0, logff[i].ffile);
    }

    /* Update the filename */
    if (strcmp(lfile, logff[i].file) != 0) {
        logcollector_read_remaining(i);

#ifndef WIN32
        /* Park while file still names the stream being replaced, so
         * lines read from it later keep that location. If an older
         * parked file still has unread lines, leave this name in place
         * and try again next poll.
         */
        if (!logcollector_park_stream(i)) {
            return (0);
        }
#else
        if (logff[i].fp) {
            fclose(logff[i].fp);
            CloseHandle(logff[i].h);
        }
        logff[i].fp = NULL;
#endif

        os_free(logff[i].file);

        os_strdup(lfile, logff[i].file);

        verbose(VAR_LOG_MON, ARGV0, logff[i].file);

        return (1);
    }

    return (0);
}

/* Raise the soft open-file limit so the files this process will keep
 * open, plus the queue, the log, and command pipes, fit. One wildcard is
 * already capped; several wildcard blocks can still pass that cap.
 */
void logcollector_raise_nofile(int nfiles)
{
#ifndef WIN32
    struct rlimit rl;
    rlim_t need;
    rlim_t hard;

    if (nfiles < 0) {
        nfiles = 0;
    }
    /* A rotated file keeps up to two extra descriptors until they go quiet. */
    need = (rlim_t)nfiles * 3 + 128;
    if (getrlimit(RLIMIT_NOFILE, &rl) < 0) {
        return;
    }
    if (rl.rlim_cur >= need) {
        return;
    }

    hard = rl.rlim_max;
    if (hard < need) {
        rl.rlim_max = need;
    }
    rl.rlim_cur = need;
    if (setrlimit(RLIMIT_NOFILE, &rl) == 0) {
        return;
    }

    /* Stay inside the hard limit this process is allowed to use. */
    if (getrlimit(RLIMIT_NOFILE, &rl) < 0) {
        return;
    }
    if (rl.rlim_cur < hard) {
        rl.rlim_cur = hard;
        if (setrlimit(RLIMIT_NOFILE, &rl) == 0) {
            return;
        }
    }
    merror("%s: WARN: Unable to raise the open-file limit to %llu (%s).",
           ARGV0, (unsigned long long)need, strerror(errno));
#else
    (void)nfiles;
#endif
}

/* Open, get the fileno, seek to the end and update mtime */
int handle_file(int i, int do_fseek, int do_log)
{
    int fd;
#ifndef WIN32
    struct stat stat_fd;
    /* Only a syslog-pipe entry may wait for the writer of a FIFO. */
    int is_pipe = (strcmp(logff[i].logformat, "syslog-pipe") == 0);
#endif

    /* We must be able to open the file, fseek and get the
     * time of change from it.
     */
#ifndef WIN32
    /* Non-pipe formats accept only a regular file, so a FIFO or device
     * planted in place of a log cannot stall the daemon in open() or steal
     * a controlling tty. syslog-pipe keeps a blocking open by design.
     * Both go through open_safelinks(): the daemon reads as root, so the
     * account that owns the log's directory must not choose a different
     * file by leaving a symbolic link (ANT-2026-7GFAZ6G7).
     */
    if (is_pipe) {
        int oflags = O_RDONLY;
#ifdef O_NOCTTY
        oflags |= O_NOCTTY;
#endif
        fd = open_safelinks(logff[i].file, oflags);
        logff[i].fp = NULL;
        if (fd >= 0 && os_pseudofs_fd(fd)) {
            close(fd);
            fd = -1;
            errno = EINVAL;
        }
        if (fd >= 0 && (logff[i].fp = fdopen(fd, "r")) == NULL) {
            close(fd);
        }
    } else {
        logff[i].fp = fopen_regular_safelinks(logff[i].file);
    }
    if (!logff[i].fp) {
        if (do_log == 1) {
            if (errno == ELOOP) {
                merror("%s: ERROR: Not following a symbolic link for '%s': "
                       "an account that does not own the target can change "
                       "the link.",
                       ARGV0, logff[i].file);
            } else if (!is_pipe && errno == EINVAL) {
                merror("%s: ERROR: Not a regular file, ignoring it: '%s' "
                       "(a FIFO needs log_format 'syslog-pipe').",
                       ARGV0, logff[i].file);
            } else {
                merror(FOPEN_ERROR, ARGV0, logff[i].file, errno, strerror(errno));
            }
        }
        return (-1);
    }
    /* Get inode number for fp */
    fd = fileno(logff[i].fp);
    if (fstat(fd, &stat_fd) == -1) {
        merror(FSTAT_ERROR, ARGV0, logff[i].file, errno, strerror(errno));
        fclose(logff[i].fp);
        logff[i].fp = NULL;
        return (-1);
    }

    logff[i].fd = stat_fd.st_ino;
    logff[i].size = (do_fseek == 1 && S_ISREG(stat_fd.st_mode)) ? stat_fd.st_size : 0;


#else
    BY_HANDLE_FILE_INFORMATION lpFileInformation;

    if (os_win_network_path(logff[i].file)) {
        if (do_log == 1) {
            merror(WIN_NETPATH, ARGV0, logff[i].file);
        }
        return (-1);
    }

    logff[i].fp = NULL;
    logff[i].h = CreateFile(logff[i].file, GENERIC_READ,
                            FILE_SHARE_DELETE | FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (logff[i].h == INVALID_HANDLE_VALUE) {
        if (do_log == 1) {
            merror(FOPEN_ERROR, ARGV0, logff[i].file, errno, strerror(errno));
        }
        return (-1);
    }
    fd = _open_osfhandle((long)logff[i].h, 0);
    if (fd == -1) {
        merror(FOPEN_ERROR, ARGV0, logff[i].file, errno, strerror(errno));
        CloseHandle(logff[i].h);
        return (-1);
    }
    logff[i].fp = _fdopen(fd, "r");
    if (logff[i].fp == NULL) {
        merror(FOPEN_ERROR, ARGV0, logff[i].file, errno, strerror(errno));
        CloseHandle(logff[i].h);
        return (-1);
    }


    /* On windows, we also need the real inode, which is the combination
     * of the index low + index high numbers.
     */
    if (GetFileInformationByHandle(logff[i].h, &lpFileInformation) == 0) {
        merror("%s: Unable to get file information by handle.", ARGV0);
        fclose(logff[i].fp);
        CloseHandle(logff[i].h);
        logff[i].fp = NULL;
        return (-1);
    }

    logff[i].fd = WIN_FILE_INDEX(lpFileInformation);
    logff[i].size = WIN_FILE_SIZE(lpFileInformation);

#endif

    /* Only seek the end of the file if set to (Windows and fseek causes some weird issues) */
    logff[i].bookmark_resumed = 0;
#ifndef WIN32
    if (do_fseek == 1 && S_ISREG(stat_fd.st_mode)) {
        int bmk_res = logcollector_bookmark_apply_on_open(
                          i, (int64_t)stat_fd.st_size, (uint64_t)logff[i].fd);
        if (bmk_res < 0) {
            fclose(logff[i].fp);
            logff[i].fp = NULL;
            return (-1);
        }
        if (bmk_res == 1) {
            logff[i].bookmark_resumed = 1;
        } else {
            if (fseek(logff[i].fp, 0, SEEK_END) < 0) {
                merror(FSEEK_ERROR, ARGV0, logff[i].file, errno, strerror(errno));
                fclose(logff[i].fp);
                logff[i].fp = NULL;
                return (-1);
            }
        }
    } else if (do_fseek == 0 && S_ISREG(stat_fd.st_mode)) {
        if (logcollector_bookmark_is_eligible(&logff[i])) {
            logff[i].bookmark_enabled = 1;
            logff[i].bookmark_dirty = 1;
        }
    }
#else
    if (do_fseek == 1) {
        int bmk_res = logcollector_bookmark_apply_on_open(
                          i, (int64_t)logff[i].size, (uint64_t)logff[i].fd);
        if (bmk_res < 0) {
            fclose(logff[i].fp);
            logff[i].fp = NULL;
            return (-1);
        }
        if (bmk_res == 1) {
            logff[i].bookmark_resumed = 1;
        }
    } else if (logcollector_bookmark_is_eligible(&logff[i])) {
        logff[i].bookmark_enabled = 1;
        logff[i].bookmark_dirty = 1;
    }
#endif

    /* Set ignore to zero; drop mid-line skip state — it applies only to the
     * previous open of this path (ANT-2026-RNCE3SO7). */
    logff[i].ign = 0;
    logff[i].reopen_head = 0;
    logff[i].skip_to_nl = 0;
    logff[i].ml_lines = 0;
    logff[i].ml_since = 0;
    return (0);
}

#ifdef WIN32

/* Remove newlines and replace tabs in the argument fields with spaces */
void win_format_event_string(char *string)
{
    if (string == NULL) {
        return;
    }

    while (*string != '\0') {
        if (*string == '\n' || *string == '\r' || *string == ':') {
            if (*string == '\n' || *string == '\r') {
                *string = ' ';
            }

            string++;

            while (*string == '\t') {
                *string = ' ';
                string++;
            }

            continue;
        }

        string++;
    }
}

#endif /* WIN32 */
