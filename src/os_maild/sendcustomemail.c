/* Copyright (C) 2009 Trend Micro Inc.
 * All rights reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

/* Basic e-mailing operations */

#include "shared.h"
#include "os_net/os_net.h"
#include "mail_utils.h"

/* Return codes (from SMTP server) */
#define VALIDBANNER     "220"
#define VALIDMAIL       "250"
#define VALIDDATA       "354"

/* Default values used to connect */
#define SMTP_DEFAULT_PORT   "25"
#define SMTP_IO_TIMEOUT_SEC 60      /* Max wait for one SMTP reply or write */
#define HELOMSG             "Helo notify.ossec.net\r\n"
#define MAILFROM            "Mail From: <%s>\r\n"
#define RCPTTO              "Rcpt To: <%s>\r\n"
#define DATAMSG             "DATA\r\n"
#define FROM                "From: OSSEC HIDS <%s>\r\n"
#define REPLYTO             "Reply-To: OSSEC HIDS <%s>\r\n"
#define TO                  "To: <%s>\r\n"
#define CC                  "Cc: <%s>\r\n"
#define SUBJECT             "Subject: %s\r\n"
#define ENDHEADER           "\r\n"
#define ENDDATA             "\r\n.\r\n"
#define QUITMSG             "QUIT\r\n"
#define XHEADER             "X-IDS-OSSEC: %s\r\n"

/* Error messages - Can be translated */
#define INTERNAL_ERROR  "os_maild (1760): ERROR: Memory/configuration error"
#define BANNER_ERROR    "os_sendmail(1762): WARN: Banner not received from server"
#define HELO_ERROR      "os_sendmail(1763): WARN: Hello not accepted by server"
#define FROM_ERROR      "os_sendmail(1764): WARN: Mail from not accepted by server"
#define TO_ERROR        "os_sendmail(1765): WARN: RCPT TO not accepted by server - '%s'."
#define DATA_ERROR      "os_sendmail(1766): WARN: DATA not accepted by server"
#define END_DATA_ERROR  "os_sendmail(1767): WARN: End of DATA not accepted by server"

#define MAIL_DEBUG_FLAG     0
#define MAIL_DEBUG(x,y,z) if(MAIL_DEBUG_FLAG) merror(x,y,z)


int OS_SendCustomEmail(char **to, char *subject, char *smtpserver, char *from, char *replyto, char *idsname, char *fname, const struct tm *p)
{
    FILE *sendmail = NULL;
    int socket = -1, i = 0;
    int line_start;
    char *msg;
    char snd_msg[128];
    char buffer[2049];
    char cc_addrs[MAIL_CC_VALUE_MAX + 1];
    char cc_hdr[MAIL_HEADER_LINE_MAX + 3];
    char safe_addr[256];

    buffer[2048] = '\0';
    cc_addrs[0] = '\0';

    if (!to || !to[0] || !smtpserver || !from) {
        return (OS_INVALID);
    }

    /* Finalize Cc before any RCPT TO (envelope/header must match). */
    if (to[1]) {
        i = 1;
        while (to[i] != NULL) {
            if (mail_address_has_crlf(to[i])) {
                merror("%s: Skipping recipient with CR/LF in address (SMTP injection risk).",
                       ARGV0);
                i++;
                continue;
            }

            mail_sanitize_header_value(to[i], safe_addr, sizeof(safe_addr));
            if (safe_addr[0] == '\0') {
                i++;
                continue;
            }

            if (mail_append_address(cc_addrs, sizeof(cc_addrs), safe_addr) != 0) {
                merror("%s: Cc header buffer full; refusing truncated recipient set.",
                       ARGV0);
                return (OS_INVALID);
            }
            i++;
        }
    }

    i = 0;

    if (smtpserver[0] == '/') {
        sendmail = popen(smtpserver, "w");
        if (!sendmail) {
            return (OS_INVALID);
        }
    } else {
        /* Connect to the SMTP server */
        socket = OS_ConnectTCP(SMTP_DEFAULT_PORT, smtpserver);
        if (socket < 0) {
            return (socket);
        }

        /* Do not wait forever on a relay that accepts and then stays silent */
        if (OS_SetSocketTimeout(socket, SMTP_IO_TIMEOUT_SEC) < 0) {
            merror("%s: ERROR: Unable to set SMTP socket timeout: %s",
                   ARGV0, strerror(errno));
            close(socket);
            return (OS_INVALID);
        }

        /* Receive the banner */
        msg = OS_RecvTCP(socket, OS_SIZE_1024);
        if ((msg == NULL) || (!OS_Match(VALIDBANNER, msg))) {
            merror(BANNER_ERROR);
            if (msg) {
                free(msg);
            }
            close(socket);
            return (OS_INVALID);
        }
        MAIL_DEBUG("DEBUG: Received banner: '%s' %s", msg, "");
        free(msg);

        /* Send HELO message */
        OS_SendTCP(socket, HELOMSG);
        msg = OS_RecvTCP(socket, OS_SIZE_1024);
        if ((msg == NULL) || (!OS_Match(VALIDMAIL, msg))) {
            if (msg) {
                /* In some cases (with virus scans in the middle)
                 * we may get two banners. Check for that in here.
                 */
                if (OS_Match(VALIDBANNER, msg)) {
                    free(msg);

                    /* Try again */
                    msg = OS_RecvTCP(socket, OS_SIZE_1024);
                    if ((msg == NULL) || (!OS_Match(VALIDMAIL, msg))) {
                        merror("%s:%s", HELO_ERROR, msg != NULL ? msg : "null");
                        if (msg) {
                            free(msg);
                        }
                        close(socket);
                        return (OS_INVALID);
                    }
                } else {
                    merror("%s:%s", HELO_ERROR, msg);
                    free(msg);
                    close(socket);
                    return (OS_INVALID);
                }
            } else {
                merror("%s:%s", HELO_ERROR, "null");
                close(socket);
                return (OS_INVALID);
            }
        }

        MAIL_DEBUG("DEBUG: Sent '%s', received: '%s'", HELOMSG, msg);
        free(msg);

        /* Build "Mail from" msg */
        memset(snd_msg, '\0', 128);
        snprintf(snd_msg, 127, MAILFROM, from);
        OS_SendTCP(socket, snd_msg);
        msg = OS_RecvTCP(socket, OS_SIZE_1024);
        if ((msg == NULL) || (!OS_Match(VALIDMAIL, msg))) {
            merror(FROM_ERROR);
            if (msg) {
                free(msg);
            }
            close(socket);
            return (OS_INVALID);
        }
        MAIL_DEBUG("DEBUG: Sent '%s', received: '%s'", snd_msg, msg);
        free(msg);

        /* Build "RCPT TO" msg — skip CR/LF addresses already excluded from Cc. */
        while (to[i]) {
            if (mail_address_has_crlf(to[i])) {
                i++;
                continue;
            }
            memset(snd_msg, '\0', 128);
            snprintf(snd_msg, 127, RCPTTO, to[i]);
            OS_SendTCP(socket, snd_msg);
            msg = OS_RecvTCP(socket, OS_SIZE_1024);
            if ((msg == NULL) || (!OS_Match(VALIDMAIL, msg))) {
                merror(TO_ERROR, to[i]);
                if (msg) {
                    free(msg);
                }
                close(socket);
                return (OS_INVALID);
            }
            MAIL_DEBUG("DEBUG: Sent '%s', received: '%s'", snd_msg, msg);
            free(msg);

            i++;
        }

        /* Send the "DATA" msg */
        OS_SendTCP(socket, DATAMSG);
        msg = OS_RecvTCP(socket, OS_SIZE_1024);
        if ((msg == NULL) || (!OS_Match(VALIDDATA, msg))) {
            merror(DATA_ERROR);
            if (msg) {
                free(msg);
            }
            close(socket);
            return (OS_INVALID);
        }
        MAIL_DEBUG("DEBUG: Sent '%s', received: '%s'", DATAMSG, msg);
        free(msg);
    }

    /* Build "From" and "To" in the e-mail header */
    memset(snd_msg, '\0', 128);
    snprintf(snd_msg, 127, TO, to[0]);

    if (sendmail) {
        fprintf(sendmail, "%s", snd_msg);
    } else {
        OS_SendTCP(socket, snd_msg);
    }

    memset(snd_msg, '\0', 128);
    snprintf(snd_msg, 127, FROM, from);

    if (sendmail) {
        fprintf(sendmail, "%s", snd_msg);
    } else {
        OS_SendTCP(socket, snd_msg);
    }

    if (replyto) {
        memset(snd_msg, '\0', 128);
        snprintf(snd_msg, 127, REPLYTO, replyto);
        if(sendmail) {
            fprintf(sendmail, "%s", snd_msg);
        } else {
            OS_SendTCP(socket, snd_msg);
        }
    }

    /* Emit the Cc: set finalized before RCPT TO. */
    if (cc_addrs[0] != '\0') {
        int n = snprintf(cc_hdr, sizeof(cc_hdr), "Cc: %s\r\n", cc_addrs);
        if (n < 0 || (size_t)n >= sizeof(cc_hdr) || n > MAIL_HEADER_LINE_MAX + 2) {
            merror("%s: Cc header truncated; refusing send.", ARGV0);
            if (sendmail) {
                pclose(sendmail);
            } else if (socket >= 0) {
                close(socket);
            }
            return (OS_INVALID);
        } else if (sendmail) {
            fprintf(sendmail, "%s", cc_hdr);
        } else {
            OS_SendTCP(socket, cc_hdr);
        }
    }

    /* Send date */
    memset(snd_msg, '\0', 128);

    /* Solaris doesn't have the "%z", so we set the timezone to 0 */
#ifdef SOLARIS
    strftime(snd_msg, 127, "Date: %a, %d %b %Y %T -0000\r\n", p);
#else
    strftime(snd_msg, 127, "Date: %a, %d %b %Y %T %z\r\n", p);
#endif

    if (sendmail) {
        fprintf(sendmail, "%s", snd_msg);
    } else {
        OS_SendTCP(socket, snd_msg);
    }

    if (idsname) {
        /* Send server name header */
        memset(snd_msg, '\0', 128);
        snprintf(snd_msg, 127, XHEADER, idsname);

        if (sendmail) {
            fprintf(sendmail, "%s", snd_msg);
        } else {
            OS_SendTCP(socket, snd_msg);
        }
    }

    /* Send subject (dedicated buffer so 116+ char subjects keep CRLF,
     * ANT-2026-ZXG2POO3). */
    {
        char safe_subj[256];
        char subject_hdr[sizeof(SUBJECT) + sizeof(safe_subj)];
        size_t i = 0, j = 0;

        if (subject) {
            while (subject[i] != '\0' && j < sizeof(safe_subj) - 1) {
                if (subject[i] != '\r' && subject[i] != '\n') {
                    safe_subj[j++] = subject[i];
                }
                i++;
            }
        }
        safe_subj[j] = '\0';
        snprintf(subject_hdr, sizeof(subject_hdr), SUBJECT, safe_subj);

        if (sendmail) {
            fprintf(sendmail, "%s", subject_hdr);
            fprintf(sendmail, ENDHEADER);
        } else {
            OS_SendTCP(socket, subject_hdr);
            OS_SendTCP(socket, ENDHEADER);
        }
    }

    /* Send body */
    FILE *fp;
    fp = fopen(fname, "r");
    if(!fp) {
        merror("%s: ERROR: Cannot open %s: %s", __local_name, fname, strerror(errno));
        if(socket >= 0) {
            close(socket);
        }
        if(sendmail) {
            pclose(sendmail);
        }
        return(1);
    }


    struct stat sb;
    int sr;
    sr = stat(fname, &sb);
    if(sr < 0) {
        merror("Cannot stat %s: %s", fname, strerror(errno));
    }
    if(sb.st_size == 0) {
        merror("Report is empty");
        if(socket >= 0) {
            close(socket);
        }
        if(sendmail) {
            pclose(sendmail);
        }
        if(fp) {
            fclose(fp);
        }
        return(0);
    }
    /* No line of the report may be taken for the end of the message: SMTP
     * wants a leading dot doubled (RFC 5321 4.5.2); a sendmail-like program
     * stops at a line holding only a dot unless run with -i. fgets() may
     * split a long line, so carry the line start across chunks.
     * Fold lines exceeding MAIL_BODY_LINE_MAX octets (ANT-2026-QDLTHEIB). */
    line_start = 1;
    while (fgets(buffer, line_start ? MAIL_BODY_LINE_MAX + 1 : MAIL_BODY_LINE_MAX,
                 fp) != NULL) {
        if (!line_start && buffer[0] != '\n' &&
            !(buffer[0] == '\r' && buffer[1] == '\n')) {
            if (sendmail) {
                fprintf(sendmail, "\r\n ");
            } else {
                OS_SendTCP(socket, "\r\n ");
            }
        }
        if (sendmail) {
            if (line_start && buffer[0] == '.' &&
                (buffer[1] == '\r' || buffer[1] == '\n' || buffer[1] == '\0')) {
                fprintf(sendmail, ". %s", buffer + 1);
            } else {
                fprintf(sendmail, "%s", buffer);
            }
        } else {
            if (line_start && buffer[0] == '.') {
                OS_SendTCP(socket, ".");
            }
            OS_SendTCP(socket, buffer);
        }
        line_start = (strchr(buffer, '\n') != NULL);
    }
    fclose(fp);

    if (sendmail) {
        if (pclose(sendmail) == -1) {
            merror(WAITPID_ERROR, ARGV0, errno, strerror(errno));
        }
    } else {
        /* Send end of data \r\n.\r\n */
        OS_SendTCP(socket, ENDDATA);
        msg = OS_RecvTCP(socket, OS_SIZE_1024);

        /* Check msg, since it may be null */
        if (msg) {
            free(msg);
        }

        /* Quit and close socket */
        OS_SendTCP(socket, QUITMSG);
        msg = OS_RecvTCP(socket, OS_SIZE_1024);

        if (msg) {
            free(msg);
        }

        close(socket);
    }

    memset_secure(snd_msg, '\0', 128);
    return (0);
}

