/* Copyright (C) 2009 Trend Micro Inc.
 * All rights reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#include "shared.h"
#include "maild.h"
#include "mail_utils.h"
#include "sms_queue.h"
#ifdef LIBGEOIP_ENABLED
#include "config/config.h"
#endif

/* Append formatted text to buf without overrunning buf_size or *space. */
static void mail_append(char *buf, size_t buf_size, size_t *space,
                        const char *fmt, ...)
{
    size_t used;
    size_t room;
    va_list args;
    int written;

    if (*space == 0 || buf_size == 0) {
        return;
    }

    used = strlen(buf);
    if (used >= buf_size - 1) {
        *space = 0;
        return;
    }

    room = buf_size - used;
    if (room - 1 > *space) {
        room = *space + 1;
    }

    va_start(args, fmt);
    written = vsnprintf(buf + used, room, fmt, args);
    va_end(args);

    if (written < 0) {
        return;
    }

    if ((size_t)written >= room) {
        buf[used] = '\0';
        *space = 0;
        return;
    }

    *space -= (size_t)written;
}


/* Receive a Message on the Mail queue */
MailMsg *OS_RecvMailQ(file_queue *fileq, struct tm *p, MailConfig *Mail)
{
    int i = 0, sms_set = 0, gran_n = 0;
    size_t body_size = OS_MAXSTR - 3;
    size_t log_size;
    char logs[OS_MAXSTR + 1];
    char extra_data[OS_MAXSTR + 1];
    char log_string[OS_MAXSTR / 4 + 1];
    char body[BODY_SIZE];
    char *subject_host;
#ifdef LIBGEOIP_ENABLED
    char geoip_msg_src[OS_SIZE_1024 + 1];
    char geoip_msg_dst[OS_SIZE_1024 + 1];
#endif

    MailMsg *mail;
    alert_data *al_data;

    /* Get message if available */
    al_data = Read_FileMon(fileq, p, mail_timeout);
    if (!al_data) {
        return (NULL);
    }

    /* If e-mail came correctly, generate the e-mail body/subject */
    os_calloc(1, sizeof(MailMsg), mail);
    os_calloc(MAIL_FOLDED_SIZE(BODY_SIZE), sizeof(char), mail->body);
    os_calloc(SUBJECT_SIZE, sizeof(char), mail->subject);

    /* Generate the logs */
    logs[0] = '\0';
    extra_data[0] = '\0';
    logs[OS_MAXSTR] = '\0';

    while (al_data->log[i]) {
        mail_append(logs, sizeof(logs), &body_size, "%s\r\n", al_data->log[i]);
        if (body_size == 0) {
            break;
        }
        i++;
    }

    if (al_data->old_md5) {
        mail_append(logs, sizeof(logs), &body_size, "Old md5sum was: %s\r\n",
                    al_data->old_md5);
    }
    if (al_data->new_md5) {
        mail_append(logs, sizeof(logs), &body_size, "New md5sum is : %s\r\n",
                    al_data->new_md5);
    }
    if (al_data->old_sha1) {
        mail_append(logs, sizeof(logs), &body_size, "Old sha1sum was: %s\r\n",
                    al_data->old_sha1);
    }
    if (al_data->new_sha1) {
        mail_append(logs, sizeof(logs), &body_size, "New sha1sum is : %s\r\n",
                    al_data->new_sha1);
    }
    if (al_data->perm_chg) {
        mail_append(logs, sizeof(logs), &body_size, "Permission change: %s\r\n",
                    al_data->perm_chg);
    }


    /* EXTRA DATA */
    if (al_data->srcip) {
        log_size = snprintf(log_string, sizeof(log_string) - 1, "Src IP: %s\r\n", al_data->srcip );
        if (body_size > log_size) {
            mail_append(extra_data, sizeof(extra_data), &body_size, "%s", log_string);
        }
    }
    if (al_data->dstip) {
        log_size = snprintf(log_string, sizeof(log_string) - 1, "Dst IP: %s\r\n", al_data->dstip );
        if (body_size > log_size) {
            mail_append(extra_data, sizeof(extra_data), &body_size, "%s", log_string);
        }
    }
    if (al_data->user) {
        log_size = snprintf(log_string, sizeof(log_string) - 1, "User: %s\r\n", al_data->user );
        if (body_size > log_size) {
            mail_append(extra_data, sizeof(extra_data), &body_size, "%s", log_string);
        }
    }

    /* Subject: authenticated agent part of "hostname->(agent) addr->file",
     * or hostname part of non-agent "hostname->location" (ANT-2026-AG6WLF3P). */
    {
        char *subject_loc = mail_subject_start(al_data->location);

        subject_host = mail_subject_host_cut(subject_loc);

        /* We have two subject options - full and normal */
        if (Mail->subject_full == 0) {
            /* Option for a clean full subject (without ossec in the name) */
#ifdef CLEANFULL
            snprintf(mail->subject, SUBJECT_SIZE - 1, MAIL_SUBJECT_FULL2,
                     al_data->level,
                     al_data->comment,
                     subject_loc);
#else
            snprintf(mail->subject, SUBJECT_SIZE - 1, MAIL_SUBJECT_FULL,
                     subject_loc,
                     al_data->level,
                     al_data->comment);
#endif
        } else {
            snprintf(mail->subject, SUBJECT_SIZE - 1, MAIL_SUBJECT,
                     subject_loc,
                     al_data->level);
        }

        /* Fix subject back */
        mail_subject_host_restore(subject_host);
    }

#ifdef LIBGEOIP_ENABLED
    /* Get GeoIP information */
    if (Mail->geoip) {
        if (al_data->srcgeoip) {
            snprintf(geoip_msg_src, OS_SIZE_1024, "Src Location: %s\r\n", al_data->srcgeoip);
        } else {
            geoip_msg_src[0] = '\0';
        }
        if (al_data->dstgeoip) {
            snprintf(geoip_msg_dst, OS_SIZE_1024, "Dst Location: %s\r\n", al_data->dstgeoip);
        } else {
            geoip_msg_dst[0] = '\0';
        }
    } else {
        geoip_msg_src[0] = '\0';
        geoip_msg_dst[0] = '\0';
    }
#endif

    /* Body */
#ifdef LIBGEOIP_ENABLED
    snprintf(body, BODY_SIZE - 1, MAIL_BODY,
             al_data->date,
             al_data->location,
             al_data->rule,
             al_data->level,
             al_data->comment,
             geoip_msg_src,
             geoip_msg_dst,
             extra_data,
             logs);
#else
    snprintf(body, BODY_SIZE - 1, MAIL_BODY,
             al_data->date,
             al_data->location,
             al_data->rule,
             al_data->level,
             al_data->comment,
             extra_data,
             logs);
#endif
    /* Fold lines over MAIL_BODY_LINE_MAX octets so relays enforcing RFC 5321
     * 998-octet limits accept grouped alert mails across SMTP, sendmail, and curl.
     */
    mail_fold_body_lines(body, mail->body, MAIL_FOLDED_SIZE(BODY_SIZE));
    debug2("OS_RecvMailQ: mail->body[%s]", mail->body);

    mail->level = al_data->level;

    os_mutex_lock(&mail_send_mu);
    Mail->priority = 0;

    /* Check for granular email configs. What matched is kept with the alert:
     * the alerts it is grouped with must not reach its recipients.
     */
    if (Mail->gran_to) {
        while (Mail->gran_to[gran_n] != NULL) {
            gran_n++;
        }
        os_calloc(gran_n + 1, sizeof(int), mail->gran_set);

        i = 0;
        while (Mail->gran_to[i] != NULL) {
            int gr_set = 0;

            /* Look if location is set */
            if (Mail->gran_location[i]) {
                if (OSMatch_Execute(al_data->location,
                                    strlen(al_data->location),
                                    Mail->gran_location[i])) {
                    gr_set = 1;
                } else {
                    i++;
                    continue;
                }
            }

            /* Look for the level */
            if (Mail->gran_level[i]) {
                if (al_data->level >= Mail->gran_level[i]) {
                    gr_set = 1;
                } else {
                    i++;
                    continue;
                }
            }

            /* Look for rule id */
            if (Mail->gran_id[i]) {
                int id_i = 0;
                while (Mail->gran_id[i][id_i] != 0) {
                    if (Mail->gran_id[i][id_i] == al_data->rule) {
                        break;
                    }
                    id_i++;
                }

                /* If we found, id is going to be a valid rule */
                if (Mail->gran_id[i][id_i]) {
                    gr_set = 1;
                } else {
                    i++;
                    continue;
                }
            }

            /* Look for the group */
            if (Mail->gran_group[i]) {
                if (al_data->group &&
                        OSMatch_Execute(al_data->group,
                                        strlen(al_data->group),
                                        Mail->gran_group[i])) {
                    gr_set = 1;
                } else {
                    i++;
                    continue;
                }
            }

            /* If we got here, everything matched. Set this e-mail to be used. */
            if (gr_set) {
                if (Mail->gran_format[i] == SMS_FORMAT) {
                    mail->gran_set[i] = SMS_FORMAT;

                    /* Set the SMS flag */
                    sms_set = 1;
                } else {
                    /* Options */
                    if (Mail->gran_format[i] == FORWARD_NOW) {
                        Mail->priority = 1;
                    } else if (Mail->gran_format[i] == DONOTGROUP) {
                        Mail->priority = DONOTGROUP;
                    }
                    mail->gran_set[i] = FULL_FORMAT;
                }
            }
            i++;
        }
    }

    os_mutex_unlock(&mail_send_mu);

    /* If SMS is set, create the SMS output */
    if (sms_set) {
        MailMsg *msg_sms_tmp;

        /* Allocate memory for SMS */
        os_calloc(1, sizeof(MailMsg), msg_sms_tmp);
        os_calloc(BODY_SIZE, sizeof(char), msg_sms_tmp->body);
        os_calloc(SUBJECT_SIZE, sizeof(char), msg_sms_tmp->subject);

        /* The SMS recipients are the SMS_FORMAT marks of this alert */
        os_calloc(gran_n + 1, sizeof(int), msg_sms_tmp->gran_set);
        memcpy(msg_sms_tmp->gran_set, mail->gran_set, gran_n * sizeof(int));

        snprintf(msg_sms_tmp->subject, SUBJECT_SIZE - 1, SMS_SUBJECT,
                 al_data->level,
                 al_data->rule,
                 al_data->comment);


        strncpy(msg_sms_tmp->body, logs, 128);
        msg_sms_tmp->body[127] = '\0';
        OS_SmsEnqueue(msg_sms_tmp);
    }

    /* Clear the memory */
    FreeAlertData(al_data);

    return (mail);
}

