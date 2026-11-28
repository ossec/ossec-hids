/* Copyright (C) 2009 Trend Micro Inc.
 * All rights reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "../plugin_decoders.h"

#include "shared.h"
#include "eventinfo.h"

/* Regex to extract the priority and event id */
#define SONICWALL_REGID  "pri=(\\d) c=(\\d+) m=(\\d+) "

/* Regex to extract the srcip and dst ip */
#define SONICWALL_REGEX "src=(\\d+.\\d+.\\d+.\\d+):(\\d+):\\S+ " \
                        "dst=(\\d+.\\d+.\\d+.\\d+):(\\d+):"

/* Regex for the web proxy messages */
#define SONICWALL_PROXY "result=(\\d+) dstname=(\\S+) arg=(\\S+)$"

/* Global variables -- compiled once at init and only read afterwards.
 * The decode threads share them, so the captures of OSRegex_Execute()
 * must be taken from decoder_regex_substrings() (the thread match),
 * never from the OSRegex itself.
 */
static OSRegex *__sonic_regex_prid = NULL;
static OSRegex *__sonic_regex_sdip = NULL;
static OSRegex *__sonic_regex_prox = NULL;

/* Copies of the decoder entry, one per event type (see below) */
typedef struct _sonic_decoder {
    const OSDecoderInfo *origin;
    OSDecoderInfo info;
    struct _sonic_decoder *next;
} sonic_decoder;

static sonic_decoder *__sonic_decoders = NULL;
static pthread_mutex_t __sonic_decoders_mutex = PTHREAD_MUTEX_INITIALIZER;


void *SonicWall_Decoder_Init()
{
    debug1("%s: Initializing SonicWall decoder..", ARGV0);

    /* Allocate memory */
    os_calloc(1, sizeof(OSRegex), __sonic_regex_sdip);
    os_calloc(1, sizeof(OSRegex), __sonic_regex_prid);
    os_calloc(1, sizeof(OSRegex), __sonic_regex_prox);

    /* Compile our regexes */
    if (!OSRegex_Compile(SONICWALL_REGEX, __sonic_regex_sdip, OS_RETURN_SUBSTRING)) {
        merror(REGEX_COMPILE, ARGV0, SONICWALL_REGEX, __sonic_regex_sdip->error);
        return (0);
    }
    if (!OSRegex_Compile(SONICWALL_REGID, __sonic_regex_prid, OS_RETURN_SUBSTRING)) {
        merror(REGEX_COMPILE, ARGV0, SONICWALL_REGID, __sonic_regex_prid->error);
        return (0);
    }
    if (!OSRegex_Compile(SONICWALL_PROXY, __sonic_regex_prox, OS_RETURN_SUBSTRING)) {
        merror(REGEX_COMPILE, ARGV0, SONICWALL_PROXY, __sonic_regex_prox->error);
        return (0);
    }

    /* We must have the sub_strings to retrieve the nodes */
    if (!__sonic_regex_sdip->sub_strings) {
        merror(REGEX_SUBS, ARGV0, SONICWALL_REGEX);
        return (0);
    }
    if (!__sonic_regex_prid->sub_strings) {
        merror(REGEX_SUBS, ARGV0, SONICWALL_REGID);
        return (0);
    }
    if (!__sonic_regex_prox->sub_strings) {
        merror(REGEX_SUBS, ARGV0, SONICWALL_PROXY);
        return (0);
    }

    /* There is nothing else to do over here */
    return (NULL);
}

/* The event type (IDS, FIREWALL, SQUID or SYSLOG) is chosen per event, but
 * lf->decoder_info points at the one decoder entry shared with every other
 * event still in the pipeline, and the rule matching threads read its type
 * later. Instead of writing to it, point the event at a copy of the entry
 * that carries the given type. The copies are created on first use and
 * live until exit, like the decoder entries themselves.
 */
static OSDecoderInfo *SonicWall_Decoder_Type(const OSDecoderInfo *origin, u_int8_t type)
{
    sonic_decoder *node;

    if (!origin) {
        return (NULL);
    }

    os_mutex_lock(&__sonic_decoders_mutex);

    for (node = __sonic_decoders; node; node = node->next) {
        if (node->origin == origin && node->info.type == type) {
            break;
        }
    }

    if (!node) {
        os_calloc(1, sizeof(sonic_decoder), node);
        node->origin = origin;
        node->info = *origin;
        node->info.type = type;
        node->next = __sonic_decoders;
        __sonic_decoders = node;
    }

    os_mutex_unlock(&__sonic_decoders_mutex);

    return (&node->info);
}

/* SonicWall decoder
 * Will extract the id, severity, action, srcip, dstip, protocol,srcport,dstport
 * severity will be extracted as status.
 * Examples:
 * Jan  3 13:45:36 192.168.5.1 id=firewall sn=000SERIAL time="2007-01-03 14:48:06" fw=1.1.1.1 pri=6 c=262144 m=98 msg="Connection Opened" n=23419 src=2.2.2.2:36701:WAN dst=1.1.1.1:50000:WAN proto=tcp/50000
 * Jan  3 13:45:36 192.168.5.1 id=firewall sn=000SERIAL time="2007-01-03 14:48:07" fw=1.1.1.1 pri=1 c=32 m=30 msg="Administrator login denied due to bad credentials" n=7 src=2.2.2.2:36701:WAN dst=1.1.1.1:50000:WAN
 */
void *SonicWall_Decoder_Exec(Eventinfo *lf)
{
    int i = 0;
    char category[8];
    const char *tmp_str = NULL;
    char **sub_strings;
    const OSDecoderInfo *decoder;

    if (!lf || !lf->decoder_info) {
        return (NULL);
    }
    decoder = lf->decoder_info;

    /* Zero category */
    category[0] = '\0';
    lf->decoder_info = SonicWall_Decoder_Type(decoder, SYSLOG);

    /* First run regex to extract the severity, cat and id */
    if (!(tmp_str = OSRegex_Execute(lf->log, __sonic_regex_prid))) {
        return (NULL);
    }
    sub_strings = decoder_regex_substrings(__sonic_regex_prid);

    /* Get severity, id and category */
    if (sub_strings[0] &&
            sub_strings[1] &&
            sub_strings[2]) {
        lf->status = sub_strings[0];
        lf->id = sub_strings[2];

        /* Get category */
        strncpy(category, sub_strings[1], 7);

        /* Clear all substrings */
        sub_strings[0] = NULL;
        sub_strings[2] = NULL;

        free(sub_strings[1]);
        sub_strings[1] = NULL;
    } else {
        i = 0;
        while (sub_strings[i]) {
            free(sub_strings[i]);
            sub_strings[i] = NULL;
            i++;
        }

        return (NULL);
    }

    /* Get ips and ports */
    if (!(tmp_str = OSRegex_Execute(tmp_str, __sonic_regex_sdip))) {
        return (NULL);
    }
    sub_strings = decoder_regex_substrings(__sonic_regex_sdip);

    if (sub_strings[0] &&
            sub_strings[1] &&
            sub_strings[2] &&
            sub_strings[3]) {
        /* Set all the values */
        lf->srcip = sub_strings[0];
        lf->srcport = sub_strings[1];
        lf->dstip = sub_strings[2];
        lf->dstport = sub_strings[3];

        /* Clear substrings */
        sub_strings[0] = NULL;
        sub_strings[1] = NULL;
        sub_strings[2] = NULL;
        sub_strings[3] = NULL;

        /* Look for protocol */
        tmp_str = strchr(tmp_str, ' ');
        if (tmp_str) {
            tmp_str++;
            if (strncmp(tmp_str, "proto=", 6) == 0) {
                char *proto = NULL;

                i = 0;
                tmp_str += 6;

                /* Allocate memory for the protocol */
                os_calloc(8, sizeof(char), proto);
                while (isValidChar(*tmp_str) && (*tmp_str != '/')) {
                    proto[i] = *tmp_str;
                    i++;
                    tmp_str++;

                    if (i >= 6) {
                        break;
                    }
                }

                /* Set protocol to event info structure */
                lf->protocol = proto;
            }
        }
    } else {
        i = 0;
        while (sub_strings[i]) {
            free(sub_strings[i]);
            sub_strings[i] = 0;
            i++;
        }

        return (NULL);
    }

    /* Set the category/action based on the id */

    /* IDS event */
    if (strcmp(category, "32") == 0) {
        lf->decoder_info = SonicWall_Decoder_Type(decoder, IDS);
    }

    /* Firewall connection opened */
    else if ((strcmp(lf->id, "98") == 0) ||
             (strcmp(lf->id, "597") == 0) ||
             (strcmp(lf->id, "598") == 0)) {
        lf->decoder_info = SonicWall_Decoder_Type(decoder, FIREWALL);
        os_strdup("pass", lf->action);
    }

    /* Firewall connection dropped */
    else if ((strcmp(lf->id, "38") == 0) ||
             (strcmp(lf->id, "36") == 0) ||
             (strcmp(lf->id, "173") == 0) ||
             (strcmp(lf->id, "174") == 0) ||
             (strcmp(lf->id, "37") == 0)) {
        lf->decoder_info = SonicWall_Decoder_Type(decoder, FIREWALL);
        os_strdup("drop", lf->action);
    }

    /* Firewall connection closed */
    else if (strcmp(lf->id, "537") == 0) {
        lf->decoder_info = SonicWall_Decoder_Type(decoder, FIREWALL);
        os_strdup("close", lf->action);
    }

    /* Proxy msg */
    else if (strcmp(lf->id, "97") == 0) {
        lf->decoder_info = SonicWall_Decoder_Type(decoder, SQUID);

        /* Check if tmp_str is valid */
        if (!tmp_str) {
            return (NULL);
        }

        /* First run regex to extract the severity and id */
        if (!OSRegex_Execute(tmp_str, __sonic_regex_prox)) {
            return (NULL);
        }
        sub_strings = decoder_regex_substrings(__sonic_regex_prox);

        /* Get HTTP responde code as id */
        if (sub_strings[0]) {
            free(lf->id);
            lf->id = sub_strings[0];
            sub_strings[0] = NULL;
        } else {
            return (NULL);
        }

        /* Get HTTP page */
        if (sub_strings[1] &&
                sub_strings[2]) {
            char *final_url;
            size_t url_size = strlen(sub_strings[1]) +
                           strlen(sub_strings[2]) + 2;

            os_calloc(url_size + 1, sizeof(char), final_url);
            snprintf(final_url, url_size, "%s%s",
                     sub_strings[1],
                     sub_strings[2]);


            /* Clear memory */
            free(sub_strings[1]);
            free(sub_strings[2]);
            sub_strings[1] = NULL;
            sub_strings[2] = NULL;

            /* Set the URL */
            free(lf->url);
            lf->url = final_url;
        } else {
            if (sub_strings[1]) {
                free(sub_strings[1]);
                sub_strings[1] = NULL;
            }
            if (sub_strings[2]) {
                free(sub_strings[2]);
                sub_strings[2] = NULL;
            }
            merror("%s: Error getting regex - SonicWall." , ARGV0);
        }

        return (NULL);
    }

    return (NULL);
}

