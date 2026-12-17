/* Copyright (C) 2009 Trend Micro Inc.
 * All right reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

/* Hostinfo decoder */
#include "decoder.h"

#include "config.h"
#include "shared.h"
#include "os_regex/os_regex.h"
#include "eventinfo.h"
#include "alerts/alerts.h"

#ifndef HOSTINFO_FILE
#define HOSTINFO_FILE   "/queue/fts/hostinfo"
#endif
#define HOST_HOST       "Host: "
#define HI_DEFAULT_STORE_SIZE 16384

typedef struct _hi_entry {
    char *ip;
    char *ports;
} hi_entry;

/* Local variables */
static int hi_err = 0;
static int hi_store_size = HI_DEFAULT_STORE_SIZE;
static unsigned long hi_file_lines = 0;
static unsigned long hi_live_count = 0;
static char _hi_buf[OS_MAXSTR + 1];
static FILE *_hi_fp = NULL;
static OSHash *_hi_store = NULL;
static OSList *_hi_list = NULL;
#ifndef WIN32
static pthread_mutex_t hostinfo_mutex = PTHREAD_MUTEX_INITIALIZER;
#endif

static void HI_FreeEntry(void *data)
{
    hi_entry *ent = (hi_entry *)data;

    if (!ent) {
        return;
    }
    if (_hi_store && ent->ip) {
        (void)OSHash_Delete(_hi_store, ent->ip);
    }
    if (hi_live_count > 0) {
        hi_live_count--;
    }
    free(ent->ip);
    free(ent->ports);
    free(ent);
}

/* Rewrite queue/fts/hostinfo from the in-memory store once superseded/evicted
 * lines exceed half the file (ANT-2026-AB8Q8UYK). */
static void HI_Compact(void)
{
    OSListNode *node;
    unsigned long min_lines = (hi_live_count > 0) ? (hi_live_count * 2) : 64;

    if (!_hi_fp || !_hi_list || hi_file_lines <= 64 || hi_file_lines < min_lines) {
        return;
    }

    fflush(_hi_fp);
    if (ftruncate(fileno(_hi_fp), 0) == -1) {
        return;
    }
    fseek(_hi_fp, 0, SEEK_SET);

    hi_file_lines = 0;
    node = OSList_GetFirstNode(_hi_list);
    while (node) {
        hi_entry *ent = (hi_entry *)node->data;
        if (ent && ent->ip && ent->ports) {
            fprintf(_hi_fp, "%s%s\n", ent->ip, ent->ports);
            hi_file_lines++;
        }
        node = OSList_GetNextNode(_hi_list);
    }
    fflush(_hi_fp);
}

/* Insert or update an entry in the bounded in-memory hostinfo store.
 * Returns: 0 if unchanged, 1 if new host, 2 if existing host ports changed. */
static int HI_Set(const char *ip, const char *ports)
{
    hi_entry *ent;

    if (!_hi_store || !_hi_list) {
        return (1);
    }

    ent = (hi_entry *)OSHash_Get(_hi_store, ip);
    if (ent != NULL) {
        char *new_ports;

        if (strcmp(ent->ports, ports) == 0) {
            return (0);
        }
        os_strdup(ports, new_ports);
        free(ent->ports);
        ent->ports = new_ports;
        return (2);
    }

    os_calloc(1, sizeof(hi_entry), ent);
    os_strdup(ip, ent->ip);
    os_strdup(ports, ent->ports);

    if (!OSList_AddData(_hi_list, ent)) {
        free(ent->ip);
        free(ent->ports);
        free(ent);
        return (1);
    }
    if (OSHash_Add(_hi_store, ent->ip, ent) != 2) {
        /* Duplicate or OOM; entry remains owned by _hi_list */
        return (1);
    }
    hi_live_count++;
    return (1);
}

/* Hostinfo decoders, one per event type. Events keep pointing at theirs after
 * they left the decode thread, so they are never written after HostinfoInit().
 */
static OSDecoderInfo *hostinfo_dec_new = NULL;
static OSDecoderInfo *hostinfo_dec_mod = NULL;


/* Check if the string matches */
static char *__go_after(char *x, const char *y)
{
    size_t x_s;
    size_t y_s;

    /* X and Y must be not null */
    if (!x || !y) {
        return (NULL);
    }

    x_s = strlen(x);
    y_s = strlen(y);

    if (x_s <= y_s) {
        return (NULL);
    }

    /* String does not match */
    if (strncmp(x, y, y_s) != 0) {
        return (NULL);
    }

    x += y_s;

    return (x);
}

/* Initialize the necessary information to process the host information */
void HostinfoInit()
{
    hi_err = 0;

    /* Decoders once per process (never rewrite after first Init). */
    if (hostinfo_dec_mod == NULL) {
        os_calloc(1, sizeof(OSDecoderInfo), hostinfo_dec_mod);
        hostinfo_dec_mod->id = getDecoderfromlist(HOSTINFO_MOD);
        hostinfo_dec_mod->type = OSSEC_RL;
        hostinfo_dec_mod->name = HOSTINFO_MOD;
        hostinfo_dec_mod->fts = 0;

        os_calloc(1, sizeof(OSDecoderInfo), hostinfo_dec_new);
        *hostinfo_dec_new = *hostinfo_dec_mod;
        hostinfo_dec_new->id = getDecoderfromlist(HOSTINFO_NEW);
    }

    /* Open HOSTINFO_FILE */
    snprintf(_hi_buf, OS_SIZE_1024, "%s", HOSTINFO_FILE);

    /* r+ to read and write. Do not truncate */
    _hi_fp = fopen(_hi_buf, "r+");
    if (!_hi_fp) {
        /* Try opening with a w flag, file probably does not exist */
        _hi_fp = fopen(_hi_buf, "w");
        if (_hi_fp) {
            fclose(_hi_fp);
            _hi_fp = fopen(_hi_buf, "r+");
        }
    }
    if (!_hi_fp) {
        merror(FOPEN_ERROR, ARGV0, _hi_buf, errno, strerror(errno));
        return;
    }

#ifdef OSSEC_HOSTINFO_TEST
    hi_store_size = HI_DEFAULT_STORE_SIZE;
#else
    hi_store_size = getDefine_Int("analysisd",
                                  "hostinfo_store_size",
                                  1024, 1000000);
#endif

    if (_hi_list != NULL) {
        OSListNode *node;

        while ((node = OSList_GetFirstNode(_hi_list)) != NULL) {
            OSList_DeleteThisNode(_hi_list, node);
        }
        free(_hi_list);
        _hi_list = NULL;
    }
    if (_hi_store != NULL) {
        OSHash_Free(_hi_store);
        _hi_store = NULL;
    }
    hi_file_lines = 0;
    hi_live_count = 0;

    _hi_store = OSHash_Create();
    if (_hi_store) {
        OSHash_setSize(_hi_store, (unsigned int)hi_store_size);
    }
    _hi_list = OSList_Create();
    if (_hi_list) {
        OSList_SetMaxSize(_hi_list, hi_store_size);
        OSList_SetFreeDataPointer(_hi_list, HI_FreeEntry);
    }

    /* Load existing hostinfo database once into memory (ANT-2026-AB8Q8UYK). */
    fseek(_hi_fp, 0, SEEK_SET);
    while (fgets(_hi_buf, OS_MAXSTR - 1, _hi_fp) != NULL) {
        char *nl;
        char *sp;

        if (_hi_buf[0] == '\n' || _hi_buf[0] == '#') {
            continue;
        }
        nl = strchr(_hi_buf, '\n');
        if (nl) {
            *nl = '\0';
        }
        hi_file_lines++;

        sp = strchr(_hi_buf, ' ');
        if (!sp || sp == _hi_buf) {
            continue;
        }
        *sp = '\0';
        /* Restore leading space on ports (matches DecodeHostinfo format). */
        {
            char ports_buf[OS_MAXSTR + 1];

            snprintf(ports_buf, sizeof(ports_buf), " %s", sp + 1);
            (void)HI_Set(_hi_buf, ports_buf);
        }
    }
#ifndef TESTRULE
    HI_Compact();
#endif

    /* Clear the buffer */
    memset(_hi_buf, '\0', OS_MAXSTR + 1);

    return;
}

/* Return the file pointer to be used */
static FILE *HI_File(void)
{
    if (_hi_fp) {
        fseek(_hi_fp, 0, SEEK_SET);
        return (_hi_fp);
    }

    return (NULL);
}

/* Special decoder for Hostinformation
 * Not using the default rendering tools for simplicity
 * and to be less resource intensive
 */
static int DecodeHostinfo_unlocked(Eventinfo *lf)
{
    int state;
    char *ip;
    char *portss;
    char *tmpstr;

    char buffer[OS_MAXSTR + 1];
    FILE *fp;

    /* Check maximum number of database errors */
    if (hi_err > 30) {
        merror("%s: Too many errors handling host information db. "
               "Ignoring it.", ARGV0);
        return (0);
    }

    /* Zero buffer */
    buffer[OS_MAXSTR] = '\0';
    fp = HI_File();
    if (!fp) {
        merror("%s: Error handling host information database.", ARGV0);
        hi_err++;
        return (0);
    }

    /* Copy log to buffer */
    strncpy(buffer, lf->log, OS_MAXSTR);

    /* Get IP: malformed input must not increment hi_err (ANT-2026-PCEZVF2S). */
    tmpstr = __go_after(buffer, HOST_HOST);
    if (!tmpstr) {
        debug1("%s: DEBUG: Invalid host information message received.", ARGV0);
        return (0);
    }

    /* Setting IP */
    ip = tmpstr;
    tmpstr = strchr(tmpstr, ',');
    if (!tmpstr) {
        debug1("%s: DEBUG: Invalid host information message received.", ARGV0);
        return (0);
    }
    *tmpstr = '\0';
    tmpstr++;
    portss = tmpstr;

    /* Get IP only information -- to store */
    tmpstr = strchr(ip, ' ');
    if (tmpstr) {
        *tmpstr = '\0';
    }
    if (ip[0] == '\0') {
        debug1("%s: DEBUG: Invalid host information message received.", ARGV0);
        return (0);
    }

    /* O(1) lookup/update in bounded memory store (ANT-2026-AB8Q8UYK). */
    state = HI_Set(ip, portss);
    if (state == 0) {
        return (0);
    }

    /* Persist new/updated entry and compact when superseded lines grow. */
    fseek(fp, 0, SEEK_END);
    fprintf(fp, "%s%s\n", ip, portss);
    fflush(fp);
    hi_file_lines++;
#ifndef TESTRULE
    HI_Compact();
#endif

    /* Set decoder */
    if (state == 2) {
        lf->decoder_info = hostinfo_dec_mod;
    } else {
        lf->decoder_info = hostinfo_dec_new;
    }

    return (1);
}

int DecodeHostinfo(Eventinfo *lf)
{
    int result;

#ifndef WIN32
    os_mutex_lock(&hostinfo_mutex);
#endif
    result = DecodeHostinfo_unlocked(lf);
#ifndef WIN32
    os_mutex_unlock(&hostinfo_mutex);
#endif
    return result;
}

