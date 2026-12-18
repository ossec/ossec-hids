/* Copyright (C) 2009 Trend Micro Inc.
 * All rights reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

/* First time seen functions */

#include "fts.h"
#include "eventinfo.h"
#include "shared.h"

#ifndef WIN32
#include <time.h>
#include "queue_op.h"

/* Declared in pipeline.c; avoid including pipeline.h (circular with fts). */
extern os_queue *writer_queue_fts;
#endif

/* Timed wait for FTS writer queue space before sync fallback (seconds). */
#define FTS_QUEUE_PUSH_WAIT_SEC 1

/* Local variables */
static unsigned int fts_minsize_for_str = 0;
static int fts_store_size = 0;

static OSList *fts_list = NULL;
/* Every key in fts_store, oldest first; bounded, drops from fts_store too */
static OSList *fts_store_list = NULL;
static OSHash *fts_store = NULL;
/* Records (kept, dropped or repeated) currently in FTS_QUEUE */
static int fts_file_lines = 0;

/* Ignore list: the newest ig_list_size records, kept in memory so that
 * IGnore() never has to scan the file. ig_file_lines counts the lines in
 * IG_QUEUE (dropped records included) to know when to rewrite it.
 */
static int ig_list_size = 0;
static int ig_file_lines = 0;
static OSList *ig_list = NULL;
static OSHash *ig_store = NULL;

static FILE *fp_list = NULL;
static FILE *fp_ignore = NULL;
#ifndef WIN32
static pthread_mutex_t fts_mutex = PTHREAD_MUTEX_INITIALIZER;
/* File I/O only — keep separate from fts_mutex (in-memory hash/list).
 * FTS_Compact() takes fts_mutex with this one held, never the other way. */
static pthread_mutex_t fts_write_lock = PTHREAD_MUTEX_INITIALIZER;
#endif


/* Forget a FTS record (free function of fts_store_list, called when the
 * list drops its oldest node). Caller holds fts_mutex.
 */
static void FTS_Free(void *data)
{
    OSHash_Delete(fts_store, (char *)data);
    free(data);
}

/* Add a FTS record to memory. Caller holds fts_mutex.
 * Returns 1 if it was not there yet, 0 otherwise
 */
static int FTS_Add(const char *_line)
{
    int result;
    char *entry;

    os_strdup(_line, entry);
    result = OSHash_Add(fts_store, entry, entry);
    if (result <= 1) {
        free(entry);
        if (result == 0) {
            merror(LIST_ADD_ERROR, ARGV0);
        }
        return (0);
    }

    if (!OSList_AddData(fts_store_list, entry)) {
        FTS_Free(entry);
        return (0);
    }

    return (1);
}

/* Rewrite FTS_QUEUE from the records still in memory once the dropped and
 * repeated ones make up half of it. Caller holds fts_write_lock (or the
 * writer thread does not exist yet).
 */
static void FTS_Compact(void)
{
    OSListNode *fts_node;

    if (fts_file_lines < 2 * fts_store_size) {
        return;
    }

    fflush(fp_list);
    if (ftruncate(fileno(fp_list), 0) == -1) {
        merror("%s: ERROR: Unable to truncate '%s' due to [(%d)-(%s)].",
               ARGV0, FTS_QUEUE, errno, strerror(errno));
        return;
    }
    fseek(fp_list, 0, SEEK_SET);

#ifndef WIN32
    os_mutex_lock(&fts_mutex);
#endif
    fts_node = OSList_GetFirstNode(fts_store_list);
    while (fts_node) {
        fprintf(fp_list, "%s\n", (char *)fts_node->data);
        fts_node = OSList_GetNextNode(fts_store_list);
    }
    fts_file_lines = fts_store_list->currently_size;
#ifndef WIN32
    os_mutex_unlock(&fts_mutex);
#endif
    fflush(fp_list);
}

/* Forget an ignore record (called by ig_list when it drops its oldest node) */
static void IG_Free(void *data)
{
    OSHash_Delete(ig_store, (char *)data);
    free(data);
}

/* Keep an ignore record in memory (must hold fts_mutex)
 * Returns 1 if it is new, 0 if it was already there or could not be added
 */
static int IG_Add(const char *_line)
{
    int result;
    char *entry;

    os_strdup(_line, entry);
    result = OSHash_Add(ig_store, entry, entry);
    if (result <= 1) {
        free(entry);
        if (result == 0) {
            merror(LIST_ADD_ERROR, ARGV0);
        }
        return (0);
    }

    /* A full list drops its oldest record through IG_Free */
    if (!OSList_AddData(ig_list, entry)) {
        IG_Free(entry);
        return (0);
    }

    return (1);
}

/* Rewrite IG_QUEUE from the records still in memory once the dropped
 * ones make up half of the file (must hold fts_mutex)
 */
static void IG_Compact(void)
{
    OSListNode *ig_node;

    if (ig_file_lines < 2 * ig_list_size) {
        return;
    }

    fflush(fp_ignore);
    if (ftruncate(fileno(fp_ignore), 0) == -1) {
        merror("%s: ERROR: Unable to truncate '%s' due to [(%d)-(%s)].",
               ARGV0, IG_QUEUE, errno, strerror(errno));
        return;
    }
    fseek(fp_ignore, 0, SEEK_SET);

    ig_node = OSList_GetFirstNode(ig_list);
    while (ig_node) {
        fprintf(fp_ignore, "%s\n", (char *)ig_node->data);
        ig_node = OSList_GetNextNode(ig_list);
    }
    fflush(fp_ignore);

    ig_file_lines = ig_list->currently_size;
}

void FTS_Fprintf(char *_line)
{
    if (!_line || !fp_list) {
        return;
    }

#ifndef WIN32
    os_mutex_lock(&fts_write_lock);
#endif
    fseek(fp_list, 0, SEEK_END);
    fprintf(fp_list, "%s\n", _line);
    fts_file_lines++;
    FTS_Compact();
#ifndef WIN32
    os_mutex_unlock(&fts_write_lock);
#endif
}

void FTS_Flush(void)
{
    if (!fp_list) {
        return;
    }

#ifndef WIN32
    os_mutex_lock(&fts_write_lock);
#endif
    fflush(fp_list);
#ifndef WIN32
    os_mutex_unlock(&fts_write_lock);
#endif
}

/* Start the FTS module */
int FTS_Init()
{
    int fts_list_size;
    char _line[OS_FLSIZE + 1];

    _line[OS_FLSIZE] = '\0';

    fts_list = OSList_Create();
    if (!fts_list) {
        merror(LIST_ERROR, ARGV0);
        return (0);
    }

    /* Create store data */
    fts_store = OSHash_Create();
    if (!fts_store) {
        merror(LIST_ERROR, ARGV0);
        return (0);
    }
    if (!OSHash_setSize(fts_store, 2048)) {
        merror(LIST_ERROR, ARGV0);
        return (0);
    }

    /* Get default list size */
    fts_list_size = getDefine_Int("analysisd",
                                  "fts_list_size",
                                  12, 512);

    /* Get minimum string size */
    fts_minsize_for_str = (unsigned int) getDefine_Int("analysisd",
                          "fts_min_size_for_str",
                          6, 128);

    if (!OSList_SetMaxSize(fts_list, fts_list_size)) {
        merror(LIST_SIZE_ERROR, ARGV0);
        return (0);
    }
    OSList_SetFreeDataPointer(fts_list, free);

    /* Get maximum number of records kept (the oldest ones are dropped) */
    fts_store_size = getDefine_Int("analysisd",
                                   "fts_store_size",
                                   1024, 1000000);

    fts_store_list = OSList_Create();
    if (!fts_store_list) {
        merror(LIST_ERROR, ARGV0);
        return (0);
    }
    if (!OSList_SetMaxSize(fts_store_list, fts_store_size)) {
        merror(LIST_SIZE_ERROR, ARGV0);
        return (0);
    }
    OSList_SetFreeDataPointer(fts_store_list, FTS_Free);

    /* Create the ignore list and its store */
    ig_list = OSList_Create();
    if (!ig_list) {
        merror(LIST_ERROR, ARGV0);
        return (0);
    }

    ig_store = OSHash_Create();
    if (!ig_store) {
        merror(LIST_ERROR, ARGV0);
        return (0);
    }
    if (!OSHash_setSize(ig_store, 2048)) {
        merror(LIST_ERROR, ARGV0);
        return (0);
    }

    /* Get ignore list size */
    ig_list_size = getDefine_Int("analysisd",
                                 "ig_list_size",
                                 128, 1048576);

    if (!OSList_SetMaxSize(ig_list, ig_list_size)) {
        merror(LIST_SIZE_ERROR, ARGV0);
        return (0);
    }
    OSList_SetFreeDataPointer(ig_list, IG_Free);

    /* Create fts list */
    fp_list = fopen(FTS_QUEUE, "r+");
    if (!fp_list) {
        /* Create the file if we cant open it */
        fp_list = fopen(FTS_QUEUE, "w+");
        if (fp_list) {
            fclose(fp_list);
        }

        if (chmod(FTS_QUEUE, 0640) == -1) {
            merror(CHMOD_ERROR, ARGV0, FTS_QUEUE, errno, strerror(errno));
            return 0;
        }

        uid_t uid = Privsep_GetUser(USER);
        gid_t gid = Privsep_GetGroup(GROUPGLOBAL);
        if (uid != (uid_t) - 1 && gid != (gid_t) - 1) {
            if (chown(FTS_QUEUE, uid, gid) == -1) {
                merror(CHOWN_ERROR, ARGV0, FTS_QUEUE, errno, strerror(errno));
                return (0);
            }
        }

        fp_list = fopen(FTS_QUEUE, "r+");
        if (!fp_list) {
            merror(FOPEN_ERROR, ARGV0, FTS_QUEUE, errno, strerror(errno));
            return (0);
        }
    }

    /* Add content from the files to memory */
    fseek(fp_list, 0, SEEK_SET);
    while (fgets(_line, OS_FLSIZE , fp_list) != NULL) {
        char *tmp_s;

        /* Remove newlines */
        tmp_s = strchr(_line, '\n');
        if (tmp_s) {
            *tmp_s = '\0';
        }

        /* The newline of a record of the maximum size is read on its own */
        if (*_line == '\0') {
            continue;
        }

        fts_file_lines++;
        FTS_Add(_line);
    }
#ifndef TESTRULE
    FTS_Compact();
#endif

    /* Create ignore list */
    fp_ignore = fopen(IG_QUEUE, "r+");
    if (!fp_ignore) {
        /* Create the file if we cannot open it */
        fp_ignore = fopen(IG_QUEUE, "w+");
        if (fp_ignore) {
            fclose(fp_ignore);
        }

        if (chmod(IG_QUEUE, 0640) == -1) {
            merror(CHMOD_ERROR, ARGV0, IG_QUEUE, errno, strerror(errno));
            return (0);
        }

        uid_t uid = Privsep_GetUser(USER);
        gid_t gid = Privsep_GetGroup(GROUPGLOBAL);
        if (uid != (uid_t) - 1 && gid != (gid_t) - 1) {
            if (chown(IG_QUEUE, uid, gid) == -1) {
                merror(CHOWN_ERROR, ARGV0, IG_QUEUE, errno, strerror(errno));
                return (0);
            }
        }

        fp_ignore = fopen(IG_QUEUE, "r+");
        if (!fp_ignore) {
            merror(FOPEN_ERROR, ARGV0, IG_QUEUE, errno, strerror(errno));
            return (0);
        }
    }

    /* Add content from the file to memory */
    fseek(fp_ignore, 0, SEEK_SET);
    while (fgets(_line, OS_FLSIZE , fp_ignore) != NULL) {
        char *tmp_s;

        /* Remove newlines */
        tmp_s = strchr(_line, '\n');
        if (tmp_s) {
            *tmp_s = '\0';
        } else {
            /* Longer than one read: the rest of the line is not a record */
            int c;

            while ((c = fgetc(fp_ignore)) != EOF && c != '\n')
                ;
        }

        ig_file_lines++;
        /* Skip all-space records written by older versions for events lacking
         * the rule's <ignore> fields (ANT-2026-P3VJF1T3). */
        if (_line[strspn(_line, " ")] != '\0') {
            IG_Add(_line);
        }
    }

    /* Drop what an oversized file had beyond the list size (logtest only reads) */
#ifndef TESTRULE
    IG_Compact();
#endif

    debug1("%s: DEBUG: FTSInit completed.", ARGV0);

    return (1);
}

/* Check if the rule ignores on a field that the event does not have. */
static int IG_Missing(int named, const char *field)
{
    return (named && (!field || *field == '\0'));
}

/* Add a pattern to be ignored */
void AddtoIGnore(Eventinfo *lf)
{
    char _line[OS_FLSIZE + 1];
    int fields = lf->generated_rule->ignore;

    /* A field that the rule ignores on and the event does not have would
     * be stored empty, like an unselected field, and match every other
     * event lacking that field (ANT-2026-P3VJF1T3). Store nothing instead. */
    if (IG_Missing(fields & FTS_NAME, lf->decoder_info->name) ||
            IG_Missing(fields & FTS_ID, lf->id) ||
            IG_Missing(fields & FTS_DSTUSER, lf->dstuser) ||
            IG_Missing(fields & FTS_SRCIP, lf->srcip) ||
            IG_Missing(fields & FTS_DSTIP, lf->dstip) ||
            IG_Missing(fields & FTS_DATA, lf->data) ||
            IG_Missing(fields & FTS_SYSTEMNAME, lf->systemname) ||
            IG_Missing(fields & FTS_LOCATION, lf->location)) {
        return;
    }

    _line[OS_FLSIZE] = '\0';

#ifndef WIN32
    os_mutex_lock(&fts_mutex);
#endif
    fseek(fp_ignore, 0, SEEK_END);

#if defined(TESTRULE) && !defined(OSSEC_IG_TEST)
#ifndef WIN32
    os_mutex_unlock(&fts_mutex);
#endif
    return;
#endif

    /* Assign the values to the FTS */
    snprintf(_line, OS_FLSIZE, "%s %s %s %s %s %s %s %s",
             (lf->decoder_info->name && (lf->generated_rule->ignore & FTS_NAME)) ?
             lf->decoder_info->name : "",
             (lf->id && (lf->generated_rule->ignore & FTS_ID)) ? lf->id : "",
             (lf->dstuser && (lf->generated_rule->ignore & FTS_DSTUSER)) ?
             lf->dstuser : "",
             (lf->srcip && (lf->generated_rule->ignore & FTS_SRCIP)) ?
             lf->srcip : "",
             (lf->dstip && (lf->generated_rule->ignore & FTS_DSTIP)) ?
             lf->dstip : "",
             (lf->data && (lf->generated_rule->ignore & FTS_DATA)) ?
             lf->data : "",
             (lf->systemname && (lf->generated_rule->ignore & FTS_SYSTEMNAME)) ?
             lf->systemname : "",
             (lf->generated_rule->ignore & FTS_LOCATION) ? lf->location : "");

    /* Only the records we do not have yet go to the file */
    if (IG_Add(_line)) {
        fprintf(fp_ignore, "%s\n", _line);
        fflush(fp_ignore);
        ig_file_lines++;
        IG_Compact();
    }
#ifndef WIN32
    os_mutex_unlock(&fts_mutex);
#endif

    return;
}

/* Check if the event is to be ignored.
 * Only after an event is matched (generated_rule must be set).
 */
int IGnore(Eventinfo *lf)
{
    char _line[OS_FLSIZE + 1];
    int matched = 0;

    _line[OS_FLSIZE] = '\0';

    /* Assign the values to the FTS */
    snprintf(_line, OS_FLSIZE, "%s %s %s %s %s %s %s %s",
             (lf->decoder_info->name && (lf->generated_rule->ckignore & FTS_NAME)) ?
             lf->decoder_info->name : "",
             (lf->id && (lf->generated_rule->ckignore & FTS_ID)) ? lf->id : "",
             (lf->dstuser && (lf->generated_rule->ckignore & FTS_DSTUSER)) ?
             lf->dstuser : "",
             (lf->srcip && (lf->generated_rule->ckignore & FTS_SRCIP)) ?
             lf->srcip : "",
             (lf->dstip && (lf->generated_rule->ckignore & FTS_DSTIP)) ?
             lf->dstip : "",
             (lf->data && (lf->generated_rule->ignore & FTS_DATA)) ?
             lf->data : "",
             (lf->systemname && (lf->generated_rule->ignore & FTS_SYSTEMNAME)) ?
             lf->systemname : "",
             (lf->generated_rule->ckignore & FTS_LOCATION) ? lf->location : "");

#ifndef WIN32
    os_mutex_lock(&fts_mutex);
#endif
    /** Check if the ignore is present **/
    if (OSHash_Get(ig_store, _line)) {
        matched = 1;
    }
#ifndef WIN32
    os_mutex_unlock(&fts_mutex);
#endif

    return matched;
}

/*  Check if the word "msg" is present on the "queue".
 *  If it is not, write it there.
 */
int FTS(Eventinfo *lf)
{
    int number_of_matches = 0;
    int result = 0;
    char _line[OS_FLSIZE + 1];
    char *line_for_list = NULL;
    char *persist_line = NULL;
    OSListNode *fts_node;

    _line[OS_FLSIZE] = '\0';

    /* Assign the values to the FTS */
    snprintf(_line, OS_FLSIZE, "%s %s %s %s %s %s %s %s %s",
             lf->decoder_info->name,
             (lf->id && (lf->decoder_info->fts & FTS_ID)) ? lf->id : "",
             (lf->dstuser && (lf->decoder_info->fts & FTS_DSTUSER)) ? lf->dstuser : "",
             (lf->srcuser && (lf->decoder_info->fts & FTS_SRCUSER)) ? lf->srcuser : "",
             (lf->srcip && (lf->decoder_info->fts & FTS_SRCIP)) ? lf->srcip : "",
             (lf->dstip && (lf->decoder_info->fts & FTS_DSTIP)) ? lf->dstip : "",
             (lf->data && (lf->decoder_info->fts & FTS_DATA)) ? lf->data : "",
             (lf->systemname && (lf->decoder_info->fts & FTS_SYSTEMNAME)) ? lf->systemname : "",
             (lf->decoder_info->fts & FTS_LOCATION) ? lf->location : "");

#ifndef WIN32
    os_mutex_lock(&fts_mutex);
#endif
    /** Check if FTS is already present **/
    if (OSHash_Get(fts_store, _line)) {
        result = 0;
        goto out;
    }

    /* Check if from the last FTS events, we had at least 3 "similars" before.
     * If yes, we just ignore it.
     *
     * When the decoder's <fts> includes location or system_name, prefix the
     * similarity string with that origin and grow the prefix threshold by its
     * length so probes on one host cannot suppress first-time alerts on
     * another host (ANT-2026-E109DXC9).
     */
    if (lf->decoder_info->type == IDS) {
        char sim_line[OS_FLSIZE + 1];
        size_t prefix_len = 0;
        /* Every key of a decoder starts with its name, so count similarity
         * bytes after the decoder name (ANT-2026-2PO6JBIQ). */
        size_t name_len = lf->decoder_info->name ? strlen(lf->decoder_info->name) + 1 : 0;
        size_t sim_min = name_len + fts_minsize_for_str;

        if (sim_min > OS_FLSIZE) {
            sim_min = OS_FLSIZE;
        }
        sim_line[OS_FLSIZE] = '\0';
        if ((lf->decoder_info->fts & (FTS_LOCATION | FTS_SYSTEMNAME)) != 0) {
            const char *loc = (lf->decoder_info->fts & FTS_LOCATION) && lf->location
                              ? lf->location : "";
            const char *sys = (lf->decoder_info->fts & FTS_SYSTEMNAME) && lf->systemname
                              ? lf->systemname : "";
            int n = snprintf(sim_line, sizeof(sim_line), "%s %s ", loc, sys);

            if (n > 0 && (size_t)n < OS_FLSIZE) {
                size_t copy_len = strlen(_line);
                prefix_len = (size_t)n;
                if (copy_len > OS_FLSIZE - prefix_len) {
                    copy_len = OS_FLSIZE - prefix_len;
                }
                memcpy(sim_line + prefix_len, _line, copy_len);
                sim_line[prefix_len + copy_len] = '\0';
                sim_min = prefix_len + name_len + fts_minsize_for_str;
                if (sim_min > OS_FLSIZE) {
                    sim_min = OS_FLSIZE;
                }
            } else {
                memcpy(sim_line, _line, sizeof(sim_line));
            }
        } else {
            memcpy(sim_line, _line, sizeof(sim_line));
        }

        fts_node = OSList_GetLastNode(fts_list);
        while (fts_node) {
            if (OS_StrHowClosedMatch((char *)fts_node->data, sim_line) >
                    sim_min) {
                number_of_matches++;

                /* We go and add this new entry to the list */
                if (number_of_matches > 2) {
                    sim_line[sim_min] = '\0';
                    memcpy(_line, sim_line, sim_min + 1);
                    break;
                }
            }

            fts_node = OSList_GetPrevNode(fts_list);
        }

        os_strdup(sim_line, line_for_list);
        if (!OSList_AddData(fts_list, line_for_list)) {
            free(line_for_list);
        }
    }

    /* Store new entry */
    if (!FTS_Add(_line)) {
        result = 0;
        goto out;
    }


#ifdef TESTRULE
    result = 1;
    goto out;
#endif

    /* Disk persist happens off the match thread (async queue or sync fallback). */
    os_strdup(_line, persist_line);
    result = 1;

out:
#ifndef WIN32
    os_mutex_unlock(&fts_mutex);
#endif

#ifndef TESTRULE
#ifndef WIN32
    if (persist_line) {
        if (writer_queue_fts) {
            struct timespec ts;

            if (clock_gettime(CLOCK_REALTIME, &ts) == 0) {
                ts.tv_sec += FTS_QUEUE_PUSH_WAIT_SEC;
                if (os_queue_push_ex_timedwait(writer_queue_fts, persist_line, &ts) == 0) {
                    persist_line = NULL;
                }
            } else if (os_queue_push_ex(writer_queue_fts, persist_line) == 0) {
                persist_line = NULL;
            }

            if (persist_line) {
                /* Queue full/timeout: sync-write so the FTS entry is not lost. */
                FTS_Fprintf(persist_line);
                FTS_Flush();
                free(persist_line);
                persist_line = NULL;
            }
        } else {
            FTS_Fprintf(persist_line);
            FTS_Flush();
            free(persist_line);
            persist_line = NULL;
        }
    }
#else
    if (persist_line) {
        FTS_Fprintf(persist_line);
        FTS_Flush();
        free(persist_line);
    }
#endif /* !WIN32 */
#endif /* !TESTRULE */

    return result;
}

#ifdef OSSEC_FTS_TEST
/* ANT-2026-4OJPKLVK: how many keys are currently in fts_store. */
int FTS_TestStoreCount(void)
{
    unsigned int i;
    int n = 0;

    if (!fts_store || !fts_store->table) {
        return (0);
    }
    for (i = 0; i < fts_store->rows; i++) {
        OSHashNode *node = fts_store->table[i];
        while (node) {
            n++;
            node = node->next;
        }
    }
    return (n);
}
#endif

#ifdef OSSEC_IG_TEST
/* ANT-2026-MQQ5W9CU: how many keys are currently in ig_store. */
int IG_TestStoreCount(void)
{
    unsigned int i;
    int n = 0;

    if (!ig_store || !ig_store->table) {
        return (0);
    }
    for (i = 0; i < ig_store->rows; i++) {
        OSHashNode *node = ig_store->table[i];
        while (node) {
            n++;
            node = node->next;
        }
    }
    return (n);
}
#endif
