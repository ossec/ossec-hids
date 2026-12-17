/* Copyright (C) 2009 Trend Micro Inc.
 * All rights reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#include "shared.h"
#include "list_op.h"
#include "execd.h"

/* Free the timeout entry. Must be called after popping it from the list. */
void FreeTimeoutEntry(timeout_data *timeout_entry)
{
    char **tmp_str;

    if (!timeout_entry) {
        return;
    }

    tmp_str = timeout_entry->command;

    if (tmp_str) {
        while (*tmp_str) {
            os_free(*tmp_str);
            *tmp_str = NULL;
            tmp_str++;
        }
        os_free(timeout_entry->command);
        timeout_entry->command = NULL;
    }

    free(timeout_entry);
}

/* Returns index of filename argument for filename-only commands (user == "-"
 * and srcip == "-"), or 0 if the command is keyed on user or srcip.
 * An address or account identifies the response on its own (ANT-2026-7H490OG8). */
static int ExecdFilenameArg(char *const *args)
{
    int last = 0;

    if (!args || !args[0] || !args[2] || !args[3]) {
        return (0);
    }
    if (strcmp(args[2], "-") != 0 || strcmp(args[3], "-") != 0) {
        return (0);
    }
    while (args[last]) {
        last++;
    }
    last--;
    if (last < 7 || strcmp(args[last], "-") == 0) {
        return (0);
    }
    return (last);
}

/* Compare location and filename (args[6..end]) when either command is
 * filename-only. Returns 1 if both refer to the same file (or neither is
 * filename-only), 0 otherwise (ANT-2026-7H490OG8). */
static int ExecdSameFile(char *const *a, char *const *b)
{
    int fa = ExecdFilenameArg(a);
    int fb = ExecdFilenameArg(b);
    int k;

    if (fa == 0 && fb == 0) {
        return (1);
    }
    if (fa != fb) {
        return (0);
    }
    for (k = 6; k <= fa; k++) {
        if (!a[k] || !b[k] || strcmp(a[k], b[k]) != 0) {
            return (0);
        }
    }
    return (1);
}

/* Replace entry->command with a copy of new_args while preserving entry's
 * stored action (DELETE_ENTRY in command[1]) so host-deny.sh sees the new
 * alert id on both the deferred add and its later delete (ANT-2026-AUQ62BNY). */
static void TakeTimeoutArgs(timeout_data *entry, char *const *new_args)
{
    char **copy;
    int count = 0;
    int k;
    char **old;

    if (!entry || !new_args) {
        return;
    }

    while (new_args[count]) {
        count++;
    }
    os_calloc((size_t)(count + 1), sizeof(char *), copy);
    for (k = 0; k < count; k++) {
        if (k == 1 && entry->command && entry->command[1]) {
            os_strdup(entry->command[1], copy[k]);
        } else {
            os_strdup(new_args[k], copy[k]);
        }
    }
    copy[count] = NULL;

    old = entry->command;
    entry->command = copy;
    if (old) {
        char **p = old;
        while (*p) {
            free(*p);
            p++;
        }
        free(old);
    }
}

void ExecdRepeatedKey(char *dst, size_t dst_sz, char *const *args)
{
    int fidx;
    size_t used;
    int k;

    if (!dst || dst_sz == 0) {
        return;
    }
    dst[0] = '\0';
    if (!args || !args[0] || !args[2] || !args[3]) {
        return;
    }

    snprintf(dst, dst_sz, "%s %s %s", args[0], args[2], args[3]);
    fidx = ExecdFilenameArg(args);
    if (fidx > 0) {
        used = strlen(dst);
        for (k = 6; k <= fidx && used + 2 < dst_sz; k++) {
            int n = snprintf(dst + used, dst_sz - used, " %s", args[k]);
            if (n < 0 || (size_t)n >= dst_sz - used) {
                break;
            }
            used += (size_t)n;
        }
    }
}

/* Walk the timeout list for a duplicate of timeout_args.
 * Returns 1 if the request is incomplete or already pending (caller must
 * not ExecCmd / re-add). Incomplete requests (missing user/IP) must not
 * strcmp NULL slots (ANT-2026-SNXGRHGA). Match script, user, IP, and (for
 * filename-only commands) location + filename (ANT-2026-2LGOJR12,
 * ANT-2026-7H490OG8). When a matching entry's delete is still running,
 * queue a deferred re-add instead of blocking in waitpid() (ANT-2026-AUQ62BNY).
 */
int ExecdTimeoutDupCheck(OSList *timeout_list, char **timeout_args,
                         int timeout_value,
                         time_t curr_time, OSHash *repeated_hash,
                         int *childcount)
{
    OSListNode *timeout_node;
    int added_before = 0;

    (void)childcount;

    if (!timeout_args) {
        return (1);
    }

    /* Check for the username and IP argument */
    if (!timeout_args[2] || !timeout_args[3]) {
        added_before = 1;
        merror("%s: Invalid number of arguments.", ARGV0);
    }

    timeout_node = timeout_list ? OSList_GetFirstNode(timeout_list) : NULL;

    /* An incomplete request is dropped, so there is nothing to compare. */
    while (timeout_node && !added_before) {
        timeout_data *list_entry;

        list_entry = (timeout_data *)timeout_node->data;
        if (!list_entry || !list_entry->command || !list_entry->command[0] ||
                !list_entry->command[2] || !list_entry->command[3]) {
            timeout_node = OSList_GetNextNode(timeout_list);
            continue;
        }

        if ((strcmp(list_entry->command[3], timeout_args[3]) == 0) &&
                (strcmp(list_entry->command[2], timeout_args[2]) == 0) &&
                (strcmp(list_entry->command[0], timeout_args[0]) == 0) &&
                ExecdSameFile(list_entry->command, timeout_args)) {
            /* If its "delete" is still running, do not block the main loop in
             * waitpid(). Queue a deferred re-add on this entry so the new
             * "add" runs right after the delete child is reaped
             * (ANT-2026-AUQ62BNY). */
            if (list_entry->delete_pid > 0 && !list_entry->readd) {
                TakeTimeoutArgs(list_entry, timeout_args);
                list_entry->readd = 1;
                list_entry->time_to_block = timeout_value;
                return (1);
            }

            added_before = 1;
            list_entry->time_of_addition = curr_time;

            if (repeated_offenders_timeout[0] != 0 &&
                    repeated_hash != NULL &&
                    timeout_args[3] &&
                    strncmp(timeout_args[3], "-", 1) != 0) {
                char *ntimes = NULL;
                char rkey[256];

                ExecdRepeatedKey(rkey, sizeof(rkey), timeout_args);

                if ((ntimes = (char *) OSHash_Get(repeated_hash, rkey))) {
                    int ntimes_int = 0;
                    int i2 = 0;
                    int new_timeout = 0;

                    ntimes_int = atoi(ntimes);
                    while (repeated_offenders_timeout[i2] != 0) {
                        i2++;
                    }
                    if (ntimes_int >= i2) {
                        new_timeout = repeated_offenders_timeout[i2 - 1] * 60;
                    } else {
                        free(ntimes);
                        os_calloc(16, sizeof(char), ntimes);
                        new_timeout = repeated_offenders_timeout[ntimes_int] * 60;
                        ntimes_int++;
                        snprintf(ntimes, 16, "%d", ntimes_int);
                        OSHash_Update(repeated_hash, rkey, ntimes);
                    }
                    if (list_entry->time_to_block > 0) {
                        list_entry->time_to_block = new_timeout;
                    }
                }
            }

            /* Maintain the strictest block: permanent (0) cannot be relaxed,
             * and a longer timeout overrides a shorter pending one.
             */
            if (timeout_value == 0) {
                list_entry->time_to_block = 0;
            } else if (list_entry->time_to_block > 0 && timeout_value > list_entry->time_to_block) {
                list_entry->time_to_block = timeout_value;
            }
            break;
        }

        timeout_node = OSList_GetNextNode(timeout_list);
    }

    return (added_before);
}

/* Drop the entry whose "delete" pid has just been collected. */
int ExecdTimeoutReapDelete(OSList *timeout_list, pid_t pid)
{
    OSListNode *node;

    if (!timeout_list || pid <= 0) {
        return (0);
    }

    node = OSList_GetFirstNode(timeout_list);
    while (node) {
        timeout_data *entry;

        entry = (timeout_data *)node->data;
        if (entry && entry->delete_pid == pid) {
            if (entry->readd) {
                /* A new "add" was queued while this delete ran; clear
                 * delete_pid and leave the entry listed so the next
                 * ExecdTimeoutLaunchDeletes() pass launches the "add"
                 * (ANT-2026-AUQ62BNY). */
                entry->delete_pid = 0;
                return (1);
            }
            OSList_DeleteCurrentlyNode(timeout_list);
            FreeTimeoutEntry(entry);
            return (1);
        }

        node = OSList_GetNextNode(timeout_list);
    }

    return (0);
}
