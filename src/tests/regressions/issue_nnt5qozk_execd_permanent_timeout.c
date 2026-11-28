/*
 * Regression: ossec-execd lifts permanent block or shortens timeout
 * ANT-2026-NNT5QOZK
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <assert.h>

#include "shared.h"
#include "os_execd/execd.h"

static timeout_data *make_entry(const char *cmd, const char *user, const char *ip, int time_to_block)
{
    timeout_data *entry;
    os_calloc(1, sizeof(timeout_data), entry);
    os_calloc(5, sizeof(char *), entry->command);
    entry->command[0] = strdup(cmd);
    entry->command[1] = strdup("delete");
    entry->command[2] = strdup(user);
    entry->command[3] = strdup(ip);
    entry->command[4] = NULL;
    entry->time_of_addition = time(NULL);
    entry->time_to_block = time_to_block;
    entry->delete_pid = 0;
    return entry;
}

int main(void)
{
    OSList *list;
    timeout_data *entry;
    char *args[5];
    int childcount = 0;
    time_t now = time(NULL);

    args[0] = "host-deny.sh";
    args[1] = "add";
    args[2] = "-";
    args[3] = "198.51.100.66";
    args[4] = NULL;

    /* Test 1: Timed first (60s), permanent second (0s) -> block becomes permanent */
    list = OSList_Create();
    assert(list != NULL);
    entry = make_entry("host-deny.sh", "-", "198.51.100.66", 60);
    assert(OSList_AddData(list, entry) != 0);

    assert(ExecdTimeoutDupCheck(list, args, 0, now, NULL, &childcount) == 1);
    assert(entry->time_to_block == 0);

    /* Launch deletes well after 60s: should NOT launch anything because time_to_block == 0 */
    ExecdTimeoutLaunchDeletes(list, now + 1000, &childcount);
    assert(entry->delete_pid == 0);
    assert(childcount == 0);

    OSList_DeleteCurrentlyNode(list);
    FreeTimeoutEntry(entry);
    free(list);

    /* Test 2: Permanent first (0s), timed second (60s) -> permanent wins */
    list = OSList_Create();
    assert(list != NULL);
    entry = make_entry("host-deny.sh", "-", "198.51.100.66", 0);
    assert(OSList_AddData(list, entry) != 0);

    assert(ExecdTimeoutDupCheck(list, args, 60, now, NULL, &childcount) == 1);
    assert(entry->time_to_block == 0);

    ExecdTimeoutLaunchDeletes(list, now + 1000, &childcount);
    assert(entry->delete_pid == 0);
    assert(childcount == 0);

    OSList_DeleteCurrentlyNode(list);
    FreeTimeoutEntry(entry);
    free(list);

    /* Test 3: Longer timeout extends shorter timeout */
    list = OSList_Create();
    assert(list != NULL);
    entry = make_entry("host-deny.sh", "-", "198.51.100.66", 60);
    assert(OSList_AddData(list, entry) != 0);

    assert(ExecdTimeoutDupCheck(list, args, 300, now, NULL, &childcount) == 1);
    assert(entry->time_to_block == 300);

    /* Test 4: Shorter timeout does not reduce existing longer timeout */
    assert(ExecdTimeoutDupCheck(list, args, 30, now, NULL, &childcount) == 1);
    assert(entry->time_to_block == 300);

    OSList_DeleteCurrentlyNode(list);
    FreeTimeoutEntry(entry);
    free(list);

    printf("PASS: issue_nnt5qozk_execd_permanent_timeout\n");
    return 0;
}
