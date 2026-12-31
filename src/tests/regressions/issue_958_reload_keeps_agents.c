/* Copyright (C) 2026 Atomicorp, Inc.
 * All rights reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 *
 * #958: a client.keys reload stored, closed and opened again the rids file
 * of every agent, whatever had changed, while remoted received nothing.
 * OS_UpdateKeys must leave the files of the agents that stay alone, and
 * still give each agent the counter and the state a full reload gave it.
 *
 * keys.c and msgs.c are included, so that the test works on files in a
 * directory of its own and can count what is opened and closed.
 *
 * Build (from src/ after make TARGET=server):
 *   make -f tests/regressions/Makefile issue_958_reload_keeps_agents
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>

#define KEYS_FILE "client.keys"
#include "shared.h"
#include "headers/sec.h"
#undef RIDS_DIR
#define RIDS_DIR "rids"

static int rids_opened;
static int rids_closed;

static int count_open(const char *path, int flags, int mode)
{
    int fd = open(path, flags, mode);

    if (fd >= 0) {
        rids_opened++;
    }
    return (fd);
}

static int count_close(int fd)
{
    rids_closed++;
    return (close(fd));
}

static int test_define_int(const char *high, const char *low, int min, int max)
{
    (void)high; (void)min; (void)max;
    return (strcmp(low, "verify_msg_id") == 0 ? 1 : 128);
}

/* Only the agents' files are opened by descriptor. The mode is not always given. */
#define open(path, ...) count_open(path, OPEN_ARGS(__VA_ARGS__, 0, 0))
#define OPEN_ARGS(flags, mode, ...) flags, mode
#define close count_close
#define getDefine_Int test_define_int
#include "os_crypto/shared/keys.c"
#include "os_crypto/shared/msgs.c"
#undef open
#undef close

static int failures;

#define CHECK(cond, what) do { \
        if (cond) { \
            printf("OK: %s\n", what); \
        } else { \
            fprintf(stderr, "FAIL: %s (line %d)\n", what, __LINE__); \
            failures++; \
        } \
    } while (0)

static void write_file(const char *path, const char *text)
{
    FILE *fp = fopen(path, "w");

    if (!fp || fputs(text, fp) < 0 || fclose(fp) != 0) {
        perror(path);
        exit(1);
    }
}

static int stored(const char *id, unsigned int global, unsigned int local)
{
    char path[64];
    unsigned int g = 0, l = 0;
    int ret;
    FILE *fp;

    snprintf(path, sizeof(path), "%s/%s", RIDS_DIR, id);
    fp = fopen(path, "r");
    if (!fp) {
        return (0);
    }
    ret = fscanf(fp, "%u:%u", &g, &l);
    fclose(fp);
    return (ret == 2 && g == global && l == local);
}

static keyentry *agent(keystore *keys, const char *id)
{
    int i = OS_IsAllowedID(keys, id);

    return (i < 0 ? NULL : keys->keyentries[i]);
}

static int counter_is(keystore *keys, const char *id, unsigned int g, unsigned int l)
{
    keyentry *entry = agent(keys, id);

    return (entry && entry->rids_fd >= 0 && entry->global == g && entry->local == l);
}

/* What remoted knows about an agent it has heard from; not stored yet */
static void heard(keystore *keys, const char *id, unsigned int global, unsigned int local)
{
    keyentry *entry = agent(keys, id);

    entry->global = global;
    entry->local = local;
    entry->rcvd = 1000 + local;
    entry->peer_info.ss_family = AF_INET;
    entry->crypto_method = W_METH_BLOWFISH;
}

/* Replace client.keys and reload it, with the counts starting from zero */
static int reload(keystore *keys, const char *text)
{
    write_file(KEYS_FILE, text);
    keys->file_change = 1;
    rids_opened = 0;
    rids_closed = 0;
    return (OS_UpdateKeys(keys));
}

/* Reload in a child, as the reload is expected to exit. NULL: no file. */
static int exits_with_counters(keystore *keys, unsigned int local, const char *text)
{
    int status = 0;
    pid_t pid;

    heard(keys, "001", 8, local);
    fflush(NULL);
    pid = fork();
    if (pid == 0) {
        if (text) {
            reload(keys, text);
        } else {
            unlink(KEYS_FILE);
            OS_UpdateKeys(keys);
        }
        _exit(0);
    }
    if (pid < 0 || waitpid(pid, &status, 0) != pid) {
        perror("fork");
        exit(1);
    }
    return (WIFEXITED(status) && WEXITSTATUS(status) == 1 && stored("001", 8, local));
}

int main(void)
{
    char dir[] = "/tmp/issue_958_reload.XXXXXX";
    keystore keys;
    keyentry *entry;
    FILE *sender;
    int fd1, fd3;

    OS_SetName("issue_958_reload_keeps_agents");
    if (!mkdtemp(dir) || chdir(dir) < 0 || mkdir(RIDS_DIR, 0700) < 0) {
        perror(dir);
        return (1);
    }

    memset(&keys, 0, sizeof(keys));
    write_file(KEYS_FILE, "001 one any k1\n002 two any k2\n003 three 10.0.0.3 k3\n");
    write_file(RIDS_DIR "/" SENDER_COUNTER, "7:70:");
    OS_ReadKeys(&keys);
    OS_StartCounter(&keys);
    CHECK(rids_opened == 3, "start opens every agent's file");
    heard(&keys, "001", 5, 11);
    heard(&keys, "002", 5, 22);
    heard(&keys, "003", 5, 33);
    fd1 = agent(&keys, "001")->rids_fd;
    fd3 = agent(&keys, "003")->rids_fd;
    sender = keys.sender_fp;

    /* One agent added */
    CHECK(reload(&keys, "001 one any k1\n002 two any k2\n003 three 10.0.0.3 k3\n"
                        "004 four any k4\n") == 1 && keys.keysize == 4,
          "added agent is loaded");
    CHECK(rids_opened == 1 && rids_closed == 0, "only the added agent's file is opened");
    CHECK(agent(&keys, "001")->rids_fd == fd1 && keys.sender_fp == sender,
          "the other files stay open");
    CHECK(counter_is(&keys, "001", 5, 11) && counter_is(&keys, "002", 5, 22) &&
          counter_is(&keys, "003", 5, 33) && counter_is(&keys, "004", 0, 0),
          "counters go on");
    entry = agent(&keys, "001");
    CHECK(entry->rcvd == 1011 && entry->peer_info.ss_family == AF_INET &&
          entry->crypto_method == W_METH_BLOWFISH, "agent state is kept");
    CHECK(global_count == 7 && local_count == 70, "sender counter is not rewound");

    /* One removed: the slots after it move up */
    CHECK(reload(&keys, "001 one any k1\n002 #*#*#*#*#*#\n003 three 10.0.0.3 k3\n"
                        "004 four any k4\n") == 1 && !agent(&keys, "002"),
          "removed agent is gone");
    CHECK(rids_opened == 0 && rids_closed == 1, "only the removed agent's file is closed");
    entry = agent(&keys, "003");
    CHECK(entry->keyid == 1 && entry->rids_fd == fd3 && counter_is(&keys, "003", 5, 33) &&
          entry->rcvd == 1033, "renumbered agent keeps its own file and state");
    CHECK(stored("002", 5, 22), "removed agent's counter was stored");

    /* It returns with another key; its rids file was not removed */
    reload(&keys, "001 one any k1\n002 two any new\n003 three 10.0.0.3 k3\n004 four any k4\n");
    CHECK(counter_is(&keys, "002", 5, 22) && agent(&keys, "002")->rcvd == 0,
          "agent that returns goes on from the stored counter");

    /* New address and new key for agents that stay */
    heard(&keys, "001", 6, 1);
    reload(&keys, "001 one any changed\n002 two any new\n003 three 10.0.0.4 k3\n004 four any k4\n");
    CHECK(rids_opened == 0 && counter_is(&keys, "001", 6, 1) &&
          counter_is(&keys, "003", 5, 33), "changed agents keep their counters");
    entry = agent(&keys, "003");
    CHECK(entry->rcvd == 0 && entry->peer_info.ss_family == 0 &&
          strcmp(entry->ip->ip, "10.0.0.4") == 0, "state is not kept for a new address");
    CHECK(OS_IsAllowedIP(&keys, "10.0.0.3") < 0 && OS_IsAllowedIP(&keys, "10.0.0.4") == 2,
          "address lookup is the new one");

    /* Removed and added again with the same id: manage_agents removes the
     * file, which resets the counter. Another program may also replace it. */
    unlink(RIDS_DIR "/001");
    write_file("replaced", "9:9:");
    if (rename("replaced", RIDS_DIR "/003") < 0) {
        perror("rename");
        return (1);
    }
    reload(&keys, "001 one any again\n002 two any new\n003 three 10.0.0.4 k3\n004 four any k4\n");
    CHECK(counter_is(&keys, "001", 0, 0), "removed rids file resets the counter");
    CHECK(counter_is(&keys, "003", 9, 9), "replaced rids file is read");
    CHECK(rids_opened == 2 && rids_closed == 2, "only these two files are opened again");

    /* The same id twice: one file must not end up in two entries */
    reload(&keys, "001 one any again\n001 one any again\n003 three 10.0.0.4 k3\n");
    CHECK(keys.keysize == 3 && keys.keyentries[0]->rids_fd >= 0 &&
          keys.keyentries[1]->rids_fd >= 0 &&
          keys.keyentries[0]->rids_fd != keys.keyentries[1]->rids_fd,
          "duplicate id has a file of its own");
    reload(&keys, "001 one any again\n003 three 10.0.0.4 k3\n");
    CHECK(keys.keysize == 2 && counter_is(&keys, "003", 9, 9), "duplicate id is dropped");

    /* A file remoted cannot go on with: it exits, the counters stored */
    CHECK(exits_with_counters(&keys, 80, ""),
          "counters are stored before exiting on an empty file");
    CHECK(exits_with_counters(&keys, 81, "001 one any again\n009 nine not-an-ip k9\n"),
          "counters are stored before exiting on an invalid address");
    CHECK(exits_with_counters(&keys, 82, NULL),
          "counters are stored before exiting on a missing file");
    heard(&keys, "001", 8, 83);

    /* With pass_empty_keyfile it stays up with no agents, and recovers */
    OS_PassEmptyKeyfile();
    CHECK(reload(&keys, "") == 1 && keys.keysize == 0 && !agent(&keys, "001"),
          "empty file leaves no agent");
    reload(&keys, "001 one any again\n");
    CHECK(counter_is(&keys, "001", 8, 83), "agents return after an empty file");

    OS_FreeKeys(&keys);
    unlink(KEYS_FILE);
    unlink(RIDS_DIR "/001");
    unlink(RIDS_DIR "/002");
    unlink(RIDS_DIR "/003");
    unlink(RIDS_DIR "/004");
    unlink(RIDS_DIR "/" SENDER_COUNTER);
    if (rmdir(RIDS_DIR) < 0 || chdir("/") < 0 || rmdir(dir) < 0) {
        fprintf(stderr, "WARN: %s was not removed\n", dir);
    }

    if (failures) {
        fprintf(stderr, "FAIL: %d check(s)\n", failures);
        return (1);
    }
    printf("PASS: a reload only touches the agents that changed\n");
    return (0);
}
