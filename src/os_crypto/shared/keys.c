/* Copyright (C) 2009 Trend Micro Inc.
 * All rights reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "headers/shared.h"
#include "headers/sec.h"
#include "os_crypto/md5/md5_op.h"
#include "os_crypto/blowfish/bf_op.h"

/* Prototypes */
static void __memclear(char *id, char *name, char *ip, char *key, size_t size) __attribute((nonnull));
static void __chash(keystore *keys, const keystore *live, const char *id, const char *name, char *ip, const char *key) __attribute((nonnull(1, 3, 4, 5, 6)));
static void __storelive(const keystore *live);
static void __readkeys(keystore *keys, const keystore *live) __attribute((nonnull(1)));

static int pass_empty_keyfile = 0;

/* Clear keys entries */
static void __memclear(char *id, char *name, char *ip, char *key, size_t size)
{
    memset(id, '\0', size);
    memset(name, '\0', size);
    memset(key, '\0', size);
    memset(ip, '\0', size);
}

/* To be called before exiting on a keys file that can't be used. The receive
 * counters of the agents loaded so far must be on disk by then, or remoted
 * accepts old messages again when it is restarted.
 */
static void __storelive(const keystore *live)
{
    if (live) {
        OS_StoreAgentCounters(live);
    }
}

/* Create the final key */
static void __chash(keystore *keys, const keystore *live, const char *id, const char *name, char *ip, const char *key)
{
    os_md5 filesum1;
    os_md5 filesum2;

    char *tmp_str;
    char _finalstr[KEYSIZE];

    /* Allocate for the whole structure */
    keys->keyentries = (keyentry **)realloc(keys->keyentries,
                                            (keys->keysize + 1) * sizeof(keyentry *));
    if (!keys->keyentries) {
        ErrorExit(MEM_ERROR, __local_name, errno, strerror(errno));
    }
    os_calloc(1, sizeof(keyentry), keys->keyentries[keys->keysize]);

    /* Set configured values for id */
    os_strdup(id, keys->keyentries[keys->keysize]->id);
    OSHash_Add(keys->keyhash_id,
               keys->keyentries[keys->keysize]->id,
               keys->keyentries[keys->keysize]);

    /* Agent IP */
    os_calloc(1, sizeof(os_ip), keys->keyentries[keys->keysize]->ip);
    if (OS_IsValidIP(ip, keys->keyentries[keys->keysize]->ip) == 0) {
        __storelive(live);
        ErrorExit(INVALID_IP, __local_name, ip);
    }

    /* We need to remove the "/" from the CIDR */
    if ((tmp_str = strchr(keys->keyentries[keys->keysize]->ip->ip, '/')) != NULL) {
        *tmp_str = '\0';
    }
    OSHash_Add(keys->keyhash_ip,
               keys->keyentries[keys->keysize]->ip->ip,
               keys->keyentries[keys->keysize]);

    /* Agent name */
    os_strdup(name, keys->keyentries[keys->keysize]->name);

    /* Initialize the variables */
    keys->keyentries[keys->keysize]->rcvd = 0;
    keys->keyentries[keys->keysize]->local = 0;
    keys->keyentries[keys->keysize]->keyid = keys->keysize;
    keys->keyentries[keys->keysize]->global = 0;
    keys->keyentries[keys->keysize]->rids_fd = -1;
    keys->keyentries[keys->keysize]->inode = 0;
    keys->keyentries[keys->keysize]->crypto_method = W_METH_AES;
    pthread_mutex_init(&keys->keyentries[keys->keysize]->mutex, NULL);

    /** Generate final symmetric key **/

    /* MD5 from name, id and key */
    OS_MD5_Str(name, filesum1);
    OS_MD5_Str(id,  filesum2);

    /* Generate new filesum1 */
    snprintf(_finalstr, sizeof(_finalstr) - 1, "%s%s", filesum1, filesum2);

    /* Use just half of the first MD5 (name/id) */
    OS_MD5_Str(_finalstr, filesum1);
    filesum1[15] = '\0';
    filesum1[16] = '\0';

    /* Second md is just the key */
    OS_MD5_Str(key, filesum2);

    /* Generate final key */
    snprintf(_finalstr, 49, "%s%s", filesum2, filesum1);

    /* Final key is 48 * 4 = 192bits */
    os_strdup(_finalstr, keys->keyentries[keys->keysize]->key);

    /* Clean final string from memory */
    memset_secure(_finalstr, '\0', sizeof(_finalstr));

    /* Ready for next */
    keys->keysize++;

    return;
}

/* Check if the authentication key file is present */
int OS_CheckKeys()
{
    FILE *fp;

    if (File_DateofChange(KEYSFILE_PATH) < 0) {
        merror(NO_AUTHFILE, __local_name, KEYSFILE_PATH);
        merror(NO_CLIENT_KEYS, __local_name);
        return (0);
    }

    fp = fopen(KEYSFILE_PATH, "r");
    if (!fp) {
        /* We can leave from here */
        merror(FOPEN_ERROR, __local_name, KEYSFILE_PATH, errno, strerror(errno));
        merror(NO_AUTHFILE, __local_name, KEYSFILE_PATH);
        merror(NO_CLIENT_KEYS, __local_name);
        return (0);
    }

    fclose(fp);

    /* Authentication keys are present */
    return (1);
}

/* Read the authentication keys */
void OS_ReadKeys(keystore *keys)
{
    __readkeys(keys, NULL);
}

/* Read the authentication keys. On a reload, live is the keystore in use. */
static void __readkeys(keystore *keys, const keystore *live)
{
    FILE *fp;
    struct stat keys_stat;
    unsigned int rows;

    char buffer[OS_BUFFER_SIZE + 1];

    char name[KEYSIZE + 1];
    char ip[KEYSIZE + 1];
    char id[KEYSIZE + 1];
    char key[KEYSIZE + 1];

    /* Check if the keys file is present and we can read it */
    if ((keys->file_change = File_DateofChange(KEYS_FILE)) < 0) {
        merror(NO_AUTHFILE, __local_name, KEYS_FILE);
        __storelive(live);
        ErrorExit(NO_CLIENT_KEYS, __local_name);

    }
    keys->file_read = time(NULL);

    fp = fopen(KEYS_FILE, "r");
    if (!fp) {
        /* We can leave from here */
        merror(FOPEN_ERROR, __local_name, KEYS_FILE, errno, strerror(errno));
        __storelive(live);
        ErrorExit(NO_CLIENT_KEYS, __local_name);

    }

    /* Initialize hashes */
    keys->keyhash_id = OSHash_Create();
    keys->keyhash_ip = OSHash_Create();
    if (!keys->keyhash_id || !keys->keyhash_ip) {
        __storelive(live);
        ErrorExit(MEM_ERROR, __local_name, errno, strerror(errno));
    }

    /* About one row per agent. A line is rarely shorter than the 64
     * characters of the key, and there are never more than MAX_AGENTS.
     */
    if (fstat(fileno(fp), &keys_stat) == 0 && keys_stat.st_size > 0) {
        rows = keys_stat.st_size / 64 < MAX_AGENTS ?
               (unsigned int)(keys_stat.st_size / 64) : MAX_AGENTS;
        if (!OSHash_setSize(keys->keyhash_id, rows) ||
                !OSHash_setSize(keys->keyhash_ip, rows)) {
            __storelive(live);
            ErrorExit(MEM_ERROR, __local_name, errno, strerror(errno));
        }
    }

    /* Initialize structure. A caller that already has a live keystore
     * (remoted reload) must keep a copy of it, to free it afterwards.
     * Do not fclose sender_fp here: CLI tools stack-allocate an
     * uninitialized keystore and a garbage FILE* would be closed.
     */
    os_calloc(1, sizeof(keyentry*), keys->keyentries);
    keys->keysize = 0;
    keys->sender_fp = NULL;
    keys->sender_inode = 0;

    /* Zero the buffers */
    __memclear(id, name, ip, key, KEYSIZE + 1);
    memset(buffer, '\0', OS_BUFFER_SIZE + 1);

    /* Read each line. Lines are divided as "id name ip key" */
    while (fgets(buffer, OS_BUFFER_SIZE, fp) != NULL) {
        char *tmp_str;
        char *valid_str;

        if ((buffer[0] == '#') || (buffer[0] == ' ')) {
            continue;
        }

        /* Get ID */
        valid_str = buffer;
        tmp_str = strchr(buffer, ' ');
        if (!tmp_str) {
            merror(INVALID_KEY, __local_name, buffer);
            continue;
        }

        *tmp_str = '\0';
        tmp_str++;
        strncpy(id, valid_str, KEYSIZE - 1);

        /* Removed entry */
        if (*tmp_str == '#') {
            continue;
        }

        /* Get name */
        valid_str = tmp_str;
        tmp_str = strchr(tmp_str, ' ');
        if (!tmp_str) {
            merror(INVALID_KEY, __local_name, buffer);
            continue;
        }

        *tmp_str = '\0';
        tmp_str++;
        strncpy(name, valid_str, KEYSIZE - 1);

        /* Get IP address */
        valid_str = tmp_str;
        tmp_str = strchr(tmp_str, ' ');
        if (!tmp_str) {
            merror(INVALID_KEY, __local_name, buffer);
            continue;
        }

        *tmp_str = '\0';
        tmp_str++;
        strncpy(ip, valid_str, KEYSIZE - 1);

        /* Get key */
        valid_str = tmp_str;
        tmp_str = strchr(tmp_str, '\n');
        if (tmp_str) {
            *tmp_str = '\0';
        }

        strncpy(key, valid_str, KEYSIZE - 1);

        /* Generate the key hash */
        __chash(keys, live, id, name, ip, key);

        /* Clear the memory */
        __memclear(id, name, ip, key, KEYSIZE + 1);

        /* Check for maximum agent size */
        if (keys->keysize >= (MAX_AGENTS - 2)) {
            merror(AG_MAX_ERROR, __local_name, MAX_AGENTS - 2);
            __storelive(live);
            ErrorExit(CONFIG_ERROR, __local_name, KEYS_FILE);
        }

        continue;
    }

    /* Close key file */
    fclose(fp);

    /* Clear one last time before leaving */
    __memclear(id, name, ip, key, KEYSIZE + 1);

    /* Check if there are any agents available */
    if (keys->keysize == 0) {
        merror(NO_CLIENT_KEYS, __local_name);
        if (!pass_empty_keyfile) {
            __storelive(live);
            exit(1);
        }
    }

    return;
}

/* Free the auth keys.
 * remoted must hold key_lock_write() — there is no sleep-to-drain window.
 */
void OS_FreeKeys(keystore *keys)
{
    unsigned int i = 0;
    unsigned int _keysize = 0;
    OSHash *hashid;
    OSHash *haship;

    /* Store the receive counters before the files are closed: they are
     * read back in OS_StartCounter, and the periodic flush in
     * ReadSecMSG may be up to recv_counter_flush messages behind.
     */
    OS_StoreAgentCounters(keys);

    _keysize = keys->keysize;
    keys->keysize = 0;
    hashid = keys->keyhash_id;
    haship = keys->keyhash_ip;

    keys->keyhash_id = NULL;
    keys->keyhash_ip = NULL;

    /* Free the hashes */
    if (hashid) {
        OSHash_Free(hashid);
    }
    if (haship) {
        OSHash_Free(haship);
    }

    if (keys->sender_fp) {
        OS_CloseSenderCounter(keys);
    }

    for (i = 0; i < _keysize; i++) {
        if (keys->keyentries[i]) {
            if (keys->keyentries[i]->ip) {
                free(keys->keyentries[i]->ip->ip);
                free(keys->keyentries[i]->ip);
            }

            if (keys->keyentries[i]->id) {
                free(keys->keyentries[i]->id);
            }

            if (keys->keyentries[i]->key) {
                free(keys->keyentries[i]->key);
            }

            if (keys->keyentries[i]->name) {
                free(keys->keyentries[i]->name);
            }

            /* Close counter */
            if (keys->keyentries[i]->rids_fd >= 0) {
                close(keys->keyentries[i]->rids_fd);
            }

            pthread_mutex_destroy(&keys->keyentries[i]->mutex);

            free(keys->keyentries[i]);
            keys->keyentries[i] = NULL;
        }
    }

    /* Free structure */
    free(keys->keyentries);
    keys->keyentries = NULL;
    keys->keysize = 0;
}

/* Check if key changed */
int OS_CheckUpdateKeys(const keystore *keys)
{
    if (keys->file_change !=  File_DateofChange(KEYS_FILE)) {
        return (1);
    }

    /* The date has a resolution of one second: a key that is added later in
     * the second of the read leaves it as it is. A file that was read before
     * the second of its date was over is read once more afterwards.
     */
    if (keys->file_change >= keys->file_read &&
            time(NULL) > keys->file_change) {
        return (1);
    }
    return (0);
}

/* Take over what is known about the agents that were already loaded: the
 * open rids file with its counter, and where the agent was last heard from.
 * What is not taken stays in old, for OS_FreeKeys() to store and close.
 */
static void __keepagents(keystore *keys, keystore *old)
{
    unsigned int i;

    /* CreateSecMSG() reopens the sender counter by itself if it was replaced */
    keys->sender_fp = old->sender_fp;
    keys->sender_inode = old->sender_inode;
    old->sender_fp = NULL;

    for (i = 0; i < keys->keysize; i++) {
        keyentry *entry = keys->keyentries[i];
        keyentry *prev = (keyentry *) OSHash_Get(old->keyhash_id, entry->id);

        if (!prev) {
            continue;
        }

        OS_KeepCounter(entry, prev);

        if (strcmp(entry->ip->ip, prev->ip->ip) == 0) {
            entry->rcvd = prev->rcvd;
            entry->peer_info = prev->peer_info;
            entry->crypto_method = prev->crypto_method;
        }
    }
}

/* Update the keys if changed.
 * Remoted receives nothing meanwhile, so an agent that stays keeps its open
 * rids file: with tens of thousands of agents, closing and opening them all
 * took many seconds for a single added key (#958).
 */
int OS_UpdateKeys(keystore *keys)
{
    keystore old;

    if (!OS_CheckUpdateKeys(keys)) {
        return (0);
    }

    merror(ENCFILE_CHANGED, __local_name);

    /* Read keys. This sets every field of the keystore anew. */
    verbose(ENC_READ, __local_name);
    old = *keys;
    __readkeys(keys, &old);

    __keepagents(keys, &old);

    /* Before new files are opened: a rids file that is opened again must
     * already have its last counter, and descriptors are limited.
     */
    debug1("%s: DEBUG: Freekeys", __local_name);
    OS_FreeKeys(&old);

    debug1("%s: DEBUG: OS_StartCounter", __local_name);
    OS_StartCounter(keys);

    debug1("%s: DEBUG: OS_UpdateKeys completed", __local_name);
    return (1);
}

/* Check if an IP address is allowed to connect */
int OS_IsAllowedIP(keystore *keys, const char *srcip)
{
    keyentry *entry;

    if (srcip == NULL) {
        return (-1);
    }

    entry = (keyentry *) OSHash_Get(keys->keyhash_ip, srcip);
    if (entry) {
        return ((int)entry->keyid);
    }

    return (-1);
}

/* Check if the agent name is valid */
int OS_IsAllowedName(const keystore *keys, const char *name)
{
    unsigned int i = 0;

    for (i = 0; i < keys->keysize; i++) {
        if (strcmp(keys->keyentries[i]->name, name) == 0) {
            return ((int)i);
        }
    }

    return (-1);
}

int OS_IsAllowedID(keystore *keys, const char *id)
{
    keyentry *entry;

    if (id == NULL) {
        return (-1);
    }

    entry = (keyentry *) OSHash_Get(keys->keyhash_id, id);
    if (entry) {
        return ((int)entry->keyid);
    }
    return (-1);
}


/* Used for dynamic IP addresses */
int OS_IsAllowedDynamicID(keystore *keys, const char *id, const char *srcip)
{
    keyentry *entry;

    if (id == NULL) {
        return (-1);
    }

    entry = (keyentry *) OSHash_Get(keys->keyhash_id, id);
    if (entry) {
        if (OS_IPFound(srcip, entry->ip)) {
            return ((int)entry->keyid);
        }
    }

    return (-1);
}
 /* Configure to pass if keys file is empty */
 void OS_PassEmptyKeyfile() {
     pass_empty_keyfile = 1;
 }
