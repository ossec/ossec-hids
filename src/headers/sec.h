/* Copyright (C) 2009 Trend Micro Inc.
 * All right reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#ifndef __SEC_H
#define __SEC_H

#include <time.h>
#include <pthread.h>

typedef enum _crypt_method {
    W_METH_BLOWFISH,
    W_METH_AES
} crypt_method;

/* Unique key for each agent */
typedef struct _keyentry {
    time_t rcvd;
    unsigned int local;
    unsigned int keyid;
    unsigned int global;

    char *id;
    char *key;
    char *name;

    os_ip *ip;
    struct sockaddr_storage peer_info;
    /* Open rids file, -1 if none. Not a FILE *: there is one per agent, and
     * fclose() may search a list of all open streams (#958).
     */
    int rids_fd;

    ino_t inode;
    pthread_mutex_t mutex;
    crypt_method crypto_method;
} keyentry;

/* Key storage */
typedef struct _keystore {
    /* Array with all the keys */
    keyentry **keyentries;

    /* Hashes, based on the ID/IP to look up the keys */
    OSHash *keyhash_id;
    OSHash *keyhash_ip;

    /* Total key size */
    unsigned int keysize;

    /* Key file stat */
    time_t file_change;

    /* When the key file was read */
    time_t file_read;

    /*
     * Outbound (sender) counter file. Must not live at
     * keyentries[keysize]: that index becomes 0 during reload and used
     * to overwrite agent 0's rids file (GitHub issue 2065).
     */
    FILE *sender_fp;
    ino_t sender_inode;
} keystore;

/** Function prototypes -- key management **/

/* Check if the authentication keys are present */
int OS_CheckKeys(void);

void OS_PassEmptyKeyfile(void);

/* Read the keys */
void OS_ReadKeys(keystore *keys) __attribute((nonnull));

/* Free the auth keys */
void OS_FreeKeys(keystore *keys) __attribute((nonnull));

/* Check if key changed */
int OS_CheckUpdateKeys(const keystore *keys) __attribute((nonnull));

/* Update the keys if they changed on the system */
int OS_UpdateKeys(keystore *keys) __attribute((nonnull));

/* Start counter for all agents that have no open rids file yet */
void OS_StartCounter(keystore *keys) __attribute((nonnull));

/* Keep the open rids file of an agent across a reload */
void OS_KeepCounter(keyentry *entry, keyentry *prev) __attribute((nonnull));

/* Persist the outbound sender counter (not an agent rids file).
 * Takes the sender-counter mutex; CreateSecMSG already holds that lock
 * and uses the internal unlocked helper instead.
 */
void OS_StoreSenderCounter(const keystore *keys, unsigned int global, unsigned int local) __attribute((nonnull));

/* Persist every agent's receive counter to its rids file (reload/shutdown) */
void OS_StoreAgentCounters(const keystore *keys) __attribute((nonnull));

/* Close the dedicated sender-counter FILE* (locks the sender mutex) */
void OS_CloseSenderCounter(keystore *keys) __attribute((nonnull));

/* Remove counter for id */
void OS_RemoveCounter(const char *id) __attribute((nonnull));

/* Configure to pass if keys file is empty */
void OS_PassEmptyKeyfile();

/** Function prototypes -- agent authorization **/

/* Check if the IP is allowed */
int OS_IsAllowedIP(keystore *keys, const char *srcip) __attribute((nonnull(1)));

/* Check if the ID is allowed */
int OS_IsAllowedID(keystore *keys, const char *id) __attribute((nonnull(1)));

/* Check if the name is valid */
int OS_IsAllowedName(const keystore *keys, const char *name) __attribute((nonnull));

/* Check if the id is valid and dynamic */
int OS_IsAllowedDynamicID(keystore *keys, const char *id, const char *srcip) __attribute((nonnull(1)));


/** Function prototypes -- send/recv messages **/

/* Optional gate for ReadSecMSG failure logging (remoted_log_reject,
 * agent_log_reject). NULL means always log (tools). */
typedef int (*os_secmsg_reject_log_fn)(void);
void OS_SetSecMSGRejectLogFn(os_secmsg_reject_log_fn fn);

/* Decrypt and decompress a remote message.
 * buffer_max is the room left in buffer from the given pointer on, including
 * the terminator: the message is inflated back into it.
 */
char *ReadSecMSG(keystore *keys, char *buffer, size_t buffer_max, char *cleartext, int id, unsigned int buffer_size, size_t *final_size, const char *ip) __attribute((nonnull));

/* Create an OSSEC message (encrypt and compress) */
size_t CreateSecMSG(const keystore *keys, const char *msg, size_t msg_length, char *msg_encrypted, unsigned int id) __attribute((nonnull));

/* Set the agent crypto method readed from the ossec.conf file */
void os_set_agent_crypto_method(keystore * keys,const int method);


/** Remote IDs directories and internal definitions */
#ifndef WIN32
#define RIDS_DIR        "/queue/rids"
#else
#define RIDS_DIR        "rids"
#endif

#define SENDER_COUNTER  "sender_counter"
#define KEYSIZE         128

#endif /* __SEC_H */

