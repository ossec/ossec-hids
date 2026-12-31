/* Copyright (C) 2009 Trend Micro Inc.
 * All rights reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "shared.h"
#include "headers/sec.h"
#include "os_zlib/os_zlib.h"
#include "os_crypto/md5/md5_op.h"
#include "os_crypto/blowfish/bf_op.h"
#include "os_crypto/aes/aes_op.h"
#include <sys/stat.h>

/* Helper for File_Inode */
static ino_t File_Inode(const char *file) {
    struct stat statbuf;
    if (stat(file, &statbuf) < 0) return 0;
    return statbuf.st_ino;
}

/* Prototypes */
static void StoreCounter(const keystore *keys, int id, unsigned int global, unsigned int local) __attribute((nonnull));
static void ReloadCounter(keystore *keys, unsigned int id, const char * cid) __attribute((nonnull));
static void ReloadSenderCounter(keystore *keys) __attribute((nonnull));
static void store_sender_counter(const keystore *keys, unsigned int global, unsigned int local) __attribute((nonnull));
static char *CheckSum(char *msg, size_t length) __attribute((nonnull));
static FILE *fopen_rids(const char *rids_file) __attribute((nonnull));
static int read_rids(int fd, unsigned int *global, unsigned int *local) __attribute((nonnull));

/* Sending counts */
static unsigned int global_count = 0;
static unsigned int local_count  = 0;
static pthread_mutex_t sender_counter_mutex = PTHREAD_MUTEX_INITIALIZER;

/* Manager and agent share one key and one message format, and nothing in a
 * message says which side made it: without more, a datagram sent back to its
 * maker decrypts, passes the checksum and is only held to the counter check.
 * The counters tell the directions apart. The manager numbers what it sends
 * from this base, which no agent's counter reaches (about 10^13 messages),
 * and refuses a message numbered from it as one of its own. An agent that
 * has accepted a manager message refuses its own, lower, counters as old.
 * Fits the ten digit field and the atoi() in ReadSecMSG().
 */
#define MANAGER_COUNTER_BASE    1000000000U

/* Average compression rates */
static unsigned int evt_count = 0;
static unsigned int rcv_count = 0;
static size_t c_orig_size = 0;
static size_t c_comp_size = 0;

/* Static variables (read from define file) */
static unsigned int _s_comp_print = 0;
static unsigned int _s_recv_flush = 0;

static int _s_verify_counter = 1;

/* Whether ReadSecMSG() writes the counter it just accepted to the rids file.
 * Remoted does so every recv_counter_flush messages and stores the rest on
 * key reload and shutdown (OS_StoreAgentCounters). An agent is sent few
 * messages and exits from its signal handler, so what it has not written
 * is lost on a restart and recorded manager messages would pass the replay
 * check again. It stores every counter, as CreateSecMSG() does for the
 * sender counter.
 */
static int recv_counter_store_due(void)
{
#ifdef CLIENT
    return (1);
#else
    return (rcv_count >= _s_recv_flush);
#endif
}

/* Remoted installs remoted_log_reject here, and the agent agent_log_reject,
 * so decrypt/format failures cannot flood ossec.log (ANT-2026-JA2NXEW1).
 * NULL = always log (tools). */
static os_secmsg_reject_log_fn secmsg_reject_log_fn = NULL;

void OS_SetSecMSGRejectLogFn(os_secmsg_reject_log_fn fn)
{
    secmsg_reject_log_fn = fn;
}

static int secmsg_may_log_reject(void)
{
    if (!secmsg_reject_log_fn) {
        return (1);
    }
    return (secmsg_reject_log_fn());
}

#define SECMSG_MERROR(...) do { \
        if (secmsg_may_log_reject()) { \
            merror(__VA_ARGS__); \
        } \
    } while (0)


/* Crypto methods function */
int doEncryptByMethod(const char *input, char *output, const char *charkey,
    long size, short int action,int method)
{
    switch(method)
    {
        case W_METH_BLOWFISH:
            return OS_BF_Str(input, output,
                    charkey,
                    size,
                    action);
        case W_METH_AES:
            return OS_AES_Str(input, output,
                charkey,
                size,
                action);

        default:
            return 0; // OS_INVALID
    }
}

/* Set the agent crypto method readed from the ossec.conf file */
void os_set_agent_crypto_method(keystore * keys,const int method){
    keys->keyentries[0]->crypto_method = method;
}

static time_t saved_time = 0;

/* Read counters for each agent */
void OS_StartCounter(keystore *keys)
{
    unsigned int i;
    char rids_file[OS_FLSIZE + 1];

    rids_file[OS_FLSIZE] = '\0';

    /* debug2("OS_StartCounter: keysize: %u", keys->keysize); */

    /* Start receiving counter (agents only; sender is not keyentries[keysize]) */
    for (i = 0; i < keys->keysize; i++) {
        /* Kept open across a reload (OS_KeepCounter) */
        if (keys->keyentries[i]->rids_fd >= 0) {
            continue;
        }

        snprintf(rids_file, OS_FLSIZE, "%s/%s",
                 RIDS_DIR,
                 keys->keyentries[i]->id);

        keys->keyentries[i]->rids_fd = open(rids_file, O_RDWR | O_CREAT, 0666);

        if (keys->keyentries[i]->rids_fd < 0) {
            int my_error = errno;

            /* Just in case we run out of file descriptors */
            if ((i > 10) && (keys->keyentries[i - 1]->rids_fd >= 0)) {
                close(keys->keyentries[i - 1]->rids_fd);

                if (keys->keyentries[i - 2]->rids_fd >= 0) {
                    close(keys->keyentries[i - 2]->rids_fd);
                }
            }

            merror("Unable to open agent file. errno: %d", my_error);
            ErrorExit(FOPEN_ERROR, __local_name, rids_file, my_error, strerror(my_error));
        } else {
            unsigned int g_c = 0, l_c = 0;
            if (!read_rids(keys->keyentries[i]->rids_fd, &g_c, &l_c)) {
                debug2("No previous counter available for '%s'.",
                        keys->keyentries[i]->name);

                g_c = 0;
                l_c = 0;
            }

            debug2("Assigning counter for agent %s: '%u:%u'.",
                    keys->keyentries[i]->name, g_c, l_c);

            keys->keyentries[i]->global = g_c;
            keys->keyentries[i]->local = l_c;
        }

        /* Per-entry mutex is initialized in __chash() at allocation. */
        keys->keyentries[i]->inode = File_Inode(rids_file);
    }

    if (!keys->sender_fp) {
        snprintf(rids_file, OS_FLSIZE, "%s/%s", RIDS_DIR, SENDER_COUNTER);
        keys->sender_fp = fopen_rids(rids_file);
        if (!keys->sender_fp) {
            int my_error = errno;
            merror("Unable to open sender counter file. errno: %d", my_error);
            ErrorExit(FOPEN_ERROR, __local_name, rids_file, my_error, strerror(my_error));
        } else {
            unsigned int g_c = 0, l_c = 0;
            if (fscanf(keys->sender_fp, "%u:%u", &g_c, &l_c) != 2) {
                debug2("No previous sender counter.");
                /* Keep in-memory counters. Zeroing here rewinds the outbound
                 * counter on reload and agents reject later server messages.
                 */
            } else {
                debug2("Assigning sender counter: %u:%u", g_c, l_c);
                global_count = g_c;
                local_count = l_c;
            }
        }
        keys->sender_inode = File_Inode(rids_file);
    }

    debug2("Stored counter.");

    /* Get counter values */
    if (_s_recv_flush == 0) {
        _s_recv_flush = (unsigned int) getDefine_Int("remoted",
                        "recv_counter_flush",
                        10, 999999);
    }

    /* Average printout values */
    if (_s_comp_print == 0) {
        _s_comp_print = (unsigned int) getDefine_Int("remoted",
                        "comp_average_printout",
                        10, 999999);
    }


    _s_verify_counter = getDefine_Int("remoted", "verify_msg_id" , 0, 1);
}

/* Move the open rids file and its counter from prev to entry, the same agent
 * before and after a reload. Not if the file on disk is no longer the open
 * one: a removed or replaced file is how a counter is reset, and
 * OS_StartCounter() then reads what is there now.
 */
void OS_KeepCounter(keyentry *entry, keyentry *prev)
{
    char rids_file[OS_FLSIZE + 1];

    if (prev->rids_fd < 0 || prev->inode == 0) {
        return;
    }

    snprintf(rids_file, OS_FLSIZE, "%s/%s", RIDS_DIR, entry->id);
    if (File_Inode(rids_file) != prev->inode) {
        return;
    }

    entry->rids_fd = prev->rids_fd;
    entry->inode = prev->inode;
    entry->global = prev->global;
    entry->local = prev->local;
    prev->rids_fd = -1;
}

/* Remove the ID counter */
void OS_RemoveCounter(const char *id)
{
    char rids_file[OS_FLSIZE + 1];
    snprintf(rids_file, OS_FLSIZE, "%s/%s", RIDS_DIR, id);
    if ((unlink(rids_file)) < 0) {
        if (errno != ENOENT) {
            merror("%s: ERROR: Cannot unlink %s: %s", __local_name, rids_file, strerror(errno));
        }
    }
}

static FILE *fopen_rids(const char *rids_file)
{
    FILE *fp;

    fp = fopen(rids_file, "r+");
    if (!fp) {
        /* r+ fails when the file does not exist; w+ creates it read/write
         * so the following fscanf/fprintf paths both work.
         */
        fp = fopen(rids_file, "w+");
    }
    return (fp);
}

/* Read the counter from the beginning of an agent's rids file.
 * Returns 0 if there is none, e.g. in a new file.
 */
static int read_rids(int fd, unsigned int *global, unsigned int *local)
{
    char buf[64];
    int size;

    if (lseek(fd, 0, SEEK_SET) != 0) {
        return (0);
    }
    size = (int)read(fd, buf, sizeof(buf) - 1);
    if (size <= 0) {
        return (0);
    }
    buf[size] = '\0';
    return (sscanf(buf, "%u:%u", global, local) == 2);
}

/* Caller must hold sender_counter_mutex. */
static void store_sender_counter(const keystore *keys, unsigned int global, unsigned int local)
{
    if (!keys->sender_fp) {
        return;
    }

    /* Write to the beginning of the file */
    if (fseek(keys->sender_fp, 0, SEEK_SET) != 0) {
        merror("Unable to seek sender counter: %s (%d)", strerror(errno), errno);
        return;
    }
    fprintf(keys->sender_fp, "%u:%u:", global, local);
    fflush(keys->sender_fp);
}

/* Persist the outbound sender counter. Never writes agent rids. */
void OS_StoreSenderCounter(const keystore *keys, unsigned int global, unsigned int local)
{
    os_mutex_lock(&sender_counter_mutex);
    store_sender_counter(keys, global, local);
    os_mutex_unlock(&sender_counter_mutex);
}

void OS_CloseSenderCounter(keystore *keys)
{
    os_mutex_lock(&sender_counter_mutex);
    if (keys->sender_fp) {
        fclose(keys->sender_fp);
        keys->sender_fp = NULL;
        keys->sender_inode = 0;
    }
    os_mutex_unlock(&sender_counter_mutex);
}

/* Store the global and local count of events */
static void StoreCounter(const keystore *keys, int id, unsigned int global, unsigned int local)
{
    char buf[64];
    int fd = keys->keyentries[id]->rids_fd;
    int size;

    /* ReloadCounter() could not open the file, and has logged it */
    if (fd < 0) {
        return;
    }

    /* Write to the beginning of the file */
    size = snprintf(buf, sizeof(buf), "%u:%u:", global, local);
    if (lseek(fd, 0, SEEK_SET) != 0 || write(fd, buf, size) != size) {
        SECMSG_MERROR("%s: ERROR: Unable to store counter of agent '%s': %s (%d)",
                      __local_name, keys->keyentries[id]->id, strerror(errno), errno);
    }
}

/* Persist every agent's receive counter. ReadSecMSG only writes a rids
 * file every recv_counter_flush accepted messages, so the in-memory
 * counters must be stored before the keystore is freed (reload) or the
 * daemon exits; otherwise OS_StartCounter reads back stale values and
 * already accepted messages pass the replay check again.
 * Caller must hold the key write lock in remoted.
 */
void OS_StoreAgentCounters(const keystore *keys)
{
    unsigned int i;

    for (i = 0; i < keys->keysize; i++) {
        if (keys->keyentries[i] && keys->keyentries[i]->rids_fd >= 0) {
            StoreCounter(keys, (int)i, keys->keyentries[i]->global,
                         keys->keyentries[i]->local);
        }
    }
}

/* Reload the global and local count of events */
static void ReloadCounter(keystore *keys, unsigned int id, const char * cid)
{
    ino_t new_inode;
    char rids_file[OS_FLSIZE + 1];

    snprintf(rids_file, OS_FLSIZE, "%s/%s", RIDS_DIR, cid);
    new_inode = File_Inode(rids_file);

    os_mutex_lock(&keys->keyentries[id]->mutex);

    if (keys->keyentries[id]->inode != new_inode) {
        if (keys->keyentries[id]->rids_fd >= 0) {
            close(keys->keyentries[id]->rids_fd);
        }
        keys->keyentries[id]->rids_fd = open(rids_file, O_RDWR);

        if (keys->keyentries[id]->rids_fd < 0) {
            keys->keyentries[id]->rids_fd = open(rids_file, O_RDWR | O_CREAT | O_TRUNC, 0666);
            if (keys->keyentries[id]->rids_fd < 0) {
                goto fail_open;
            }
        }
        else {
            unsigned int g_c = 0;
            unsigned int l_c = 0;

            if (!read_rids(keys->keyentries[id]->rids_fd, &g_c, &l_c)) {
                debug2("No previous counter available for '%s'.", keys->keyentries[id]->id);

                g_c = 0;
                l_c = 0;
            }

            debug1("Reloading counter for agent %s: '%u:%u'.", keys->keyentries[id]->id, g_c, l_c);

            keys->keyentries[id]->global = g_c;
            keys->keyentries[id]->local = l_c;
        }

        keys->keyentries[id]->inode = new_inode;
    }

    os_mutex_unlock(&keys->keyentries[id]->mutex);
    return;

fail_open:
    os_mutex_unlock(&keys->keyentries[id]->mutex);
    merror("Unable to reload counter '%s': %s (%d)", cid, strerror(errno), errno);
}

static void ReloadSenderCounter(keystore *keys)
{
    /* Caller (CreateSecMSG) holds sender_counter_mutex. */
    ino_t new_inode;
    char rids_file[OS_FLSIZE + 1];

    snprintf(rids_file, OS_FLSIZE, "%s/%s", RIDS_DIR, SENDER_COUNTER);
    new_inode = File_Inode(rids_file);

    if (keys->sender_inode == new_inode && keys->sender_fp) {
        return;
    }

    if (keys->sender_fp) {
        fclose(keys->sender_fp);
        keys->sender_fp = NULL;
    }

    keys->sender_fp = fopen_rids(rids_file);
    if (!keys->sender_fp) {
        merror("Unable to reload counter '%s': %s (%d)", SENDER_COUNTER, strerror(errno), errno);
        keys->sender_inode = 0;
        return;
    }

    {
        unsigned int g_c = 0;
        unsigned int l_c = 0;

        if (fscanf(keys->sender_fp, "%u:%u", &g_c, &l_c) != 2) {
            debug1("No previous sender counter.");
            /* Keep in-memory global/local. Zeroing here would rewind the
             * outbound counter and make agents reject later server messages.
             */
        } else {
            debug1("Reloading sender counter: %u:%u", g_c, l_c);
            global_count = g_c;
            local_count = l_c;
        }
    }

    /* Restat after create/reopen so we don't store inode 0 for a new file. */
    keys->sender_inode = File_Inode(rids_file);
}

/* Verify the checksum of the message
 * Returns NULL on error or the message on success
 */
static char *CheckSum(char *msg, size_t length)
{
    os_md5 recvd_sum;
    os_md5 checksum;

    /* The first 32 bytes are the received digest. A shorter message
     * must not be hashed: subtracting 32 from a small size_t wraps,
     * and the hash then reads past the buffer.
     */
    if (length <= 32) {
        return (NULL);
    }

    strncpy(recvd_sum, msg, 32);
    recvd_sum[32] = '\0';

    msg += 32;

    OS_MD5_Bytes(msg, length - 32, checksum);

    if (strncmp(checksum, recvd_sum, 32) != 0) {
        return (NULL);
    }

    return (msg);
}

char *ReadSecMSG(keystore *keys, char *buffer, size_t buffer_max, char *cleartext, int id, unsigned int buffer_size, size_t *final_size, const char *srcip)
{
    unsigned int msg_global = 0;
    unsigned int msg_local = 0;
    char *f_msg;
    /* Cipher of this datagram. Only stored in the key entry once the
     * message has been authenticated, so a forged frame cannot change
     * the cipher CreateSecMSG() uses toward the agent (ANT-2026-2NLM3GPL).
     */
    crypt_method crypto_method = keys->keyentries[id]->crypto_method;
    int aes_len;

    /* *final_size is only meaningful when a message is returned. Zero it
     * here and only populate it on success so every reject leaves 0 behind,
     * not a prior datagram's size (receiver-win.c reuses the variable across
     * datagrams).
     */
    *final_size = 0;

    /* The message is inflated back into buffer, so the room left in it
     * (buffer_max) shrinks with every prefix byte stepped over here.
     */
    if (strncmp(buffer, "#AES", 4) == 0) {
        if (buffer_max < 4) {
            SECMSG_MERROR(ENCSIZE_ERROR, __local_name, keys->keyentries[id]->id);
            return (NULL);
        }
        buffer += 4;
        buffer_max -= 4;
#ifndef CLIENT
        crypto_method = W_METH_AES;
#endif
    } else {
#ifndef CLIENT
        crypto_method = W_METH_BLOWFISH;
#endif
    }

    if (*buffer == ':') {
        if (buffer_max < 1) {
            SECMSG_MERROR(ENCSIZE_ERROR, __local_name, keys->keyentries[id]->id);
            return (NULL);
        }
        buffer++;
        buffer_max--;
    } else {
        SECMSG_MERROR(ENCFORMAT_ERROR, __local_name, keys->keyentries[id]->id);
        return (NULL);
    }

    /* Refuse a body that cannot hold a message. With nothing to decrypt,
     * cleartext would still contain the previous datagram (from any agent)
     * and be parsed, checksummed and counter-checked as this one's.
     * buffer_size > OS_MAXSTR also catches the unsigned wrap from a
     * datagram that ends right after the !id! prefix (recv_b - 1).
     */
    if (buffer_size == 0 || buffer_size > OS_MAXSTR) {
        SECMSG_MERROR(ENCSIZE_ERROR, __local_name, keys->keyentries[id]->id);
        return (NULL);
    }

    /* Only bytes produced by this decryption may select the format below */
    cleartext[0] = '\0';

    /* Decrypt message */
    switch (crypto_method) {
        case W_METH_BLOWFISH:
            /* CreateSecMSG() pads to whole 8-byte blocks. BF_cbc_encrypt()
             * would complete a partial last block with the bytes behind the
             * datagram: an earlier message (from any agent) still in the
             * receive buffer, or the stack after it.
             */
            if (buffer_size % 8 != 0) {
                SECMSG_MERROR(ENCSIZE_ERROR, __local_name, keys->keyentries[id]->id);
                return (NULL);
            }
            if (!OS_BF_Str(buffer, cleartext, keys->keyentries[id]->key,
                        buffer_size, OS_DECRYPT)) {
                SECMSG_MERROR(ENCKEY_ERROR, __local_name, keys->keyentries[id]->ip->ip);
                return (NULL);
            }
            break;
        case W_METH_AES:
            /* buffer_size still counts the leading "#AES"; the decrypt length
             * is buffer_size-4. Reject before that subtraction so 1..3 cannot
             * wrap to a multi-gigabyte length (OpenSSL was the only stop). */
            if (buffer_size <= 4) {
                SECMSG_MERROR(ENCSIZE_ERROR, __local_name, keys->keyentries[id]->id);
                return (NULL);
            }
            aes_len = OS_AES_Str(buffer, cleartext, keys->keyentries[id]->key,
                buffer_size-4, OS_DECRYPT);
            if (aes_len <= 0 || (unsigned int)aes_len > OS_MAXSTR) {
                SECMSG_MERROR(ENCKEY_ERROR, __local_name, keys->keyentries[id]->ip->ip);
                return (NULL);
            }
            /* The message is what was decrypted, which is shorter than the
             * datagram by "#AES", the IV and the cipher padding. Past it,
             * cleartext still holds earlier datagrams (from any agent), and
             * those bytes must not be inflated or checksummed as this one. */
            buffer_size = (unsigned int)aes_len;
            break;
    }

    /* Compressed */
    if (cleartext[0] == '!') {
        size_t uncompressed_size;
        size_t payload_size;

        cleartext[buffer_size] = '\0';
        cleartext++;
        buffer_size--;

        /* Remove padding */
        while (*cleartext == '!') {
            cleartext++;
            buffer_size--;
        }

        /* Uncompress into what is left of buffer, keeping one byte for
         * the terminator os_zlib_uncompress() appends (ANT-2026-739QMECR).
         */
        if (buffer_max < 1 ||
            (uncompressed_size = os_zlib_uncompress(cleartext, buffer, buffer_size,
                                                    buffer_max - 1), !uncompressed_size)) {
            SECMSG_MERROR(UNCOMPRESS_ERR, __local_name);
            return (NULL);
        }

        /* Check checksum */

        if (f_msg = CheckSum(buffer, uncompressed_size), !f_msg) {
            SECMSG_MERROR(ENCSUM_ERROR, __local_name, keys->keyentries[id]->ip->ip);
            return (NULL);
        }

        /* Header is 32-byte MD5 + 5-byte random + 10-byte global counter +
         * ':' + 5-byte local counter (53 bytes total). Refuse shorter frames
         * before advancing f_msg past the NUL written by os_zlib_uncompress()
         * into residual bytes from an earlier datagram.
         */
        if (uncompressed_size < 53) {
            SECMSG_MERROR(ENCFORMAT_ERROR, __local_name, keys->keyentries[id]->id);
            return (NULL);
        }

        /* Remove random */
        f_msg += 5;

        /* Check count -- protect against replay attacks */
        msg_global = (unsigned int) atoi(f_msg);
        f_msg += 10;

        /* Check for the right message format */
        if (*f_msg != ':') {
            SECMSG_MERROR(ENCFORMAT_ERROR, __local_name, keys->keyentries[id]->id);
            return (NULL);
        }
        f_msg++;

        msg_local = (unsigned int) atoi(f_msg);
        f_msg += 5;
        payload_size = uncompressed_size - (size_t)(f_msg - buffer);

#ifndef CLIENT
        /* One of our own messages, sent back to us. Refused whatever
         * verify_msg_id says, and before any state of the agent changes.
         */
        if (msg_global >= MANAGER_COUNTER_BASE) {
            SECMSG_MERROR(ENCMGR_ERROR, __local_name, keys->keyentries[id]->name);
            return (NULL);
        }
#endif

        /* Return the message if we don't need to verify the counter */
        if (!_s_verify_counter) {
            /* Update current counts */
            keys->keyentries[id]->global = msg_global;
            keys->keyentries[id]->local = msg_local;
            keys->keyentries[id]->crypto_method = crypto_method;
            if (recv_counter_store_due()) {
                StoreCounter(keys, id, msg_global, msg_local);
            }
            if (rcv_count >= _s_recv_flush) {
                rcv_count = 0;
            }
            rcv_count++;
            *final_size = payload_size;
            return (f_msg);
        }

        if (rcv_count >= _s_recv_flush) {
            ReloadCounter(keys, id, keys->keyentries[id]->id);
        }

        if ((msg_global > keys->keyentries[id]->global) ||
                ((msg_global == keys->keyentries[id]->global) &&
                 (msg_local > keys->keyentries[id]->local))) {
            /* Update current counts */
            keys->keyentries[id]->global = msg_global;
            keys->keyentries[id]->local = msg_local;
            keys->keyentries[id]->crypto_method = crypto_method;

            if (recv_counter_store_due()) {
                StoreCounter(keys, id, msg_global, msg_local);
            }
            if (rcv_count >= _s_recv_flush) {
                rcv_count = 0;
            }
            rcv_count++;
            *final_size = payload_size;
            return (f_msg);
        }

        /* Check if it is a duplicated message */
        if (msg_global == keys->keyentries[id]->global) {
            /* One gate for debug1 + merror so debug logging cannot bypass
             * the remoted reject limiter (ANT-2026-JA2NXEW1). */
            if (secmsg_may_log_reject()) {
                debug1("Duplicate error:  global: %u, local: %u, "
                    "saved global: %u, saved local:%u",
                    msg_global,
                    msg_local,
                    keys->keyentries[id]->global,
                    keys->keyentries[id]->local);
                merror(ENCTIME_ERROR, __local_name, keys->keyentries[id]->name);
            }
            return (NULL);
        }
    }

    /* Old format */
    else if (cleartext[0] == ':') {
        unsigned int msg_count;
        unsigned int msg_time;

        /* Close string */
        cleartext[buffer_size] = '\0';

        /* Check checksum */
        cleartext++;
        f_msg = CheckSum(cleartext, buffer_size);
        if (f_msg == NULL) {
            SECMSG_MERROR(ENCSUM_ERROR, __local_name, keys->keyentries[id]->ip->ip);
            return (NULL);
        }

        /* Header is leading ':' + 32-byte MD5 + 11-byte time + 5-byte count
         * (49 bytes total). Refuse shorter frames before advancing f_msg past
         * cleartext[buffer_size - 1] (the NUL terminator) and scanning stale
         * bytes from an earlier datagram.
         */
        if (buffer_size < 49) {
            SECMSG_MERROR(ENCFORMAT_ERROR, __local_name, keys->keyentries[id]->id);
            return (NULL);
        }

        /* Check time -- protect against replay attacks */
        msg_time = (unsigned int) atoi(f_msg);
        f_msg += 11;

        msg_count = (unsigned int) atoi(f_msg);
        f_msg += 5;


        /* Return the message if we don't need to verify the counter */
        if (!_s_verify_counter) {
            f_msg = strchr(f_msg, ':');
            if (f_msg) {
                f_msg++;
                /* Update current counts */
                keys->keyentries[id]->global = msg_time;
                keys->keyentries[id]->local = msg_count;
                keys->keyentries[id]->crypto_method = crypto_method;
                *final_size = (buffer_size - 1) - (size_t)(f_msg - cleartext);
                return (f_msg);
            } else {
                SECMSG_MERROR(ENCFORMAT_ERROR, __local_name, keys->keyentries[id]->id);
                return (NULL);
            }
        }


        if ((msg_time > keys->keyentries[id]->global) ||
                ((msg_time == keys->keyentries[id]->global) &&
                 (msg_count > keys->keyentries[id]->local))) {
            f_msg = strchr(f_msg, ':');
            if (f_msg) {
                f_msg++;
                /* Update current time and count */
                keys->keyentries[id]->global = msg_time;
                keys->keyentries[id]->local = msg_count;
                keys->keyentries[id]->crypto_method = crypto_method;
                *final_size = (buffer_size - 1) - (size_t)(f_msg - cleartext);
                return (f_msg);
            } else {
                SECMSG_MERROR(ENCFORMAT_ERROR, __local_name, keys->keyentries[id]->id);
                return (NULL);
            }
        }

        /* Check if it is a duplicated message */
        if ((msg_count == keys->keyentries[id]->local) &&
                (msg_time == keys->keyentries[id]->global)) {
            return (NULL);
        }

        /* Warn about duplicated message */
        if (secmsg_may_log_reject()) {
            debug1("Duplicate error:  msg_count: %u, time: %u, "
                   "saved count: %u, saved_time:%u",
                   msg_count,
                   msg_time,
                   keys->keyentries[id]->local,
                   keys->keyentries[id]->global);
            merror(ENCTIME_ERROR, __local_name, keys->keyentries[id]->name);
        }
        return (NULL);
    }

    SECMSG_MERROR(ENCKEY_ERROR, __local_name, srcip);
    return (NULL);
}

/* Create an encrypted message
 * Returns the size
 */
size_t CreateSecMSG(const keystore *keys, const char *msg, size_t msg_length, char *msg_encrypted, unsigned int id)
{
    size_t bfsize;
    size_t length;
    unsigned long int cmp_size;
    u_int16_t rand1;
    unsigned int msg_global;
    unsigned int msg_local;
    char _tmpmsg[OS_MAXSTR + 2];
    char _finmsg[OS_MAXSTR + 2];
    char crypto_token[6] = {0};
    unsigned long crypto_length = 0;
    int crypto_method = 0;
    os_md5 md5sum;
    time_t curr_time;

    /* Check for invalid msg sizes */
    if ((msg_length > (OS_MAXSTR - OS_HEADER_SIZE)) || (msg_length < 1)) {
        curr_time = time(0);
        if (curr_time - saved_time > 3600) {
            merror("Incorrect message size: %lu", (unsigned long)msg_length);
            saved_time = curr_time;
        }
        return (0);
    }

    crypto_method = keys->keyentries[id]->crypto_method;

    switch(crypto_method)
    {
        case W_METH_BLOWFISH:
            memcpy(crypto_token,":",1);
            break;
        case W_METH_AES:
            memcpy(crypto_token,"#AES:",5);
            break;
        default:
            return 0; // OS_INVALID
    }

    /* Random number, take only 5 chars ~= 2^16=65536.
     * Entropy via randombytes_try: pre-chroot /dev/urandom FD on Unix,
     * arc4random on OpenBSD, CryptoAPI (CRYPT_VERIFYCONTEXT) on Windows.
     * Avoids OpenSSL RAND_bytes, which re-opens /dev/urandom by path after
     * chroot and fails on AIX and similar platforms without getrandom().
     */
    if (!randombytes_try(&rand1, sizeof(rand1))) {
        merror("randombytes failed");
        return (0);
    }

    _tmpmsg[OS_MAXSTR + 1] = '\0';
    _finmsg[OS_MAXSTR + 1] = '\0';
    msg_encrypted[OS_MAXSTR] = '\0';

    os_mutex_lock(&sender_counter_mutex);
    ReloadSenderCounter((keystore *)keys);

#ifndef CLIENT
    /* Also moves a counter stored before the manager had a base */
    if (global_count < MANAGER_COUNTER_BASE) {
        global_count += MANAGER_COUNTER_BASE;
    }
#endif

    /* Increase local and global counters */
    if (local_count >= 9997) {
        local_count = 0;
        global_count++;
    }
    local_count++;
    msg_global = global_count;
    msg_local = local_count;
    store_sender_counter(keys, msg_global, msg_local);
    os_mutex_unlock(&sender_counter_mutex);

    length = snprintf(_tmpmsg, OS_MAXSTR, "%05hu%010u:%04u:", rand1, msg_global, msg_local);
    memcpy(_tmpmsg + length, msg, msg_length);
    length += msg_length;

    /* Generate MD5 of the unencrypted string */
    OS_MD5_Bytes(_tmpmsg, length, md5sum);

    /* Generate final msg to be compressed: <md5sum><_tmpmsg> */
    strcpy(_finmsg, md5sum);
    memcpy(_finmsg + 32, _tmpmsg, length);
    length += 32;

    /* Compress the message
     * We assign the first 8 bytes for padding
     */
    cmp_size = os_zlib_compress(_finmsg, _tmpmsg + 8, length, OS_MAXSTR - 12);
    if (!cmp_size) {
        merror(COMPRESS_ERR, __local_name, _finmsg);
        return (0);
    }
    cmp_size++;

    /* Pad the message (needs to be div by 8) */
    bfsize = 8 - (cmp_size % 8);
    if (bfsize == 8) {
        bfsize = 0;
    }

    _tmpmsg[0] = '!';
    _tmpmsg[1] = '!';
    _tmpmsg[2] = '!';
    _tmpmsg[3] = '!';
    _tmpmsg[4] = '!';
    _tmpmsg[5] = '!';
    _tmpmsg[6] = '!';
    _tmpmsg[7] = '!';

    cmp_size += bfsize;

    /* Get average sizes */
    c_orig_size += length;
    c_comp_size += cmp_size;
    if (evt_count > _s_comp_print) {
        debug1("Event count after '%u': %lu->%lu (%lu%%)",
                evt_count,
                (unsigned long)c_orig_size,
                (unsigned long)c_comp_size,
                (unsigned long)((c_comp_size * 100) / c_orig_size));
        evt_count = 0;
        c_orig_size = 0;
        c_comp_size = 0;
    }
    evt_count++;

    /* If the IP is dynamic (not single host), append agent ID to the message */
    #ifdef CLIENT
    if (!isSingleHost(keys->keyentries[id]->ip)) {
        length = snprintf(msg_encrypted, 16, "!%s!%s", keys->keyentries[id]->id,crypto_token);
    } else {
        /* Set beginning of the message */
        length = snprintf(msg_encrypted, 6, "%s",crypto_token);
    }
    #else
    length = snprintf(msg_encrypted, 6, "%s",crypto_token);
    #endif

    /* length is the amount of non-encrypted message appended to the buffer
     * On dynamic IPs, it will include the agent ID
     */
    /* Encrypt everything */
    crypto_length = doEncryptByMethod(_tmpmsg + (7 - bfsize), msg_encrypted + length,
        keys->keyentries[id]->key,
        (long) cmp_size,
        OS_ENCRYPT,crypto_method);

    /* Blowfish returns 1; AES returns ciphertext length. Zero means failure
     * (e.g. AES IV entropy unavailable).
     */
    if (!crypto_length) {
        merror("encryption failed");
        return (0);
    }

    if(cmp_size < crypto_length)
        cmp_size = crypto_length;

    return (cmp_size + length);
}
