/*
 * Regression: Blowfish body with a partial last block in ReadSecMSG
 *
 * CWE-125
 *
 * CreateSecMSG() pads every Blowfish body to whole 8-byte blocks, but
 * ReadSecMSG() handed any length to OS_BF_Str(). BF_cbc_encrypt() reads a
 * full block for the tail, so up to 7 bytes from behind the datagram took
 * part in the decryption. In ossec-remoted those are left over from an
 * earlier (other agent's) message in the receive buffer, and the ack told
 * the sender whether its guess for them was right.
 *
 * ReadSecMSG() must refuse a Blowfish body that is not a multiple of 8 with
 * ENCSIZE_ERROR (1405) before decrypting; whole-block bodies still decrypt.
 *
 * Build (from src/):
 *   make -f tests/regressions/Makefile issue_bf_partial_block
 *
 * Run:
 *   ./issue_bf_partial_block
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "shared.h"
#include "headers/sec.h"
#include "os_crypto/blowfish/bf_op.h"

const char *__local_name = "bf-partial-block-test";

void debug1(const char *msg, ...) { (void)msg; }
void debug2(const char *msg, ...) { (void)msg; }
void ErrorExit(const char *msg, ...) { (void)msg; exit(1); }
int getDefine_Int(const char *high, const char *low, int min, int max)
{
    (void)high; (void)low; (void)min; (void)max;
    return 0;
}
void os_mutex_lock(pthread_mutex_t *mutex) { (void)mutex; }
void os_mutex_unlock(pthread_mutex_t *mutex) { (void)mutex; }
unsigned long int os_zlib_compress(const char *src, char *dst,
                                   unsigned long int src_size,
                                   unsigned long int dst_size)
{
    (void)src; (void)dst; (void)src_size; (void)dst_size;
    return 0;
}

/* Reached only once a body was decrypted to a '!' (compressed) message. */
static int uncompress_calls;

unsigned long int os_zlib_uncompress(const char *src, char *dst,
                                     unsigned long int src_size,
                                     unsigned long int dst_size)
{
    (void)src; (void)dst; (void)src_size; (void)dst_size;
    uncompress_calls++;
    return 0;
}
int randombytes_try(void *ptr, size_t length)
{
    (void)ptr; (void)length;
    return 0;
}
int OS_AES_Str(const char *input, char *output, const char *charkey,
               long size, short int action)
{
    (void)input; (void)output; (void)charkey; (void)size; (void)action;
    return 0;
}

static int failures;
static const char *last_error;

void merror(const char *msg, ...)
{
    last_error = msg;
}

/* ":" + a two-block Blowfish body, as it sits in the receive buffer. The
 * frame handed to ReadSecMSG() is its first buffer_size bytes; whatever
 * follows plays the leftover of an earlier datagram. */
static char *read_frame(keystore *keys, const char *frame,
                        unsigned int buffer_size)
{
    char buffer[OS_MAXSTR + 1];
    char cleartext[OS_MAXSTR + 1];
    size_t final_size = 0;

    memset(buffer, 0, sizeof(buffer));
    memset(cleartext, 0, sizeof(cleartext));
    memcpy(buffer, frame, 1 + 16);
    last_error = NULL;
    uncompress_calls = 0;

    return ReadSecMSG(keys, buffer, sizeof(buffer), cleartext, 0, buffer_size,
                      &final_size, "127.0.0.1");
}

int main(void)
{
    keystore keys;
    keyentry entry;
    keyentry *entries[1];
    os_ip ip;
    const char *key = "bf-partial-block-test-key";
    const char plain[16] = "!compressedbody";
    char frame[1 + 16];
    unsigned int size;

    printf("=== Blowfish partial block regression ===\n");

    memset(&keys, 0, sizeof(keys));
    memset(&entry, 0, sizeof(entry));
    memset(&ip, 0, sizeof(ip));
    ip.ip = "any";
    entry.id = "001";
    entry.name = "bf-partial-block";
    entry.key = (char *)key;
    entry.ip = &ip;
    entry.crypto_method = W_METH_BLOWFISH;
    entries[0] = &entry;
    keys.keyentries = entries;
    keys.keysize = 1;

    frame[0] = ':';
    OS_BF_Str(plain, frame + 1, key, sizeof(plain), OS_ENCRYPT);

    /* Cut anywhere inside a block: the rest of the block is still behind
     * the frame, so an unfixed build decrypts it and goes on to inflate. */
    for (size = 1; size < 16; size++) {
        if (size == 8) {
            continue;
        }
        if (read_frame(&keys, frame, size) != NULL || uncompress_calls != 0 ||
                last_error == NULL || strstr(last_error, "(1405)") == NULL) {
            fprintf(stderr,
                    "FAIL: size=%u was not refused with ENCSIZE_ERROR (1405); "
                    "decrypted=%d error=%s\n",
                    size, uncompress_calls,
                    last_error ? last_error : "(none)");
            failures++;
        }
    }
    if (!failures) {
        printf("ok: partial blocks rejected with 1405\n");
    }

    /* Whole blocks are still decrypted and passed on (the stub then fails
     * the inflate, error 2202). */
    for (size = 8; size <= 16; size += 8) {
        if (read_frame(&keys, frame, size) != NULL || uncompress_calls != 1 ||
                last_error == NULL || strstr(last_error, "(2202)") == NULL) {
            fprintf(stderr,
                    "FAIL: size=%u was not decrypted; decrypted=%d error=%s\n",
                    size, uncompress_calls,
                    last_error ? last_error : "(none)");
            failures++;
        } else {
            printf("ok: size=%u decrypted\n", size);
        }
    }

    if (failures) {
        fprintf(stderr, "FAIL: issue_bf_partial_block (%d)\n", failures);
        return 1;
    }

    printf("PASS: issue_bf_partial_block\n");
    return 0;
}
