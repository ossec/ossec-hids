/*
 * Regression: ReadSecMSG must parse only what the AES decryption produced.
 *
 * For a "#AES:" datagram the length handed to ReadSecMSG() counts the
 * "#AES" marker, the 16-byte IV and the cipher padding, so it is 21 to 36
 * bytes more than the plaintext OS_AES_Str() writes. ReadSecMSG() kept
 * using that length, and inflated (or checksummed) past its own plaintext
 * into whatever an earlier datagram, from any agent, had left in the
 * caller's cleartext buffer. An enrolled agent that sent zlib streams one
 * byte short could tell from remoted's ack what the next leftover byte was,
 * and so read another agent's decrypted payload.
 *
 * ReadSecMSG() must continue with the length OS_AES_Str() returns.
 *
 * Build (from src/):
 *   make -f tests/regressions/Makefile issue_aes_stale_cleartext
 *
 * Run:
 *   ./issue_aes_stale_cleartext
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "shared.h"
#include "headers/sec.h"
#include "os_crypto/md5/md5_op.h"

const char *__local_name = "issue-aes-stale-cleartext";

void debug1(const char *msg, ...) { (void)msg; }
void debug2(const char *msg, ...) { (void)msg; }
void merror(const char *msg, ...) { (void)msg; }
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
int randombytes_try(void *ptr, size_t length)
{
    (void)ptr; (void)length;
    return 0;
}
int OS_BF_Str(const char *input, char *output, const char *charkey,
              long size, short int action)
{
    (void)input; (void)output; (void)charkey; (void)size; (void)action;
    return 0;
}

/* Plaintext of the datagram under test. Like the real decryption, the stub
 * writes exactly these bytes, returns their count and leaves the rest of
 * the output buffer alone. */
static const char *aes_plain;
static int aes_plain_len;

int OS_AES_Str(const char *input, char *output, const char *charkey,
               long size, short int action)
{
    (void)input; (void)charkey; (void)size; (void)action;
    memcpy(output, aes_plain, (size_t)aes_plain_len);
    return aes_plain_len;
}

/* Stand-in for a zlib stream: 'Z', filler, and 'E' as its last byte. It
 * inflates only when the 'E' lies within the src_size bytes it is given. */
static unsigned long int uncompress_src_size;

unsigned long int os_zlib_uncompress(const char *src, char *dst,
                                     unsigned long int src_size,
                                     unsigned long int dst_size)
{
    /* 32-zero checksum (matches OS_MD5_Bytes stub) + random(5) +
     * global(10) + ':' + local(5) + payload. */
    static const char payload[] =
        "00000000000000000000000000000000"
        "rand0"
        "0000000001"
        ":"
        "00001"
        "hi";

    uncompress_src_size = src_size;
    if (src_size == 0 || src[0] != 'Z' || !memchr(src, 'E', src_size) ||
            dst_size < sizeof(payload)) {
        return 0;
    }
    memcpy(dst, payload, sizeof(payload) - 1);
    dst[sizeof(payload) - 1] = '\0';
    return (unsigned long)(sizeof(payload) - 1);
}

static size_t md5_size;

int OS_MD5_Bytes(const char *buf, size_t size, os_md5 hex)
{
    (void)buf;
    md5_size = size;
    if (hex) {
        memset(hex, '0', 32);
        hex[32] = '\0';
    }
    return 1;
}

static int failures;

#define CHECK(cond, msg) do { \
        if (cond) { printf("  ok:   %s\n", msg); } \
        else { printf("  FAIL: %s\n", msg); failures++; } \
    } while (0)

#define PLAIN_LEN 40    /* what the decryption produces */
#define CIPHER_LEN 48   /* PLAIN_LEN with the cipher padding */
#define BODY_LEN (4 + 16 + CIPHER_LEN)  /* "#AES" + IV + ciphertext, as
                                         * HandleSecure() counts it */

/* One "#AES:" datagram that decrypts to plain, read into a cleartext buffer
 * in which an earlier datagram left 'E' in every byte. */
static char *read_aes(keyentry *entry, const char *plain, char *msg,
                      size_t msg_size, char *cleartext, size_t *final_size)
{
    keystore keys;
    keyentry *entries[1];
    static os_ip ip;

    memset(&keys, 0, sizeof(keys));
    memset(entry, 0, sizeof(*entry));
    memset(&ip, 0, sizeof(ip));
    entry->id = (char *)"001";
    entry->name = (char *)"agent1";
    entry->key = (char *)"test-key-for-aes-stale-cleartext";
    entry->ip = &ip;
    entry->crypto_method = W_METH_AES;
    entry->rids_fd = open("/dev/null", O_RDWR);
    ip.ip = (char *)"any";
    entries[0] = entry;
    keys.keyentries = entries;
    keys.keysize = 1;

    memset(msg, 0, msg_size);
    memcpy(msg, "#AES:", 5);
    memset(msg + 5, 'x', 16 + CIPHER_LEN);

    memset(cleartext, 'E', OS_MAXSTR);
    cleartext[OS_MAXSTR] = '\0';

    aes_plain = plain;
    aes_plain_len = PLAIN_LEN;
    uncompress_src_size = 0;
    md5_size = 0;
    *final_size = 0;

    return ReadSecMSG(&keys, msg, msg_size, cleartext, 0, BODY_LEN,
                      final_size, "127.0.0.1");
}

static void cleanup_entry(keyentry *entry)
{
    if (entry->rids_fd >= 0) {
        close(entry->rids_fd);
        entry->rids_fd = -1;
    }
}

static void test_short_stream_not_completed_by_leftover(void)
{
    keyentry entry;
    char msg[OS_MAXSTR + 1];
    char cleartext[OS_MAXSTR + 1];
    size_t final_size;
    char *out;
    /* "!!" padding and a stream whose last byte ('E') was not sent */
    char plain[PLAIN_LEN];

    memset(plain, 'x', sizeof(plain));
    memcpy(plain, "!!Z", 3);

    out = read_aes(&entry, plain, msg, sizeof(msg), cleartext, &final_size);

    CHECK(uncompress_src_size == PLAIN_LEN - 2,
          "inflate is given the decrypted length without the '!' padding");
    CHECK(out == NULL,
          "stream that ends after the plaintext is rejected");
    CHECK(entry.global == 0 && entry.local == 0,
          "rejected datagram leaves the agent's counters alone");
    cleanup_entry(&entry);
}

static void test_complete_stream_accepted(void)
{
    keyentry entry;
    char msg[OS_MAXSTR + 1];
    char cleartext[OS_MAXSTR + 1];
    size_t final_size;
    char *out;
    char plain[PLAIN_LEN];

    memset(plain, 'x', sizeof(plain));
    memcpy(plain, "!!Z", 3);
    plain[PLAIN_LEN - 1] = 'E';

    out = read_aes(&entry, plain, msg, sizeof(msg), cleartext, &final_size);

    CHECK(uncompress_src_size == PLAIN_LEN - 2,
          "inflate is given the decrypted length without the '!' padding");
    CHECK(out != NULL && final_size == 2 && strcmp(out, "hi") == 0,
          "complete AES message is accepted");
    cleanup_entry(&entry);
}

static void test_old_format_checksum_stays_in_plaintext(void)
{
    keyentry entry;
    char msg[OS_MAXSTR + 1];
    char cleartext[OS_MAXSTR + 1];
    size_t final_size;
    /* ':' + 32-zero checksum (matches OS_MD5_Bytes stub) + body */
    char plain[PLAIN_LEN];

    memset(plain, '0', sizeof(plain));
    plain[0] = ':';

    (void)read_aes(&entry, plain, msg, sizeof(msg), cleartext, &final_size);

    CHECK(md5_size > 0 && md5_size <= PLAIN_LEN - 32,
          "old-format checksum covers the decrypted message only");
    cleanup_entry(&entry);
}

int main(void)
{
    printf("issue_aes_stale_cleartext:\n");
    test_short_stream_not_completed_by_leftover();
    test_complete_stream_accepted();
    test_old_format_checksum_stays_in_plaintext();

    if (failures) {
        printf("%d check(s) failed\n", failures);
        return (1);
    }
    printf("OK\n");
    return (0);
}
