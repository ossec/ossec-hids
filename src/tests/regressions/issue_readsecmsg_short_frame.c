/*
 * Regression: ReadSecMSG must reject frames shorter than their fixed header.
 *
 * CheckSum() only requires length > 32. Without checking the full header
 * length after CheckSum():
 *  - In the compressed ('!') branch, an inflated frame of 33..52 bytes
 *    advanced f_msg to buffer + 53 (past the NUL written by
 *    os_zlib_uncompress()) and underflowed *final_size, returning residual
 *    plaintext from a previous agent in HandleSecure()'s reused buffer.
 *  - In the old-format (':') branch, a decrypted frame of 33..48 bytes
 *    advanced f_msg to cleartext + 48 (past cleartext[buffer_size - 1])
 *    and called strchr(f_msg, ':') across stale cleartext bytes, and
 *    *final_size was off by one because cleartext++ skipped the leading ':'.
 *
 * Build (from src/):
 *   make -f tests/regressions/Makefile issue_readsecmsg_short_frame
 *
 * Run:
 *   ./issue_readsecmsg_short_frame
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "shared.h"
#include "headers/sec.h"
#include "os_crypto/blowfish/bf_op.h"
#include "os_crypto/md5/md5_op.h"
#include "os_zlib/os_zlib.h"

const char *__local_name = "issue-readsecmsg-short-frame";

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
int randombytes_try(void *ptr, size_t length)
{
    (void)ptr; (void)length;
    return 0;
}

static const char *last_error;

void merror(const char *msg, ...)
{
    last_error = msg;
}

/* Stubbed AES decrypt that writes an exact caller-provided plaintext without
 * touching the rest of the reused cleartext buffer, matching real OS_AES_Str().
 */
static const char *aes_plain;
static int aes_plain_len;

int OS_AES_Str(const char *input, char *output, const char *charkey,
               long size, short int action)
{
    (void)input; (void)charkey; (void)size; (void)action;
    if (aes_plain_len <= 0) {
        return 0;
    }
    memcpy(output, aes_plain, (size_t)aes_plain_len);
    return aes_plain_len;
}

static int failures;

#define CHECK(cond, msg) do { \
        if (cond) { printf("  ok:   %s\n", msg); } \
        else { printf("  FAIL: %s\n", msg); failures++; } \
    } while (0)

static void init_keys(keystore *keys, keyentry *entries_storage,
                      keyentry **entry_ptrs, os_ip *ip)
{
    memset(keys, 0, sizeof(*keys));
    memset(entries_storage, 0, 2 * sizeof(*entries_storage));
    memset(ip, 0, sizeof(*ip));
    ip->ip = (char *)"any";

    entries_storage[0].id = (char *)"001";
    entries_storage[0].name = (char *)"agent-a";
    entries_storage[0].key = (char *)"agent-a-key-0123456789abcdef";
    entries_storage[0].ip = ip;
    entries_storage[0].crypto_method = W_METH_AES;
    entries_storage[0].rids_fd = open("/dev/null", O_RDWR);

    entries_storage[1].id = (char *)"002";
    entries_storage[1].name = (char *)"agent-b";
    entries_storage[1].key = (char *)"agent-b-key-fedcba9876543210";
    entries_storage[1].ip = ip;
    entries_storage[1].crypto_method = W_METH_AES;
    entries_storage[1].rids_fd = open("/dev/null", O_RDWR);

    entry_ptrs[0] = &entries_storage[0];
    entry_ptrs[1] = &entries_storage[1];
    keys->keyentries = entry_ptrs;
    keys->keysize = 2;
}

static void cleanup_keys(keyentry *entries_storage)
{
    if (entries_storage[0].rids_fd >= 0) {
        close(entries_storage[0].rids_fd);
        entries_storage[0].rids_fd = -1;
    }
    if (entries_storage[1].rids_fd >= 0) {
        close(entries_storage[1].rids_fd);
        entries_storage[1].rids_fd = -1;
    }
}

/* Build a compressed plaintext ('!' + zlib(md5 + body)) for OS_AES_Str stub. */
static int build_compressed_plain(const char *body, size_t body_len,
                                  char *out_plain, size_t out_max)
{
    char raw[OS_MAXSTR];
    os_md5 md5sum;
    unsigned long cmp_len;

    if (32 + body_len > sizeof(raw) || out_max < 2) {
        return -1;
    }
    OS_MD5_Bytes(body, body_len, md5sum);
    memcpy(raw, md5sum, 32);
    memcpy(raw + 32, body, body_len);

    out_plain[0] = '!';
    cmp_len = os_zlib_compress(raw, out_plain + 1,
                               (unsigned long)(32 + body_len),
                               (unsigned long)(out_max - 1));
    if (cmp_len == 0) {
        return -1;
    }
    return (int)(1 + cmp_len);
}

static char *deliver_aes(keystore *keys, int id, char *buffer, size_t buffer_max,
                         char *cleartext, const char *plain, int plain_len,
                         size_t *final_size)
{
    /* Prefix "#AES:" followed by dummy ciphertext; do NOT zero the rest of
     * buffer or cleartext, matching HandleSecure()'s buffer reuse. */
    memcpy(buffer, "#AES:", 5);
    aes_plain = plain;
    aes_plain_len = plain_len;
    last_error = NULL;
    *final_size = 9999; /* Sentinel to verify rejection zeroes *final_size. */
    return ReadSecMSG(keys, buffer, buffer_max, cleartext, id,
                      (unsigned int)(4 + 16 + plain_len), final_size,
                      "127.0.0.1");
}

static void test_compressed_short_frames(void)
{
    keystore keys;
    keyentry entries_storage[2];
    keyentry *entry_ptrs[2];
    os_ip ip;
    char buffer[OS_MAXSTR + 1];
    char cleartext[OS_MAXSTR + 1];
    char plain[OS_MAXSTR];
    int plain_len;
    size_t final_size = 0;
    char *out;

    /* Valid Agent B frame leaves plaintext at buffer[53..]. */
    const char *agent_b_body =
        "12345" "0000000001" ":" "0001:" "AGENT_B_PLAINTEXT_MARKER_9876543210";
    /* Inflated lengths 33..52 (body_len = total_len - 32). */
    const size_t short_totals[] = { 33, 47, 48, 49, 50, 51, 52 };
    const char *short_template = "12345" "0000000002" ":" "0001";
    size_t i;

    init_keys(&keys, entries_storage, entry_ptrs, &ip);
    memset(buffer, 0, sizeof(buffer));
    memset(cleartext, 0, sizeof(cleartext));

    plain_len = build_compressed_plain(agent_b_body, strlen(agent_b_body),
                                       plain, sizeof(plain));
    CHECK(plain_len > 0, "compressed: built Agent B control frame");

    out = deliver_aes(&keys, 1, buffer, sizeof(buffer), cleartext,
                      plain, plain_len, &final_size);
    CHECK(out != NULL &&
          final_size == strlen("AGENT_B_PLAINTEXT_MARKER_9876543210") &&
          strcmp(out, "AGENT_B_PLAINTEXT_MARKER_9876543210") == 0,
          "compressed: Agent B control frame accepted");

    for (i = 0; i < sizeof(short_totals) / sizeof(short_totals[0]); i++) {
        size_t total = short_totals[i];
        size_t body_len = total - 32;
        char label[128];

        plain_len = build_compressed_plain(short_template, body_len,
                                           plain, sizeof(plain));
        out = deliver_aes(&keys, 0, buffer, sizeof(buffer), cleartext,
                          plain, plain_len, &final_size);

        snprintf(label, sizeof(label),
                 "compressed: %zu-byte frame rejected with final_size=0 and 1403",
                 total);
        CHECK(out == NULL && final_size == 0 &&
              last_error != NULL && strstr(last_error, "(1403)") != NULL &&
              entries_storage[0].global == 0 && entries_storage[0].local == 0,
              label);
    }

    /* Exact 53-byte frame (header only, empty payload) must succeed with 0 bytes. */
    {
        const char *hdr_only = "12345" "0000000002" ":" "0001:";
        plain_len = build_compressed_plain(hdr_only, strlen(hdr_only),
                                           plain, sizeof(plain));
        out = deliver_aes(&keys, 0, buffer, sizeof(buffer), cleartext,
                          plain, plain_len, &final_size);
        CHECK(out != NULL && final_size == 0 && out[0] == '\0',
              "compressed: 53-byte boundary frame returns empty payload, not stale bytes");
    }

    /* Valid 55-byte frame ("ok") must succeed with final_size == 2. */
    {
        const char *valid_body = "12345" "0000000002" ":" "0002:" "ok";
        plain_len = build_compressed_plain(valid_body, strlen(valid_body),
                                           plain, sizeof(plain));
        out = deliver_aes(&keys, 0, buffer, sizeof(buffer), cleartext,
                          plain, plain_len, &final_size);
        CHECK(out != NULL && final_size == 2 && strcmp(out, "ok") == 0,
              "compressed: valid 55-byte frame returns exact payload");
    }

    cleanup_keys(entries_storage);
}

/* Build an old-format plaintext (':' + md5 + body) of exact length 1 + 32 + body_len.
 * Note: ReadSecMSG() computes CheckSum(cleartext + 1, buffer_size), where
 * cleartext[buffer_size] == '\0', so the hash covers body_len bytes + trailing NUL.
 */
static int build_old_format_plain(const char *body, size_t body_len,
                                  char *out_plain, size_t out_max)
{
    char hash_in[OS_MAXSTR];
    os_md5 md5sum;
    size_t total = 1 + 32 + body_len;

    if (total >= out_max || body_len + 1 > sizeof(hash_in)) {
        return -1;
    }
    memcpy(hash_in, body, body_len);
    hash_in[body_len] = '\0';
    OS_MD5_Bytes(hash_in, body_len + 1, md5sum);

    out_plain[0] = ':';
    memcpy(out_plain + 1, md5sum, 32);
    memcpy(out_plain + 33, body, body_len);
    return (int)total;
}

static void test_old_format_short_frames(void)
{
    keystore keys;
    keyentry entries_storage[2];
    keyentry *entry_ptrs[2];
    os_ip ip;
    char buffer[OS_MAXSTR + 1];
    char cleartext[OS_MAXSTR + 1];
    char plain[OS_MAXSTR];
    int plain_len;
    size_t final_size = 0;
    char *out;

    /* buffer_size values 33..48 (body_len = buffer_size - 33). */
    const size_t short_sizes[] = { 33, 40, 47, 48 };
    const char *short_body = "00000000002" "0001";
    size_t i;

    init_keys(&keys, entries_storage, entry_ptrs, &ip);
    memset(buffer, 0, sizeof(buffer));

    for (i = 0; i < sizeof(short_sizes) / sizeof(short_sizes[0]); i++) {
        size_t total = short_sizes[i];
        size_t body_len = total - 33;
        char label[128];

        /* Plant stale Agent B data with ':' right after the short frame. */
        memset(cleartext, 'X', OS_MAXSTR);
        memcpy(cleartext + 48, ":AGENT_B_OLD_SECRET_9876543210", 30);
        cleartext[OS_MAXSTR] = '\0';

        plain_len = build_old_format_plain(short_body, body_len,
                                           plain, sizeof(plain));
        out = deliver_aes(&keys, 0, buffer, sizeof(buffer), cleartext,
                          plain, plain_len, &final_size);

        snprintf(label, sizeof(label),
                 "old-format: %zu-byte frame rejected with final_size=0 and 1403",
                 total);
        CHECK(out == NULL && final_size == 0 &&
              last_error != NULL && strstr(last_error, "(1403)") != NULL &&
              entries_storage[0].global == 0 && entries_storage[0].local == 0,
              label);
    }

    /* 49-byte old-format frame (no ':' separator): must NOT match stale ':' after NUL. */
    {
        const char *hdr_no_colon = "00000000002" "00001";
        memset(cleartext, 'X', OS_MAXSTR);
        memcpy(cleartext + 50, ":STALE_COLON_LEAK", 17);
        cleartext[OS_MAXSTR] = '\0';

        plain_len = build_old_format_plain(hdr_no_colon, strlen(hdr_no_colon),
                                           plain, sizeof(plain));
        CHECK(plain_len == 49, "old-format: built 49-byte frame without delimiter");
        out = deliver_aes(&keys, 0, buffer, sizeof(buffer), cleartext,
                          plain, plain_len, &final_size);
        CHECK(out == NULL && final_size == 0 &&
              last_error != NULL && strstr(last_error, "(1403)") != NULL &&
              entries_storage[0].global == 0 && entries_storage[0].local == 0,
              "old-format: 49-byte frame without ':' rejected without mutating counters");
    }

    /* 50-byte old-format frame (header + ':' + empty payload): final_size must be 0. */
    {
        const char *hdr_empty = "00000000003" "00001" ":";
        memset(cleartext, 'X', OS_MAXSTR);
        cleartext[OS_MAXSTR] = '\0';

        plain_len = build_old_format_plain(hdr_empty, strlen(hdr_empty),
                                           plain, sizeof(plain));
        CHECK(plain_len == 50, "old-format: built 50-byte empty-payload frame");
        out = deliver_aes(&keys, 0, buffer, sizeof(buffer), cleartext,
                          plain, plain_len, &final_size);
        CHECK(out != NULL && final_size == 0 && out[0] == '\0',
              "old-format: 50-byte boundary frame returns final_size=0 (no off-by-one)");
    }

    /* 55-byte old-format frame ("hello"): final_size must be 5. */
    {
        const char *valid_old = "00000000004" "00001" ":" "hello";
        memset(cleartext, 'X', OS_MAXSTR);
        cleartext[OS_MAXSTR] = '\0';

        plain_len = build_old_format_plain(valid_old, strlen(valid_old),
                                           plain, sizeof(plain));
        out = deliver_aes(&keys, 0, buffer, sizeof(buffer), cleartext,
                          plain, plain_len, &final_size);
        CHECK(out != NULL && final_size == 5 && strcmp(out, "hello") == 0,
              "old-format: valid 55-byte frame returns exact payload and final_size=5");
    }

    cleanup_keys(entries_storage);
}

/* End-to-end Blowfish + zlib + MD5 test with no crypto stubs on the hot path. */
static unsigned int build_compressed_bf_wire(const char *key,
                                             const char *body,
                                             size_t body_len,
                                             char *wire_out,
                                             size_t wire_cap)
{
    char plain[OS_MAXSTR];
    char pre_enc[OS_MAXSTR];
    int plain_len;
    size_t padded_len;

    plain_len = build_compressed_plain(body, body_len, plain, sizeof(plain));
    if (plain_len <= 0) {
        return 0;
    }

    padded_len = ((size_t)plain_len + 7u) & ~7u;
    if (padded_len > sizeof(pre_enc) || padded_len + 1 >= wire_cap) {
        return 0;
    }
    memcpy(pre_enc, plain, (size_t)plain_len);
    if (padded_len > (size_t)plain_len) {
        memset(pre_enc + plain_len, 0, padded_len - (size_t)plain_len);
    }

    wire_out[0] = ':';
    if (!OS_BF_Str(pre_enc, wire_out + 1, key, (long)padded_len, OS_ENCRYPT)) {
        return 0;
    }
    return (unsigned int)(padded_len + 1);
}

static void test_blowfish_compressed_end_to_end(void)
{
    keystore keys;
    keyentry entries_storage[2];
    keyentry *entry_ptrs[2];
    os_ip ip;
    char buffer[OS_MAXSTR + 1];
    char cleartext[OS_MAXSTR + 1];
    char wire[OS_MAXSTR + 1];
    unsigned int wire_len;
    size_t final_size = 0;
    char *out;

    const char *victim_body =
        "12345" "0000000001" ":" "0001:" "AGENT_B_BF_SECRET_MARKER_9876543210";
    const char *short_48 = "12345" "0000000002" ":";
    const char *short_52 = "12345" "0000000002" ":" "0001";
    const char *valid_58 = "12345" "0000000002" ":" "0001:" "hello";

    init_keys(&keys, entries_storage, entry_ptrs, &ip);
    entries_storage[0].crypto_method = W_METH_BLOWFISH;
    entries_storage[1].crypto_method = W_METH_BLOWFISH;
    memset(buffer, 0, sizeof(buffer));
    memset(cleartext, 0, sizeof(cleartext));

    wire_len = build_compressed_bf_wire(entries_storage[1].key, victim_body,
                                        strlen(victim_body), wire, sizeof(wire));
    CHECK(wire_len > 1, "blowfish e2e: built Agent B control frame");
    memcpy(buffer, wire, wire_len);
    out = ReadSecMSG(&keys, buffer, sizeof(buffer), cleartext, 1,
                     wire_len - 1, &final_size, "127.0.0.1");
    CHECK(out != NULL &&
          strcmp(out, "AGENT_B_BF_SECRET_MARKER_9876543210") == 0 &&
          final_size == strlen("AGENT_B_BF_SECRET_MARKER_9876543210"),
          "blowfish e2e: Agent B control frame accepted");

    wire_len = build_compressed_bf_wire(entries_storage[0].key, short_48,
                                        strlen(short_48), wire, sizeof(wire));
    memcpy(buffer, wire, wire_len);
    last_error = NULL;
    final_size = 9999;
    out = ReadSecMSG(&keys, buffer, sizeof(buffer), cleartext, 0,
                     wire_len - 1, &final_size, "127.0.0.1");
    CHECK(out == NULL && final_size == 0 &&
          last_error != NULL && strstr(last_error, "(1403)") != NULL &&
          entries_storage[0].global == 0 && entries_storage[0].local == 0,
          "blowfish e2e: 48-byte inflated frame rejected with final_size=0 and 1403");

    wire_len = build_compressed_bf_wire(entries_storage[0].key, short_52,
                                        strlen(short_52), wire, sizeof(wire));
    memcpy(buffer, wire, wire_len);
    last_error = NULL;
    final_size = 9999;
    out = ReadSecMSG(&keys, buffer, sizeof(buffer), cleartext, 0,
                     wire_len - 1, &final_size, "127.0.0.1");
    CHECK(out == NULL && final_size == 0 &&
          last_error != NULL && strstr(last_error, "(1403)") != NULL &&
          entries_storage[0].global == 0 && entries_storage[0].local == 0,
          "blowfish e2e: 52-byte inflated frame rejected with final_size=0 and 1403");

    wire_len = build_compressed_bf_wire(entries_storage[0].key, valid_58,
                                        strlen(valid_58), wire, sizeof(wire));
    memcpy(buffer, wire, wire_len);
    final_size = 0;
    out = ReadSecMSG(&keys, buffer, sizeof(buffer), cleartext, 0,
                     wire_len - 1, &final_size, "127.0.0.1");
    CHECK(out != NULL && final_size == 5 && strcmp(out, "hello") == 0,
          "blowfish e2e: valid 58-byte inflated frame accepted");

    cleanup_keys(entries_storage);
}

int main(void)
{
    printf("issue_readsecmsg_short_frame:\n");
    test_compressed_short_frames();
    test_old_format_short_frames();
    test_blowfish_compressed_end_to_end();

    if (failures) {
        printf("%d check(s) failed\n", failures);
        return 1;
    }
    printf("OK\n");
    return 0;
}
