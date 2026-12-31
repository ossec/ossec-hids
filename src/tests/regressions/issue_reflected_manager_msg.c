/*
 * The manager must not take its own message for the agent's.
 *
 * An agent's key encrypts both directions and CreateSecMSG() writes the same
 * format on both hosts, so a datagram ossec-remoted made for agent 001
 * decrypted and passed the checksum when it was sent back to port 1514 with
 * "!001!" in front. The manager counts what it sends to all agents in one
 * counter, which is soon ahead of a single agent's: ReadSecMSG() accepted the
 * datagram, stored the manager's counter as the agent's receive counter and
 * refused the agent's following messages as duplicates.
 *
 * The manager now numbers its messages from MANAGER_COUNTER_BASE and refuses
 * a message numbered from there.
 *
 * msgs.c is included the way the manager compiles it (no -DCLIENT), so that
 * the test can set the sender counter a manager has when it is updated and
 * turn off verify_msg_id. Cipher and compression are stubbed to copies: what
 * CreateSecMSG() returns is what ReadSecMSG() reads.
 *
 * Build (from src/):
 *   make -f tests/regressions/Makefile issue_reflected_manager_msg
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifdef CLIENT
#undef CLIENT
#endif
#include "os_crypto/shared/msgs.c"

const char *__local_name = "issue-reflected-manager-msg";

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
int randombytes_try(void *ptr, size_t length)
{
    memset(ptr, 0, length);
    return 1;
}
int OS_MD5_Bytes(const char *buf, size_t size, os_md5 hex)
{
    (void)buf; (void)size;
    memset(hex, '0', 32);
    hex[32] = '\0';
    return 1;
}
unsigned long int os_zlib_compress(const char *src, char *dst,
                                   unsigned long int src_size,
                                   unsigned long int dst_size)
{
    if (src_size > dst_size) {
        return 0;
    }
    memcpy(dst, src, src_size);
    return src_size;
}
unsigned long int os_zlib_uncompress(const char *src, char *dst,
                                     unsigned long int src_size,
                                     unsigned long int dst_size)
{
    if (src_size > dst_size) {
        return 0;
    }
    memcpy(dst, src, src_size);
    dst[src_size] = '\0';
    return src_size;
}
int OS_BF_Str(const char *input, char *output, const char *charkey,
              long size, short int action)
{
    (void)charkey; (void)action;
    memcpy(output, input, (size_t)size);
    return 1;
}
int OS_AES_Str(const char *input, char *output, const char *charkey,
               long size, short int action)
{
    (void)input; (void)output; (void)charkey; (void)size; (void)action;
    return 0;
}

static int failures;

#define CHECK(cond, msg) do { \
        if (cond) { printf("  ok:   %s\n", msg); } \
        else { printf("  FAIL: %s\n", msg); failures++; } \
    } while (0)

static keystore keys;
static keyentry entry;
static keyentry *entries[1];
static os_ip ip;

/* What ossec-remoted has for agent 001, which has sent nine messages */
static void manager_start(void)
{
    memset(&keys, 0, sizeof(keys));
    memset(&entry, 0, sizeof(entry));
    memset(&ip, 0, sizeof(ip));
    entry.id = (char *)"001";
    entry.name = (char *)"web01";
    entry.key = (char *)"test-key";
    entry.ip = &ip;
    entry.crypto_method = W_METH_BLOWFISH;
    entry.global = 0;
    entry.local = 9;
    entry.rids_fd = open("/dev/null", O_RDWR);
    ip.ip = (char *)"any";
    entries[0] = &entry;
    keys.keyentries = entries;
    keys.keysize = 1;
    /* queue/rids/sender_counter; there is none at RIDS_DIR here (inode 0) */
    keys.sender_fp = tmpfile();
    if (entry.rids_fd < 0 || !keys.sender_fp) {
        perror("open");
        exit(1);
    }
}

/* The datagram as HandleSecure() hands it over, behind "!001!" */
static char *manager_reads(char *datagram, size_t size)
{
    static char buffer[OS_MAXSTR + 1];
    static char cleartext[OS_MAXSTR + 1];
    size_t final_size = 0;

    memcpy(buffer, datagram, size);
    buffer[size] = '\0';
    return ReadSecMSG(&keys, buffer, sizeof(buffer), cleartext, 0,
                      (unsigned int)size - 1, &final_size, "127.0.0.66");
}

/* An agent's message: its own counter, otherwise as the manager's */
static size_t agent_writes(char *datagram, unsigned int global, unsigned int local)
{
    return (size_t)sprintf(datagram, ":!!!!!!!!%s%s%010u:%04u:%s",
                           "00000000000000000000000000000000", "12345",
                           global, local, "1:/var/log/auth.log:Failed password");
}

static int sender_counter_is(unsigned int global, unsigned int local)
{
    unsigned int g_c = 0, l_c = 0;

    rewind(keys.sender_fp);
    return (fscanf(keys.sender_fp, "%u:%u", &g_c, &l_c) == 2 &&
            g_c == global && l_c == local);
}

int main(void)
{
    static char datagram[OS_MAXSTR + 1];
    const char *ack = "#!-agent ack ";
    size_t size;
    char *out;

    printf("issue_reflected_manager_msg:\n");
    manager_start();

    /* The manager is updated with 1254 messages sent: queue/rids/sender_counter is 0:1254 */
    global_count = 0;
    local_count = 1254;

    size = CreateSecMSG(&keys, ack, strlen(ack), datagram, 0);
    CHECK(size > 1, "the manager creates a message for agent 001");
    CHECK(sender_counter_is(MANAGER_COUNTER_BASE, 1255),
          "the manager numbers it from the manager's base, after the stored counter");

    out = manager_reads(datagram, size);
    CHECK(out == NULL, "the manager refuses its own message sent back as agent 001's");
    CHECK(entry.global == 0 && entry.local == 9,
          "agent 001's receive counter is unchanged");

    size = agent_writes(datagram, 0, 10);
    out = manager_reads(datagram, size);
    CHECK(out != NULL && strncmp(out, "1:/var/log/auth.log:", 20) == 0,
          "agent 001's next message is accepted");
    CHECK(entry.global == 0 && entry.local == 10,
          "agent 001's receive counter follows the agent");

    /* The last counter below the base is an agent's */
    size = agent_writes(datagram, MANAGER_COUNTER_BASE - 1, 9997);
    out = manager_reads(datagram, size);
    CHECK(out != NULL && entry.global == MANAGER_COUNTER_BASE - 1 && entry.local == 9997,
          "an agent's counter just below the base is accepted");
    entry.global = 0;
    entry.local = 10;

    /* verify_msg_id=0 turns off the replay check, not this one */
    _s_verify_counter = 0;
    size = CreateSecMSG(&keys, ack, strlen(ack), datagram, 0);
    out = manager_reads(datagram, size);
    CHECK(out == NULL, "refused with verify_msg_id=0 as well");
    CHECK(entry.global == 0 && entry.local == 10,
          "agent 001's receive counter is unchanged with verify_msg_id=0");
    _s_verify_counter = 1;

    /* The counter goes on from the base: no second step */
    CHECK(sender_counter_is(MANAGER_COUNTER_BASE, 1256),
          "the manager's counter goes on from the base");

    close(entry.rids_fd);
    fclose(keys.sender_fp);

    if (failures) {
        printf("%d check(s) failed\n", failures);
        return (1);
    }
    printf("OK\n");
    return (0);
}
