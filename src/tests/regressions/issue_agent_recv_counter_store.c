/*
 * An agent must not forget across a restart which manager messages it has
 * accepted.
 *
 * ReadSecMSG() wrote the receive counter behind the replay check to
 * queue/rids/<id> only every recv_counter_flush (128) accepted messages.
 * ossec-agentd is sent about one message per keep-alive and exits from its
 * signal handler, so after an ordinary restart OS_StartCounter() read back
 * a stale counter (0:0 on a young agent) and a recorded acknowledgement
 * plus a recorded active-response command of the manager were accepted and
 * executed again. An agent now stores every counter it accepts.
 *
 * msgs.c is included the way the agent compiles it (-DCLIENT), so the test
 * can set the flush interval OS_StartCounter() reads from
 * internal_options.conf and keep the rids file out of /queue/rids.
 *
 * Build (from src/):
 *   make -f tests/regressions/Makefile issue_agent_recv_counter_store
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifndef CLIENT
#define CLIENT
#endif
#include "os_crypto/shared/msgs.c"

const char *__local_name = "issue-agent-recv-counter-store";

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
int OS_MD5_Bytes(const char *str, size_t length, os_md5 output)
{
    (void)str; (void)length;
    memset(output, '0', 32);
    output[32] = '\0';
    return 1;
}

/* Decrypts to a compressed message; os_zlib_uncompress() below fills it in */
int OS_BF_Str(const char *input, char *output, const char *charkey,
              long size, short int action)
{
    (void)input; (void)charkey; (void)size; (void)action;
    output[0] = '!';
    output[1] = 'Z';
    output[2] = '\0';
    return 2;
}
int OS_AES_Str(const char *input, char *output, const char *charkey,
               long size, short int action)
{
    return OS_BF_Str(input, output, charkey, size, action);
}

/* Counter of the manager message that is being delivered */
static unsigned int sent_global;
static unsigned int sent_local;

unsigned long int os_zlib_uncompress(const char *src, char *dst,
                                     unsigned long int src_size,
                                     unsigned long int dst_size)
{
    int len;

    (void)src; (void)src_size;
    /* checksum (as the OS_MD5_Bytes stub), random, global:local:, message */
    len = snprintf(dst, dst_size, "%s%s%010u:%04u:%s",
                   "00000000000000000000000000000000", "12345",
                   sent_global, sent_local, "#!-execd restart-ossec0");
    if (len < 0 || (unsigned long int)len >= dst_size) {
        return 0;
    }
    return (unsigned long int)len;
}

/* The agent's queue/rids/001 */
static char rids_path[] = "/tmp/ossec-agent-rids-XXXXXX";

static int failures;

#define CHECK(cond, msg) do { \
        if (cond) { printf("  ok:   %s\n", msg); } \
        else { printf("  FAIL: %s\n", msg); failures++; } \
    } while (0)

static keystore keys;
static keyentry entry;
static keyentry *entries[1];
static os_ip ip;

/* What ossec-agentd has after OS_ReadKeys() and OS_StartCounter() */
static void agent_start(void)
{
    unsigned int g_c = 0, l_c = 0;

    memset(&keys, 0, sizeof(keys));
    memset(&entry, 0, sizeof(entry));
    memset(&ip, 0, sizeof(ip));
    entry.id = (char *)"001";
    entry.name = (char *)"web01";
    entry.key = (char *)"test-key";
    entry.ip = &ip;
    entry.crypto_method = W_METH_BLOWFISH;
    ip.ip = (char *)"any";
    entries[0] = &entry;
    keys.keyentries = entries;
    keys.keysize = 1;

    /* As OS_StartCounter() */
    entry.rids_fd = open(rids_path, O_RDWR);
    if (entry.rids_fd < 0) {
        perror(rids_path);
        exit(1);
    }
    if (!read_rids(entry.rids_fd, &g_c, &l_c)) {
        g_c = 0;
        l_c = 0;
    }
    entry.global = g_c;
    entry.local = l_c;

    /* A new process, with the shipped internal_options.conf */
    rcv_count = 0;
    _s_recv_flush = 128;
    _s_verify_counter = 1;
}

/* The agent has no orderly shutdown: HandleSIG() exits, nothing is stored */
static void agent_stop(void)
{
    close(entry.rids_fd);
    entry.rids_fd = -1;
}

/* Returns 1 if the agent accepts a manager message with this counter */
static int deliver(unsigned int global, unsigned int local)
{
    char msg[512];
    char cleartext[OS_MAXSTR + 1];
    size_t final_size = 0;
    const unsigned int body_len = 8;

    memset(msg, 0, sizeof(msg));
    msg[0] = ':';
    memset(msg + 1, 'x', body_len);

    sent_global = global;
    sent_local = local;
    return (ReadSecMSG(&keys, msg, sizeof(msg), cleartext, 0, body_len,
                       &final_size, "127.0.0.1") != NULL);
}

static int stored_counter(unsigned int *global, unsigned int *local)
{
    FILE *fp;
    int ret;

    fp = fopen(rids_path, "r");
    if (!fp) {
        return 0;
    }
    ret = fscanf(fp, "%u:%u", global, local);
    fclose(fp);
    return (ret == 2);
}

int main(void)
{
    unsigned int g = 0, l = 0;
    int fd;

    printf("issue_agent_recv_counter_store:\n");
    fd = mkstemp(rids_path);
    if (fd < 0) {
        perror("mkstemp");
        return (1);
    }
    close(fd);

    /* The manager acknowledges the start-up message and sends a command */
    agent_start();
    CHECK(deliver(0, 1), "acknowledgement 0:1 is accepted");
    CHECK(deliver(0, 2), "command 0:2 is accepted");
    CHECK(!deliver(0, 2), "command 0:2 is refused by the running agent");
    CHECK(stored_counter(&g, &l) && g == 0 && l == 2,
          "rids file holds 0:2 after two accepted messages");

    /* ossec-control restart, then the two recorded datagrams again */
    agent_stop();
    agent_start();
    CHECK(entry.global == 0 && entry.local == 2,
          "restarted agent starts from counter 0:2");
    CHECK(!deliver(0, 1), "recorded acknowledgement 0:1 is refused after the restart");
    CHECK(!deliver(0, 2), "recorded command 0:2 is refused after the restart");
    CHECK(deliver(0, 3), "next manager message 0:3 is accepted");
    CHECK(stored_counter(&g, &l) && g == 0 && l == 3,
          "rids file holds 0:3");
    agent_stop();

    unlink(rids_path);

    if (failures) {
        printf("%d check(s) failed\n", failures);
        return (1);
    }
    printf("OK\n");
    return (0);
}
