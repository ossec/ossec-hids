/* Regression test for Windows OpenSSL CWE-427 hardening:
 *
 * 1. Exercises the real src/shared/win_openssl_init.c with -DWIN32 stand-ins
 *    to verify OPENSSL_CONF, OPENSSL_MODULES, and OPENSSL_ENGINES are all
 *    forced to "NUL" in both the Win32 and CRT environments and that
 *    OPENSSL_init_crypto() is called with OPENSSL_INIT_NO_LOAD_CONFIG.
 * 2. Runs a live OpenSSL 3 check against a planted malicious openssl.cnf
 *    (referencing a nonexistent provider module, as in the reporter's repro)
 *    to verify that OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG, NULL)
 *    prevents OpenSSL from loading the planted config while keeping AES-256-CBC
 *    encryption working.
 */

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include <openssl/crypto.h>
#include <openssl/evp.h>

/* Minimal Win32 stand-ins so we can include and test win_openssl_init.c directly */
typedef long LONG;
typedef int BOOL;
typedef unsigned long DWORD;

static int win_env_conf_set = 0;
static int win_env_modules_set = 0;
static int win_env_engines_set = 0;
static int crt_env_conf_set = 0;
static int crt_env_modules_set = 0;
static int crt_env_engines_set = 0;
static uint64_t recorded_init_opts = 0;
static int recorded_init_calls = 0;

static BOOL test_SetEnvironmentVariableA(const char *name, const char *val)
{
    if (strcmp(name, "OPENSSL_CONF") == 0 && strcmp(val, "NUL") == 0) {
        win_env_conf_set++;
    } else if (strcmp(name, "OPENSSL_MODULES") == 0 && strcmp(val, "NUL") == 0) {
        win_env_modules_set++;
    } else if (strcmp(name, "OPENSSL_ENGINES") == 0 && strcmp(val, "NUL") == 0) {
        win_env_engines_set++;
    }
    return 1;
}

static int test_putenv(const char *kv)
{
    if (strcmp(kv, "OPENSSL_CONF=NUL") == 0) {
        crt_env_conf_set++;
    } else if (strcmp(kv, "OPENSSL_MODULES=NUL") == 0) {
        crt_env_modules_set++;
    } else if (strcmp(kv, "OPENSSL_ENGINES=NUL") == 0) {
        crt_env_engines_set++;
    }
    return 0;
}

static LONG test_InterlockedCompareExchange(volatile LONG *dest, LONG exch, LONG comp)
{
    LONG prev = *dest;
    if (prev == comp) {
        *dest = exch;
    }
    return prev;
}

static LONG test_InterlockedExchange(volatile LONG *dest, LONG val)
{
    LONG prev = *dest;
    *dest = val;
    return prev;
}

static void test_Sleep(DWORD ms)
{
    (void)ms;
}

static int test_OPENSSL_init_crypto(uint64_t opts, const OPENSSL_INIT_SETTINGS *settings)
{
    (void)settings;
    recorded_init_calls++;
    recorded_init_opts = opts;
    return 1;
}

/* Pull in the real implementation under controlled Win32 macros */
#define WIN32 1
#define LIBOPENSSL_ENABLED 1
#define SetEnvironmentVariableA test_SetEnvironmentVariableA
#define _putenv test_putenv
#define InterlockedCompareExchange test_InterlockedCompareExchange
#define InterlockedExchange test_InterlockedExchange
#define Sleep test_Sleep
#define OPENSSL_init_crypto test_OPENSSL_init_crypto
/* Suppress constructor auto-run during unit test startup so we can assert
 * explicitly before and after calling os_win_harden_openssl(). */
#define __GNUC_BACKUP__
#undef __GNUC__
/* Skip <windows.h> inside win_openssl_init.c via standin guard */
#define OSSEC_WIN_OPENSSL_TEST_STANDIN 1
#include "shared/win_openssl_init.c"
#undef OPENSSL_init_crypto
#undef SetEnvironmentVariableA
#undef _putenv
#undef InterlockedCompareExchange
#undef InterlockedExchange
#undef Sleep
#undef WIN32

static void test_win_harden_helper(void)
{
    assert(recorded_init_calls == 0);

    assert(os_win_harden_openssl() == 1);
    assert(win_env_conf_set == 1);
    assert(win_env_modules_set == 1);
    assert(win_env_engines_set == 1);
    assert(crt_env_conf_set == 1);
    assert(crt_env_modules_set == 1);
    assert(crt_env_engines_set == 1);
#ifdef OPENSSL_INIT_NO_LOAD_CONFIG
    assert(recorded_init_calls == 1);
    assert((recorded_init_opts & OPENSSL_INIT_NO_LOAD_CONFIG) != 0);
#endif

    /* Idempotent: second call must not re-run initialization */
    assert(os_win_harden_openssl() == 1);
    assert(win_env_conf_set == 1);
    assert(crt_env_conf_set == 1);
#ifdef OPENSSL_INIT_NO_LOAD_CONFIG
    assert(recorded_init_calls == 1);
#endif
}

static void test_live_openssl_ignores_planted_cnf(void)
{
    char tmpl[] = "/tmp/ossec_ossl_cnf_XXXXXX";
    char *tmpdir = mkdtemp(tmpl);
    char cnf_path[512];
    FILE *fp;
    pid_t pid;
    int status = 0;

    assert(tmpdir != NULL);
    snprintf(cnf_path, sizeof(cnf_path), "%s/openssl.cnf", tmpdir);
    fp = fopen(cnf_path, "w");
    assert(fp != NULL);
    fputs("openssl_conf = openssl_init\n"
          "[openssl_init]\n"
          "providers = provider_sect\n"
          "[provider_sect]\n"
          "nosuch = nosuch_sect\n"
          "[nosuch_sect]\n"
          "module = /nosuch/nosuch.so\n"
          "activate = 1\n",
          fp);
    fclose(fp);

    /* Fork a fresh child so OpenSSL's one-time init runs cleanly */
    pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        EVP_CIPHER_CTX *ctx;
        unsigned char key[32] = {0};
        unsigned char iv[16] = {0};
        unsigned char pt[16] = "ossec-test-data";
        unsigned char ct[64];
        int outl = 0, finl = 0;

        /* Plant malicious OPENSSL_CONF before initializing OpenSSL */
        if (setenv("OPENSSL_CONF", cnf_path, 1) != 0) {
            _exit(2);
        }
#ifdef OPENSSL_INIT_NO_LOAD_CONFIG
        if (OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG, NULL) != 1) {
            _exit(3);
        }
#endif
        /* AES-256-CBC must still succeed using the built-in default provider */
        ctx = EVP_CIPHER_CTX_new();
        if (!ctx) {
            _exit(4);
        }
        if (EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, iv) != 1 ||
                EVP_EncryptUpdate(ctx, ct, &outl, pt, (int)sizeof(pt)) != 1 ||
                EVP_EncryptFinal_ex(ctx, ct + outl, &finl) != 1) {
            EVP_CIPHER_CTX_free(ctx);
            _exit(5);
        }
        EVP_CIPHER_CTX_free(ctx);
        _exit(0);
    }

    assert(waitpid(pid, &status, 0) == pid);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);

    unlink(cnf_path);
    rmdir(tmpdir);
}

int main(void)
{
    test_win_harden_helper();
    test_live_openssl_ignores_planted_cnf();
    printf("PASS: issue_win_openssl_no_load_config\n");
    return 0;
}
