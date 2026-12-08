/*
 * ANT-2026-OEPSAER0: ossec-authd must rate-limit lines logged for refused
 * connections/certificates/requests while keeping a separate bucket for
 * invalid-password attempts so unauthenticated floods cannot fill logs/ or
 * hide password brute-force source addresses.
 *
 * Build (from src/ after make TARGET=server):
 *   make -f tests/regressions/Makefile issue_authd_reject_log
 */

#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "shared.h"
#include "os_auth/auth.h"

#define REFUSALS (AUTH_REJECT_LOG_BURST + 100)

static int failures;

#define CHECK(cond, msg) do { \
        if (cond) { printf("  ok:   %s\n", msg); } \
        else { printf("  FAIL: %s\n", msg); failures++; } \
    } while (0)

static int count_lines(FILE *fp, const char *text)
{
    char line[1024];
    int n = 0;

    rewind(fp);
    while (fgets(line, sizeof(line), fp)) {
        if (strstr(line, text)) {
            n++;
        }
    }
    return (n);
}

int main(void)
{
    X509 *cert = X509_new();
    X509_NAME *name = X509_NAME_new();
    X509_STORE *trusted = X509_STORE_new();
    X509_STORE_CTX *store = X509_STORE_CTX_new();
    FILE *log = tmpfile();
    int saved_stderr;
    int refused = 0;
    int pass_allowed = 0;
    int i;

    printf("issue_authd_reject_log:\n");

    if (!cert || !name || !trusted || !store || !log) {
        printf("  FAIL: setup\n");
        return (1);
    }

    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                               (const unsigned char *)"untrusted", -1, -1, 0);
    X509_set_subject_name(cert, name);
    X509_set_issuer_name(cert, name);
    X509_STORE_CTX_init(store, trusted, cert, NULL);
#if OPENSSL_VERSION_NUMBER < 0x10100000L
    store->current_cert = cert;
#else
    X509_STORE_CTX_set_current_cert(store, cert);
#endif
    X509_STORE_CTX_set_error(store, X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT);

    fflush(stderr);
    saved_stderr = dup(STDERR_FILENO);
    dup2(fileno(log), STDERR_FILENO);

    /* Accepted certificates are not refusals and consume none of the burst */
    for (i = 0; i < REFUSALS; i++) {
        if (verify_callback(1, store) != 1) {
            refused = -REFUSALS;
        }
    }
    for (i = 0; i < REFUSALS; i++) {
        if (verify_callback(0, store) == 0) {
            refused++;
        }
    }

    /* Even with connection/cert refusal bucket exhausted, invalid-password
     * attempts get their own bounded burst so brute-force IPs remain visible. */
    for (i = 0; i < REFUSALS; i++) {
        if (auth_log_reject_pass()) {
            pass_allowed++;
        }
    }

    fflush(stderr);
    dup2(saved_stderr, STDERR_FILENO);
    close(saved_stderr);

    CHECK(refused == REFUSALS,
          "verify_callback passes verification result through unchanged");
    CHECK(count_lines(log, "Problem with certificate") == AUTH_REJECT_LOG_BURST,
          "only the first AUTH_REJECT_LOG_BURST refused certificates are logged");
    CHECK(count_lines(log, "subject = ") == AUTH_REJECT_LOG_BURST,
          "further refusals in the same window do not log certificate names");
    CHECK(auth_log_reject() == 0,
          "other refusal lines share the exhausted connection bucket");
    CHECK(pass_allowed == AUTH_REJECT_LOG_BURST,
          "invalid-password bucket is independent and also capped at AUTH_REJECT_LOG_BURST");

    fclose(log);
    X509_STORE_CTX_free(store);
    X509_STORE_free(trusted);
    X509_NAME_free(name);
    X509_free(cert);

    if (failures) {
        printf("%d check(s) failed\n", failures);
        return (1);
    }
    printf("OK\n");
    return (0);
}
