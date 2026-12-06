/* Copyright (C) 2026 Atomicorp, Inc.
 * All rights reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "auth.h"
#include "auth_conn.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>

#define AUTHD_CONN_IO_TIMEOUT_SEC 30

static pthread_mutex_t auth_keys_mutex;
static pthread_once_t auth_keys_once = PTHREAD_ONCE_INIT;

static void auth_keys_mutex_init(void)
{
    os_mutex_init(&auth_keys_mutex, NULL);
}

void auth_keys_init(void)
{
    pthread_once(&auth_keys_once, auth_keys_mutex_init);
}

void auth_keys_lock(void)
{
    os_mutex_lock(&auth_keys_mutex);
}

void auth_keys_unlock(void)
{
    os_mutex_unlock(&auth_keys_mutex);
}

/* Must be called with the socket in non-blocking mode: a partial record
 * then comes back here as WANT_READ/WANT_WRITE instead of keeping the
 * worker inside OpenSSL, so the deadline is checked however slowly the
 * peer sends. We wait for the socket, but never past the deadline.
 */
static int ssl_error_timed(const SSL *ssl, int sock, int ret, time_t deadline,
                           const char *srcip)
{
    struct pollfd pfd;
    time_t now;
    int err;

    if (ret > 0) {
        return (0);
    }

    now = time(NULL);
    if (now >= deadline) {
        if (auth_log_reject()) {
            merror("%s: ERROR: SSL I/O timed out after %d seconds from %s.",
                   ARGV0, AUTHD_CONN_IO_TIMEOUT_SEC,
                   srcip ? srcip : "unknown");
        }
        return (1);
    }

    err = SSL_get_error(ssl, ret);
    switch (err) {
        case SSL_ERROR_WANT_READ:
        case SSL_ERROR_WANT_WRITE:
            pfd.fd = sock;
            pfd.events = (err == SSL_ERROR_WANT_WRITE) ? POLLOUT : POLLIN;
            pfd.revents = 0;
            (void)poll(&pfd, 1, (int)(deadline - now) * 1000);
            return (0);
        default:
            if (auth_log_reject()) {
                merror("%s: ERROR: SSL Error (%d) from %s", ARGV0, ret,
                       srcip ? srcip : "unknown");
                ERR_print_errors_fp(stderr);
            } else {
                ERR_clear_error();
            }
            return (1);
    }
}

static void auth_close_connection(SSL *ssl, int sock)
{
    if (ssl) {
        SSL_free(ssl);
    }
    if (sock >= 0) {
        close(sock);
    }
}

static void auth_set_socket_timeouts(int sock)
{
    struct timeval tv;

    tv.tv_sec = AUTHD_CONN_IO_TIMEOUT_SEC;
    tv.tv_usec = 0;
    (void)setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

static void auth_set_socket_nonblock(int sock, int nonblock)
{
    int flags;

    flags = fcntl(sock, F_GETFL, 0);
    if (flags >= 0) {
        (void)fcntl(sock, F_SETFL, nonblock ? (flags | O_NONBLOCK) : (flags & ~O_NONBLOCK));
    }
}

void *auth_connection_worker(void *arg)
{
    auth_conn_arg *conn = (auth_conn_arg *)arg;
    int client_sock = conn->client_sock;
    int use_ip_address = conn->use_ip_address;
    char *authpass = conn->authpass;
    SSL_CTX *ctx = conn->ctx;
    char srcip[IPSIZE + 1];
    char buf[4096 + 1];
    SSL *ssl = NULL;
    int ret;
    char *agentname = NULL;
    char response[2048 + 1];
    char *finalkey = NULL;
    int parseok;
    time_t io_deadline;

    os_block_worker_signals();

    strncpy(srcip, conn->srcip, IPSIZE);
    srcip[IPSIZE] = '\0';
    free(conn);

    auth_set_socket_timeouts(client_sock);
    auth_set_socket_nonblock(client_sock, 1);
    io_deadline = time(NULL) + AUTHD_CONN_IO_TIMEOUT_SEC;

    ssl = SSL_new(ctx);
    if (!ssl) {
        auth_close_connection(NULL, client_sock);
        return NULL;
    }
    SSL_set_fd(ssl, client_sock);

    do {
        ret = SSL_accept(ssl);

        if (ssl_error_timed(ssl, client_sock, ret, io_deadline, srcip)) {
            auth_close_connection(ssl, client_sock);
            return NULL;
        }

    } while (ret <= 0);

    buf[0] = '\0';

    do {
        ret = SSL_read(ssl, buf, sizeof(buf));

        if (ssl_error_timed(ssl, client_sock, ret, io_deadline, srcip)) {
            auth_close_connection(ssl, client_sock);
            return NULL;
        }

    } while (ret <= 0);

    /* Replies go out in blocking mode, bounded by SO_SNDTIMEO */
    auth_set_socket_nonblock(client_sock, 0);

    if (ret > 0 && (size_t)ret < sizeof(buf)) {
        buf[ret] = '\0';
    } else if (ret > 0) {
        buf[sizeof(buf) - 1] = '\0';
    }

    parseok = 0;
    {
        char *tmpstr = buf;

        if (authpass) {
            if (strncmp(tmpstr, "OSSEC PASS: ", 12) == 0) {
                tmpstr = tmpstr + 12;

                if (strlen(tmpstr) > strlen(authpass) && strncmp(tmpstr, authpass, strlen(authpass)) == 0) {
                    tmpstr += strlen(authpass);

                    if (*tmpstr == ' ') {
                        tmpstr++;
                        parseok = 1;
                    }
                }
            }
            if (parseok == 0) {
                if (auth_log_reject_pass()) {
                    merror("%s: ERROR: Invalid password provided by %s. Closing connection.", ARGV0, srcip);
                }
                auth_close_connection(ssl, client_sock);
                return NULL;
            }
        }

        parseok = 0;
        if (strncmp(tmpstr, "OSSEC A:'", 9) == 0) {
            agentname = tmpstr + 9;
            tmpstr += 9;
            while (*tmpstr != '\0') {
                if (*tmpstr == '\'') {
                    *tmpstr = '\0';
                    parseok = 1;
                    break;
                }
                tmpstr++;
            }
        }
        if (parseok == 0) {
            if (auth_log_reject()) {
                merror("%s: ERROR: Invalid request for new agent from: %s", ARGV0, srcip);
            }
        } else {
            int acount = 2;
            char fname[2048 + 1];

            response[2048] = '\0';
            fname[2048] = '\0';
            if (!OS_IsValidName(agentname)) {
                if (auth_log_reject()) {
                    char safe_name[128];

                    snprintf(safe_name, sizeof(safe_name), "%s", agentname);
                    replace_control_characters(safe_name, '?');
                    merror("%s: ERROR: Invalid agent name: %s from %s", ARGV0, safe_name, srcip);
                }
                snprintf(response, 2048, "ERROR: Invalid agent name: %s\n\n", agentname);
                SSL_write(ssl, response, strlen(response));
                snprintf(response, 2048, "ERROR: Unable to add agent.\n\n");
                SSL_write(ssl, response, strlen(response));
                sleep(1);
            } else {
                auth_keys_lock();

                strncpy(fname, agentname, 2048);
                while (NameExist(fname)) {
                    snprintf(fname, 2048, "%s%d", agentname, acount);
                    acount++;
                    if (acount > 256) {
                        auth_keys_unlock();
                        if (auth_log_reject()) {
                            merror("%s: ERROR: Invalid agent name %s (duplicated) from %s", ARGV0, agentname, srcip);
                        }
                        snprintf(response, 2048, "ERROR: Invalid agent name: %s\n\n", agentname);
                        SSL_write(ssl, response, strlen(response));
                        snprintf(response, 2048, "ERROR: Unable to add agent.\n\n");
                        SSL_write(ssl, response, strlen(response));
                        sleep(1);
                        goto done;
                    }
                }
                agentname = fname;

                {
                    char *check_ip_address = IPExist(srcip);
                    if (check_ip_address) {
                        auth_keys_unlock();
                        if (auth_log_reject()) {
                            merror("%s: ERROR: Invalid IP address %s (duplicated)", ARGV0, check_ip_address);
                        }
                        snprintf(response, 2048, "ERROR: Invalid IP address: %s\n\n", check_ip_address);
                        SSL_write(ssl, response, strlen(response));
                        snprintf(response, 2048, "ERROR: Unable to add agent.\n\n");
                        SSL_write(ssl, response, strlen(response));
                        free(check_ip_address);
                        sleep(1);
                    } else {
                        if (use_ip_address) {
                            finalkey = OS_AddNewAgent(agentname, srcip, NULL);
                        } else {
                            finalkey = OS_AddNewAgent(agentname, NULL, NULL);
                        }

                        auth_keys_unlock();

                        if (!finalkey) {
                            if (auth_log_reject()) {
                                merror("%s: ERROR: Unable to add agent: %s (internal error)", ARGV0, agentname);
                            }
                            snprintf(response, 2048, "ERROR: Internal manager error adding agent: %s\n\n", agentname);
                            SSL_write(ssl, response, strlen(response));
                            snprintf(response, 2048, "ERROR: Unable to add agent.\n\n");
                            SSL_write(ssl, response, strlen(response));
                            sleep(1);
                        } else {
                            /* Emit connection INFO lines only on successful
                             * enrollment so every rejected attempt is bounded
                             * by auth_log_reject() / auth_log_reject_pass().
                             */
                            verbose("%s: INFO: New connection from %s", ARGV0, srcip);
                            verbose("%s: INFO: Received request for a new agent (%s) from: %s", ARGV0, agentname, srcip);
                            snprintf(response, 2048, "OSSEC K:'%s'\n\n", finalkey);
                            verbose("%s: INFO: Agent key generated for %s (requested by %s)", ARGV0, agentname, srcip);
                            ret = SSL_write(ssl, response, strlen(response));
                            if (ret < 0) {
                                merror("%s: ERROR: SSL write error (%d)", ARGV0, ret);
                                merror("%s: ERROR: Agen key not saved for %s", ARGV0, agentname);
                                ERR_print_errors_fp(stderr);
                            } else {
                                verbose("%s: INFO: Agent key created for %s (requested by %s)", ARGV0, agentname, srcip);
                            }
                            memset_secure(finalkey, 0, strlen(finalkey));
                            free(finalkey);
                            finalkey = NULL;
                        }
                    }
                }
            }
        }
    }

done:
    if (finalkey) {
        memset_secure(finalkey, 0, strlen(finalkey));
        free(finalkey);
    }
    memset_secure(response, 0, sizeof(response));
    auth_close_connection(ssl, client_sock);
    return NULL;
}
