/* Copyright (C) 2009 Trend Micro Inc.
 * All rights reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 *
 * In addition, as a special exception, the copyright holders give
 * permission to link the code of portions of this program with the
 * OpenSSL library under certain conditions as described in each
 * individual source file, and distribute linked combinations
 * including the two.
 *
 * You must obey the GNU General Public License in all respects
 * for all of the code used other than OpenSSL.  If you modify
 * file(s) with this exception, you may extend this exception to your
 * version of the file(s), but you are not obligated to do so.  If you
 * do not wish to do so, delete this exception statement from your
 * version.  If you delete this exception statement from all source
 * files in the program, then also delete it here.
 *
 */

#ifndef _AUTHD_H
#define _AUTHD_H

#ifndef ARGV0
#define ARGV0 "ossec-authd"
#endif

#include <unistd.h>
#include <fcntl.h>
#include <sys/types.h>

#ifdef LIBOPENSSL_ENABLED

#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/bio.h>

#include "os_net/os_net.h"
#include "addagent/manage_agents.h"

extern BIO *bio_err;
#define KEYFILE  "/etc/sslmanager.key"
#define CERTFILE "/etc/sslmanager.cert"
#define DEFAULT_CIPHERS "EECDH+AESGCM:EDH+AESGCM:EECDH+AES256:EDH+AES256:EECDH+AES128:EDH+AES128:HIGH:!kRSA:!ADH:!EXP:!MD5:!RC4:!3DES:!CAMELLIA:@STRENGTH"
#define DEFAULT_PORT "1515"

SSL_CTX *os_ssl_keys(int is_server, const char *os_dir, const char *ciphers, const char *cert, const char *key, const char *ca_cert);
void os_ssl_thread_setup(void);
SSL_CTX *get_ssl_context(const char *ciphers);
int load_cert_and_key(SSL_CTX *ctx, const char *cert, const char *key);
int load_ca_cert(SSL_CTX *ctx, const char *ca_cert);
int verify_callback(int ok, X509_STORE_CTX *store);

/* Rate limit logging of connections and requests refused before a key is
 * issued. Returns 1 if the caller should log the refusal, 0 if it was only
 * counted. Invalid-password attempts use a separate bucket so unauthenticated
 * TLS/junk floods cannot mask password guessing source addresses.
 */
#define AUTH_REJECT_LOG_INTERVAL 60
#define AUTH_REJECT_LOG_BURST 20
int auth_log_reject(void);
int auth_log_reject_pass(void);

#endif /* LIBOPENSSL_ENABLED */
#endif /* _AUTHD_H */

