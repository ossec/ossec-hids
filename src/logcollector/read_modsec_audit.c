/* Copyright (C) 2026 OSSEC Project
 * All rights reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#include "shared.h"
#include "logcollector.h"

/* Serial ModSecurity / libmodsecurity audit logs use section markers:
 *   --abcd1234-A-- ... --abcd1234-H-- ... --abcd1234-Z--
 * Accumulate lines from a matching -A-- through the same-id -Z-- trailer.
 *
 * Transaction IDs are bound across sections so a crafted request/response
 * body line that looks like "--evil-Z--" cannot prematurely end (or forge)
 * an audit event (#1390 security review).
 */

#define MODSEC_MAX_CACHE      96
#define MODSEC_RESERVED_SLOTS 32
#define MODSEC_ID_MAX         64

typedef struct {
    char id[MODSEC_ID_MAX];
    size_t id_len;
} modsec_txn_t;

/* Parse "--<id>-X--" into id and section. Returns 1 on success. */
static int parse_modsec_boundary(const char *line, char *id_out, size_t id_cap,
                                 size_t *id_len_out, char *section_out)
{
    const char *p;
    size_t id_len = 0;

    if (!line || !id_out || !section_out || id_cap < 2) {
        return 0;
    }

    if (line[0] != '-' || line[1] != '-') {
        return 0;
    }

    p = line + 2;
    while (((*p >= '0' && *p <= '9') ||
            (*p >= 'a' && *p <= 'z') ||
            (*p >= 'A' && *p <= 'Z')) &&
           id_len + 1 < id_cap) {
        id_out[id_len++] = *p++;
    }

    /* Require a non-empty, fully-consumed id (no truncation mid-id). */
    if (id_len == 0) {
        return 0;
    }
    if ((*p >= '0' && *p <= '9') ||
        (*p >= 'a' && *p <= 'z') ||
        (*p >= 'A' && *p <= 'Z')) {
        return 0; /* id longer than id_cap - 1 */
    }

    /* Expect "-X--" after the id */
    if (p[0] != '-' || p[1] == '\0' || p[2] != '-' || p[3] != '-') {
        return 0;
    }
    if (p[4] != '\0' && p[4] != '\r') {
        return 0;
    }

    id_out[id_len] = '\0';
    if (id_len_out) {
        *id_len_out = id_len;
    }
    *section_out = p[1];
    return 1;
}

static int txn_id_eq(const modsec_txn_t *txn, const char *id, size_t id_len)
{
    return (txn->id_len == id_len &&
            txn->id_len > 0 &&
            memcmp(txn->id, id, id_len) == 0);
}

static void txn_clear(modsec_txn_t *txn)
{
    txn->id[0] = '\0';
    txn->id_len = 0;
}

static void txn_set(modsec_txn_t *txn, const char *id, size_t id_len)
{
    if (id_len >= MODSEC_ID_MAX) {
        id_len = MODSEC_ID_MAX - 1;
    }
    memcpy(txn->id, id, id_len);
    txn->id[id_len] = '\0';
    txn->id_len = id_len;
}

static void modsec_free_cache(char **cache, int top)
{
    int i;

    for (i = 0; i < top; i++) {
        free(cache[i]);
        cache[i] = NULL;
    }
}

static void modsec_send_msg(char **cache, int top, const modsec_txn_t *txn,
                            const char *file, int drop_it)
{
    int i;
    int r;
    size_t n = 0;
    size_t used = 0;
    size_t limit = OS_MAXSTR - OS_LOG_HEADER - 1;
    size_t z;
    size_t need;
    char message[OS_MAXSTR];
    unsigned char rank[MODSEC_MAX_CACHE];
    unsigned char keep[MODSEC_MAX_CACHE];
    char cur_sec = '\0';
    char bid[MODSEC_ID_MAX];
    size_t bid_len = 0;
    char bsec = '\0';

    message[0] = '\0';
    memset(rank, 2, sizeof(rank));
    memset(keep, 0, sizeof(keep));

    /* Prioritize section A (audit header) and section H (trailer/verdict)
     * so padded request headers or bodies in sections B/C cannot push the
     * block verdict past the message size limit.
     */
    for (i = 0; i < top && i < MODSEC_MAX_CACHE; i++) {
        if (parse_modsec_boundary(cache[i], bid, sizeof(bid), &bid_len, &bsec) &&
                txn_id_eq(txn, bid, bid_len)) {
            cur_sec = bsec;
            if (bsec == 'A' || bsec == 'H' || bsec == 'Z') {
                rank[i] = 0;
            } else {
                rank[i] = 2;
            }
        } else if (cur_sec == 'A') {
            rank[i] = 0;
        } else if (cur_sec == 'H') {
            if (strncmp(cache[i], "Message: Access denied", 22) == 0 ||
                    strncmp(cache[i], "Action:", 7) == 0) {
                rank[i] = 0;
            } else {
                rank[i] = 1;
            }
        } else {
            rank[i] = 2;
        }
    }

    for (r = 0; r <= 2; r++) {
        for (i = 0; i < top && i < MODSEC_MAX_CACHE; i++) {
            if (rank[i] != (unsigned char)r) {
                continue;
            }
            z = strlen(cache[i]);
            need = z + (used > 0 ? 1 : 0);
            if (used + need <= limit) {
                keep[i] = 1;
                used += need;
            }
        }
    }

    for (i = 0; i < top; i++) {
        if (i < MODSEC_MAX_CACHE && keep[i]) {
            z = strlen(cache[i]);
            if (n + z + 1 < OS_MAXSTR) {
                if (n > 0) {
                    message[n++] = ' ';
                }
                memcpy(message + n, cache[i], z);
                n += z;
                message[n] = '\0';
            }
        }

        free(cache[i]);
        cache[i] = NULL;
    }

    if (!drop_it && n > 0) {
        if (SendMSG(logr_queue, message, file, LOCALFILE_MQ) < 0) {
            merror(QUEUE_SEND, ARGV0);
            if ((logr_queue = StartMQ(DEFAULTQPATH, WRITE)) < 0) {
                ErrorExit(QUEUE_FATAL, ARGV0, DEFAULTQPATH);
            }
        }
    }
}

void *read_modsec_audit(int pos, int *rc, int drop_it)
{
    char *cache[MODSEC_MAX_CACHE];
    int icache = 0;
    char buffer[OS_MAXSTR];
    char *p;
    long offset;
    long txn_start = -1;
    int discarding = 0;
    modsec_txn_t txn;
    char bid[MODSEC_ID_MAX];
    size_t bid_len = 0;
    char section = '\0';
    char cur_section = '\0';

    memset(cache, 0, sizeof(cache));
    txn_clear(&txn);
    *rc = 0;

    if (logff[pos].skip_to_nl) {
        if (logr_fdrain_to_newline(pos, drop_it)) {
            logff[pos].skip_to_nl = 0;
        } else {
            return NULL;
        }
    }

    /* After the drain, so a short line cannot seek back into the discarded
     * over-long line (ANT-2026-QC8GKSJF).
     */
    offset = ftell(logff[pos].fp);
    if (offset < 0) {
        merror(FTELL_ERROR, ARGV0, logff[pos].file, errno, strerror(errno));
        return NULL;
    }

    while (logr_fgets(buffer, OS_MAXSTR, pos, drop_it)) {
        if ((p = strchr(buffer, '\n')) != NULL) {
            *p = '\0';
        } else {
            if (strlen(buffer) == OS_MAXSTR - 1) {
                /* Discard remainder of overlong line; do not treat as a marker. */
                while (logr_fgets(buffer, OS_MAXSTR, pos, drop_it) &&
                       !strchr(buffer, '\n')) {
                }
                if (!strchr(buffer, '\n')) {
                    logff[pos].skip_to_nl = 1;
                    break;
                }
                offset = ftell(logff[pos].fp);
                continue;
            }
            debug1("%s: Message not complete. Trying again: '%s'", ARGV0, buffer);
            if (fseek(logff[pos].fp, offset, SEEK_SET) < 0) {
                merror(FSEEK_ERROR, ARGV0, logff[pos].file, errno, strerror(errno));
                break;
            }
            break;
        }

#ifdef WIN32
        if ((p = strrchr(buffer, '\r')) != NULL) {
            *p = '\0';
        }
#endif

        /* Skip empty lines between transactions */
        if (buffer[0] == '\0' && icache == 0) {
            offset = ftell(logff[pos].fp);
            continue;
        }

        /* Oversized transaction: drop what was cached, but stay bound to its
         * id and skip up to its own -Z-- trailer. The file position is still
         * inside the entry, so returning to the "between transactions" state
         * here would let the rest of a request/response body be parsed as
         * top-level input, where a crafted "--evil-A--" line can open (and
         * complete) a forged audit event. */
        if (txn.id_len > 0 && icache >= MODSEC_MAX_CACHE) {
            merror("%s: WARN: ModSecurity audit entry exceeded %d lines; "
                   "discarding event from '%s'",
                   ARGV0, MODSEC_MAX_CACHE, logff[pos].file);
            modsec_free_cache(cache, icache);
            icache = 0;
            discarding = 1;
        }

        if (discarding) {
            if (parse_modsec_boundary(buffer, bid, sizeof(bid), &bid_len, &section) &&
                    section == 'Z' && txn_id_eq(&txn, bid, bid_len)) {
                discarding = 0;
                txn_clear(&txn);
                txn_start = -1;
                cur_section = '\0';
            }
            offset = ftell(logff[pos].fp);
            continue;
        }

        if (parse_modsec_boundary(buffer, bid, sizeof(bid), &bid_len, &section)) {
            if (section == 'A' && icache == 0) {
                /* Start of a new transaction (only when not already inside one). */
                txn_set(&txn, bid, bid_len);
                txn_start = offset;
                cur_section = 'A';
                os_strdup(buffer, cache[icache]);
                icache = 1;
            } else if (txn.id_len > 0 && txn_id_eq(&txn, bid, bid_len)) {
                /* Same-id section marker (-B--, -H--, -Z--, ...). */
                cur_section = section;
                if (section == 'A' || section == 'H' || section == 'Z' ||
                        icache < MODSEC_MAX_CACHE - MODSEC_RESERVED_SLOTS) {
                    os_strdup(buffer, cache[icache]);
                    icache++;
                }

                if (section == 'Z') {
                    modsec_send_msg(cache, icache, &txn, logff[pos].file, drop_it);
                    icache = 0;
                    txn_clear(&txn);
                    txn_start = -1;
                    cur_section = '\0';
                }
            } else if (icache > 0) {
                /* Lookalike marker inside request/response body: keep as data
                 * only while below the reserved threshold (or inside A/H),
                 * never retargeting the open transaction. */
                if (cur_section == 'A' || cur_section == 'H' ||
                        icache < MODSEC_MAX_CACHE - MODSEC_RESERVED_SLOTS) {
                    os_strdup(buffer, cache[icache]);
                    icache++;
                }
            }
            /* else: marker noise outside a transaction — ignore */
        } else if (txn.id_len > 0) {
            /* Body / header line inside an open transaction. Reserve the tail
             * of the cache for sections A and H so large B/C sections do not
             * cause the entire audit event (and its H verdict) to be dropped. */
            if (cur_section == 'A' || cur_section == 'H' ||
                    icache < MODSEC_MAX_CACHE - MODSEC_RESERVED_SLOTS) {
                os_strdup(buffer, cache[icache]);
                icache++;
            }
        }
        /* else: noise outside a transaction — ignore */

        offset = ftell(logff[pos].fp);
        if (offset < 0) {
            merror(FTELL_ERROR, ARGV0, logff[pos].file, errno, strerror(errno));
            break;
        }
    }

    /* Incomplete transaction (cached or still being discarded) — rewind to
     * its start for the next read cycle, so it is re-read with its id bound
     * rather than resumed mid-entry as top-level input. */
    if (icache > 0 || discarding) {
        modsec_free_cache(cache, icache);
        if (txn_start >= 0 && fseek(logff[pos].fp, txn_start, SEEK_SET) < 0) {
            merror(FSEEK_ERROR, ARGV0, logff[pos].file, errno, strerror(errno));
        } else if (txn_start >= 0) {
            /* The position is the -A-- line again, not the middle of the
             * over-long line that set this flag.
             */
            logff[pos].skip_to_nl = 0;
        }
    }

    return NULL;
}
