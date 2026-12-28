/* Copyright (C) 2026 OSSEC Foundation
 * All rights reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

/* Plugin decoder for JSON-formatted log events.
 *
 * Parses a JSON object from lf->log and flattens nested keys with '.'
 * separators. Top-level keys matching standard Eventinfo fields populate
 * those fields directly; all other keys are stored per-event in
 * lf->field_names[] / lf->fields[] so match threads never mutate shared
 * OSDecoderInfo state.
 */

#include <ctype.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../plugin_decoders.h"
#include "shared.h"
#include "eventinfo.h"
#include "../../config.h"
#include "external/cJSON/cJSON.h"

#define JSON_DECODER_MAX_DEPTH 32
#define JSON_DECODER_MAX_KEY   512

typedef struct {
    int count;
    int warned_limit;
} json_decode_state_t;

void *JSON_Decoder_Init(void)
{
    debug1("%s: Initializing JSON decoder.", ARGV0);
    return (NULL);
}

/* Duplicate value while replacing C0/DEL control characters with spaces so
 * decoded JSON strings (e.g. "\n\n") cannot break line-oriented alert framing. */
static char *json_dup_sanitized(const char *value)
{
    char *copy = NULL;
    size_t i;

    os_strdup(value, copy);
    for (i = 0; copy[i] != '\0'; i++) {
        unsigned char c = (unsigned char)copy[i];
        if (c < 0x20 || c == 0x7f) {
            copy[i] = ' ';
        }
    }
    return copy;
}

static void json_set_static(char **dst, const char *label, const char *value)
{
    free(*dst);
    *dst = json_dup_sanitized(value);
#ifdef TESTRULE
    if (!alert_only) {
        print_out("       %s: '%s'", label, *dst);
    }
#else
    (void)label;
#endif
}

static void json_fill_field(Eventinfo *lf, json_decode_state_t *st,
                            const char *key, const char *value)
{
    int i;

    if (!key || key[0] == '\0' || !value) {
        return;
    }

    /* Map standard top-level event fields directly (case-insensitive to match
     * EventFieldByName() / event_static_field()). */
    if (strcasecmp(key, "srcip") == 0) {
        json_set_static(&lf->srcip, "srcip", value);
        return;
    }
    if (strcasecmp(key, "dstip") == 0) {
        json_set_static(&lf->dstip, "dstip", value);
        return;
    }
    if (strcasecmp(key, "srcport") == 0) {
        json_set_static(&lf->srcport, "srcport", value);
        return;
    }
    if (strcasecmp(key, "dstport") == 0) {
        json_set_static(&lf->dstport, "dstport", value);
        return;
    }
    if (strcasecmp(key, "protocol") == 0) {
        json_set_static(&lf->protocol, "protocol", value);
        return;
    }
    if (strcasecmp(key, "action") == 0) {
        json_set_static(&lf->action, "action", value);
        return;
    }
    if (strcasecmp(key, "srcuser") == 0) {
        json_set_static(&lf->srcuser, "srcuser", value);
        return;
    }
    if (strcasecmp(key, "dstuser") == 0 || strcasecmp(key, "user") == 0) {
        json_set_static(&lf->dstuser, "dstuser", value);
        return;
    }
    if (strcasecmp(key, "id") == 0) {
        json_set_static(&lf->id, "id", value);
        return;
    }
    if (strcasecmp(key, "status") == 0) {
        json_set_static(&lf->status, "status", value);
        return;
    }
    if (strcasecmp(key, "command") == 0) {
        json_set_static(&lf->command, "command", value);
        return;
    }
    if (strcasecmp(key, "url") == 0) {
        json_set_static(&lf->url, "url", value);
        return;
    }
    if (strcasecmp(key, "data") == 0 || strcasecmp(key, "extra_data") == 0) {
        json_set_static(&lf->data, "extra_data", value);
        return;
    }
    if (strcasecmp(key, "systemname") == 0 || strcasecmp(key, "system_name") == 0) {
        json_set_static(&lf->systemname, "system_name", value);
        return;
    }
    if (strcasecmp(key, "filename") == 0) {
        json_set_static(&lf->filename, "filename", value);
        return;
    }

    /* Per-event dynamic fields */
    if (!lf->fields) {
        os_calloc(Config.decoder_order_size, sizeof(char *), lf->fields);
    }
    if (!lf->field_names) {
        os_calloc(Config.decoder_order_size, sizeof(char *), lf->field_names);
    }

    /* Overwrite in place if duplicate key appears in the same JSON object */
    for (i = 0; i < st->count; i++) {
        if (lf->field_names[i] && strcmp(lf->field_names[i], key) == 0) {
            free(lf->fields[i]);
            lf->fields[i] = json_dup_sanitized(value);
#ifdef TESTRULE
            if (!alert_only) {
                print_out("       %s: '%s'", key, lf->fields[i]);
            }
#endif
            return;
        }
    }

    if (st->count >= Config.decoder_order_size) {
        if (!st->warned_limit) {
            debug1("%s: JSON decoder field limit (%d) reached; remaining fields skipped.",
                   ARGV0, Config.decoder_order_size);
            st->warned_limit = 1;
        }
        return;
    }

    lf->field_names[st->count] = json_dup_sanitized(key);
    lf->fields[st->count] = json_dup_sanitized(value);
#ifdef TESTRULE
    if (!alert_only) {
        print_out("       %s: '%s'", lf->field_names[st->count], lf->fields[st->count]);
    }
#endif
    st->count++;
}

static void json_format_number(const cJSON *item, char *buf, size_t bufsz)
{
    double d = item->valuedouble;

    if (isfinite(d) && floor(d) == d &&
            d >= -9007199254740992.0 && d <= 9007199254740992.0) {
        snprintf(buf, bufsz, "%.0f", d);
    } else {
        snprintf(buf, bufsz, "%.17g", d);
    }
}

static void json_walk(const cJSON *node, const char *parent, int depth,
                      Eventinfo *lf, json_decode_state_t *st)
{
    const cJSON *cur;

    if (depth > JSON_DECODER_MAX_DEPTH) {
        return;
    }

    for (cur = node; cur != NULL; cur = cur->next) {
        char keybuf[JSON_DECODER_MAX_KEY + 1];
        const char *key;
        int n;

        /* Skip empty keys so nested children are never promoted into parent scope. */
        if (!cur->string || cur->string[0] == '\0') {
            continue;
        }

        if (parent && parent[0] != '\0') {
            n = snprintf(keybuf, sizeof(keybuf), "%s.%s", parent, cur->string);
        } else {
            n = snprintf(keybuf, sizeof(keybuf), "%s", cur->string);
        }
        if (n <= 0 || (size_t)n >= sizeof(keybuf)) {
            continue;
        }
        key = keybuf;

        if (cJSON_IsString(cur)) {
            if (cur->valuestring) {
                json_fill_field(lf, st, key, cur->valuestring);
            }
        } else if (cJSON_IsNumber(cur)) {
            char numbuf[64];
            json_format_number(cur, numbuf, sizeof(numbuf));
            json_fill_field(lf, st, key, numbuf);
        } else if (cJSON_IsTrue(cur)) {
            json_fill_field(lf, st, key, "true");
        } else if (cJSON_IsFalse(cur)) {
            json_fill_field(lf, st, key, "false");
        } else if (cJSON_IsNull(cur)) {
            json_fill_field(lf, st, key, "null");
        } else if (cJSON_IsObject(cur)) {
            if (cur->child) {
                json_walk(cur->child, key, depth + 1, lf, st);
            }
        } else if (cJSON_IsArray(cur)) {
            char *arrbuf = NULL;
            size_t pos = 0;
            const cJSON *elem;
            int has_scalar = 0;
            int overflow = 0;

            os_calloc(OS_MAXSTR + 1, sizeof(char), arrbuf);
            for (elem = cur->child; elem != NULL; elem = elem->next) {
                char numbuf[64];
                const char *piece = NULL;

                if (cJSON_IsString(elem) && elem->valuestring) {
                    piece = elem->valuestring;
                } else if (cJSON_IsNumber(elem)) {
                    json_format_number(elem, numbuf, sizeof(numbuf));
                    piece = numbuf;
                } else if (cJSON_IsTrue(elem)) {
                    piece = "true";
                } else if (cJSON_IsFalse(elem)) {
                    piece = "false";
                } else if (cJSON_IsNull(elem)) {
                    piece = "null";
                } else {
                    continue;
                }

                {
                    size_t plen = strlen(piece);
                    size_t need = plen + (has_scalar ? 1 : 0);
                    if (pos + need >= OS_MAXSTR) {
                        overflow = 1;
                        break;
                    }
                    if (has_scalar) {
                        arrbuf[pos++] = ',';
                    }
                    memcpy(arrbuf + pos, piece, plen);
                    pos += plen;
                    arrbuf[pos] = '\0';
                    has_scalar = 1;
                }
            }
            if (has_scalar && !overflow) {
                json_fill_field(lf, st, key, arrbuf);
            }
            free(arrbuf);
        }
    }
}

void *JSON_Decoder_Exec(Eventinfo *lf)
{
    const char *input;
    cJSON *root;
    json_decode_state_t st;

    if (!lf || !lf->log) {
        return (NULL);
    }

    input = lf->log;
    while (*input != '\0' && isspace((unsigned char)*input)) {
        input++;
    }
    if (*input != '{') {
        return (NULL);
    }

    /* Require full consumption of the event (only trailing whitespace allowed). */
    root = cJSON_ParseWithOpts(input, NULL, 1);
    if (!root) {
        debug2("%s: JSON_Decoder: input is not valid JSON.", ARGV0);
        return (NULL);
    }
    if (!cJSON_IsObject(root)) {
        cJSON_Delete(root);
        return (NULL);
    }

    st.count = 0;
    st.warned_limit = 0;
    if (root->child) {
        json_walk(root->child, NULL, 0, lf, &st);
    }

    cJSON_Delete(root);
    return (NULL);
}
